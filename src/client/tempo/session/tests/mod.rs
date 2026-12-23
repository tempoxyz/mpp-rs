use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::signers::local::PrivateKeySigner;
use alloy::{
    primitives::{Address, B256},
    providers::Provider,
    signers::Signer,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use tempo_alloy::TempoNetwork;

use super::channel_ops::ChannelEntry;
use super::store::{ChannelStore, ChannelStoreLease, MemoryChannelStore, StoredChannelEntry};
use super::{
    configurable, store, top_up_lease_key, PendingOpen, PrepaidVoucher, TempoSessionProvider,
};
use crate::client::tempo::autoswap::{AutoswapConfig, AutoswapRoute};
use crate::client::{ManagementTransport, PaymentContext, PaymentProvider};
use crate::error::MppError;
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
use crate::protocol::intents::SessionRequest;
use crate::protocol::methods::tempo::session::SessionCredentialPayload;

mod bootstrap;
mod management;
mod origin;
mod pay;
mod policy;
mod provider;
mod top_up;
mod wallet;

fn make_test_provider() -> TempoSessionProvider {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();
    // Fixture channels are on Moderato; tests of RPC discovery use a fresh provider.
    provider.rpc_chain_id.set(42431).unwrap();
    provider
}

fn make_channel_entry(channel_id_byte: u8, cumulative: u128, opened: bool) -> ChannelEntry {
    ChannelEntry {
        channel_id: B256::repeat_byte(channel_id_byte),
        salt: B256::ZERO,
        cumulative_amount: cumulative,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened,
    }
}

fn make_test_challenge() -> PaymentChallenge {
    PaymentChallenge::new(
        "test-id",
        "test-realm",
        "tempo",
        "session",
        crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"}))
            .unwrap(),
    )
}

fn make_scoped_challenge(payee: Address, currency: Address, escrow: Address) -> PaymentChallenge {
    PaymentChallenge::new(
        "test-id",
        "test-realm",
        "tempo",
        "session",
        crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1000",
            "currency": format!("{:#x}", currency),
            "recipient": format!("{:#x}", payee),
            "methodDetails": {
                "escrowContract": format!("{:#x}", escrow),
                "chainId": 42431
            }
        }))
        .unwrap(),
    )
}

/// Tracks an open TIP-1034 channel on chain 42431 paid by the provider's
/// signer and returns its id.
fn seed_precompile_channel(
    provider: &TempoSessionProvider,
    payee: Address,
    currency: Address,
    cumulative_amount: u128,
    deposit: u128,
) -> B256 {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::channel_ops::build_channel_descriptor;
    use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

    let payer = provider.signer.address();
    let salt = B256::repeat_byte(0x44);
    let nonce_hash = B256::repeat_byte(0x55);
    let channel_id = compute_precompile_channel_id(
        payer,
        payee,
        Address::ZERO,
        currency,
        salt,
        payer,
        nonce_hash,
        42431,
    );
    let key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 42431);
    provider.channels.lock().unwrap().insert(
        key.clone(),
        ChannelEntry {
            channel_id,
            salt,
            cumulative_amount,
            deposit,
            descriptor: Some(build_channel_descriptor(
                payer,
                payee,
                Address::ZERO,
                currency,
                salt,
                payer,
                nonce_hash,
            )),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 42431,
            opened: true,
        },
    );
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), key);
    channel_id
}

fn channel_state_response(deposit: u128) -> String {
    use alloy::sol_types::SolValue;
    alloy::primitives::Bytes::from((0u128, deposit, 0u64).abi_encode()).to_string()
}

/// Points the provider at an RPC node that answers with `responses` in order.
fn mock_rpc(provider: &mut TempoSessionProvider, responses: &[&str]) {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let asserter = Asserter::new();
    for response in responses {
        asserter.push_success(response);
    }
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
}

/// Challenge id and payload of every credential a management server received.
type Posted = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

/// Serves a session management endpoint on a local port. Every POST is
/// recorded and answered by `respond(challenge id, payload)`.
async fn management_server<F>(respond: F) -> (String, Posted)
where
    F: Fn(&str, &serde_json::Value) -> axum::response::Response + Clone + Send + Sync + 'static,
{
    let posted = Posted::default();
    let app = axum::Router::new().route(
        "/",
        axum::routing::post({
            let posted = posted.clone();
            move |headers: axum::http::HeaderMap| {
                let credential =
                    PaymentCredential::from_header(headers["authorization"].to_str().unwrap())
                        .unwrap();
                let response = respond(&credential.challenge.id, &credential.payload);
                posted
                    .lock()
                    .unwrap()
                    .push((credential.challenge.id, credential.payload));
                async move { response }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, posted)
}

/// `Payment-Receipt` of a server that settled the close credential `payload`.
fn close_receipt(challenge_id: &str, payload: &serde_json::Value) -> String {
    let mut receipt = crate::protocol::methods::tempo::SessionReceipt::new(
        "2026-01-01T00:00:00Z",
        challenge_id,
        payload["channelId"].as_str().unwrap(),
        payload["cumulativeAmount"].as_str().unwrap(),
        "0",
    );
    receipt.tx_hash = Some(B256::repeat_byte(0x99).to_string());
    receipt.to_header().unwrap()
}
