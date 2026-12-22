//! Tempo session payment provider.
//!
//! Implements `PaymentProvider` for the session intent, providing automatic
//! channel lifecycle management: open on first request, voucher on subsequent
//! requests, cumulative amount tracking, and channel recovery from on-chain state.
//!
//! Ported from the TypeScript SDK's `Session.ts`.

pub mod channel_ops;
pub mod configurable;
pub mod recovery;
pub mod store;

mod bootstrap;
mod builder;
mod channels;
mod management;
mod payment;
mod voucher;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::primitives::{Address, B256};
use tempo_alloy::TempoNetwork;

use self::channel_ops::ChannelEntry;
use self::store::{ChannelStoreLease, OriginBoundChannelStore};
use super::autoswap::AutoswapConfig;
use super::signing::TempoPrimitiveSigner;
use crate::client::{ClientEvents, ManagementTransport, PaymentEventFuture};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential};

/// The default client for requests that carry a `Payment-Session` channel
/// hint, which never follows redirects: reqwest forwards custom headers across
/// redirects, so a caller's client could hand the hint to another origin.
///
/// Built per use: hint requests are rare, and a pooled client would outlive
/// the runtime its connections were opened on.
/// Store lease key that serializes background top-ups of one payment scope
/// without excluding its payments. No payment-scope key ends in `:top-up`.
fn top_up_lease_key(key: &str) -> String {
    format!("{key}:top-up")
}

fn default_hint_client() -> Result<reqwest::Client, MppError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .mpp_http("failed to build the session hint client")
}

fn ensure_redirect_safe_credential_header(challenge: &PaymentChallenge) -> Result<(), MppError> {
    if challenge.credential_header() != "Authorization" {
        return Err(MppError::InvalidConfig(
            "Payment-Authorization requires a redirect-safe client; refusing to create a credential".into(),
        ));
    }
    Ok(())
}

use crate::protocol::methods::tempo::session::SessionCredentialPayload;

/// Tempo session provider with automatic channel management.
///
/// Manages the full channel lifecycle (open, voucher, close) automatically.
/// Channels are tracked in an internal registry keyed by `payee:currency:escrow`.
///
/// # Examples
///
/// ```ignore
/// use mpp::client::{Fetch, TempoSessionProvider};
/// use mpp::PrivateKeySigner;
///
/// let signer = PrivateKeySigner::random();
/// let provider = TempoSessionProvider::new(
///     signer,
///     "https://rpc.moderato.tempo.xyz",
/// )?;
///
/// // The first request opens a channel, later requests send vouchers
/// let response = client.get(url).send_with_payment(&provider).await?;
/// ```
///
/// # Calling `pay` directly
///
/// Payments are serialized: [`pay`](crate::client::PaymentProvider::pay)
/// holds the provider's payment lock until the credential is settled with
/// [`commit_payment`](crate::client::PaymentProvider::commit_payment),
/// [`rollback_payment`](crate::client::PaymentProvider::rollback_payment) or
/// [`abandon_payment`](crate::client::PaymentProvider::abandon_payment). The
/// HTTP helpers do this for you. When calling `pay` yourself, settle every
/// credential before paying again, otherwise the next `pay` waits until its
/// challenge expires and fails with [`MppError::PaymentExpired`].
///
/// ```ignore
/// let credential = provider.pay(&challenge).await?;
/// // ... send the credential and read the response ...
/// provider.commit_payment(&challenge, &credential).await?;
/// ```
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct TempoSessionProvider {
    signer: TempoPrimitiveSigner,
    rpc_url: reqwest::Url,
    rpc_provider: alloy::providers::RootProvider<TempoNetwork>,
    rpc_chain_id: Arc<tokio::sync::OnceCell<u64>>,
    /// Escrow contract address pin. If None, the canonical escrow for the challenge is used.
    escrow_contract: Option<Address>,
    /// Accept a non-canonical escrow advertised by the server.
    allow_custom_escrow: bool,
    /// Address authorized to sign vouchers. Defaults to signer address.
    authorized_signer: Option<Address>,
    /// TIP-1166 configurable account that signs TIP-1034 vouchers, if any.
    configurable_voucher_signer: Option<configurable::ConfigurableVoucherSigner>,
    /// Signing mode (direct or keychain).
    signing_mode: crate::client::tempo::signing::TempoSigningMode,
    /// Maximum deposit in atomic units. Caps the server's `suggestedDeposit`
    /// and the cumulative amount any voucher may authorize.
    max_deposit: Option<u128>,
    /// Default deposit in atomic units when no suggestedDeposit is available.
    default_deposit: Option<u128>,
    /// Preferred automatic top-up size. When unset, the server's
    /// `suggestedDeposit` is used, or the exact shortfall without one.
    top_up_amount: Option<u128>,
    /// Stablecoin used to acquire the session currency before open/top-up.
    autoswap: Option<AutoswapConfig>,
    /// Token paying gas for unsponsored opens and top-ups.
    fee_token: Option<Address>,
    /// Session currencies this client pays in; see [`Self::with_currencies`].
    currencies: Option<Vec<String>>,
    /// Session recipients this client pays; see [`Self::with_expected_recipients`].
    expected_recipients: Option<Vec<String>>,
    /// Per-unit cap from [`Self::with_max_amount`], in atomic units.
    max_amount: Option<alloy::primitives::U256>,
    /// Decimals `max_amount` was given in, to state it in an error.
    max_amount_decimals: u8,
    /// Per-unit cap from [`Self::with_max_atomic_amount`].
    max_atomic_amount: Option<alloy::primitives::U256>,
    /// Channel registry: key is `payee:currency:escrow` (lowercase).
    channels: Arc<Mutex<HashMap<String, ChannelEntry>>>,
    /// Durable channel view. Recovery policy remains owned by this provider.
    channel_store: Arc<OriginBoundChannelStore>,
    /// Maps channel ID hex → channel key for reverse lookup.
    channel_id_to_key: Arc<Mutex<HashMap<String, String>>>,
    /// Newly prepared channels awaiting acceptance by the server.
    pending_opens: Arc<Mutex<HashMap<String, PendingOpen>>>,
    /// Optional callback for channel state changes.
    on_channel_update: Option<Arc<dyn Fn(&ChannelEntry) + Send + Sync>>,
    /// Last challenge received from the server, used for `close()`.
    last_challenge: Arc<Mutex<Option<PaymentChallenge>>>,
    /// Serializes channel recovery, cumulative advancement, and credential creation.
    payment_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes funding decisions per payment scope, including background
    /// top-ups that do not hold `payment_lock` while they are signed and
    /// submitted.
    funding_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Keeps the process and durable-store leases until the server response is reconciled.
    pending_payment_leases: Arc<Mutex<HashMap<String, SessionPaymentLease>>>,
    /// Requests' worth of balance, at the latest price, kept prepaid per URL. Zero disables it.
    prepaid_requests: u32,
    /// Reusable challenge and charged amounts from the latest receipt, by request URL.
    prepaid: Arc<Mutex<HashMap<String, PrepaidVoucher>>>,
    /// Channel IDs with a background top-up in flight.
    topping_up: Arc<Mutex<HashSet<String>>>,
    /// What the server charged for requests paid through this provider.
    spend: Arc<Mutex<SpendLedger>>,
    /// Held across a save of receipted `spent`, so a save that read an older
    /// receipt cannot land after a newer one's.
    server_spent_saves: Arc<tokio::sync::Mutex<()>>,
    /// Receives `channel.deposit` events for accepted opens and top-ups.
    events: ClientEvents,
    trusted_tempo_proof_realms: Vec<(reqwest::Url, String)>,
    /// Deadline for each session management request (top-up, voucher, close).
    management_timeout: Duration,
    /// Channels whose top-up may have been applied without a response. They
    /// get no further top-ups until reconciled, as in the TypeScript SDK.
    uncertain_top_ups: Arc<Mutex<HashSet<B256>>>,
    /// HTTP origin of the first request this provider paid. Later requests to
    /// another origin, and stored channels bound to one, are refused, as
    /// mppx's `SessionManager` does. Shared by clones.
    origin: Arc<Mutex<Option<String>>>,
    /// Whether the caller pinned `origin` with [`with_origin`](Self::with_origin), which
    /// authorizes recovering an unknown channel from a server snapshot.
    origin_configured: bool,
    /// Client for requests carrying a `Payment-Session` channel hint; a
    /// no-redirect default client when unset.
    hint_client: Option<reqwest::Client>,
}

/// How long a session management request may take before it fails with an
/// unknown outcome, so a stalled server cannot hold the payment lock.
/// Matches the TypeScript SDK.
const MANAGEMENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs a management request within `timeout`. A request that runs out of
/// time is dropped, so a late response cannot change channel state, and is
/// not retried: the server may still have applied it.
async fn with_management_timeout<T>(
    timeout: Duration,
    context: &str,
    request: impl std::future::Future<Output = Result<T, MppError>>,
) -> Result<T, MppError> {
    tokio::time::timeout(timeout, request)
        .await
        .unwrap_or_else(|_| {
            Err(MppError::SessionPaymentOutcomeUnknown {
                context: format!("{context}: session management request timed out"),
            })
        })
}

/// Work a session SSE event triggers, such as sending a voucher.
pub type SessionEventFuture = PaymentEventFuture;

/// What a session provider's channels were charged since it was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionSpend {
    /// Total the server charged for requests paid through this provider.
    pub spent: u128,
    /// Charge for the latest paid request.
    pub last: Option<u128>,
    /// Deposit left in the channels it paid from after the server's charges.
    pub remaining: u128,
}

/// Server charges from receipts: each request costs the change in its
/// channel's `spent`, or its quoted price the first time a channel is seen
/// with no `spent` to start from. A restored channel starts from its session
/// snapshot's `spent`, else from the one its store recorded.
#[derive(Debug, Default)]
struct SpendLedger {
    channels: HashMap<String, u128>,
    spent: u128,
    last: Option<u128>,
}

impl SpendLedger {
    fn record(&mut self, channel_id: &str, spent: u128, quoted: Option<u128>) -> u128 {
        let cost = match self.channels.get(channel_id) {
            Some(previous) => spent.saturating_sub(*previous),
            None => quoted.unwrap_or_default(),
        };
        self.channels.insert(channel_id.to_owned(), spent);
        self.spent += cost;
        self.last = Some(cost);
        cost
    }

    /// Applies a receipt the server sent while the latest request's response
    /// streamed, and returns how much it changed the channel's `spent`.
    /// A channel without an earlier receipt only records its baseline.
    fn update(&mut self, channel_id: &str, spent: u128) -> Option<i128> {
        let previous = self.channels.insert(channel_id.to_owned(), spent)?;
        let change = i128::try_from(spent).ok()? - i128::try_from(previous).ok()?;
        if change == 0 {
            return None;
        }
        self.spent = self.spent.saturating_add_signed(change);
        self.last = self.last.map(|last| last.saturating_add_signed(change));
        Some(change)
    }
}

/// Body of an mppx `payment-need-voucher` SSE event.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NeedVoucherEvent {
    channel_id: String,
    required_cumulative: String,
    accepted_cumulative: String,
}

/// A signed top-up awaiting submission.
struct PreparedTopUp {
    key: String,
    channel_id: B256,
    chain_id: u64,
    cumulative_amount: u128,
    credential: PaymentCredential,
    headers: reqwest::header::HeaderMap,
    new_deposit: u128,
}

/// What a prepaid voucher for a URL is sized from: its latest receipt.
#[derive(Clone, Debug)]
struct PrepaidVoucher {
    challenge: PaymentChallenge,
    channel_id: String,
    spent: u128,
    price: u128,
}

#[derive(Clone, Debug)]
struct PendingOpen {
    /// Replay the original signed transaction after uncertain delivery.
    payload: Option<SessionCredentialPayload>,
    challenge_id: String,
    /// Row persisted for the channel, if it is kept in the channel store.
    store_key: Option<String>,
}

struct SessionPaymentLease {
    /// Channel the leased credential pays from, so commit and rollback are
    /// routed to the provider whose lease matches the credential's channel.
    channel_id: Option<String>,
    /// Payload of the leased credential, so settling another credential for
    /// the same challenge (one it replaced) leaves this lease held.
    payload: Option<serde_json::Value>,
    /// The provider that issued the credential, with its wallet's channel
    /// caches, so settling the credential through a wallet-switched clone
    /// (which shares leases but not caches) updates the issuer's channel.
    /// Its own lease map is detached, so the lease holds no cycle.
    issuer: Box<TempoSessionProvider>,
    _process: tokio::sync::OwnedMutexGuard<()>,
    _store: Box<dyn ChannelStoreLease>,
}

/// How strongly a session provider holds a payment, strongest first, so a
/// commit or rollback reaches the provider holding its lease rather than one
/// that only knows the channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PaymentHold {
    /// A pending lease for the challenge, paying from the credential's channel.
    LeaseOnChannel,
    /// A pending lease for the challenge, recorded for another or no channel.
    Lease,
    /// No lease, but the provider knows the credential's channel.
    Channel,
}

enum TopUpRoute<'a> {
    Http {
        client: &'a reqwest::Client,
        url: &'a str,
        headers: reqwest::header::HeaderMap,
    },
    Management {
        transport: &'a dyn ManagementTransport,
        url: &'a str,
    },
}

/// Management requests must not replay connection credentials or body framing.
fn management_headers(mut headers: reqwest::header::HeaderMap) -> reqwest::header::HeaderMap {
    let connection_headers: Vec<String> = headers
        .get_all(reqwest::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(',').map(|name| name.trim().to_owned()))
        .collect();
    for name in connection_headers {
        headers.remove(name.as_str());
    }
    for name in [
        "connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ] {
        headers.remove(name);
    }
    headers
}

#[cfg(test)]
mod tests;
