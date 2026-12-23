//! Session bootstrap, restore and prepaid voucher state.

use alloy::{
    primitives::{Address, B256},
    signers::Signer,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};

use super::channel_ops::{is_precompile_escrow, resolve_chain_id, resolve_escrow_with_policy};
use super::recovery::{
    can_sign_descriptor, hydrate_session_snapshot_with_opening_commitment,
    read_on_chain_channel_state, RecoveryScope,
};
use super::store::{ChannelStore, StoredChannelEntry};
use super::{
    ensure_redirect_safe_credential_header, management_headers, recovery, PrepaidVoucher,
    TempoSessionProvider,
};
use crate::client::{PaymentContext, PaymentProvider};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential};
use crate::protocol::intents::{ChargeRequest, SessionRequest};
use crate::protocol::methods::tempo::proof::sign_proof_primitive;
use crate::protocol::methods::tempo::session::TempoSessionExt;

impl TempoSessionProvider {
    /// Rehydrate a reusable native session through the server's authenticated
    /// `HEAD` bootstrap flow.
    ///
    /// The first request advertises `tempo/charge`. A supporting server returns
    /// a zero-amount proof challenge, which this provider signs with the same
    /// root/access-key identity used for the session. The authorized response
    /// carries `Payment-Session-Snapshot`; this provider reconciles it with
    /// TIP-1034 on-chain state, persists it, and activates it in memory.
    /// Importing an unknown channel requires an explicitly configured origin;
    /// an already stored channel in the current origin can be recovered without one.
    pub async fn bootstrap(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<Option<StoredChannelEntry>, MppError> {
        self.bootstrap_with_headers(client, url, reqwest::header::HeaderMap::new())
            .await
    }

    /// Like [`Self::bootstrap`], preserving caller headers such as routing or
    /// proxy headers on both bootstrap requests.
    pub async fn bootstrap_with_headers(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
    ) -> Result<Option<StoredChannelEntry>, MppError> {
        let headers = management_headers(headers);
        // Bootstrap is a recovery optimization. Match MPPx by treating an
        // unavailable or unusable snapshot as a cache miss so the normal
        // session challenge can open or recover a channel instead.
        Ok(self
            .try_bootstrap_with_headers(client, url, headers)
            .await
            .unwrap_or(None))
    }

    /// Reconcile an application WebSocket challenge with reusable client state.
    ///
    /// When the challenged scope already exists locally, this re-probes with a
    /// `Payment-Session` channel hint so the server can include its latest
    /// signed snapshot without the authenticated `HEAD` bootstrap flow. A
    /// missing local scope, unsupported hint, or missing snapshot falls back to
    /// bootstrap so fresh and stale clients remain recoverable.
    pub async fn recover_application_websocket_challenge_with_headers(
        &self,
        client: &reqwest::Client,
        url: &str,
        mut headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
    ) -> Result<PaymentChallenge, MppError> {
        use reqwest::header::{HeaderValue, AUTHORIZATION, WWW_AUTHENTICATE};

        self.bind_origin(url)?;
        headers = management_headers(headers);
        let bootstrap_headers = headers.clone();
        let (key, _) = self.expected_channel_key(challenge)?;
        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);

        let cached_in_memory = self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .filter(|entry| entry.opened)
            .map(|entry| {
                let descriptor = entry.descriptor.as_ref().ok_or_else(|| {
                    MppError::InvalidConfig(
                        "cached native MPP channel is missing its descriptor".into(),
                    )
                })?;
                can_sign_descriptor(descriptor, payer, authorized_signer)
                    .map(|controlled| controlled.then_some(entry.channel_id))
            })
            .transpose()?
            .flatten();
        if let Some(channel_id) = cached_in_memory {
            headers.insert(
                crate::protocol::core::accept_payment::ACCEPT_PAYMENT_HEADER,
                HeaderValue::from_static("tempo/session"),
            );
            headers.insert(
                reqwest::header::HeaderName::from_static("payment-session"),
                channel_id
                    .to_string()
                    .parse()
                    .mpp_config("invalid Payment-Session header")?,
            );
            if headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("Payment "))
            {
                headers.remove(AUTHORIZATION);
            }
            // reqwest forwards custom headers across redirects, so the channel
            // hint goes through a client that never follows one.
            if let Ok(response) = self
                .send_hint(
                    |client| client.get(url).headers(headers.clone()),
                    "session snapshot request failed",
                )
                .await
            {
                if response.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
                    let refreshed = crate::protocol::core::parse_payable_challenges(
                        response
                            .headers()
                            .get_all(WWW_AUTHENTICATE)
                            .iter()
                            .map(|value| value.as_bytes()),
                    )
                    .into_iter()
                    .filter_map(Result::ok)
                    // The challenge whose snapshot is this channel's, not just
                    // the first offer: a server that offers several currencies
                    // snapshots the channel only in its own currency's
                    // challenge, as mppx reads it.
                    .find(|candidate| {
                        candidate.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME
                            && candidate.intent.as_str()
                                == crate::protocol::methods::tempo::INTENT_SESSION
                            && candidate
                                .request
                                .decode::<SessionRequest>()
                                .ok()
                                .and_then(|request| request.session_snapshot())
                                .and_then(|snapshot| snapshot.channel_id.parse::<B256>().ok())
                                == Some(channel_id)
                    });
                    if let Some(refreshed) = refreshed {
                        return Ok(refreshed);
                    }
                }
            }
        }

        self.bootstrap_with_headers(client, url, bootstrap_headers)
            .await?;
        Ok(challenge.clone())
    }

    pub(super) async fn try_bootstrap_with_headers(
        &self,
        client: &reqwest::Client,
        url: &str,
        mut headers: reqwest::header::HeaderMap,
    ) -> Result<Option<StoredChannelEntry>, MppError> {
        use reqwest::header::{HeaderValue, AUTHORIZATION, WWW_AUTHENTICATE};

        self.bind_origin(url)?;
        headers.insert(
            crate::protocol::core::accept_payment::ACCEPT_PAYMENT_HEADER,
            HeaderValue::from_static("tempo/charge"),
        );
        if headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("Payment "))
        {
            headers.remove(AUTHORIZATION);
        }

        let challenge_response = client
            .head(url)
            .headers(headers.clone())
            .send()
            .await
            .mpp_http("session bootstrap challenge request failed")?;

        let response = if challenge_response.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
            let challenge = crate::protocol::core::parse_payable_challenges(
                challenge_response
                    .headers()
                    .get_all(WWW_AUTHENTICATE)
                    .iter()
                    .map(|value| value.as_bytes()),
            )
            .into_iter()
            .filter_map(Result::ok)
            .find(|challenge| {
                if challenge.method.as_str() != crate::protocol::methods::tempo::METHOD_NAME
                    || challenge.intent.as_str() != crate::protocol::methods::tempo::INTENT_CHARGE
                {
                    return false;
                }
                challenge
                    .request
                    .decode::<ChargeRequest>()
                    .ok()
                    .and_then(|request| request.parse_amount().ok())
                    == Some(0)
            });
            let Some(challenge) = challenge else {
                return Ok(None);
            };

            if reqwest::Url::parse(url).ok().is_none_or(|requested| {
                requested.origin() != challenge_response.url().origin()
                    || crate::client::flow::is_cross_realm_proof_with_trust(
                        &challenge,
                        &requested,
                        &headers,
                        self.trusted_tempo_proof_realm(&requested),
                    )
            }) {
                return Err(MppError::InvalidConfig(
                    "refusing to sign a session bootstrap proof for a different HTTP origin or realm".into(),
                ));
            }

            ensure_redirect_safe_credential_header(&challenge)?;
            let request: ChargeRequest = challenge.request.decode()?;
            let chain_id = request
                .method_details
                .as_ref()
                .and_then(|details| details.get("chainId"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(crate::protocol::methods::tempo::CHAIN_ID);
            let payer = self.signing_mode.from_address(self.signer.address());
            let signature = sign_proof_primitive(
                &self.signer,
                payer,
                chain_id,
                &challenge.id,
                &challenge.realm,
            )
            .await?;
            let credential = PaymentCredential::with_source(
                challenge.to_echo(),
                PaymentCredential::evm_did(chain_id, &payer.to_string()),
                crate::protocol::core::PaymentPayload::proof(signature),
            );
            headers.insert(
                crate::client::payment_credential_header_name(&challenge),
                crate::protocol::core::format_authorization(&credential)?
                    .parse()
                    .mpp_config("invalid bootstrap authorization header")?,
            );
            client
                .head(url)
                .headers(headers)
                .send()
                .await
                .mpp_http("authorized session bootstrap request failed")?
        } else {
            challenge_response
        };

        if reqwest::Url::parse(url)
            .ok()
            .is_none_or(|requested| requested.origin() != response.url().origin())
        {
            return Err(MppError::InvalidConfig(
                "refusing a session bootstrap snapshot from a different HTTP origin".into(),
            ));
        }
        if !response.status().is_success() {
            return Ok(None);
        }
        let Some(snapshot_header) = response.headers().get("payment-session-snapshot") else {
            return Ok(None);
        };
        let snapshot_bytes = STANDARD
            .decode(
                snapshot_header
                    .to_str()
                    .mpp_config("invalid Payment-Session-Snapshot header")?,
            )
            .mpp_config("invalid Payment-Session-Snapshot base64")?;
        let snapshot: crate::protocol::methods::tempo::session::SessionSnapshot =
            serde_json::from_slice(&snapshot_bytes)
                .mpp_config("invalid Payment-Session-Snapshot JSON")?;

        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        let payee = snapshot
            .descriptor
            .payee
            .parse()
            .mpp_config("invalid snapshot payee")?;
        let operator = snapshot
            .descriptor
            .operator
            .parse()
            .mpp_config("invalid snapshot operator")?;
        let token = snapshot
            .descriptor
            .token
            .parse()
            .mpp_config("invalid snapshot token")?;
        let escrow = snapshot
            .escrow
            .parse()
            .mpp_config("invalid snapshot escrow")?;
        let channel_id = snapshot
            .channel_id
            .parse()
            .mpp_config("invalid snapshot channelId")?;
        let state = read_on_chain_channel_state(&self.rpc_provider, channel_id).await?;
        let recovered = hydrate_session_snapshot_with_opening_commitment(
            &snapshot,
            RecoveryScope {
                payer,
                authorized_signer,
                payee,
                operator,
                token,
                escrow,
                chain_id: snapshot.chain_id,
            },
            state,
            self.opening_commitment_for(&snapshot.descriptor),
        )?;
        // A channel kept in another namespace is not copied into this one.
        if self
            .channel_store
            .elsewhere(&recovered.key(), recovered.channel_id)
            .await
            .map_err(Self::store_error)?
        {
            return Ok(None);
        }
        let stored = self
            .channel_store
            .get(&recovered.key())
            .await
            .map_err(Self::store_error)?;
        self.check_snapshot_origin(
            stored
                .as_ref()
                .is_some_and(|entry| entry.channel_id == recovered.channel_id),
        )?;
        if let Some(stored) = stored {
            if stored.pending_open.is_some() && stored.channel_id != recovered.channel_id {
                return Err(MppError::InvalidConfig(
                    "snapshot does not match pending channel".into(),
                ));
            }
        }
        self.channel_store
            .set(&recovered)
            .await
            .map_err(Self::store_error)?;

        let entry = Self::channel_entry(recovered.clone())?;
        let key =
            Self::channel_key_with_operator(&payee, &operator, &token, &escrow, snapshot.chain_id);
        self.channel_id_to_key
            .lock()
            .unwrap()
            .insert(entry.channel_id.to_string(), key.clone());
        self.channels.lock().unwrap().insert(key, entry.clone());
        if let Ok(spent) = snapshot.spent.parse::<u128>() {
            self.spend
                .lock()
                .unwrap()
                .channels
                .insert(entry.channel_id.to_string(), spent);
        }
        self.commit_referenced_open(&entry.channel_id.to_string());
        self.notify_update(&entry);
        Ok(Some(recovered))
    }

    /// Get the cumulative voucher amount for the first active channel.
    ///
    /// Returns the total cumulative amount across all vouchers sent for the
    /// channel, or 0 if no channel is open.
    pub fn cumulative(&self) -> u128 {
        self.channels
            .lock()
            .unwrap()
            .values()
            .filter(|e| e.opened)
            .map(|e| e.cumulative_amount)
            .next()
            .unwrap_or(0)
    }

    /// Starts a background top-up when the channel's deposit no longer covers
    /// the prepaid balance plus the next request at the latest price.
    fn top_up_ahead(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        channel_id: &str,
        price: u128,
    ) {
        let (Some(amount), Some(client), Ok(runtime)) = (
            self.top_up_amount,
            context.http_client.clone(),
            tokio::runtime::Handle::try_current(),
        ) else {
            return;
        };
        let entry = {
            let key = self
                .channel_id_to_key
                .lock()
                .unwrap()
                .get(channel_id)
                .cloned();
            key.and_then(|key| self.channels.lock().unwrap().get(&key).cloned())
        };
        let Some(entry) = entry else {
            return;
        };
        let reserve = price.saturating_mul(u128::from(self.prepaid_requests) + 1);
        if entry.deposit.saturating_sub(entry.cumulative_amount) >= reserve {
            return;
        }
        if !self
            .topping_up
            .lock()
            .unwrap()
            .insert(channel_id.to_owned())
        {
            return;
        }
        let provider = self.clone();
        let url = context.url.to_string();
        let headers = context.headers.clone();
        let challenge = challenge.clone();
        let channel_id = channel_id.to_owned();
        runtime.spawn(async move {
            let _ = provider
                .top_up_in_background(
                    &client,
                    &url,
                    headers,
                    &challenge,
                    &channel_id,
                    amount,
                    reserve,
                )
                .await;
            provider.topping_up.lock().unwrap().remove(&channel_id);
        });
    }

    /// Sizes the prepaid voucher for the receipt's URL from what the server
    /// charged, and tops the channel up ahead of it when needed.
    pub(super) fn prepay(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        channel_id: String,
        spent: u128,
        quoted: Option<u128>,
    ) {
        let url = context.url.to_string();
        let mut prepaid = self.prepaid.lock().unwrap();
        if self.prepaid_requests == 0 {
            // A clone sharing this cache may prepay the URL: move its baseline
            // to this receipt, so its next receipt prices one request, not
            // every request this caller paid in between.
            match prepaid.get_mut(&url) {
                Some(previous) if previous.channel_id == channel_id => {
                    previous.spent = previous.spent.max(spent);
                }
                Some(_) => {
                    prepaid.remove(&url);
                }
                None => {}
            }
            return;
        }
        let price = prepaid
            .get(&url)
            .filter(|previous| previous.channel_id == channel_id && spent > previous.spent)
            .map(|previous| spent - previous.spent)
            .or(quoted)
            .filter(|price| *price > 0);
        let Some(price) = price else {
            return;
        };
        if self.check_policy(challenge).is_err() {
            prepaid.remove(&url);
            return;
        }
        prepaid.insert(
            url,
            PrepaidVoucher {
                challenge: challenge.clone(),
                channel_id: channel_id.clone(),
                spent,
                price,
            },
        );
        drop(prepaid);
        // A route that charges more than the cap keeps its entry, so the next
        // receipt's price is measured against it rather than the quote, but
        // gets no prepaid voucher (see prepaid_credential) or top-up.
        if !self.price_within_caps(price) {
            return;
        }
        self.top_up_ahead(context, challenge, &channel_id, price);
    }

    /// Load the channel a session challenge would pay from the durable store
    /// into memory, checked against chain state, without signing anything.
    ///
    /// Clients call this ahead of their first request, for example with the
    /// challenge of an unpaid probe, so that payment does not wait for the
    /// store and the chain. Returns whether a channel is ready to pay.
    pub async fn restore(&self, challenge: &PaymentChallenge) -> Result<bool, MppError> {
        challenge.validate_for_session(crate::protocol::methods::tempo::METHOD_NAME)?;
        let chain_id = resolve_chain_id(challenge);
        self.assert_rpc_chain(chain_id).await?;
        let escrow_contract = resolve_escrow_with_policy(
            challenge,
            chain_id,
            self.escrow_contract,
            self.allow_custom_escrow,
        )?;
        if !is_precompile_escrow(escrow_contract) {
            return Ok(false);
        }
        let session_req: SessionRequest = challenge
            .request
            .decode()
            .mpp_config("failed to decode session request")?;
        let (payee, route_operator, currency) = Self::payment_route(&session_req, chain_id)?;
        let key = Self::payment_scope_key(
            &session_req,
            payee,
            route_operator,
            currency,
            escrow_contract,
            chain_id,
        )?;
        if self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|entry| self.controls_entry(entry).unwrap_or(false))
        {
            return Ok(true);
        }
        let (_store_lease, _process_lease) = self.acquire_payment_leases(&key, challenge).await?;
        if self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|entry| self.controls_entry(entry).unwrap_or(false))
        {
            return Ok(true);
        }
        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        let restored = self
            .restore_precompile_channel(
                &self.rpc_provider,
                &key,
                RecoveryScope {
                    payer,
                    authorized_signer,
                    payee,
                    operator: route_operator,
                    token: currency,
                    escrow: escrow_contract,
                    chain_id,
                },
                session_req.session_snapshot().as_ref(),
                0,
                Self::settlement_binding(&session_req)?,
            )
            .await?;
        let Some((entry, _)) = restored else {
            return Ok(false);
        };
        self.channel_id_to_key
            .lock()
            .unwrap()
            .insert(entry.channel_id.to_string(), key.clone());
        self.channels.lock().unwrap().insert(key, entry.clone());
        self.notify_update(&entry);
        Ok(true)
    }

    /// The channel a session challenge would pay from, when it is loaded in
    /// memory, for example after [`restore`](Self::restore).
    pub fn restored_channel_id(&self, challenge: &PaymentChallenge) -> Option<String> {
        let (key, _) = self.expected_channel_key(challenge).ok()?;
        self.channels
            .lock()
            .unwrap()
            .get(&key)
            .filter(|entry| entry.opened && self.controls_entry(entry).unwrap_or(false))
            .map(|entry| entry.channel_id.to_string())
    }

    /// Sizes the first prepaid voucher for `url` from the server's session
    /// snapshot in `challenge`, so a restored channel's first request carries
    /// its voucher instead of waiting for a `402`, and draws on balance its
    /// earlier vouchers already cover.
    ///
    /// The snapshot must carry a valid signed voucher for the restored channel.
    /// Unverified spending hints never become a prepaid baseline. Returns whether `url` was primed.
    pub fn prime_prepaid(&self, url: &str, challenge: &PaymentChallenge) -> bool {
        if self.prepaid_requests == 0 {
            return false;
        }
        let Ok(session_req) = challenge.request.decode::<SessionRequest>() else {
            return false;
        };
        let Some(snapshot) = session_req.session_snapshot() else {
            return false;
        };
        let (Ok(spent), Ok(price)) = (snapshot.spent.parse::<u128>(), session_req.parse_amount())
        else {
            return false;
        };
        let Ok(channel_id) = snapshot.channel_id.parse::<B256>() else {
            return false;
        };
        let channel_id = channel_id.to_string();
        if self.restored_channel_id(challenge).as_deref() != Some(channel_id.as_str()) {
            return false;
        }
        let Some(entry) = self
            .channels
            .lock()
            .unwrap()
            .values()
            .find(|entry| entry.channel_id.to_string() == channel_id)
            .cloned()
        else {
            return false;
        };
        if entry.descriptor.as_ref() != Some(&snapshot.descriptor)
            || entry.chain_id != snapshot.chain_id
            || snapshot.escrow.parse::<Address>().ok() != Some(entry.escrow_contract)
            || recovery::validate_snapshot_voucher(
                &snapshot,
                self.opening_commitment_for(&snapshot.descriptor),
            )
            .is_err()
            || spent > entry.cumulative_amount
            || !self.price_within_caps(price)
            || self.check_policy(challenge).is_err()
        {
            return false;
        }
        if self.bind_origin(url).is_err() {
            return false;
        }
        let mut ledger = self.spend.lock().unwrap();
        if ledger.channels.get(&channel_id).is_some_and(|previous| {
            spent
                .checked_sub(*previous)
                .is_none_or(|delta| !self.price_within_caps(delta))
        }) {
            return false;
        }
        ledger.channels.insert(channel_id.clone(), spent);
        drop(ledger);
        self.prepaid.lock().unwrap().insert(
            url.to_owned(),
            PrepaidVoucher {
                challenge: challenge.clone(),
                channel_id,
                spent,
                price,
            },
        );
        true
    }
}
