//! Close credentials, management requests and streamed receipts.

use std::time::Duration;

use alloy::{primitives::B256, signers::Signer};

use super::channel_ops::{
    build_credential, create_close_payload,
    create_precompile_close_payload_with_descriptor_configurable,
    create_precompile_close_payload_with_descriptor_primitive, is_precompile_escrow, ChannelEntry,
};
use super::recovery::read_on_chain_channel_state;
use super::store::{ChannelStore, ChannelStoreLease};
use super::{
    ensure_redirect_safe_credential_header, with_management_timeout, TempoSessionProvider,
};
use crate::client::{ClientEvent, ManagementTransport, PaymentUpdateContext};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
use crate::protocol::intents::SessionRequest;

impl TempoSessionProvider {
    /// Create the final signed close credential for an active session channel.
    pub async fn close_credential(
        &self,
        channel_id_hex: &str,
    ) -> Result<PaymentCredential, MppError> {
        self.close_credential_inner(channel_id_hex, None).await
    }

    /// Create a signed close credential for an exact server-confirmed spend.
    ///
    /// Canonical bidirectional transports obtain this amount from the
    /// `payment-close-ready` receipt. It may be lower than the latest voucher
    /// ceiling, but it may never exceed the amount this provider authorized.
    pub async fn close_credential_at(
        &self,
        channel_id_hex: &str,
        cumulative_amount: u128,
    ) -> Result<PaymentCredential, MppError> {
        self.close_credential_inner(channel_id_hex, Some(cumulative_amount))
            .await
    }

    /// Create an exact close credential bound to one transport connection.
    pub async fn close_credential_at_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        cumulative_amount: u128,
    ) -> Result<PaymentCredential, MppError> {
        self.close_credential_for_challenge_inner(
            challenge,
            channel_id_hex,
            Some(cumulative_amount),
        )
        .await
    }

    async fn close_credential_inner(
        &self,
        channel_id_hex: &str,
        requested_cumulative: Option<u128>,
    ) -> Result<PaymentCredential, MppError> {
        let challenge =
            self.last_challenge.lock().unwrap().clone().ok_or_else(|| {
                MppError::InvalidConfig("no challenge available for close".into())
            })?;
        self.close_credential_for_challenge_inner(&challenge, channel_id_hex, requested_cumulative)
            .await
    }

    pub(super) async fn close_credential_for_challenge_inner(
        &self,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        requested_cumulative: Option<u128>,
    ) -> Result<PaymentCredential, MppError> {
        challenge.ensure_not_legacy_escaped()?;
        let key = self
            .channel_id_to_key
            .lock()
            .unwrap()
            .get(channel_id_hex)
            .cloned()
            .ok_or_else(|| {
                MppError::InvalidConfig(format!("no channel found for id {channel_id_hex}"))
            })?;
        let (expected_key, expected_chain_id) = self.expected_channel_key(challenge)?;
        if key != expected_key {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }
        let mut entry = self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .filter(|entry| entry.opened)
            .cloned()
            .ok_or_else(|| MppError::InvalidConfig("channel not found".into()))?;
        if entry.chain_id != expected_chain_id || entry.channel_id.to_string() != channel_id_hex {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }
        if !self.controls_entry(&entry)? {
            return Err(MppError::InvalidConfig(
                "cached channel belongs to another wallet".into(),
            ));
        }
        // Read the stored channel before signing, as top-ups and vouchers do:
        // a channel stored for another origin than the provider's is refused,
        // and any higher cumulative amount or deposit persisted by another
        // clone or restarted provider is reflected in the close voucher.
        self.merge_stored_channel(&key, &mut entry).await?;
        let mut updated = None;
        if let Some(cached) = self.channels.lock().unwrap().get_mut(&key) {
            if cached.channel_id == entry.channel_id {
                let changed = entry.cumulative_amount > cached.cumulative_amount
                    || entry.deposit > cached.deposit;
                cached.cumulative_amount = cached.cumulative_amount.max(entry.cumulative_amount);
                cached.deposit = cached.deposit.max(entry.deposit);
                if changed {
                    updated = Some(cached.clone());
                }
            }
        }
        if let Some(updated) = updated {
            self.notify_update(&updated);
        }
        let cumulative_amount = requested_cumulative.unwrap_or(entry.cumulative_amount);
        if cumulative_amount > entry.cumulative_amount {
            return Err(MppError::InvalidConfig(format!(
                "close amount {cumulative_amount} exceeds locally authorized cumulative amount {}",
                entry.cumulative_amount
            )));
        }

        // Closing settles an existing authorization; it never increases it, even
        // when the caller lowered the cap after that authorization was issued.
        let payload = if is_precompile_escrow(entry.escrow_contract) {
            let descriptor = entry.descriptor.ok_or_else(|| {
                MppError::InvalidConfig("TIP-1034 channel descriptor is missing".into())
            })?;
            match self.configurable_signer_for(&descriptor) {
                Some(voucher_signer) => {
                    create_precompile_close_payload_with_descriptor_configurable(
                        voucher_signer,
                        entry.channel_id,
                        descriptor,
                        cumulative_amount,
                        entry.chain_id,
                    )
                    .await?
                }
                None => {
                    create_precompile_close_payload_with_descriptor_primitive(
                        &self.signer,
                        entry.channel_id,
                        descriptor,
                        cumulative_amount,
                        entry.chain_id,
                    )
                    .await?
                }
            }
        } else {
            create_close_payload(
                self.secp256k1_signer()?,
                entry.channel_id,
                cumulative_amount,
                entry.escrow_contract,
                entry.chain_id,
            )
            .await?
        };
        let payer = self.signing_mode.from_address(self.signer.address());
        Ok(build_credential(challenge, payload, entry.chain_id, payer))
    }

    /// Sends a management request within `timeout`.
    async fn send_management(
        timeout: Duration,
        request: reqwest::RequestBuilder,
        context: &str,
    ) -> Result<reqwest::Response, MppError> {
        with_management_timeout(timeout, context, async {
            request.send().await.mpp_http(context)
        })
        .await
    }

    /// Sends a top-up POST within the management deadline. When it times out
    /// or fails after connecting, the server may still apply the deposit, so
    /// the channel gets no further top-ups until it is reconciled.
    pub(super) async fn send_top_up(
        &self,
        request: reqwest::RequestBuilder,
        context: &str,
        channel_id: B256,
    ) -> Result<reqwest::Response, MppError> {
        let error = match tokio::time::timeout(self.management_timeout, request.send()).await {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(error)) if error.is_connect() => {
                return Err(MppError::Http(format!("{context}: {error}")));
            }
            Ok(Err(error)) => format!("{context}: {error}"),
            Err(_) => format!("{context}: session management request timed out"),
        };
        self.uncertain_top_ups.lock().unwrap().insert(channel_id);
        Err(MppError::SessionPaymentOutcomeUnknown { context: error })
    }

    /// Reads a management error response's body within the management
    /// deadline, so a server that stalls after its headers cannot hold the
    /// payment lock. A body that does not arrive in time is left out.
    pub(super) async fn management_body(&self, mut response: reqwest::Response) -> String {
        const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
        tokio::time::timeout(self.management_timeout, async {
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                let remaining = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                if body.len() == MAX_ERROR_BODY_BYTES {
                    break;
                }
            }
            Ok::<_, reqwest::Error>(String::from_utf8_lossy(&body).into_owned())
        })
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
    }

    /// POSTs a management credential that answers `challenge` to `url`.
    pub(super) async fn post_credential(
        &self,
        client: &reqwest::Client,
        url: &str,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        context: &str,
    ) -> Result<reqwest::Response, MppError> {
        ensure_redirect_safe_credential_header(challenge)?;
        let request = client.post(url).header(
            crate::client::payment_credential_header_name(challenge),
            crate::protocol::core::format_authorization(credential)?,
        );
        Self::send_management(self.management_timeout, request, context).await
    }

    /// The session challenge of a `402` response, which asks for the
    /// management credential to be signed again, e.g. because the challenge
    /// it answered has expired.
    ///
    /// A server can offer one session challenge per currency, so this takes
    /// the first one in the currency of `answered`, the challenge the
    /// credential was signed for, whose channel it manages, as mppx does,
    /// rather than the server's first offer.
    fn refreshed_challenge(
        response: &reqwest::Response,
        answered: &PaymentChallenge,
    ) -> Option<PaymentChallenge> {
        let currency = answered.request.decode::<SessionRequest>().ok()?.currency;
        if response.status() != reqwest::StatusCode::PAYMENT_REQUIRED {
            return None;
        }
        crate::protocol::core::parse_payable_challenges(
            response
                .headers()
                .get_all(reqwest::header::WWW_AUTHENTICATE)
                .iter()
                .map(|value| value.as_bytes()),
        )
        .into_iter()
        .filter_map(Result::ok)
        .find(|challenge| {
            challenge.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME
                && challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION
                && challenge
                    .request
                    .decode::<SessionRequest>()
                    .is_ok_and(|request| request.currency.eq_ignore_ascii_case(&currency))
        })
    }

    /// Send a voucher for a need-voucher SSE event.
    ///
    /// Called during SSE session metering when the server emits a `payment-need-voucher`
    /// event. Updates the internal cumulative amount and POSTs a signed voucher
    /// credential to the server.
    ///
    /// When [`Self::with_max_deposit`] is set, a voucher that exceeds the
    /// channel deposit is preceded by a top-up within that limit, sent to the
    /// same URL. Without it the deposit is the limit and such a voucher is
    /// refused, because nothing else bounds the amount the server asks for.
    ///
    /// When the server answers `402` with a new session challenge, e.g. because
    /// the stream outlived the one it was opened with, the voucher is signed
    /// for that challenge and sent once more.
    ///
    /// Mirrors the TypeScript SDK's `SessionManager.sse` need-voucher handling.
    pub async fn send_voucher(
        &self,
        client: &reqwest::Client,
        url: &str,
        channel_id_hex: &str,
        required_cumulative: u128,
    ) -> Result<(), MppError> {
        self.bind_origin(url)?;
        let challenge =
            self.last_challenge.lock().unwrap().clone().ok_or_else(|| {
                MppError::InvalidConfig("no challenge available for voucher".into())
            })?;
        ensure_redirect_safe_credential_header(&challenge)?;
        let credential = if self.max_deposit.is_some() {
            // The event's deposit is not passed in, so the top-up is planned
            // against the local one.
            self.voucher_credential_with_top_up_for_challenge(
                client,
                url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                channel_id_hex,
                required_cumulative,
                0,
            )
            .await?
        } else {
            self.voucher_credential_for_challenge(&challenge, channel_id_hex, required_cumulative)
                .await?
        };
        let mut resp = self
            .post_credential(client, url, &challenge, &credential, "voucher POST failed")
            .await?;
        // A stream can outlive the challenge it was opened with.
        let refreshed = Self::refreshed_challenge(&resp, &challenge);
        if let Some(refreshed) = &refreshed {
            ensure_redirect_safe_credential_header(refreshed)?;
            let credential = self
                .voucher_credential_for_challenge(refreshed, channel_id_hex, required_cumulative)
                .await?;
            resp = self
                .post_credential(client, url, refreshed, &credential, "voucher POST failed")
                .await?;
        }

        if !resp.status().is_success() {
            return Err(MppError::Http(format!(
                "voucher POST returned status {}",
                resp.status()
            )));
        }
        // Later vouchers answer the challenge the server accepted.
        if let Some(refreshed) = refreshed {
            *self.last_challenge.lock().unwrap() = Some(refreshed);
        }

        Ok(())
    }

    /// Resolve a pending channel open that the server reports as accepted.
    ///
    /// The payment flow resolves an open from the `Payment-Receipt` header of
    /// its response. Metered SSE responses report acceptance in the body
    /// instead, through `payment-receipt` and `payment-need-voucher` events
    /// carrying the server's accepted cumulative amount. An accepted amount
    /// covering the open's authorized cumulative amount resolves the open, so
    /// later vouchers may raise it. Returns whether an open was resolved.
    /// Records the `spent` a streaming response's `payment-receipt` reports
    /// and emits `payment.update` when it changed.
    pub(super) async fn record_stream_receipt(
        &self,
        url: Option<reqwest::Url>,
        channel_id_hex: &str,
        spent: u128,
    ) {
        let Ok(channel_id) = channel_id_hex.parse::<B256>() else {
            return;
        };
        let authorized = self
            .channels
            .lock()
            .unwrap()
            .values()
            .find(|entry| entry.channel_id == channel_id)
            .map(|entry| entry.cumulative_amount);
        if authorized.is_none_or(|amount| spent > amount) {
            return;
        }
        let channel_id = channel_id.to_string();
        let change = self.spend.lock().unwrap().update(&channel_id, spent);
        if let (Some(change), Some(url)) = (change, url) {
            self.events
                .emit(ClientEvent::PaymentUpdate(PaymentUpdateContext {
                    url,
                    channel_id: channel_id.clone(),
                    spent,
                    change,
                }))
                .await;
        }
        self.save_server_spent(&channel_id).await;
    }

    /// Saves the channel's latest receipted `spent` to the store, so the next
    /// process that restores the channel costs its first receipt from there
    /// rather than at the quoted price. It reads the ledger under a lock held
    /// through the write, so the last save to finish writes the newest
    /// receipt's `spent`, also when it was spawned before later receipts.
    pub(super) async fn save_server_spent(&self, channel_id: &str) {
        let _save = self.server_spent_saves.lock().await;
        let (Ok(id), Some(key)) = (
            channel_id.parse::<B256>(),
            self.channel_id_to_key
                .lock()
                .unwrap()
                .get(channel_id)
                .cloned(),
        ) else {
            return;
        };
        let Some(spent) = self.spend.lock().unwrap().channels.get(channel_id).copied() else {
            return;
        };
        let _ = self.channel_store.set_server_spent(&key, id, spent).await;
    }

    pub async fn acknowledge_accepted(
        &self,
        channel_id_hex: &str,
        accepted_cumulative: u128,
    ) -> Result<bool, MppError> {
        let channel_id = channel_id_hex
            .parse::<B256>()
            .map_err(|_| MppError::InvalidConfig("invalid session channel ID".into()))?
            .to_string();
        if !self.pending_opens.lock().unwrap().contains_key(&channel_id) {
            return Ok(false);
        }
        let entry = {
            let key = self
                .channel_id_to_key
                .lock()
                .unwrap()
                .get(&channel_id)
                .cloned();
            key.and_then(|key| self.channels.lock().unwrap().get(&key).cloned())
        };
        let Some(entry) = entry.filter(|entry| accepted_cumulative >= entry.cumulative_amount)
        else {
            return Ok(false);
        };
        self.commit_referenced_open(&channel_id);
        self.persist_channel(&entry).await?;
        Ok(true)
    }

    // Preserve a fresh challenge's full queue window. Top-ups and close can
    // refresh stale challenges, so give them at least the management timeout.
    pub(super) async fn acquire_management_leases(
        &self,
        key: &str,
        challenge: &PaymentChallenge,
    ) -> Result<(Box<dyn ChannelStoreLease>, tokio::sync::OwnedMutexGuard<()>), MppError> {
        let remaining = challenge
            .expires_at()
            .and_then(|expires| Duration::try_from(expires - time::OffsetDateTime::now_utc()).ok())
            .unwrap_or_default();
        tokio::time::timeout(
            self.management_timeout.max(remaining),
            self.acquire_leases(key),
        )
        .await
        .map_err(|_| MppError::Http("timed out waiting for session management leases".into()))?
    }

    /// Close the payment channel and settle on-chain.
    ///
    /// Sends a close credential to the server, which triggers on-chain settlement.
    /// The server will submit the highest cumulative voucher to the escrow contract,
    /// transferring the owed amount to the server and refunding the remainder.
    ///
    /// When the server answers `402` with a new session challenge, e.g. because
    /// the last one has expired, the close is signed for that challenge and
    /// sent once more.
    ///
    /// Mirrors the TypeScript SDK's `session.close()` method.
    ///
    /// # Arguments
    ///
    /// * `client` - An HTTP client to send the close request
    /// * `url` - The server endpoint URL (same endpoint used for payments)
    ///
    /// # Returns
    ///
    /// The payment receipt from the server, if available. The channel is only
    /// forgotten once a receipt is accompanied by on-chain confirmation that
    /// its escrow is no longer funded. Missing receipts, funded escrow, and RPC
    /// failures preserve the descriptor so recovery or close can be retried.
    /// A returned receipt is the merchant's response, not proof of local RPC
    /// confirmation. A later `410 Gone` also checks the chain before cleanup.
    pub async fn close(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<Option<Receipt>, MppError> {
        self.bind_origin(url)?;
        let challenge = self.last_challenge.lock().unwrap().clone();
        let challenge = match challenge {
            Some(c) => c,
            None => return Ok(None),
        };

        {
            let channels = self.channels.lock().unwrap();
            if !channels
                .values()
                .any(|entry| entry.opened && self.controls_entry(entry).unwrap_or(false))
            {
                return Ok(None);
            }
        }

        let (expected_key, expected_chain_id) = self.expected_channel_key(&challenge)?;
        let (_store_lease, _process_lease) = self
            .acquire_management_leases(&expected_key, &challenge)
            .await?;
        let entry = {
            let channels = self.channels.lock().unwrap();
            channels
                .get(&expected_key)
                .filter(|e| e.opened && self.controls_entry(e).unwrap_or(false))
                .cloned()
        };

        let entry = match entry {
            Some(e) => e,
            None => return Ok(None),
        };
        if entry.chain_id != expected_chain_id {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }

        ensure_redirect_safe_credential_header(&challenge)?;
        let channel_id = entry.channel_id.to_string();
        let credential = self
            .close_credential_for_challenge_inner(&challenge, &channel_id, None)
            .await?;
        let mut resp = self
            .post_credential(client, url, &challenge, &credential, "close request failed")
            .await?;
        if let Some(refreshed) = Self::refreshed_challenge(&resp, &challenge) {
            ensure_redirect_safe_credential_header(&refreshed)?;
            let credential = self
                .close_credential_for_challenge_inner(&refreshed, &channel_id, None)
                .await?;
            resp = self
                .post_credential(client, url, &refreshed, &credential, "close request failed")
                .await?;
        }

        let status = resp.status();
        let receipt_header = resp
            .headers()
            .get("payment-receipt")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        let native_gone =
            status == reqwest::StatusCode::GONE && is_precompile_escrow(entry.escrow_contract);
        if !status.is_success() && !native_gone {
            let body = self.management_body(resp).await;
            return Err(MppError::Http(format!(
                "close request returned {}: {}",
                status, body
            )));
        }

        let receipt = receipt_header
            .as_deref()
            .and_then(|s| crate::protocol::core::headers::parse_receipt_from_response(s).ok());

        if receipt.is_some() || native_gone {
            self.forget_closed_channel(&entry, &expected_key).await?;
        }

        Ok(receipt)
    }

    /// Close the payment channel like [`close`](Self::close), sending the close
    /// credential through `transport` instead of HTTP, such as an MCP tool call
    /// (see [`McpManagement`](crate::mcp::client::McpManagement)).
    ///
    /// Returns the resource's receipt, or `None` when no channel is open. As
    /// with `close`, the channel is only forgotten once a receipt is
    /// accompanied by on-chain confirmation that its escrow is no longer funded.
    pub async fn close_with(
        &self,
        transport: &dyn ManagementTransport,
    ) -> Result<Option<Receipt>, MppError> {
        let Some(challenge) = self.last_challenge.lock().unwrap().clone() else {
            return Ok(None);
        };
        let (expected_key, expected_chain_id) = self.expected_channel_key(&challenge)?;
        let (_store_lease, _process_lease) = self
            .acquire_management_leases(&expected_key, &challenge)
            .await?;
        let entry = self
            .channels
            .lock()
            .unwrap()
            .get(&expected_key)
            .filter(|entry| entry.opened && self.controls_entry(entry).unwrap_or(false))
            .cloned();
        let Some(entry) = entry else {
            return Ok(None);
        };
        if entry.chain_id != expected_chain_id {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }
        let credential = self
            .close_credential_for_challenge_inner(&challenge, &entry.channel_id.to_string(), None)
            .await?;
        let receipt = with_management_timeout(
            self.management_timeout,
            "close request failed",
            transport.send(&challenge, &credential),
        )
        .await?;
        if receipt.is_some() {
            self.forget_closed_channel(&entry, &expected_key).await?;
        }
        Ok(receipt)
    }

    /// Forgets a native channel once the trusted RPC confirms its escrow is no
    /// longer funded. A merchant receipt is not proof of settlement, so the
    /// channel's recovery data is kept until then.
    pub(super) async fn forget_closed_channel(
        &self,
        entry: &ChannelEntry,
        key: &str,
    ) -> Result<(), MppError> {
        if !is_precompile_escrow(entry.escrow_contract) {
            return Ok(());
        }
        self.assert_rpc_chain(entry.chain_id).await?;
        let Ok(state) = read_on_chain_channel_state(&self.rpc_provider, entry.channel_id).await
        else {
            return Ok(());
        };
        if state.deposit != 0 {
            return Ok(());
        }
        let store_key = Self::stored_entry(entry)?.key();
        self.channel_store
            .forget(&store_key, entry.channel_id)
            .await
            .map_err(Self::store_error)?;
        self.channels.lock().unwrap().remove(key);
        Ok(())
    }

    pub(super) fn resolve_deposit(
        &self,
        suggested_deposit: Option<&str>,
    ) -> Result<u128, MppError> {
        let suggested = suggested_deposit.and_then(|s| s.parse::<u128>().ok());
        let proposed = suggested
            .or(self.default_deposit)
            .or(self.max_deposit)
            .ok_or_else(|| {
                MppError::InvalidConfig(
                "No deposit amount available. Set `default_deposit`, `max_deposit`, or ensure the server challenge includes `suggestedDeposit`.".to_string(),
                )
            })?;
        Ok(self.max_deposit.map_or(proposed, |max| proposed.min(max)))
    }
}
