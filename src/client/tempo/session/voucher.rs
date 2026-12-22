//! Voucher credentials and channel top-ups.

use alloy::{
    primitives::{Address, B256},
    signers::Signer,
};

use super::channel_ops::{
    build_credential, create_precompile_top_up_transaction_payload,
    create_precompile_voucher_payload_with_descriptor_configurable,
    create_precompile_voucher_payload_with_descriptor_primitive, create_voucher_payload,
    is_precompile_escrow, ChannelEntry, TopUpPrecompilePayloadOptions,
};
use super::recovery::{can_sign_descriptor, read_on_chain_channel_state};
use super::store::ChannelStore;
use super::{
    channel_ops, configurable, ensure_redirect_safe_credential_header, management_headers,
    recovery, store, top_up_lease_key, PreparedTopUp, TempoSessionProvider,
};
use crate::client::ManagementTransport;
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
use crate::protocol::intents::SessionRequest;
use crate::protocol::methods::tempo::session::{SessionCredentialPayload, TempoSessionExt};

impl TempoSessionProvider {
    /// Create a signed voucher credential for an active session channel.
    ///
    /// This is used by streaming transports such as SSE and WebSocket, where
    /// the server requests a new cumulative voucher in-band rather than with a
    /// fresh HTTP 402 response.
    pub async fn voucher_credential(
        &self,
        channel_id_hex: &str,
        required_cumulative: u128,
    ) -> Result<PaymentCredential, MppError> {
        let challenge =
            self.last_challenge.lock().unwrap().clone().ok_or_else(|| {
                MppError::InvalidConfig("no challenge available for voucher".into())
            })?;
        self.voucher_credential_for_challenge(&challenge, channel_id_hex, required_cumulative)
            .await
    }

    /// Create a voucher bound to the challenge selected for one transport
    /// connection, avoiding cross-signing during overlapping reconnects.
    pub async fn voucher_credential_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        required_cumulative: u128,
    ) -> Result<PaymentCredential, MppError> {
        self.check_policy(challenge)?;
        self.assert_within_max_deposit(required_cumulative)?;

        // Find the channel entry by channel ID
        let key = {
            let id_map = self.channel_id_to_key.lock().unwrap();
            id_map.get(channel_id_hex).cloned()
        };
        let key = key.ok_or_else(|| {
            MppError::InvalidConfig(format!("no channel found for id {}", channel_id_hex))
        })?;
        let (expected_key, expected_chain_id) = self.expected_channel_key(challenge)?;
        if key != expected_key {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }

        let mut entry = {
            let channels = self.channels.lock().unwrap();
            channels.get(&key).cloned()
        }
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
        self.merge_stored_channel(&key, &mut entry).await?;

        if required_cumulative > entry.cumulative_amount
            && self
                .pending_opens
                .lock()
                .unwrap()
                .contains_key(channel_id_hex)
        {
            return Err(MppError::InvalidConfig(
                "pending channel open requires settlement reconciliation before another payment"
                    .into(),
            ));
        }

        // Update cumulative to at least the required amount
        if required_cumulative > entry.cumulative_amount {
            entry.cumulative_amount = required_cumulative;
        }
        if entry.cumulative_amount > entry.deposit {
            return Err(MppError::InvalidConfig(
                "voucher cumulative amount exceeds channel deposit".into(),
            ));
        }

        self.assert_within_max_deposit(entry.cumulative_amount)?;
        let mut payload = if is_precompile_escrow(entry.escrow_contract) {
            self.precompile_voucher_payload(
                entry.descriptor.clone().ok_or_else(|| {
                    MppError::InvalidConfig("TIP-1034 channel descriptor is missing".into())
                })?,
                entry.cumulative_amount,
                entry.chain_id,
            )
            .await?
        } else {
            create_voucher_payload(
                self.secp256k1_signer()?,
                entry.channel_id,
                entry.cumulative_amount,
                entry.escrow_contract,
                entry.chain_id,
            )
            .await?
        };
        if let SessionCredentialPayload::Close {
            settlement_route, ..
        } = &mut payload
        {
            *settlement_route = entry.settlement_route.clone();
        }

        // Update the registry only after the voucher has been signed.
        self.persist_channel(&entry).await?;
        self.insert_signed_entry(key, &mut entry);
        self.notify_update(&entry);

        let payer = self.signing_mode.from_address(self.signer.address());
        Ok(build_credential(challenge, payload, entry.chain_id, payer))
    }

    /// The configurable voucher signer, when it is `descriptor`'s
    /// authorized signer.
    pub(super) fn configurable_signer_for(
        &self,
        descriptor: &crate::protocol::methods::tempo::session::ChannelDescriptor,
    ) -> Option<&configurable::ConfigurableVoucherSigner> {
        self.configurable_voucher_signer.as_ref().filter(|signer| {
            descriptor.authorized_signer.parse::<Address>().ok() == Some(signer.account())
        })
    }

    /// The opening commitment this client's vouchers for a channel with
    /// `descriptor` settle against: its salt when the configurable voucher
    /// signer commits to it (the only salt this client opens such a channel
    /// with), else zero, the only commitment a primitive or derived version-0
    /// voucher settles under.
    pub(super) fn opening_commitment_for(
        &self,
        descriptor: &crate::protocol::methods::tempo::session::ChannelDescriptor,
    ) -> B256 {
        let salt = descriptor.salt.parse::<B256>().unwrap_or_default();
        self.configurable_signer_for(descriptor)
            .filter(|signer| !salt.is_zero() && signer.commitment() == salt)
            .map_or(B256::ZERO, |_| salt)
    }

    /// A TIP-1034 voucher payload, signed by the configurable voucher signer
    /// when it is the channel's authorized signer, else by the primitive signer.
    pub(super) async fn precompile_voucher_payload(
        &self,
        descriptor: crate::protocol::methods::tempo::session::ChannelDescriptor,
        cumulative_amount: u128,
        chain_id: u64,
    ) -> Result<SessionCredentialPayload, MppError> {
        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        if !can_sign_descriptor(&descriptor, payer, authorized_signer)? {
            return Err(MppError::InvalidConfig(
                "cached channel belongs to another wallet".into(),
            ));
        }
        match self.configurable_signer_for(&descriptor) {
            Some(voucher_signer) => {
                create_precompile_voucher_payload_with_descriptor_configurable(
                    voucher_signer,
                    descriptor,
                    cumulative_amount,
                    chain_id,
                )
                .await
            }
            None => {
                create_precompile_voucher_payload_with_descriptor_primitive(
                    &self.signer,
                    descriptor,
                    cumulative_amount,
                    chain_id,
                )
                .await
            }
        }
    }

    /// Fails before an open with a configurable voucher signer that the
    /// server or the channel could not settle: the escrow must be the TIP-1034
    /// precompile and the challenge must advertise
    /// `methodDetails.configurableVouchers: true`.
    pub(super) fn ensure_configurable_vouchers_supported(
        &self,
        session_req: &SessionRequest,
        precompile: bool,
    ) -> Result<(), MppError> {
        let Some(signer) = &self.configurable_voucher_signer else {
            return Ok(());
        };
        if !precompile {
            return Err(MppError::InvalidConfig(format!(
                "configurable account {} can only sign TIP-1034 channel reserve vouchers",
                signer.account()
            )));
        }
        let advertised = session_req
            .method_details
            .as_ref()
            .and_then(|details| details.get("configurableVouchers"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if !advertised {
            return Err(MppError::InvalidConfig(format!(
                "server does not accept configurable account vouchers \
                 (methodDetails.configurableVouchers is not true); refusing to open a channel \
                 signed by configurable account {}",
                signer.account()
            )));
        }
        Ok(())
    }

    async fn top_up_credential_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        entry: &ChannelEntry,
        additional_deposit: u128,
    ) -> Result<PaymentCredential, MppError> {
        challenge.ensure_not_legacy_escaped()?;
        let session_req: SessionRequest = challenge
            .request
            .decode()
            .mpp_config("failed to decode session request")?;
        let descriptor = entry.descriptor.as_ref().ok_or_else(|| {
            MppError::InvalidConfig("TIP-1034 channel descriptor is missing".into())
        })?;
        let payer = self.signing_mode.from_address(self.signer.address());
        let currency = descriptor
            .token
            .parse()
            .mpp_config("invalid TIP-1034 descriptor token")?;
        let (prefix_calls, route) = self
            .autoswap_calls(
                &self.rpc_provider,
                entry.chain_id,
                payer,
                currency,
                additional_deposit,
            )
            .await?;
        if let Some(voucher_signer) = self.configurable_signer_for(descriptor) {
            let salt = descriptor
                .salt
                .parse::<B256>()
                .mpp_config("invalid TIP-1034 descriptor salt")?;
            voucher_signer
                .ensure_unchanged(&self.rpc_provider, salt)
                .await?;
        }
        let payload = create_precompile_top_up_transaction_payload(
            &self.rpc_provider,
            &self.signer,
            Some(&self.signing_mode),
            payer,
            TopUpPrecompilePayloadOptions {
                prefix_calls,
                descriptor,
                fee_token: self.session_fee_token(&session_req, currency, route.as_ref())?,
                additional_deposit,
                chain_id: entry.chain_id,
                fee_payer: session_req.fee_payer(),
            },
        )
        .await?;
        Ok(build_credential(challenge, payload, entry.chain_id, payer))
    }

    /// Top up the active TIP-1034 channel through the service's HTTP management
    /// endpoint, then update the durable local channel view after acceptance.
    pub async fn top_up_with_headers(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        channel_id_hex: &str,
        additional_deposit: u128,
    ) -> Result<Option<Receipt>, MppError> {
        let challenge =
            self.last_challenge.lock().unwrap().clone().ok_or_else(|| {
                MppError::InvalidConfig("no challenge available for top-up".into())
            })?;
        self.top_up_with_headers_for_challenge(
            client,
            url,
            headers,
            &challenge,
            channel_id_hex,
            additional_deposit,
        )
        .await
    }

    /// Top up using the challenge selected for one transport connection.
    pub async fn top_up_with_headers_for_challenge(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        additional_deposit: u128,
    ) -> Result<Option<Receipt>, MppError> {
        self.check_policy(challenge)?;
        self.bind_origin(url)?;
        ensure_redirect_safe_credential_header(challenge)?;
        let (key, _) = self.expected_channel_key(challenge)?;
        let (_store_lease, _process_lease) =
            self.acquire_management_leases(&key, challenge).await?;
        let _funding = self.acquire_funding_lock(&key, challenge).await?;
        self.top_up_with_lease(
            client,
            url,
            headers,
            challenge,
            channel_id_hex,
            additional_deposit,
        )
        .await
    }

    // The caller holds the provider payment lock, the payment-scope store lease
    // and the funding lock.
    pub(super) async fn top_up_with_lease(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        additional_deposit: u128,
    ) -> Result<Option<Receipt>, MppError> {
        let prepared = self
            .prepare_top_up(headers, challenge, channel_id_hex, additional_deposit)
            .await?;
        let receipt = self
            .submit_top_up(client, url, challenge, &prepared, true)
            .await?;
        self.record_top_up(url, &prepared, None).await?;
        Ok(receipt)
    }

    /// A top-up sent through `transport` instead of HTTP, such as an MCP tool
    /// call. The caller holds the payment lock, the payment-scope store lease
    /// and the funding lock.
    pub(super) async fn top_up_with_management(
        &self,
        transport: &dyn ManagementTransport,
        url: &str,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        additional_deposit: u128,
    ) -> Result<Option<Receipt>, MppError> {
        let prepared = self
            .prepare_top_up(
                reqwest::header::HeaderMap::new(),
                challenge,
                channel_id_hex,
                additional_deposit,
            )
            .await?;
        let sent = tokio::time::timeout(
            self.management_timeout,
            transport.send(challenge, &prepared.credential),
        )
        .await;
        let Ok(receipt) = sent else {
            self.uncertain_top_ups
                .lock()
                .unwrap()
                .insert(prepared.channel_id);
            return Err(MppError::SessionPaymentOutcomeUnknown {
                context: "top-up request failed: session management request timed out".into(),
            });
        };
        // A transport failure after the credential may have been delivered
        // leaves the outcome unknown, as on HTTP; a definite rejection does not.
        let receipt = receipt.map_err(|error| {
            if matches!(
                error,
                MppError::Http(_) | MppError::UnknownPaymentOutcome { .. }
            ) {
                self.uncertain_top_ups
                    .lock()
                    .unwrap()
                    .insert(prepared.channel_id);
                return MppError::SessionPaymentOutcomeUnknown {
                    context: "top-up management call failed".into(),
                };
            }
            error
        })?;
        self.record_top_up(url, &prepared, None).await?;
        Ok(receipt)
    }

    /// Holds a store lease on the scope's funding key, not its payment key,
    /// while the top-up is read, signed and submitted, so providers sharing
    /// the store fund once while vouchers keep being signed. The payment
    /// leases are taken only to record the accepted top-up, after the funding
    /// leases are released, as a foreground payment takes them in the other
    /// order.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn top_up_in_background(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        additional_deposit: u128,
        reserve: u128,
    ) -> Result<(), MppError> {
        let key = self
            .channel_id_to_key
            .lock()
            .unwrap()
            .get(channel_id_hex)
            .cloned();
        let Some(key) = key else {
            return Ok(());
        };
        let funding_key = top_up_lease_key(&key);
        let funding_lease = tokio::time::timeout(
            self.management_timeout,
            self.channel_store.acquire(&funding_key),
        )
        .await
        .map_err(|_| MppError::Http("timed out waiting for background top-up lease".into()))?
        .map_err(Self::store_error)?;
        // One deadline covers all preparation under the lease, including
        // store reads and signing. The POST has its own outcome tracking.
        let Some((funding, prepared)) = tokio::time::timeout(self.management_timeout, async {
            let funding = self.acquire_funding_lock(&key, challenge).await?;
            let Some(mut entry) = self.channels.lock().unwrap().get(&key).cloned() else {
                return Ok::<_, MppError>(None);
            };
            if entry.channel_id.to_string() != channel_id_hex {
                return Ok(None);
            }
            self.merge_stored_channel(&key, &mut entry).await?;
            if entry.deposit.saturating_sub(entry.cumulative_amount) >= reserve {
                return Ok(None);
            }
            let prepared = self
                .prepare_top_up(headers, challenge, channel_id_hex, additional_deposit)
                .await?;
            Ok(Some((funding, prepared)))
        })
        .await
        .map_err(|_| MppError::Http("timed out preparing background top-up".into()))??
        else {
            return Ok(());
        };
        self.submit_top_up(client, url, challenge, &prepared, false)
            .await?;
        let previous = self.raise_local_deposit(&prepared, channel_id_hex);
        // Payments take their leases before the funding lock, so release it
        // before recording. The shared funding lease stays held until the new
        // deposit is stored, so another provider's reserve check sees it.
        drop(funding);
        // The server accepted the top-up: record it even if the triggering
        // Challenge has expired since.
        let recorded = match self.acquire_management_leases(&key, challenge).await {
            Ok(leases) => {
                let recorded = self.record_top_up(url, &prepared, previous).await;
                drop(leases);
                recorded
            }
            Err(error) => Err(self.unrecorded_top_up(&prepared, error)),
        };
        drop(funding_lease);
        recorded
    }

    /// Raises the in-memory deposit of the funded channel to an accepted
    /// top-up's, returning the deposit it replaced. A channel that replaced
    /// it in the same scope is left alone.
    pub(super) fn raise_local_deposit(
        &self,
        prepared: &PreparedTopUp,
        channel_id_hex: &str,
    ) -> Option<u128> {
        let mut channels = self.channels.lock().unwrap();
        let entry = channels
            .get_mut(&prepared.key)
            .filter(|entry| entry.channel_id.to_string() == channel_id_hex)?;
        let previous = entry.deposit;
        entry.deposit = entry.deposit.max(prepared.new_deposit);
        Some(previous)
    }

    /// Stores a channel entry after signing, keeping a deposit that a
    /// concurrent top-up raised while the voucher was signed.
    pub(super) fn insert_signed_entry(&self, key: String, entry: &mut ChannelEntry) {
        let mut channels = self.channels.lock().unwrap();
        if let Some(current) = channels.get(&key) {
            if current.channel_id == entry.channel_id {
                entry.deposit = entry.deposit.max(current.deposit);
            }
        }
        channels.insert(key, entry.clone());
    }

    /// Signs a top-up against the channel's local, stored and on-chain deposit.
    pub(super) async fn prepare_top_up(
        &self,
        mut headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        additional_deposit: u128,
    ) -> Result<PreparedTopUp, MppError> {
        self.check_policy(challenge)?;
        ensure_redirect_safe_credential_header(challenge)?;
        if additional_deposit == 0 {
            return Err(MppError::InvalidConfig(
                "top-up amount must be greater than zero".into(),
            ));
        }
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
        if !is_precompile_escrow(entry.escrow_contract) {
            return Err(MppError::InvalidConfig(
                "automatic top-up requires the native TIP-1034 precompile".into(),
            ));
        }
        if self
            .uncertain_top_ups
            .lock()
            .unwrap()
            .contains(&entry.channel_id)
        {
            return Err(MppError::InvalidConfig(
                "session funding outcome is unknown; reconcile the pending payment before another top-up"
                    .into(),
            ));
        }
        // Never top up a channel of another namespace, such as one used
        // before the provider was bound.
        if self
            .channel_store
            .elsewhere(&key, entry.channel_id)
            .await
            .map_err(Self::store_error)?
        {
            return Err(Self::store_error(store::ChannelStoreError::InvalidEntry(
                "stored channel origin mismatch".into(),
            )));
        }
        if let Some(stored) = self
            .channel_store
            .get(&key)
            .await
            .map_err(Self::store_error)?
        {
            if stored.channel_id != entry.channel_id {
                return Err(MppError::InvalidConfig(
                    "stored channel no longer matches top-up".into(),
                ));
            }
            entry.deposit = entry.deposit.max(stored.deposit);
            entry.cumulative_amount = entry.cumulative_amount.max(stored.cumulative_amount);
        }
        let state = read_on_chain_channel_state(&self.rpc_provider, entry.channel_id).await?;
        entry.deposit = entry.deposit.max(state.deposit);
        headers = management_headers(headers);
        let new_deposit = entry
            .deposit
            .checked_add(additional_deposit)
            .ok_or_else(|| MppError::InvalidConfig("channel deposit overflowed".into()))?;
        self.assert_within_max_deposit(new_deposit)?;
        let credential = self
            .top_up_credential_for_challenge(challenge, &entry, additional_deposit)
            .await?;
        headers.insert(
            crate::client::payment_credential_header_name(challenge),
            crate::protocol::core::format_authorization(&credential)?
                .parse()
                .mpp_config("invalid top-up authorization header")?,
        );
        Ok(PreparedTopUp {
            key,
            channel_id: entry.channel_id,
            chain_id: entry.chain_id,
            cumulative_amount: entry.cumulative_amount,
            credential,
            headers,
            new_deposit,
        })
    }

    /// Sends a prepared top-up, refreshing an expired challenge echo without
    /// signing another deposit.
    async fn submit_top_up(
        &self,
        client: &reqwest::Client,
        url: &str,
        challenge: &PaymentChallenge,
        prepared: &PreparedTopUp,
        read_error_body: bool,
    ) -> Result<Option<Receipt>, MppError> {
        use reqwest::header::WWW_AUTHENTICATE;

        let PreparedTopUp {
            key,
            chain_id,
            credential,
            ..
        } = prepared;
        let mut headers = prepared.headers.clone();
        let mut response = self
            .send_top_up(
                client.post(url).headers(headers.clone()),
                "top-up POST failed",
                prepared.channel_id,
            )
            .await?;
        if response.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
            let fresh_challenge = crate::protocol::core::parse_payable_challenges(
                response
                    .headers()
                    .get_all(WWW_AUTHENTICATE)
                    .iter()
                    .map(|value| value.as_bytes()),
            )
            .into_iter()
            .filter_map(Result::ok)
            .find(|candidate| {
                candidate.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME
                    && candidate.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION
            });
            if let Some(fresh_challenge) = fresh_challenge {
                let (fresh_key, fresh_chain_id) = self.expected_channel_key(&fresh_challenge)?;
                if fresh_key != *key || fresh_chain_id != *chain_id {
                    return Err(MppError::InvalidConfig(
                        "top-up route challenge does not match active session".into(),
                    ));
                }
                let original_request: SessionRequest = challenge
                    .request
                    .decode()
                    .mpp_config("failed to decode session request")?;
                let refreshed_request: SessionRequest = fresh_challenge
                    .request
                    .decode()
                    .mpp_config("failed to decode refreshed session request")?;
                if original_request.fee_payer() != refreshed_request.fee_payer() {
                    return Err(MppError::InvalidConfig(
                        "top-up route changed fee-payer signing mode".into(),
                    ));
                }
                // A new signature would authorize another independent deposit. Only
                // refresh the challenge echo; both attempts must spend the same tx.
                ensure_redirect_safe_credential_header(&fresh_challenge)?;
                let mut credential = credential.clone();
                credential.challenge = fresh_challenge.to_echo();
                headers.remove(crate::client::payment_credential_header_name(challenge));
                headers.insert(
                    crate::client::payment_credential_header_name(&fresh_challenge),
                    crate::protocol::core::format_authorization(&credential)?
                        .parse()
                        .mpp_config("invalid refreshed top-up authorization header")?,
                );
                response = self
                    .send_top_up(
                        client.post(url).headers(headers),
                        "refreshed top-up POST failed",
                        prepared.channel_id,
                    )
                    .await?;
            }
        }
        let status = response.status();
        let receipt = response
            .headers()
            .get("payment-receipt")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                crate::protocol::core::headers::parse_receipt_from_response(value).ok()
            });
        if !status.is_success() {
            // Background failures have no diagnostic consumer. Release the
            // channel lease without waiting for a potentially stalled body.
            if !read_error_body {
                return Err(MppError::Http(format!("top-up POST returned {status}")));
            }
            let body = self.management_body(response).await;
            return Err(MppError::Http(format!(
                "top-up POST returned {status}: {body}"
            )));
        }

        Ok(receipt)
    }

    /// Records an accepted top-up on the current channel entry, which vouchers
    /// signed while the top-up was submitted may have advanced.
    /// `previous` is the deposit before the top-up when it was already raised
    /// in memory, so the deposit is still reported.
    ///
    /// The server already accepted the deposit, so a failure to record it
    /// reports an unknown outcome rather than a configuration error a caller
    /// could answer by paying another offer. The deposit is raised in memory
    /// before it is stored, so a failed store write leaves the channel usable;
    /// only a top-up that could not be applied in memory blocks further
    /// top-ups of the channel.
    pub(super) async fn record_top_up(
        &self,
        url: &str,
        prepared: &PreparedTopUp,
        previous: Option<u128>,
    ) -> Result<(), MppError> {
        self.store_top_up(url, prepared, previous)
            .await
            .map_err(|error| self.unrecorded_top_up(prepared, error))
    }

    /// Handles an accepted top-up that could not be stored. A deposit already
    /// raised in memory is persisted with the channel's next voucher;
    /// otherwise the channel is marked uncertain so its next payment rereads
    /// the on-chain deposit.
    fn unrecorded_top_up(&self, prepared: &PreparedTopUp, error: MppError) -> MppError {
        let applied = self
            .channels
            .lock()
            .unwrap()
            .get(&prepared.key)
            .is_some_and(|entry| {
                entry.channel_id == prepared.channel_id && entry.deposit >= prepared.new_deposit
            });
        if !applied {
            self.uncertain_top_ups
                .lock()
                .unwrap()
                .insert(prepared.channel_id);
        }
        MppError::SessionPaymentOutcomeUnknown {
            context: format!("accepted top-up could not be recorded: {error}"),
        }
    }

    async fn store_top_up(
        &self,
        url: &str,
        prepared: &PreparedTopUp,
        previous: Option<u128>,
    ) -> Result<(), MppError> {
        let mut entry = self
            .channels
            .lock()
            .unwrap()
            .get(&prepared.key)
            .cloned()
            .ok_or_else(|| MppError::InvalidConfig("channel not found".into()))?;
        let previous = previous.unwrap_or(entry.deposit).min(entry.deposit);
        entry.deposit = entry.deposit.max(prepared.new_deposit);
        // Report only this top-up's increase: a top-up recorded while a
        // background one waited has already reported its own.
        let amount = prepared.new_deposit.saturating_sub(previous);
        entry.cumulative_amount = entry.cumulative_amount.max(prepared.cumulative_amount);
        entry.opened = true;
        // The server accepted the deposit, so memory takes it even if the
        // store write below fails.
        self.channels
            .lock()
            .unwrap()
            .insert(prepared.key.clone(), entry.clone());
        self.persist_channel(&entry).await?;
        self.notify_update(&entry);
        if amount > 0 {
            self.report_deposit(url, &entry, amount, false);
        }
        Ok(())
    }

    /// Returns the deposit to plan a `required_cumulative` voucher against:
    /// the local view, raised to the on-chain deposit when it doesn't cover
    /// the voucher and the server reports more, e.g. after a top-up this
    /// provider did not make. A reported deposit the chain does not confirm
    /// is never used or stored, and a voucher the local view covers never
    /// waits on the chain.
    async fn known_deposit(
        &self,
        channel_id_hex: &str,
        required_cumulative: u128,
        server_deposit: u128,
    ) -> Result<u128, MppError> {
        let key = self
            .channel_id_to_key
            .lock()
            .unwrap()
            .get(channel_id_hex)
            .cloned()
            .ok_or_else(|| {
                MppError::InvalidConfig(format!("no channel found for id {channel_id_hex}"))
            })?;
        let entry = self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .filter(|entry| entry.channel_id.to_string() == channel_id_hex)
            .cloned()
            .ok_or_else(|| MppError::InvalidConfig("channel not found".into()))?;
        if entry.deposit >= required_cumulative || server_deposit <= entry.deposit {
            return Ok(entry.deposit);
        }

        let confirmed = self.on_chain_deposit(&entry).await?;
        if confirmed <= entry.deposit {
            return Ok(entry.deposit);
        }
        // Raised in place, and only the entry as it is now is stored: it may
        // have advanced, been closed or been replaced during the read.
        let current = {
            let mut channels = self.channels.lock().unwrap();
            match channels
                .get_mut(&key)
                .filter(|current| current.channel_id == entry.channel_id)
            {
                Some(current) => {
                    current.deposit = current.deposit.max(confirmed);
                    current.clone()
                }
                None => {
                    return Err(MppError::InvalidConfig("channel not found".into()));
                }
            }
        };
        self.persist_channel(&current).await?;
        self.notify_update(&current);
        Ok(current.deposit)
    }

    /// Reads a channel's current deposit from the chain.
    async fn on_chain_deposit(&self, entry: &ChannelEntry) -> Result<u128, MppError> {
        Ok(if is_precompile_escrow(entry.escrow_contract) {
            recovery::read_on_chain_channel_state(&self.rpc_provider, entry.channel_id)
                .await?
                .deposit
        } else {
            channel_ops::get_on_chain_channel(
                &self.rpc_provider,
                entry.escrow_contract,
                entry.channel_id,
            )
            .await?
            .deposit
        })
    }

    /// Mirror MPPx need-voucher handling: top up over HTTP when required, then
    /// return the voucher that the WebSocket transport sends in-band.
    pub async fn voucher_credential_with_top_up(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        channel_id_hex: &str,
        required_cumulative: u128,
        server_deposit: u128,
    ) -> Result<PaymentCredential, MppError> {
        let challenge =
            self.last_challenge.lock().unwrap().clone().ok_or_else(|| {
                MppError::InvalidConfig("no challenge available for voucher".into())
            })?;
        self.voucher_credential_with_top_up_for_challenge(
            client,
            url,
            headers,
            &challenge,
            channel_id_hex,
            required_cumulative,
            server_deposit,
        )
        .await
    }

    /// Handle a need-voucher event using its socket-bound challenge.
    #[allow(clippy::too_many_arguments)]
    pub async fn voucher_credential_with_top_up_for_challenge(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
        channel_id_hex: &str,
        required_cumulative: u128,
        server_deposit: u128,
    ) -> Result<PaymentCredential, MppError> {
        self.check_policy(challenge)?;
        if self
            .pending_opens
            .lock()
            .unwrap()
            .contains_key(channel_id_hex)
        {
            return Err(MppError::InvalidConfig(
                "pending channel open requires settlement reconciliation before streaming top-up"
                    .into(),
            ));
        }
        // Check the request against local limits and the active session
        // before anything the server reports is read or stored.
        self.assert_within_max_deposit(required_cumulative)?;
        let (expected_key, _) = self.expected_channel_key(challenge)?;
        if self.channel_id_to_key.lock().unwrap().get(channel_id_hex) != Some(&expected_key) {
            return Err(MppError::InvalidConfig(
                "channel does not match active session".into(),
            ));
        }
        let session_request: SessionRequest = challenge
            .request
            .decode()
            .mpp_config("failed to decode session request")?;
        let suggested_deposit = session_request.suggested_deposit.as_deref();
        let deposit = self
            .known_deposit(channel_id_hex, required_cumulative, server_deposit)
            .await?;
        if self
            .required_top_up(required_cumulative, deposit, suggested_deposit)?
            .is_some()
        {
            self.bind_origin(url)?;
            ensure_redirect_safe_credential_header(challenge)?;
            let (key, _) = self.expected_channel_key(challenge)?;
            let (_store_lease, _process_lease) =
                self.acquire_management_leases(&key, challenge).await?;
            let _funding = self.acquire_funding_lock(&key, challenge).await?;
            // Another request may have funded the channel while this waited.
            let deposit = self
                .known_deposit(channel_id_hex, required_cumulative, server_deposit)
                .await?;
            if let Some(additional_deposit) =
                self.required_top_up(required_cumulative, deposit, suggested_deposit)?
            {
                self.top_up_with_lease(
                    client,
                    url,
                    headers,
                    challenge,
                    channel_id_hex,
                    additional_deposit,
                )
                .await?;
            }
        }
        self.voucher_credential_for_challenge(challenge, channel_id_hex, required_cumulative)
            .await
    }
}
