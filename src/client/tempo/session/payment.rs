//! The session payment flow and the [`PaymentProvider`] implementation.

use std::sync::Arc;
use std::time::Duration;

use alloy::{
    primitives::{Address, B256},
    signers::Signer,
};

use super::channel_ops::{
    build_credential, create_open_payload, create_precompile_open_payload_with_voucher_signer,
    create_voucher_payload, is_precompile_escrow, resolve_chain_id, resolve_escrow_with_policy,
    try_recover_channel, OpenPayloadOptions, OpenPrecompilePayloadOptions,
};
use super::recovery::{can_sign_descriptor, read_on_chain_channel_state, RecoveryScope};
use super::store::{ChannelStore, ChannelStoreLease};
use super::{channel_ops, PendingOpen, SessionPaymentLease, TempoSessionProvider, TopUpRoute};
use crate::client::{ManagementTransport, PaymentContext, PaymentEventFuture, PaymentProvider};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
use crate::protocol::intents::SessionRequest;
use crate::protocol::methods::tempo::session::{SessionCredentialPayload, TempoSessionExt};

impl TempoSessionProvider {
    /// Creates the initial authorization for a canonical application WebSocket.
    ///
    /// The opening credential satisfies the amount advertised by the socket's
    /// HTTP payment challenge. The server requests later increments with
    /// `payment-need-voucher` frames.
    pub async fn application_websocket_credential(
        &self,
        challenge: &PaymentChallenge,
    ) -> Result<PaymentCredential, MppError> {
        self.payment_credential(challenge, None).await
    }

    /// Creates an application WebSocket authorization and tops up an existing
    /// channel first when its opening challenge would exceed the deposit.
    pub async fn application_websocket_credential_with_top_up(
        &self,
        client: &reqwest::Client,
        url: &str,
        headers: reqwest::header::HeaderMap,
        challenge: &PaymentChallenge,
    ) -> Result<PaymentCredential, MppError> {
        self.check_policy(challenge)?;
        self.bind_origin(url)?;
        self.payment_credential(
            challenge,
            Some(TopUpRoute::Http {
                client,
                url,
                headers,
            }),
        )
        .await
    }

    async fn payment_credential(
        &self,
        challenge: &PaymentChallenge,
        top_up: Option<TopUpRoute<'_>>,
    ) -> Result<PaymentCredential, MppError> {
        challenge.validate_for_session(crate::protocol::methods::tempo::METHOD_NAME)?;
        self.check_policy(challenge)?;
        let (key, _) = self.expected_channel_key(challenge)?;
        let (store_lease, process_lease) = self.acquire_payment_leases(&key, challenge).await?;
        let credential = self.payment_credential_inner(challenge, top_up).await?;
        self.pending_payment_leases.lock().unwrap().insert(
            challenge.id.clone(),
            SessionPaymentLease {
                channel_id: Self::credential_channel_id(&credential),
                payload: Some(credential.payload.clone()),
                issuer: self.lease_issuer(),
                _process: process_lease,
                _store: store_lease,
            },
        );
        Ok(credential)
    }

    /// Wait for a busy scope outside the process queue, and never reserve a
    /// scope while queued behind a different payment.
    pub(super) async fn acquire_leases(
        &self,
        key: &str,
    ) -> Result<(Box<dyn ChannelStoreLease>, tokio::sync::OwnedMutexGuard<()>), MppError> {
        let mut handoff = Duration::from_millis(10);
        loop {
            let started = tokio::time::Instant::now();
            let store = self
                .channel_store
                .acquire(key)
                .await
                .map_err(Self::store_error)?;
            if let Ok(process) = self.payment_lock.clone().try_lock_owned() {
                return Ok((store, process));
            }
            drop(store);
            // A remote or SQLite store can take more than one polling interval
            // even when idle. Allow for the latency just observed, and back off
            // after missed handoffs instead of losing every turn to a slow read.
            handoff = handoff
                .max(
                    started
                        .elapsed()
                        .saturating_mul(2)
                        .min(Duration::from_millis(100)),
                )
                .min(self.management_timeout);
            let process = self.payment_lock.clone().lock_owned().await;
            if let Ok(store) = tokio::time::timeout(handoff, self.channel_store.acquire(key)).await
            {
                return Ok((store.map_err(Self::store_error)?, process));
            }
            handoff = handoff.saturating_mul(2);
        }
    }

    pub(super) async fn acquire_payment_leases(
        &self,
        key: &str,
        challenge: &PaymentChallenge,
    ) -> Result<(Box<dyn ChannelStoreLease>, tokio::sync::OwnedMutexGuard<()>), MppError> {
        let leases = self.acquire_leases(key);
        let Some(expires) = challenge.expires_at() else {
            return leases.await;
        };
        let remaining = (expires - time::OffsetDateTime::now_utc())
            .try_into()
            .unwrap_or_default();
        tokio::time::timeout(remaining, leases)
            .await
            .map_err(|_| MppError::PaymentExpired(challenge.expires.clone()))?
    }

    /// Waits for the payment lock, but not past the challenge's expiry: an
    /// expired challenge cannot be paid, and a payment that is never settled
    /// would otherwise block every later one forever.
    async fn acquire_payment_lock(
        &self,
        challenge: &PaymentChallenge,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, MppError> {
        Self::lock_until_expiry(self.payment_lock.clone(), challenge).await
    }

    /// Waits for the payment scope's funding lock until `challenge` expires,
    /// so a stalled top-up cannot hold a later payment past its expiry.
    pub(super) async fn acquire_funding_lock(
        &self,
        key: &str,
        challenge: &PaymentChallenge,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, MppError> {
        let lock = self
            .funding_locks
            .lock()
            .unwrap()
            .entry(key.to_owned())
            .or_default()
            .clone();
        Self::lock_until_expiry(lock, challenge).await
    }

    async fn lock_until_expiry(
        lock: Arc<tokio::sync::Mutex<()>>,
        challenge: &PaymentChallenge,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, MppError> {
        let lock = lock.lock_owned();
        let Some(expires) = challenge.expires_at() else {
            return Ok(lock.await);
        };
        let remaining = (expires - time::OffsetDateTime::now_utc())
            .try_into()
            .unwrap_or_default();
        tokio::time::timeout(remaining, lock)
            .await
            .map_err(|_| MppError::PaymentExpired(challenge.expires.clone()))
    }

    pub(super) async fn payment_credential_inner(
        &self,
        challenge: &PaymentChallenge,
        top_up: Option<TopUpRoute<'_>>,
    ) -> Result<PaymentCredential, MppError> {
        challenge.validate_for_session(crate::protocol::methods::tempo::METHOD_NAME)?;

        let chain_id = resolve_chain_id(challenge);
        self.assert_rpc_chain(chain_id).await?;
        *self.last_challenge.lock().unwrap() = Some(challenge.clone());
        let escrow_contract = resolve_escrow_with_policy(
            challenge,
            chain_id,
            self.escrow_contract,
            self.allow_custom_escrow,
        )?;

        let session_req: SessionRequest = challenge
            .request
            .decode()
            .mpp_config("failed to decode session request")?;

        let (payee, route_operator, currency) = Self::payment_route(&session_req, chain_id)?;
        let settlement_route = if session_req.machine_token_enabled() {
            let target_token: Address = session_req
                .currency
                .parse()
                .map_err(|_| MppError::InvalidConfig("invalid settlement target token".into()))?;
            let recipient: Address = session_req
                .recipient
                .as_deref()
                .ok_or_else(|| MppError::InvalidConfig("missing settlement recipient".into()))?
                .parse()
                .map_err(|_| MppError::InvalidConfig("invalid settlement recipient".into()))?;
            Some(crate::protocol::methods::tempo::session::SettlementRoute {
                adapter: payee.to_string(),
                recipient: recipient.to_string(),
                target_token: target_token.to_string(),
                route_salt: B256::random().to_string(),
            })
        } else {
            None
        };

        let amount = session_req.parse_amount()?;
        let payer = self.signing_mode.from_address(self.signer.address());
        let configured_authorized_signer = self.authorized_signer.unwrap_or(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        let precompile = is_precompile_escrow(escrow_contract);
        let operator = if precompile {
            Some(route_operator)
        } else {
            None
        };
        let key = Self::payment_scope_key(
            &session_req,
            payee,
            route_operator,
            currency,
            escrow_contract,
            chain_id,
        )?;
        let session_snapshot = session_req.session_snapshot();

        // Check process memory first, then restore a durable native channel.
        let mut existing = self
            .channels
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .map(|entry| (entry, false));
        if let Some((entry, _)) = &existing {
            if precompile && !self.controls_entry(entry)? {
                let pending = self
                    .pending_opens
                    .lock()
                    .unwrap()
                    .contains_key(&entry.channel_id.to_string());
                return Err(MppError::InvalidConfig(
                    if pending {
                        "pending channel open belongs to another wallet"
                    } else {
                        "cached channel belongs to another wallet"
                    }
                    .into(),
                ));
            }
        }
        // A channel of another namespace, such as one used before the
        // provider was bound, is left to that namespace: this payment uses
        // or opens a channel in the provider's own.
        if let Some((entry, _)) = &existing {
            if self
                .channel_store
                .elsewhere(&key, entry.channel_id)
                .await
                .map_err(Self::store_error)?
            {
                existing = None;
            }
        }
        if let Some((entry, _)) = existing.as_mut() {
            self.merge_stored_channel(&key, entry).await?;
        }
        if let Some((entry, _)) = &existing {
            let payload = self
                .pending_opens
                .lock()
                .unwrap()
                .get(&entry.channel_id.to_string())
                .and_then(|pending| pending.payload.clone());
            if let Some(SessionCredentialPayload::Open { transaction, .. }) = payload {
                use alloy::eips::eip2718::Decodable2718;
                use tempo_alloy::primitives::transaction::AASigned;
                let bytes = alloy::hex::decode(&transaction)
                    .mpp_http("invalid pending opening transaction")?;
                let valid_before = match AASigned::decode_2718(&mut bytes.as_slice()) {
                    Ok(tx) => tx.tx().valid_before.map(|value| value.get()),
                    Err(_) => {
                        crate::protocol::methods::tempo::FeePayerEnvelope78::decode_envelope(&bytes)
                            .mpp_http("invalid pending opening envelope")?
                            .valid_before
                    }
                };
                if let Some(valid_before) = valid_before {
                    let now = time::OffsetDateTime::now_utc().unix_timestamp();
                    if now > 0
                        && now as u64 > valid_before
                        && self
                            .reconcile_expired_open(&key, entry, valid_before)
                            .await?
                    {
                        existing = None;
                    }
                }
            }
        }
        let reconcile_pending = session_snapshot.is_some()
            && existing.as_ref().is_some_and(|(entry, _)| {
                self.pending_opens
                    .lock()
                    .unwrap()
                    .contains_key(&entry.channel_id.to_string())
            });
        if reconcile_pending {
            let snapshot = session_snapshot.as_ref().expect("snapshot checked above");
            let pending_id = existing
                .as_ref()
                .expect("pending entry exists")
                .0
                .channel_id;
            if snapshot.channel_id.parse::<B256>().ok() != Some(pending_id) {
                return Err(MppError::InvalidConfig(
                    "snapshot does not match pending channel".into(),
                ));
            }
            if !can_sign_descriptor(&snapshot.descriptor, payer, authorized_signer)? {
                return Err(MppError::InvalidConfig(
                    "pending channel snapshot does not match the signer".into(),
                ));
            }
            existing = None;
        }
        if existing.is_none() && precompile {
            existing = self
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
                    session_snapshot.as_ref(),
                    amount,
                    Self::settlement_binding(&session_req)?,
                )
                .await?;
            if let Some((entry, _)) = &existing {
                self.channel_id_to_key
                    .lock()
                    .unwrap()
                    .insert(entry.channel_id.to_string(), key.clone());
                self.channels
                    .lock()
                    .unwrap()
                    .insert(key.clone(), entry.clone());
                self.notify_update(entry);
                if reconcile_pending {
                    self.commit_referenced_open(&entry.channel_id.to_string());
                }
            }
        }
        if reconcile_pending && existing.is_none() {
            return Err(MppError::InvalidConfig(
                "pending channel open could not be reconciled".into(),
            ));
        }

        if let Some((mut entry, includes_request)) = existing {
            if entry.opened {
                let mut pending = self
                    .pending_opens
                    .lock()
                    .unwrap()
                    .contains_key(&entry.channel_id.to_string());
                // Settlement of the opening authorization on-chain proves the
                // server accepted the open, even without a receipt. A channel
                // restored above has already been checked against chain state.
                if pending && precompile && !includes_request {
                    let state = read_on_chain_channel_state(&self.rpc_provider, entry.channel_id)
                        .await
                        .map_err(|_| MppError::SessionPaymentOutcomeUnknown {
                            context: "pending opening funding could not be reconciled".into(),
                        })?;
                    if state.deposit != 0 || state.settled != 0 || state.close_requested_at != 0 {
                        if let Some(open) = self
                            .pending_opens
                            .lock()
                            .unwrap()
                            .get_mut(&entry.channel_id.to_string())
                        {
                            open.payload = None;
                        }
                    }
                    if state.settled != 0 && state.settled >= entry.cumulative_amount {
                        self.commit_referenced_open(&entry.channel_id.to_string());
                        self.persist_channel(&entry).await?;
                        pending = false;
                    }
                }
                if pending {
                    let payload = self
                        .pending_opens
                        .lock()
                        .unwrap()
                        .get(&entry.channel_id.to_string())
                        .and_then(|pending| pending.payload.clone());
                    if let Some(payload) = payload {
                        let funded = if precompile {
                            false
                        } else {
                            let state = channel_ops::get_on_chain_channel(
                                &self.rpc_provider,
                                entry.escrow_contract,
                                entry.channel_id,
                            )
                            .await
                            .map_err(|_| {
                                MppError::SessionPaymentOutcomeUnknown {
                                    context: "pending opening funding could not be reconciled"
                                        .into(),
                                }
                            })?;
                            state.deposit != 0
                                || state.settled != 0
                                || state.finalized
                                || state.close_requested_at != 0
                        };
                        if !funded {
                            // Clones share pending opens: one signed for another
                            // wallet is not replayed under this one.
                            if channel_ops::descriptor_payer(&payload)
                                .is_some_and(|descriptor_payer| descriptor_payer != payer)
                            {
                                return Err(MppError::InvalidConfig(
                                    "pending channel open belongs to another wallet".into(),
                                ));
                            }
                            // A clone can have a lower limit than the one that signed this open.
                            self.assert_within_max_deposit(entry.deposit)?;
                            return Ok(build_credential(challenge, payload, chain_id, payer));
                        }
                        if let Some(open) = self
                            .pending_opens
                            .lock()
                            .unwrap()
                            .get_mut(&entry.channel_id.to_string())
                        {
                            open.payload = None;
                        }
                    }
                }
                // Retry the authorized opening amount until a receipt reconciles it.
                if !includes_request && !pending {
                    entry.cumulative_amount =
                        entry.cumulative_amount.checked_add(amount).ok_or_else(|| {
                            MppError::InvalidConfig("session cumulative amount overflowed".into())
                        })?;
                }
                self.assert_within_max_deposit(entry.cumulative_amount)?;
                if entry.cumulative_amount > entry.deposit {
                    let Some(top_up) = top_up else {
                        return Err(MppError::InvalidConfig(
                            "session cumulative amount exceeds channel deposit".into(),
                        ));
                    };
                    // A background top-up may have raised the deposit while this waited.
                    let _funding = self.acquire_funding_lock(&key, challenge).await?;
                    if let Some(current) = self.channels.lock().unwrap().get(&key) {
                        if current.channel_id == entry.channel_id {
                            entry.deposit = entry.deposit.max(current.deposit);
                        }
                    }
                    if entry.cumulative_amount > entry.deposit {
                        let additional_deposit = self
                            .required_top_up(
                                entry.cumulative_amount,
                                entry.deposit,
                                session_req.suggested_deposit.as_deref(),
                            )?
                            .ok_or_else(|| {
                                MppError::InvalidConfig("session top-up amount underflowed".into())
                            })?;
                        let channel_id = entry.channel_id.to_string();
                        match top_up {
                            TopUpRoute::Http {
                                client,
                                url,
                                headers,
                            } => {
                                self.top_up_with_lease(
                                    client,
                                    url,
                                    headers,
                                    challenge,
                                    &channel_id,
                                    additional_deposit,
                                )
                                .await?;
                            }
                            TopUpRoute::Management { transport, url } => {
                                self.top_up_with_management(
                                    transport,
                                    url,
                                    challenge,
                                    &channel_id,
                                    additional_deposit,
                                )
                                .await?;
                            }
                        }
                        let deposit = self
                            .channels
                            .lock()
                            .unwrap()
                            .get(&key)
                            .map(|entry| entry.deposit);
                        // The top-up was accepted: never report it as a
                        // configuration error another offer could answer.
                        entry.deposit = deposit.ok_or_else(|| {
                            self.uncertain_top_ups
                                .lock()
                                .unwrap()
                                .insert(entry.channel_id);
                            MppError::SessionPaymentOutcomeUnknown {
                                context: "channel disappeared after an accepted top-up".into(),
                            }
                        })?;
                    }
                }

                let payload = if precompile {
                    self.precompile_voucher_payload(
                        entry.descriptor.clone().ok_or_else(|| {
                            MppError::InvalidConfig("TIP-1034 channel descriptor is missing".into())
                        })?,
                        entry.cumulative_amount,
                        chain_id,
                    )
                    .await?
                } else {
                    create_voucher_payload(
                        self.secp256k1_signer()?,
                        entry.channel_id,
                        entry.cumulative_amount,
                        escrow_contract,
                        chain_id,
                    )
                    .await?
                };

                // Update the registry
                self.persist_channel(&entry).await?;
                self.insert_signed_entry(key, &mut entry);
                self.notify_update(&entry);

                return Ok(build_credential(challenge, payload, chain_id, payer));
            }
        }

        // Try to recover a channel from on-chain state if suggested. Precompile
        // escrow has a different read ABI (TIP-1034); recovery is legacy-only.
        if !precompile {
            let suggested_channel_id = session_req.channel_id();
            if let Some(ref cid_str) = suggested_channel_id {
                if let Ok(cid) = cid_str.parse::<B256>() {
                    let expected_authorized_signer = authorized_signer;
                    let recovered = try_recover_channel(
                        &self.rpc_provider,
                        escrow_contract,
                        cid,
                        chain_id,
                        payer,
                        payee,
                        currency,
                        expected_authorized_signer,
                    )
                    .await
                    // Start from recovered settled amount + request amount. A
                    // channel whose remaining deposit cannot cover the request
                    // is not resumed.
                    .and_then(|mut recovered| {
                        recovered.cumulative_amount = recovered
                            .cumulative_amount
                            .checked_add(amount)
                            .filter(|cumulative| *cumulative <= recovered.deposit)?;
                        Some(recovered)
                    });
                    // A channel used in another namespace, such as before
                    // the provider was bound, is not recovered into this one.
                    let recovered = recovered
                        .filter(|recovered| self.channel_store.claim(recovered.channel_id).is_ok());
                    if let Some(recovered) = recovered {
                        self.assert_within_max_deposit(recovered.cumulative_amount)?;

                        let payload = create_voucher_payload(
                            self.secp256k1_signer()?,
                            recovered.channel_id,
                            recovered.cumulative_amount,
                            escrow_contract,
                            chain_id,
                        )
                        .await?;

                        self.channel_id_to_key
                            .lock()
                            .unwrap()
                            .insert(recovered.channel_id.to_string(), key.clone());
                        self.channels.lock().unwrap().insert(key, recovered.clone());
                        self.notify_update(&recovered);

                        return Ok(build_credential(challenge, payload, chain_id, payer));
                    }
                }
            }
        }

        // No existing channel — open a new one
        self.ensure_configurable_vouchers_supported(&session_req, precompile)?;
        let deposit = self.resolve_deposit(session_req.suggested_deposit.as_deref())?;
        if deposit < amount {
            return Err(MppError::InvalidConfig(format!(
                "opening deposit {deposit} below request amount {amount}"
            )));
        }

        if let (Some(voucher_signer), true) = (
            self.configurable_voucher_signer.as_ref(),
            settlement_route.is_some(),
        ) {
            // A settlement route fixes the salt, but from T15 a signer with a
            // configuration commitment must open with it as salt.
            if voucher_signer
                .open_salt(&self.rpc_provider)
                .await?
                .is_some()
            {
                return Err(MppError::InvalidConfig(format!(
                    "configurable account {} has a configuration commitment, which cannot be combined with a settlement route's salt",
                    voucher_signer.account()
                )));
            }
        }
        let (mut entry, mut payload) = if precompile {
            let (prefix_calls, route) = self
                .autoswap_calls(&self.rpc_provider, chain_id, payer, currency, deposit)
                .await?;
            create_precompile_open_payload_with_voucher_signer(
                &self.rpc_provider,
                &self.signer,
                Some(&self.signing_mode),
                payer,
                OpenPrecompilePayloadOptions {
                    prefix_calls,
                    operator: operator.unwrap_or(Address::ZERO),
                    authorized_signer: Some(configured_authorized_signer),
                    payee,
                    currency,
                    fee_token: self.session_fee_token(&session_req, currency, route.as_ref())?,
                    deposit,
                    initial_amount: amount,
                    chain_id,
                    fee_payer: session_req.fee_payer(),
                    salt: settlement_route.as_ref().map(|route| {
                        crate::protocol::methods::tempo::machine_token::compute_session_salt(
                            route.recipient.parse().expect("validated recipient"),
                            route.target_token.parse().expect("validated target token"),
                            route.route_salt.parse().expect("generated route salt"),
                        )
                    }),
                },
                self.configurable_voucher_signer.as_ref(),
            )
            .await?
        } else {
            create_open_payload(
                &self.rpc_provider,
                self.secp256k1_signer()?,
                Some(&self.signing_mode),
                payer,
                OpenPayloadOptions {
                    authorized_signer: self.authorized_signer,
                    escrow_contract,
                    payee,
                    currency,
                    deposit,
                    initial_amount: amount,
                    chain_id,
                    fee_payer: session_req.fee_payer(),
                },
            )
            .await?
        };
        if let Some(route) = settlement_route {
            entry.settlement_route = Some(route.clone());
            match &mut payload {
                SessionCredentialPayload::Open {
                    settlement_route, ..
                } => *settlement_route = Some(route),
                _ => unreachable!("new session must produce an open payload"),
            }
        }

        // Everything that can fail runs before the channel is tracked.
        self.channel_store
            .claim(entry.channel_id)
            .map_err(Self::store_error)?;
        let pending = PendingOpen {
            payload: Some(payload.clone()),
            challenge_id: challenge.id.clone(),
            store_key: Self::store_key(&entry)?,
        };
        self.pending_opens
            .lock()
            .unwrap()
            .insert(entry.channel_id.to_string(), pending);
        if let Err(error) = self.persist_channel(&entry).await {
            self.pending_opens
                .lock()
                .unwrap()
                .remove(&entry.channel_id.to_string());
            return Err(error);
        }
        self.channel_id_to_key
            .lock()
            .unwrap()
            .insert(entry.channel_id.to_string(), key.clone());
        self.channels.lock().unwrap().insert(key, entry.clone());
        self.notify_update(&entry);

        Ok(build_credential(challenge, payload, chain_id, payer))
    }
}

impl PaymentProvider for TempoSessionProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == crate::protocol::methods::tempo::METHOD_NAME
            && intent == crate::protocol::methods::tempo::INTENT_SESSION
    }

    fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        self.trusted_tempo_proof_realms
            .iter()
            .find(|(origin, _)| crate::client::provider::same_pin_origin(origin, url))
            .map(|(_, realm)| realm.as_str())
    }

    fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        self.trusted_tempo_proof_realms
            .retain(|(existing, _)| !crate::client::provider::same_pin_origin(existing, &origin));
        self.trusted_tempo_proof_realms.push((origin, realm));
    }

    /// Skip offers that violate the currency, recipient or amount policy so
    /// an acceptable offer can be chosen.
    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        // A cap without a currency pin is a configuration error, not a policy
        // skip: hand the first offer to `pay`, which reports it.
        if self.currencies.is_none()
            && (self.max_amount.is_some() || self.max_atomic_amount.is_some())
        {
            return challenges.first().copied();
        }
        challenges
            .iter()
            .copied()
            .find(|challenge| self.check_policy(challenge).is_ok())
    }

    /// Why [`select_challenge`](Self::select_challenge) skips `challenge`:
    /// its currency, recipient or amount.
    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        if self.select_challenge(&[challenge]).is_some() {
            return None;
        }
        if let Ok(request) = challenge.request.decode::<SessionRequest>() {
            if let Some(reason) = crate::client::tempo::provider::policy_rejection(
                self.currencies.as_deref(),
                self.max_amount.map(|max| (max, self.max_amount_decimals)),
                self.max_atomic_amount,
                &request.currency,
                &request.amount,
            ) {
                return Some(reason);
            }
        }
        match self.check_policy(challenge) {
            Err(MppError::InvalidChallenge {
                reason: Some(reason),
                ..
            }) => Some(reason),
            Err(error) => Some(error.to_string()),
            Ok(()) => None,
        }
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.payment_credential(challenge, None).await
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        // Without a client nothing is sent to the URL, which may be an MCP
        // resource rather than an HTTP one.
        // Reject an out-of-policy offer before binding, so it cannot pin the
        // provider to an origin it never paid.
        self.check_policy(challenge)?;
        let Some(client) = context.http_client else {
            self.bind_http_origin(context.url.as_str())?;
            return self.pay(challenge).await;
        };
        self.application_websocket_credential_with_top_up(
            &client,
            context.url.as_str(),
            context.headers,
            challenge,
        )
        .await
    }

    async fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> Result<PaymentCredential, MppError> {
        self.check_policy(challenge)?;
        // Management goes through the transport, not to this URL.
        self.bind_http_origin(context.url.as_str())?;
        let url = context.url.to_string();
        self.payment_credential(
            challenge,
            Some(TopUpRoute::Management {
                transport: management,
                url: &url,
            }),
        )
        .await
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        let client = context.http_client.ok_or_else(|| {
            MppError::InvalidConfig(
                "session recovery requires a caller-configured HTTP client".into(),
            )
        })?;
        self.recover_application_websocket_challenge_with_headers(
            &client,
            context.url.as_str(),
            context.headers,
            challenge,
        )
        .await
    }

    async fn commit_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let lease = self.take_lease(challenge, credential);
        let issuer = lease.as_ref().map_or(self, |lease| lease.issuer.as_ref());
        let result = issuer.commit_settled(credential).await;
        drop(lease);
        result
    }

    async fn rollback_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let lease = self.take_lease(challenge, credential);
        let issuer = lease.as_ref().map_or(self, |lease| lease.issuer.as_ref());
        let result = issuer.rollback_credential(challenge, credential).await;
        drop(lease);
        result
    }

    async fn invalidate_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let lease = self.take_lease(challenge, credential);
        let issuer = lease.as_ref().map_or(self, |lease| lease.issuer.as_ref());
        let result = issuer.invalidate_credential(challenge, credential).await;
        drop(lease);
        result
    }

    fn abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        drop(self.take_lease(challenge, credential));
    }

    async fn prepaid_credential(
        &self,
        context: PaymentContext,
    ) -> Option<(PaymentChallenge, PaymentCredential)> {
        if self.prepaid_requests == 0 {
            return None;
        }
        let state = self
            .prepaid
            .lock()
            .unwrap()
            .get(context.url.as_str())
            .cloned()?;
        // Priming bound the provider; a request never binds it from here.
        if !self.is_bound_to(context.url.as_str()) {
            return None;
        }
        // The server may charge more than the cached Challenge quoted.
        if !self.price_within_caps(state.price) {
            return None;
        }
        // A clone sharing this cache may pin realms this caller does not:
        // recheck the cached Challenge against this request and this caller's
        // pins before signing or advancing durable authorization.
        if crate::client::is_cross_realm_proof_with_trust(
            &state.challenge,
            &context.url,
            &context.headers,
            self.trusted_tempo_proof_realm(&context.url),
        ) {
            return None;
        }
        // Fail closed: an `expires` that does not read as a date counts as expired.
        if state.challenge.is_expired() {
            self.prepaid.lock().unwrap().remove(context.url.as_str());
            return None;
        }
        // Reject excluded cached offers before signing or advancing durable authorization.
        if context.headers.contains_key("accept-payment") {
            let fields = context
                .headers
                .get_all("accept-payment")
                .iter()
                .map(|value| value.to_str().ok())
                .collect::<Option<Vec<_>>>()?;
            let preferences =
                crate::protocol::core::accept_payment::parse(&fields.join(", ")).ok()?;
            if crate::protocol::core::accept_payment::rank(
                std::slice::from_ref(&state.challenge),
                &preferences,
            )
            .is_empty()
            {
                return None;
            }
        }
        let _lock = self.acquire_payment_lock(&state.challenge).await.ok()?;
        let key = self
            .channel_id_to_key
            .lock()
            .unwrap()
            .get(&state.channel_id)
            .cloned()?;
        let mut entry = self.channels.lock().unwrap().get(&key).cloned()?;
        if !self.controls_entry(&entry).unwrap_or(false) {
            return None;
        }
        self.merge_stored_channel(&key, &mut entry).await.ok()?;
        if state.spent > entry.cumulative_amount {
            return None;
        }
        let target = state
            .price
            .checked_mul(u128::from(self.prepaid_requests))
            .and_then(|headroom| state.spent.checked_add(headroom))?;
        let cumulative = target.max(entry.cumulative_amount.checked_add(1)?);
        if cumulative > entry.deposit {
            return None;
        }
        let credential = self
            .voucher_credential_for_challenge(&state.challenge, &state.channel_id, cumulative)
            .await
            .ok()?;
        // A metered stream on this request asks for later vouchers against the same Challenge.
        *self.last_challenge.lock().unwrap() = Some(state.challenge.clone());
        Some((state.challenge, credential))
    }

    fn observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) {
        let _ = self.record_receipt(context, challenge, receipt);
    }

    fn record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128> {
        if challenge.intent.as_str() != crate::protocol::methods::tempo::INTENT_SESSION {
            return None;
        }
        let spent = receipt
            .extensions
            .get("spent")
            .and_then(|value| value.as_str())
            .and_then(|value| value.parse::<u128>().ok())?;
        let channel_id = receipt.reference.parse::<B256>().ok()?.to_string();
        let quoted = challenge
            .request
            .decode::<SessionRequest>()
            .ok()
            .and_then(|request| request.parse_amount().ok());
        let (key, _) = self.expected_channel_key(challenge).ok()?;
        let entry = self.channels.lock().unwrap().get(&key).cloned()?;
        if !self.controls_entry(&entry).unwrap_or(false) {
            return None;
        }
        if entry.channel_id.to_string() != channel_id || spent > entry.cumulative_amount {
            return None;
        }
        let mut ledger = self.spend.lock().unwrap();
        let previous = ledger
            .channels
            .get(&channel_id)
            .copied()
            .unwrap_or_default();
        let delta = spent.checked_sub(previous)?;
        let cost = ledger.record(&channel_id, spent, quoted);
        drop(ledger);
        // A prepaid request commits nothing afterwards, so its save runs in the background.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let provider = self.clone();
            let id = channel_id.clone();
            runtime.spawn(async move { provider.save_server_spent(&id).await });
        }
        if self.pending_opens.lock().unwrap().contains_key(&channel_id) {
            let key = self
                .channel_id_to_key
                .lock()
                .unwrap()
                .get(&channel_id)
                .cloned();
            let entry = key.and_then(|key| self.channels.lock().unwrap().get(&key).cloned());
            if let Some(entry) = entry {
                self.report_deposit(context.url.as_str(), &entry, entry.deposit, true);
            }
        }
        if self.price_within_caps(delta) {
            self.prepay(context, challenge, channel_id, spent, quoted);
        } else {
            self.prepaid.lock().unwrap().remove(context.url.as_str());
        }
        Some(cost)
    }

    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        TempoSessionProvider::stream_event(self, client, url, name, data)
    }

    fn accept_payment_header(&self) -> Option<String> {
        Some(crate::protocol::core::accept_payment::from_methods(&[(
            crate::protocol::methods::tempo::METHOD_NAME,
            crate::protocol::methods::tempo::INTENT_SESSION,
        )]))
    }
}
