//! Channel registry, persistence and settlement of session credentials.

use alloy::{
    primitives::{Address, B256, U256},
    providers::Provider,
    signers::Signer,
};
use tempo_alloy::primitives::transaction::Call;
use tempo_alloy::TempoNetwork;

use super::channel_ops::{
    is_precompile_escrow, resolve_chain_id, resolve_escrow_with_policy, ChannelEntry,
};
use super::recovery::{
    can_sign_descriptor, hydrate_session_snapshot_with_opening_commitment,
    read_on_chain_channel_state, recover_stored_channel, validate_settlement_route, RecoveryScope,
};
use super::store::{ChannelStore, StoredChannelEntry};
use super::{channel_ops, recovery, store, PendingOpen, TempoSessionProvider};
use crate::client::tempo::autoswap::AutoswapRoute;
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential};
use crate::protocol::intents::SessionRequest;
use crate::protocol::methods::tempo::session::{SessionCredentialPayload, TempoSessionExt};

impl TempoSessionProvider {
    pub(super) fn notify_update(&self, entry: &ChannelEntry) {
        if let Some(ref cb) = self.on_channel_update {
            cb(entry);
        }
    }

    /// Whether this provider's current wallet and voucher authority control
    /// `entry`. For TIP-1034 precompile channels, both descriptor payer and
    /// authorized signer must match so a switched wallet never spends another
    /// wallet's channel deposit.
    pub(super) fn controls_entry(&self, entry: &ChannelEntry) -> Result<bool, MppError> {
        if !is_precompile_escrow(entry.escrow_contract) {
            return Ok(true);
        }
        let Some(descriptor) = entry.descriptor.as_ref() else {
            return Ok(false);
        };
        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        can_sign_descriptor(descriptor, payer, authorized_signer)
    }

    pub(super) fn assert_within_max_deposit(
        &self,
        cumulative_amount: u128,
    ) -> Result<(), MppError> {
        if let Some(max_deposit) = self.max_deposit {
            if cumulative_amount > max_deposit {
                return Err(MppError::InvalidConfig(format!(
                    "requested voucher amount {cumulative_amount} exceeds local max_deposit \
                     {max_deposit}"
                )));
            }
        }
        Ok(())
    }

    pub(super) async fn autoswap_calls<P: Provider<TempoNetwork>>(
        &self,
        provider: &P,
        chain_id: u64,
        payer: Address,
        currency: Address,
        amount: u128,
    ) -> Result<(Vec<Call>, Option<AutoswapRoute>), MppError> {
        let Some(config) = &self.autoswap else {
            return Ok((Vec::new(), None));
        };
        // A MACH deposit autoswap can't cover reports the MACH shortfall and the
        // link to buy it, as the gas-estimation path below does.
        let route = match crate::client::tempo::autoswap::resolve_autoswap_route(
            provider,
            payer,
            currency,
            U256::from(amount),
            config,
        )
        .await
        {
            Ok(route) => route,
            Err(error) => {
                return Err(channel_ops::explain_machine_token_deposit(
                    error, provider, chain_id, payer, currency, amount,
                )
                .await)
            }
        };
        let calls = route
            .as_ref()
            .map(|route| route.calls.clone())
            .unwrap_or_default();
        Ok((calls, route))
    }

    /// The gas token without an advertised one: the configured fee token, else
    /// the token autoswap chose for `route` ([`AutoswapConfig::fee_token_for`](crate::client::tempo::AutoswapConfig::fee_token_for)),
    /// else the session currency.
    pub(super) fn fee_token(&self, currency: Address, route: Option<&AutoswapRoute>) -> Address {
        self.fee_token
            .or_else(|| {
                self.autoswap
                    .as_ref()
                    .and_then(|config| config.fee_token_for(route, currency))
            })
            .unwrap_or(currency)
    }

    /// The gas token for a channel open or top-up answering `session_req`.
    ///
    /// A sponsoring server pays gas in the `feeToken` it advertises and rejects a
    /// transaction naming another token, such as a MACH channel defaulting to its own
    /// currency. Without sponsorship, the configured fee token wins, then the
    /// advertised one.
    pub(super) fn session_fee_token(
        &self,
        session_req: &SessionRequest,
        currency: Address,
        route: Option<&AutoswapRoute>,
    ) -> Result<Address, MppError> {
        let advertised = session_req
            .tempo_session_details()
            .ok()
            .and_then(|details| details.fee_token)
            .map(|token| token.parse::<Address>())
            .transpose()
            .mpp_config("invalid session feeToken")?;
        Ok(match advertised {
            Some(token) if session_req.fee_payer() => token,
            advertised => self
                .fee_token
                .or(advertised)
                .unwrap_or_else(|| self.fee_token(currency, route)),
        })
    }

    pub(super) fn required_top_up(
        &self,
        required_cumulative: u128,
        deposit: u128,
        suggested_deposit: Option<&str>,
    ) -> Result<Option<u128>, MppError> {
        self.assert_within_max_deposit(required_cumulative)?;
        let Some(shortfall) = required_cumulative
            .checked_sub(deposit)
            .filter(|additional| *additional > 0)
        else {
            return Ok(None);
        };
        let suggested = suggested_deposit
            .map(str::parse::<u128>)
            .transpose()
            .mpp_config("invalid suggestedDeposit")?
            .unwrap_or_default();
        let proposed = shortfall.max(self.top_up_amount.unwrap_or(suggested));
        let additional = match self.max_deposit {
            Some(max_deposit) => proposed.min(max_deposit - deposit),
            None => proposed,
        };
        Ok(Some(additional))
    }

    pub(super) fn store_error(error: super::store::ChannelStoreError) -> MppError {
        MppError::InvalidConfig(format!("channel store failed: {error}"))
    }

    pub(super) fn stored_entry(entry: &ChannelEntry) -> Result<StoredChannelEntry, MppError> {
        let descriptor = entry.descriptor.clone().ok_or_else(|| {
            MppError::InvalidConfig("native MPP channel is missing its descriptor".into())
        })?;
        Ok(StoredChannelEntry {
            channel_id: entry.channel_id,
            cumulative_amount: entry.cumulative_amount,
            deposit: entry.deposit,
            descriptor,
            settlement_route: entry.settlement_route.clone(),
            escrow: entry.escrow_contract,
            chain_id: entry.chain_id,
            opened: entry.opened,
            pending_open: None,
            origin: None,
        })
    }

    /// Key of the entry's row in the channel store. Only native channels are
    /// persisted, see [`Self::persist_channel`].
    pub(super) fn store_key(entry: &ChannelEntry) -> Result<Option<String>, MppError> {
        if !is_precompile_escrow(entry.escrow_contract) {
            return Ok(None);
        }
        Self::stored_entry(entry).map(|stored| Some(stored.key()))
    }

    /// Raises a channel to the vouchers and deposit that other processes
    /// sharing the store have recorded for it since this process last used it.
    ///
    /// Refuses a channel of another namespace than the provider's current
    /// one, such as a channel it used before it was bound to an origin or one
    /// the store keeps for another origin, so no voucher or close is signed
    /// for it.
    pub(super) async fn merge_stored_channel(
        &self,
        key: &str,
        entry: &mut ChannelEntry,
    ) -> Result<(), MppError> {
        if self
            .channel_store
            .elsewhere(key, entry.channel_id)
            .await
            .map_err(Self::store_error)?
        {
            return Err(Self::store_error(store::ChannelStoreError::InvalidEntry(
                "stored channel origin mismatch".into(),
            )));
        }
        if let Some(stored) = self
            .channel_store
            .get(key)
            .await
            .map_err(Self::store_error)?
            .filter(|stored| stored.channel_id == entry.channel_id)
        {
            entry.cumulative_amount = entry.cumulative_amount.max(stored.cumulative_amount);
            entry.deposit = entry.deposit.max(stored.deposit);
        }
        Ok(())
    }

    /// Discard an opening only after an expired chain block proves it unfunded.
    pub(super) async fn reconcile_expired_open(
        &self,
        key: &str,
        entry: &ChannelEntry,
        valid_before: u64,
    ) -> Result<bool, MppError> {
        async {
            use alloy::consensus::BlockHeader;
            let block = self
                .rpc_provider
                .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
                .await
                .mpp_http("failed to reconcile opening expiry")?
                .ok_or_else(|| MppError::Http("opening expiry block unavailable".into()))?;
            if block.header.timestamp() <= valid_before {
                return Ok(false);
            }
            let block_id = Some(alloy::eips::BlockId::number(block.header.number()));
            let funded = if is_precompile_escrow(entry.escrow_contract) {
                let state = recovery::read_on_chain_channel_state_at(
                    &self.rpc_provider,
                    entry.channel_id,
                    block_id,
                )
                .await?;
                state.deposit != 0 || state.settled != 0 || state.close_requested_at != 0
            } else {
                let state = channel_ops::get_on_chain_channel_at(
                    &self.rpc_provider,
                    entry.escrow_contract,
                    entry.channel_id,
                    block_id,
                )
                .await?;
                state.deposit != 0
                    || state.settled != 0
                    || state.finalized
                    || state.close_requested_at != 0
            };
            if funded {
                if let Some(pending) = self
                    .pending_opens
                    .lock()
                    .unwrap()
                    .get_mut(&entry.channel_id.to_string())
                {
                    pending.payload = None;
                }
                return Ok(false);
            }
            if let Some(store_key) = Self::store_key(entry)? {
                self.channel_store
                    .forget(&store_key, entry.channel_id)
                    .await
                    .map_err(Self::store_error)?;
            }
            self.pending_opens
                .lock()
                .unwrap()
                .remove(&entry.channel_id.to_string());
            self.channel_id_to_key
                .lock()
                .unwrap()
                .remove(&entry.channel_id.to_string());
            self.channels.lock().unwrap().remove(key);
            Ok(true)
        }
        .await
        .map_err(|_: MppError| MppError::SessionPaymentOutcomeUnknown {
            context: "pending opening expiry could not be reconciled".into(),
        })
    }

    pub(super) async fn persist_channel(&self, entry: &ChannelEntry) -> Result<(), MppError> {
        if !is_precompile_escrow(entry.escrow_contract) {
            return Ok(());
        }
        let mut stored = Self::stored_entry(entry)?;
        stored.pending_open = self
            .pending_opens
            .lock()
            .unwrap()
            .get(&entry.channel_id.to_string())
            .map(|pending| pending.challenge_id.clone());
        self.channel_store
            .set(&stored)
            .await
            .map_err(Self::store_error)
    }

    pub(super) fn credential_channel_id(credential: &PaymentCredential) -> Option<String> {
        let payload: SessionCredentialPayload =
            serde_json::from_value(credential.payload.clone()).ok()?;
        Some(match payload {
            SessionCredentialPayload::Open { channel_id, .. }
            | SessionCredentialPayload::TopUp { channel_id, .. }
            | SessionCredentialPayload::Voucher { channel_id, .. }
            | SessionCredentialPayload::Close { channel_id, .. } => channel_id,
        })
    }

    pub(super) fn commit_referenced_open(&self, channel_id: &str) {
        let runtime_key = self
            .channel_id_to_key
            .lock()
            .unwrap()
            .get(channel_id)
            .cloned();
        let is_current = runtime_key.is_some_and(|runtime_key| {
            self.channels
                .lock()
                .unwrap()
                .get(&runtime_key)
                .is_some_and(|entry| entry.channel_id.to_string() == channel_id)
        });
        if is_current {
            self.pending_opens.lock().unwrap().remove(channel_id);
        }
    }

    /// Saves the accepted channel state for `credential` and commits it.
    pub(super) async fn commit_settled(
        &self,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        if let Some(id) = Self::credential_channel_id(credential) {
            let entry = {
                let key = self.channel_id_to_key.lock().unwrap().get(&id).cloned();
                key.and_then(|key| self.channels.lock().unwrap().get(&key).cloned())
            };
            if let Some(entry) = entry.filter(|entry| is_precompile_escrow(entry.escrow_contract)) {
                self.channel_store
                    .set(&Self::stored_entry(&entry)?)
                    .await
                    .map_err(Self::store_error)?;
                self.save_server_spent(&id).await;
            }
        }
        self.commit_credential(credential);
        Ok(())
    }

    fn commit_credential(&self, credential: &PaymentCredential) {
        let Some(channel_id) = Self::credential_channel_id(credential) else {
            return;
        };
        self.commit_referenced_open(&channel_id);
    }

    /// Forgets a channel whose open was never accepted. An established channel
    /// holds the payer's deposit and outlives a rejected voucher.
    pub(super) async fn rollback_credential(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let Some(channel_id) = Self::credential_channel_id(credential) else {
            return Ok(());
        };
        let is_pending_open = self
            .pending_opens
            .lock()
            .unwrap()
            .get(&channel_id)
            .is_some_and(|pending| pending.challenge_id == challenge.id);
        if !is_pending_open {
            return Ok(());
        }
        self.invalidate_credential(challenge, credential).await
    }

    pub(super) async fn invalidate_credential(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let Some(channel_id) = Self::credential_channel_id(credential) else {
            return Ok(());
        };
        // An HTTP rejection is not evidence that a funded native channel closed.
        // Read before removing any recovery state, including ambiguous pending opens.
        let entry = {
            let channels = self.channels.lock().unwrap();
            channels
                .values()
                .find(|entry| entry.channel_id.to_string() == channel_id)
                .cloned()
        };
        if let Some(entry) = entry.filter(|entry| is_precompile_escrow(entry.escrow_contract)) {
            self.assert_rpc_chain(entry.chain_id).await?;
            let state = read_on_chain_channel_state(&self.rpc_provider, entry.channel_id).await?;
            if state.deposit != 0 {
                return Err(MppError::InvalidConfig(
                    "server rejected a funded channel; retained descriptor for recovery".into(),
                ));
            }
        }
        let pending_store_key = {
            let mut pending_opens = self.pending_opens.lock().unwrap();
            match pending_opens.get(&channel_id) {
                Some(pending) if pending.challenge_id != challenge.id => return Ok(()),
                Some(_) => pending_opens
                    .remove(&channel_id)
                    .and_then(|pending| pending.store_key),
                None => None,
            }
        };

        let runtime_key = self.channel_id_to_key.lock().unwrap().remove(&channel_id);
        let runtime_store_key = if let Some(runtime_key) = runtime_key {
            let mut channels = self.channels.lock().unwrap();
            let entry = channels
                .get(&runtime_key)
                .is_some_and(|entry| entry.channel_id.to_string() == channel_id)
                .then(|| channels.remove(&runtime_key))
                .flatten();
            entry.as_ref().map(Self::store_key).transpose()?.flatten()
        } else {
            None
        };
        if let (Some(store_key), Ok(channel_id)) = (
            pending_store_key.or(runtime_store_key),
            channel_id.parse::<B256>(),
        ) {
            self.channel_store
                .forget(&store_key, channel_id)
                .await
                .map_err(Self::store_error)?;
        }
        Ok(())
    }

    pub(super) fn channel_entry(entry: StoredChannelEntry) -> Result<ChannelEntry, MppError> {
        let salt = entry.descriptor.salt.parse().map_err(|error| {
            MppError::InvalidConfig(format!("invalid stored channel salt: {error}"))
        })?;
        Ok(ChannelEntry {
            channel_id: entry.channel_id,
            salt,
            cumulative_amount: entry.cumulative_amount,
            deposit: entry.deposit,
            descriptor: Some(entry.descriptor),
            settlement_route: entry.settlement_route,
            escrow_contract: entry.escrow,
            chain_id: entry.chain_id,
            opened: entry.opened,
        })
    }

    /// Cache key identifying the reusable payment and settlement scope.
    pub(super) fn channel_key_with_operator(
        payee: &Address,
        _operator: &Address,
        currency: &Address,
        escrow: &Address,
        chain_id: u64,
    ) -> String {
        format!("{:#x}:{:#x}:{:#x}:{chain_id}", payee, currency, escrow)
    }

    #[cfg(test)]
    pub(super) fn channel_key(
        payee: &Address,
        currency: &Address,
        escrow: &Address,
        chain_id: u64,
    ) -> String {
        Self::channel_key_with_operator(payee, &Address::ZERO, currency, escrow, chain_id)
    }

    pub(super) fn payment_route(
        session_req: &SessionRequest,
        chain_id: u64,
    ) -> Result<(Address, Address, Address), MppError> {
        let merchant: Address = session_req
            .recipient
            .as_deref()
            .ok_or_else(|| MppError::InvalidConfig("session challenge missing recipient".into()))?
            .parse()
            .map_err(|_| MppError::InvalidConfig("invalid recipient address".into()))?;
        let target: Address = session_req
            .currency
            .parse()
            .map_err(|_| MppError::InvalidConfig("invalid currency address".into()))?;
        if session_req.machine_token_enabled() {
            let (token, swapper) =
                crate::protocol::methods::tempo::machine_token::session_addresses(chain_id)
                    .ok_or_else(|| {
                        MppError::InvalidConfig(format!(
                            "machine tokens are not supported on chain ID {chain_id}"
                        ))
                    })?;
            let details = session_req.tempo_session_details()?;
            if details.settlement_adapter.as_deref() != Some(&swapper.to_string())
                || details.settlement_recipient.as_deref() != Some(&merchant.to_string())
                || details.settlement_token.as_deref() != Some(&target.to_string())
            {
                return Err(MppError::InvalidConfig(
                    "machine-token settlement route does not match the session request".into(),
                ));
            }
            Ok((swapper, Self::parse_operator(session_req)?, token))
        } else {
            Ok((merchant, Self::parse_operator(session_req)?, target))
        }
    }

    /// The merchant and target token a machine-token session settles to,
    /// which a recovered snapshot's settlement route must match.
    pub(super) fn settlement_binding(
        session_req: &SessionRequest,
    ) -> Result<Option<(Address, Address)>, MppError> {
        if !session_req.machine_token_enabled() {
            return Ok(None);
        }
        let merchant = session_req
            .recipient
            .as_deref()
            .ok_or_else(|| MppError::InvalidConfig("session challenge missing recipient".into()))?
            .parse()
            .map_err(|_| MppError::InvalidConfig("invalid recipient address".into()))?;
        let target = session_req
            .currency
            .parse()
            .map_err(|_| MppError::InvalidConfig("invalid currency address".into()))?;
        Ok(Some((merchant, target)))
    }

    pub(super) fn payment_scope_key(
        session_req: &SessionRequest,
        payee: Address,
        operator: Address,
        token: Address,
        escrow: Address,
        chain_id: u64,
    ) -> Result<String, MppError> {
        if session_req.machine_token_enabled() {
            let details = session_req.tempo_session_details()?;
            // Lowercase like StoredChannelEntry::key, which keys the stored
            // entry, so the provider finds and reuses its own channel.
            return Ok(format!(
                "{:#x}:{}:{}:{:#x}:{}",
                payee,
                details
                    .settlement_recipient
                    .ok_or_else(|| MppError::InvalidConfig("missing settlement recipient".into()))?
                    .to_ascii_lowercase(),
                details
                    .settlement_token
                    .ok_or_else(|| MppError::InvalidConfig("missing settlement token".into()))?
                    .to_ascii_lowercase(),
                escrow,
                chain_id,
            ));
        }
        Ok(Self::channel_key_with_operator(
            &payee, &operator, &token, &escrow, chain_id,
        ))
    }

    /// Parse `methodDetails.operator` from a precompile session request.
    /// Missing → `Address::ZERO` (payee-only operator).
    pub(super) fn parse_operator(session_req: &SessionRequest) -> Result<Address, MppError> {
        match session_req
            .method_details
            .as_ref()
            .and_then(|v| v.get("operator"))
        {
            None => Ok(Address::ZERO),
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    MppError::InvalidConfig("methodDetails.operator must be a string".to_string())
                })?;
                s.parse::<Address>()
                    .map_err(|_| MppError::InvalidConfig(format!("invalid operator address: {s}")))
            }
        }
    }

    pub(super) fn expected_channel_key(
        &self,
        challenge: &PaymentChallenge,
    ) -> Result<(String, u64), MppError> {
        let chain_id = resolve_chain_id(challenge);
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
        let (payee, operator, currency) = Self::payment_route(&session_req, chain_id)?;

        Ok((
            Self::payment_scope_key(
                &session_req,
                payee,
                operator,
                currency,
                escrow_contract,
                chain_id,
            )?,
            chain_id,
        ))
    }

    pub(super) async fn restore_precompile_channel<P>(
        &self,
        provider: &P,
        store_key: &str,
        scope: RecoveryScope,
        snapshot: Option<&crate::protocol::methods::tempo::session::SessionSnapshot>,
        request_amount: u128,
        settlement: Option<(Address, Address)>,
    ) -> Result<Option<(ChannelEntry, bool)>, MppError>
    where
        P: alloy::providers::Provider<tempo_alloy::TempoNetwork>,
    {
        let stored = self
            .channel_store
            .get(store_key)
            .await
            .map_err(Self::store_error)?;

        let snapshot = if let Some(snapshot) = snapshot {
            can_sign_descriptor(&snapshot.descriptor, scope.payer, scope.authorized_signer)?
                .then_some(snapshot)
        } else {
            None
        };
        // A snapshot naming a channel kept in another namespace, such as one
        // another origin's provider opened, is skipped: this provider opens
        // its own channel rather than copy that one into its namespace.
        let snapshot = match snapshot {
            Some(snapshot) => match snapshot.channel_id.parse::<B256>() {
                Ok(channel_id)
                    if self
                        .channel_store
                        .elsewhere(store_key, channel_id)
                        .await
                        .map_err(Self::store_error)? =>
                {
                    None
                }
                _ => Some(snapshot),
            },
            None => None,
        };
        // A server snapshot alone may not introduce a channel for an HTTP
        // origin the caller did not pin, as in mppx. A stored entry for the
        // scope vouches only for its own channel. Like mppx, this applies
        // only once the provider is bound to an HTTP origin.
        let stores_snapshot_channel = match (snapshot, stored.as_ref()) {
            (Some(snapshot), Some(entry)) => snapshot
                .channel_id
                .parse::<B256>()
                .is_ok_and(|channel_id| channel_id == entry.channel_id),
            _ => false,
        };
        if snapshot.is_some() {
            self.check_snapshot_origin(stores_snapshot_channel)?;
        }
        if let Some(snapshot) = snapshot {
            if let Some((merchant, target)) = settlement {
                validate_settlement_route(snapshot, scope.payee, merchant, target)?;
            }
            let snapshot_channel_id = snapshot.channel_id.parse().map_err(|error| {
                MppError::InvalidConfig(format!("invalid snapshot channelId: {error}"))
            })?;
            if stored.as_ref().is_some_and(|entry| {
                entry.pending_open.is_some() && entry.channel_id != snapshot_channel_id
            }) {
                return Err(MppError::InvalidConfig(
                    "snapshot does not match pending channel".into(),
                ));
            }
            let state = read_on_chain_channel_state(provider, snapshot_channel_id).await?;
            let mut recovered = hydrate_session_snapshot_with_opening_commitment(
                snapshot,
                scope,
                state,
                self.opening_commitment_for(&snapshot.descriptor),
            )?;
            let spent = snapshot.spent.parse::<u128>().map_err(|error| {
                MppError::InvalidConfig(format!("invalid snapshot spent: {error}"))
            })?;
            let request_boundary = spent.checked_add(request_amount).ok_or_else(|| {
                MppError::InvalidConfig("snapshot request cumulative amount overflowed".into())
            })?;
            recovered.cumulative_amount = recovered.cumulative_amount.max(request_boundary);
            if recovered.cumulative_amount > recovered.deposit {
                return Err(MppError::InvalidConfig(
                    "recovered session cumulative amount exceeds channel deposit".into(),
                ));
            }
            if let Some(stored) = stored {
                if stored.channel_id == recovered.channel_id {
                    recovered.cumulative_amount =
                        recovered.cumulative_amount.max(stored.cumulative_amount);
                }
            }
            if recovered.cumulative_amount > recovered.deposit {
                return Err(MppError::InvalidConfig(
                    "recovered session cumulative amount exceeds channel deposit".into(),
                ));
            }
            // Loading an already authorized obligation must remain possible for close.
            // Payment recovery checks the cap before persisting any new request amount.
            if request_amount != 0 {
                self.assert_within_max_deposit(recovered.cumulative_amount)?;
            }
            self.channel_store
                .set(&recovered)
                .await
                .map_err(Self::store_error)?;
            self.spend
                .lock()
                .unwrap()
                .channels
                .insert(recovered.channel_id.to_string(), spent);
            return Self::channel_entry(recovered).map(|entry| Some((entry, true)));
        }

        let Some(stored) = stored else {
            return Ok(None);
        };
        if !can_sign_descriptor(&stored.descriptor, scope.payer, scope.authorized_signer)? {
            return Ok(None);
        }
        // A server without session snapshots leaves the stored `spent` as the
        // only start for the next charge; one above the vouchers is not real.
        // It is read before the row is rewritten below.
        let stored_spent = self
            .channel_store
            .server_spent(store_key, stored.channel_id)
            .await
            .ok()
            .flatten()
            .filter(|spent| *spent <= stored.cumulative_amount);

        let state = read_on_chain_channel_state(provider, stored.channel_id).await?;
        if state.close_requested_at != 0 && state.deposit != 0 {
            return Err(MppError::InvalidConfig(
                "stored channel has a pending close; retained descriptor for recovery".into(),
            ));
        }
        if state.deposit == 0 {
            self.channel_store
                .forget(store_key, stored.channel_id)
                .await
                .map_err(Self::store_error)?;
            return Ok(None);
        }
        let recovered = recover_stored_channel(stored, scope, state)?;
        if request_amount != 0 {
            self.assert_within_max_deposit(recovered.cumulative_amount)?;
        }
        let pending = recovered.pending_open.clone();
        if let Some(challenge_id) = &pending {
            self.pending_opens.lock().unwrap().insert(
                recovered.channel_id.to_string(),
                PendingOpen {
                    payload: None,
                    challenge_id: challenge_id.clone(),
                    store_key: Some(store_key.to_owned()),
                },
            );
        }
        self.channel_store
            .set(&recovered)
            .await
            .map_err(Self::store_error)?;
        if let Some(spent) = stored_spent {
            self.spend
                .lock()
                .unwrap()
                .channels
                .entry(recovered.channel_id.to_string())
                .or_insert(spent);
        }
        Self::channel_entry(recovered).map(|entry| Some((entry, pending.is_some())))
    }

    pub(super) fn check_snapshot_origin(&self, known_channel: bool) -> Result<(), MppError> {
        if !known_channel && !self.origin_configured && self.origin.lock().unwrap().is_some() {
            return Err(MppError::InvalidConfig(
                "session snapshot recovery requires an explicitly configured origin".into(),
            ));
        }
        Ok(())
    }
}
