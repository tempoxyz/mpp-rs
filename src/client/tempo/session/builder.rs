//! Construction, configuration and origin binding for [`TempoSessionProvider`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use alloy::{
    primitives::{Address, B256},
    providers::Provider,
    signers::Signer,
};

use super::channel_ops::ChannelEntry;
use super::store::{ChannelStore, MemoryChannelStore, OriginBoundChannelStore};
use super::{
    configurable, default_hint_client, with_management_timeout, NeedVoucherEvent, PaymentHold,
    SessionEventFuture, SessionPaymentLease, SessionSpend, TempoSessionProvider,
    MANAGEMENT_REQUEST_TIMEOUT,
};
use crate::client::tempo::autoswap::AutoswapConfig;
use crate::client::tempo::signing::TempoPrimitiveSigner;
use crate::client::{ClientEvent, ClientEvents, DepositContext, PaymentProvider};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{Amount, PaymentChallenge, PaymentCredential};
use crate::protocol::intents::SessionRequest;

impl TempoSessionProvider {
    pub(super) async fn assert_rpc_chain(&self, chain_id: u64) -> Result<(), MppError> {
        let rpc_chain = self
            .rpc_chain_id
            .get_or_try_init(|| async {
                self.rpc_provider
                    .get_chain_id()
                    .await
                    .mpp_http("failed to identify session RPC chain")
            })
            .await?;
        if *rpc_chain != chain_id {
            return Err(MppError::InvalidConfig(
                "session chain does not match RPC".into(),
            ));
        }
        Ok(())
    }

    /// Create a new Tempo session provider.
    ///
    /// # Errors
    ///
    /// Returns an error if the RPC URL is invalid.
    pub fn new(
        signer: impl Into<TempoPrimitiveSigner>,
        rpc_url: impl AsRef<str>,
    ) -> Result<Self, MppError> {
        let url: reqwest::Url = rpc_url.as_ref().parse().mpp_config("invalid RPC URL")?;
        let rpc_provider = crate::client::tempo::rpc_provider(url.clone(), None);
        let origin = Arc::new(Mutex::new(None));
        let signer: TempoPrimitiveSigner = signer.into();
        let initial_wallet = (signer.address(), signer.address());
        Ok(Self {
            signer,
            rpc_url: url,
            rpc_provider,
            rpc_chain_id: Arc::new(tokio::sync::OnceCell::new()),
            escrow_contract: None,
            allow_custom_escrow: false,
            authorized_signer: None,
            configurable_voucher_signer: None,
            signing_mode: crate::client::tempo::signing::TempoSigningMode::Direct,
            max_deposit: None,
            default_deposit: None,
            top_up_amount: None,
            autoswap: None,
            fee_token: None,
            currencies: None,
            expected_recipients: None,
            max_amount: None,
            max_atomic_amount: None,
            channels: Arc::new(Mutex::new(HashMap::new())),
            channel_store: Arc::new(OriginBoundChannelStore::with_wallet(
                Arc::new(MemoryChannelStore::default()),
                origin.clone(),
                initial_wallet,
            )),
            channel_id_to_key: Arc::new(Mutex::new(HashMap::new())),
            pending_opens: Arc::new(Mutex::new(HashMap::new())),
            on_channel_update: None,
            last_challenge: Arc::new(Mutex::new(None)),
            payment_lock: Arc::new(tokio::sync::Mutex::new(())),
            funding_locks: Arc::new(Mutex::new(HashMap::new())),
            pending_payment_leases: Arc::new(Mutex::new(HashMap::new())),
            prepaid_requests: 0,
            prepaid: Arc::new(Mutex::new(HashMap::new())),
            topping_up: Arc::new(Mutex::new(HashSet::new())),
            spend: Arc::default(),
            server_spent_saves: Arc::default(),
            events: ClientEvents::default(),
            trusted_tempo_proof_realms: Vec::new(),
            management_timeout: MANAGEMENT_REQUEST_TIMEOUT,
            uncertain_top_ups: Arc::new(Mutex::new(HashSet::new())),
            origin,
            origin_configured: false,
            hint_client: None,
        })
    }

    /// What the server charged for requests paid through this provider and its
    /// clones, and the deposit left in the channels they paid from.
    pub fn spend(&self) -> SessionSpend {
        let ledger = self.spend.lock().unwrap();
        let remaining = self
            .channels
            .lock()
            .unwrap()
            .values()
            .filter_map(|entry| {
                let spent = ledger.channels.get(&entry.channel_id.to_string())?;
                Some(entry.deposit.saturating_sub(*spent))
            })
            .sum();
        SessionSpend {
            spent: ledger.spent,
            last: ledger.last,
            remaining,
        }
    }

    /// Trust a non-hostname proof realm only at the specified HTTP origin.
    pub fn with_trusted_tempo_proof_realm(
        mut self,
        origin: reqwest::Url,
        realm: impl Into<String>,
    ) -> Self {
        self.set_trusted_tempo_proof_realm(origin, realm.into());
        self
    }

    /// Replace the caller-specific pins on a session cloned from shared channel state.
    pub(crate) fn replace_trusted_tempo_proof_realms(&mut self, realms: &[(reqwest::Url, String)]) {
        self.trusted_tempo_proof_realms = realms.to_vec();
    }

    /// Handle an mppx session SSE event from a response to `url`: answer
    /// `payment-need-voucher` with a voucher and resolve pending opens from
    /// the accepted amounts in it and in `payment-receipt`. Returns `None`
    /// for other events.
    pub fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<SessionEventFuture> {
        let session = self.clone();
        let amount = |value: &str| value.parse::<u128>().mpp_config("invalid session amount");
        match name {
            "payment-need-voucher" => {
                // Only a well-formed payment event for a channel this provider
                // holds signs or discloses session state, so only it binds the
                // provider to the stream's origin.
                let parsed = serde_json::from_str::<NeedVoucherEvent>(data)
                    .mpp_config("invalid payment-need-voucher event");
                let bound = match &parsed {
                    Ok(event) if self.holds_channel_hex(&event.channel_id) => self.bind_origin(url),
                    Ok(_) => Err(MppError::InvalidConfig(
                        "payment-need-voucher event for an unknown session channel".into(),
                    )),
                    Err(_) => Ok(()),
                };
                let (client, url) = (client.clone(), url.to_owned());
                Some(Box::pin(async move {
                    let event = parsed?;
                    bound?;
                    let accepted = amount(&event.accepted_cumulative)?;
                    let required = amount(&event.required_cumulative)?;
                    session
                        .acknowledge_accepted(&event.channel_id, accepted)
                        .await?;
                    // The server already holds a voucher for this amount, so a
                    // repeated event signs and sends nothing.
                    if required <= accepted {
                        return Ok(());
                    }
                    session
                        .send_voucher(&client, &url, &event.channel_id, required)
                        .await
                }))
            }
            "payment-receipt" => {
                let parsed =
                    serde_json::from_str::<crate::protocol::methods::tempo::SessionReceipt>(data)
                        .mpp_config("invalid payment-receipt event");
                // A receipt for a channel this provider does not hold changes
                // nothing, so it neither binds the origin nor fails the stream.
                let known =
                    matches!(&parsed, Ok(receipt) if self.holds_channel_hex(&receipt.channel_id));
                let bound = if known { self.bind_origin(url) } else { Ok(()) };
                let url = url.parse::<reqwest::Url>().ok();
                Some(Box::pin(async move {
                    let receipt = parsed?;
                    bound?;
                    if !known {
                        return Ok(());
                    }
                    session
                        .acknowledge_accepted(
                            &receipt.channel_id,
                            amount(&receipt.accepted_cumulative)?,
                        )
                        .await?;
                    session
                        .record_stream_receipt(url, &receipt.channel_id, amount(&receipt.spent)?)
                        .await;
                    Ok(())
                }))
            }
            _ => None,
        }
    }

    /// Keep `requests` requests' worth of balance, at the latest request's
    /// price, prepaid on the channel, and send the voucher with the next request
    /// to the same URL instead of waiting for a `402`.
    ///
    /// Requires a server whose session challenges stay valid for later requests
    /// to the same route and charge each request its own price (mppx
    /// `reusableChallenges`). Any `402` answer falls back to the normal flow.
    ///
    /// With a top-up amount configured, the channel is also topped up in the
    /// background once its deposit no longer covers that balance plus the next
    /// request, so the on-chain top-up does not hold up a later request.
    pub fn with_prepaid_requests(mut self, requests: u32) -> Self {
        self.prepaid_requests = requests;
        self
    }

    /// Pin the escrow contract address.
    ///
    /// Challenges that advertise a different escrow are rejected. Takes
    /// precedence over [`Self::with_allow_custom_escrow`].
    pub fn with_escrow_contract(mut self, addr: Address) -> Self {
        self.escrow_contract = Some(addr);
        self
    }

    /// Accept a non-canonical escrow contract advertised by the server.
    ///
    /// Disabled by default: only the canonical escrow for the challenge's
    /// chain and session protocol is accepted, because opening a legacy
    /// channel approves the deposit to the escrow. Enable this only for
    /// servers you trust, e.g. against a local deployment.
    pub fn with_allow_custom_escrow(mut self, allow: bool) -> Self {
        self.allow_custom_escrow = allow;
        self
    }

    /// Effective voucher signing authority for TIP-1034 channels.
    ///
    /// TIP-1034 treats `Address::ZERO` as authorizing the payer directly,
    /// matching [`recovery::can_sign_descriptor`].
    ///
    /// [`recovery::can_sign_descriptor`]: super::recovery::can_sign_descriptor
    pub(super) fn effective_authorized_signer(&self, payer: Address) -> Address {
        match self.authorized_signer {
            Some(Address::ZERO) => payer,
            Some(addr) => addr,
            None => self.signer.address(),
        }
    }

    /// Current `(payer, effective_authorized_signer)` wallet identity.
    fn wallet_scope(&self) -> (Address, Address) {
        let payer = self.signing_mode.from_address(self.signer.address());
        let authorized_signer = self.effective_authorized_signer(payer);
        (payer, authorized_signer)
    }

    /// Set the authorized signer address (for delegated voucher signing).
    pub fn with_authorized_signer(mut self, addr: Address) -> Self {
        let previous = self.wallet_scope();
        self.authorized_signer = Some(addr);
        if previous != self.wallet_scope() {
            self.reset_wallet_cache();
        }
        self
    }

    /// Detach per-wallet in-memory caches and re-scope the durable store view
    /// when switching payer or voucher signing authority on a cloned provider.
    ///
    /// Payment leases stay shared with `payment_lock`, which they hold, so a
    /// credential issued by one clone and settled through another releases
    /// its lease. Uncertain top-ups stay shared too: they are keyed by
    /// channel ID, and switching back to a wallet must not top up a channel
    /// whose earlier top-up is still unreconciled.
    fn reset_wallet_cache(&mut self) {
        self.channels = Arc::new(Mutex::new(HashMap::new()));
        self.channel_id_to_key = Arc::new(Mutex::new(HashMap::new()));
        self.pending_opens = Arc::new(Mutex::new(HashMap::new()));
        self.last_challenge = Arc::new(Mutex::new(None));
        self.prepaid = Arc::new(Mutex::new(HashMap::new()));
        self.topping_up = Arc::new(Mutex::new(HashSet::new()));
        self.spend = Arc::default();
        self.channel_store = Arc::new(self.channel_store.for_wallet(self.wallet_scope()));
    }

    /// Sign TIP-1034 vouchers with a TIP-1166 configurable account (`0x05`
    /// signatures, settled from T15), which becomes the channels' authorized
    /// signer. The payer still signs transactions and close authorizations.
    ///
    /// New channels open with the account's on-chain configuration
    /// commitment as salt when it has one. Opening fails unless the server's
    /// challenge advertises `methodDetails.configurableVouchers: true`, since
    /// other servers would reject the vouchers after the deposit is locked.
    /// A top-up after the account's configuration changed fails with an error
    /// [`configurable::is_signer_config_changed`] recognizes: close the
    /// channel and open a new one.
    pub fn with_configurable_voucher_signer(
        mut self,
        signer: configurable::ConfigurableVoucherSigner,
    ) -> Self {
        let previous = self.wallet_scope();
        let previous_commitment = self
            .configurable_voucher_signer
            .as_ref()
            .map(configurable::ConfigurableVoucherSigner::commitment);
        let next_commitment = Some(signer.commitment());
        self.authorized_signer = Some(signer.account());
        self.configurable_voucher_signer = Some(signer);
        if previous != self.wallet_scope() || previous_commitment != next_commitment {
            self.reset_wallet_cache();
        }
        self
    }

    /// Set the signing mode (direct or keychain).
    ///
    /// Default is [`TempoSigningMode::Direct`](crate::client::tempo::signing::TempoSigningMode::Direct).
    pub fn with_signing_mode(
        mut self,
        mode: crate::client::tempo::signing::TempoSigningMode,
    ) -> Self {
        let previous = self.wallet_scope();
        self.signing_mode = mode;
        if previous != self.wallet_scope() {
            self.reset_wallet_cache();
        }
        self
    }

    /// Set the maximum deposit in atomic units.
    ///
    /// Also the highest cumulative amount a voucher may authorize, so a channel
    /// holding a larger deposit is not spent past it.
    pub fn with_max_deposit(mut self, amount: u128) -> Self {
        self.max_deposit = Some(amount);
        self
    }

    /// Set the default deposit in atomic units.
    pub fn with_default_deposit(mut self, amount: u128) -> Self {
        self.default_deposit = Some(amount);
        self
    }

    /// Set the preferred automatic top-up size in atomic units.
    ///
    /// Takes precedence over the server's `suggestedDeposit`. A top-up is
    /// never smaller than the shortfall it has to cover, nor does it raise the
    /// deposit above [`Self::with_max_deposit`].
    pub fn with_top_up_amount(mut self, amount: u128) -> Self {
        self.top_up_amount = Some(amount);
        self
    }

    /// Enable atomic stablecoin swaps before native session opens and top-ups.
    ///
    /// The swap comes from `config.token_in` or, unless `config.fallback` is
    /// off, the first of OUSD, USDC.e and pathUSD the payer holds, as mppx does.
    pub fn with_autoswap(mut self, config: AutoswapConfig) -> Self {
        self.autoswap = Some(config);
        self
    }

    /// Get the autoswap configuration, if set.
    pub fn autoswap(&self) -> Option<&AutoswapConfig> {
        self.autoswap.as_ref()
    }

    /// Pay gas for unsponsored channel opens and top-ups in `token`.
    ///
    /// Without it, gas is paid in the token an autoswap spends, or else in
    /// the session currency. A recipient-restricted currency such as MACH
    /// cannot pay its own gas, so a MACH session without fee sponsorship needs
    /// a separate fee token.
    pub fn with_fee_token(mut self, token: Address) -> Self {
        self.fee_token = Some(token);
        self
    }

    /// Only pay sessions in these TIP-20 currencies, compared
    /// case-insensitively, as mppx's session `currencies`.
    ///
    /// Offers in other currencies are skipped during challenge selection and
    /// rejected before signing a credential or topping up a channel; an empty
    /// list rejects all. Explicit closes are exempt. Required with
    /// [`with_max_unit_amount`](Self::with_max_unit_amount) and
    /// [`with_max_atomic_amount`](Self::with_max_atomic_amount), which are
    /// denominated in the challenge currency.
    pub fn with_currencies<I, S>(mut self, currencies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.currencies = Some(currencies.into_iter().map(Into::into).collect());
        self
    }

    /// Only pay sessions to these recipients (the channel payee), compared
    /// case-insensitively, as mppx's session `expectedRecipients`.
    ///
    /// Offers to other recipients, or without one, are skipped during
    /// challenge selection and rejected before signing a credential or
    /// topping up a channel. Explicit closes are exempt.
    pub fn with_expected_recipients<I, S>(mut self, recipients: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.expected_recipients = Some(recipients.into_iter().map(Into::into).collect());
        self
    }

    /// Cap the per-unit session amount (the challenge `amount`) at `max`, a
    /// typed [`Amount`] such as `Amount::parse_units("1.5", 6)`. Give it the
    /// currency's decimals to read errors in display units.
    ///
    /// Larger offers are skipped during selection and rejected before signing
    /// a credential or topping up a channel. Explicit closes are exempt.
    /// Requires [`with_currencies`](Self::with_currencies).
    pub fn with_max_unit_amount(mut self, max: Amount) -> Self {
        self.max_amount = Some(max);
        self
    }

    /// Cap the per-unit session amount (the challenge `amount`) at
    /// `max_amount` in display units (e.g. `"1.5"`), parsed with the currency's
    /// `decimals`.
    ///
    /// # Errors
    ///
    /// Returns an error if `max_amount` is malformed or has more fractional
    /// digits than `decimals` allow (it is never rounded).
    #[deprecated(
        note = "parse the cap once with `Amount::parse_units` and pass it to `with_max_unit_amount`"
    )]
    pub fn with_max_amount(self, max_amount: &str, decimals: u8) -> Result<Self, MppError> {
        Ok(
            self.with_max_unit_amount(crate::client::tempo::provider::parse_max_amount(
                "session", max_amount, decimals,
            )?),
        )
    }

    /// Cap the per-unit session amount at `max_atomic_amount` raw base units of
    /// the challenge currency. Checked like
    /// [`with_max_unit_amount`](Self::with_max_unit_amount). Requires
    /// [`with_currencies`](Self::with_currencies).
    pub fn with_max_atomic_amount(mut self, max_atomic_amount: alloy::primitives::U256) -> Self {
        self.max_atomic_amount = Some(max_atomic_amount);
        self
    }

    /// Reject a session challenge whose currency, recipient or per-unit amount
    /// violates the client policy. Runs during challenge selection and before
    /// any signing or top-up; closes skip it, since closing settles what the
    /// channel already spent.
    /// Whether a per-request price a server charged, such as a prepaid
    /// route's latest receipt delta, stays within `max_amount` and
    /// `max_atomic_amount`. A reused Challenge keeps its quoted amount, so
    /// the charged price is checked on its own.
    pub(super) fn price_within_caps(&self, price: u128) -> bool {
        let price = alloy::primitives::U256::from(price);
        self.max_atomic_amount.is_none_or(|max| price <= max)
            && self.max_amount.is_none_or(|max| price <= max.atomic())
    }

    pub(super) fn check_policy(&self, challenge: &PaymentChallenge) -> Result<(), MppError> {
        // Every direct session path (voucher, top-up, close) checks policy
        // first: refuse a legacy-escaped Challenge before anything is signed.
        challenge.ensure_not_legacy_escaped()?;
        if self.currencies.is_none()
            && self.expected_recipients.is_none()
            && self.max_amount.is_none()
            && self.max_atomic_amount.is_none()
        {
            return Ok(());
        }
        if self.currencies.is_none()
            && (self.max_amount.is_some() || self.max_atomic_amount.is_some())
        {
            return Err(MppError::InvalidConfig(
                "Tempo session max_amount and max_atomic_amount require currencies".to_string(),
            ));
        }
        let reject = |reason: String| MppError::InvalidChallenge {
            id: Some(challenge.id.clone()),
            reason: Some(reason),
        };
        let request: SessionRequest = challenge.request.decode()?;
        if let Some(currencies) = &self.currencies {
            if !currencies
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&request.currency))
            {
                return Err(reject(format!(
                    "Tempo session currency is not allowed: {}",
                    request.currency
                )));
            }
        }
        if let Some(recipients) = &self.expected_recipients {
            let expected = request.recipient.as_deref().is_some_and(|recipient| {
                recipients.iter().any(|r| r.eq_ignore_ascii_case(recipient))
            });
            if !expected {
                return Err(reject(format!(
                    "Unexpected session recipient: {}",
                    request.recipient.as_deref().unwrap_or("none")
                )));
            }
        }
        if self.max_amount.is_none() && self.max_atomic_amount.is_none() {
            return Ok(());
        }
        let amount = request.atomic_amount()?.atomic();
        if self.max_atomic_amount.is_some_and(|max| amount > max) {
            return Err(reject(
                "Tempo session amount exceeds max_atomic_amount".to_string(),
            ));
        }
        if self.max_amount.is_some_and(|max| amount > max.atomic()) {
            return Err(reject(
                "Tempo session amount exceeds max_amount".to_string(),
            ));
        }
        Ok(())
    }

    /// Persist reusable native MPP channels in `store`.
    ///
    /// The store is only a cache. Every restored channel is checked against
    /// its descriptor, the active challenge, and current on-chain state.
    ///
    /// Channels are persisted with this provider's HTTP origin, and a channel
    /// bound to another origin is never reused. A store that keeps only one
    /// origin's channels ([`ChannelStore::origin`]), such as a
    /// [`store::SqliteChannelStore`] namespaced by an HTTP origin, binds the
    /// provider to that origin.
    ///
    /// Each origin's channels are stored separately: a provider bound to an
    /// origin reads and writes channels only in that origin's namespace
    /// (under [`store::origin_channel_key`]), and a provider without one only
    /// in the namespace without an origin, under the payment-scope key, where
    /// legacy entries written before origins existed also stay. Providers
    /// sharing one store therefore never reuse, recover, overwrite or delete
    /// each other's channels. A channel a provider used before it was bound
    /// stays in the namespace without an origin and is not used once the
    /// provider is bound; close it with a provider without an HTTP origin,
    /// for example through [`close_with`](Self::close_with).
    ///
    /// Binding to a store's origin counts as pinning it, as
    /// [`with_origin`](Self::with_origin) does: the store was chosen for that
    /// origin, so a server snapshot may recover a channel it does not hold.
    ///
    /// [`store::SqliteChannelStore`]: super::store::SqliteChannelStore
    /// [`store::origin_channel_key`]: super::store::origin_channel_key
    pub fn with_channel_store(mut self, store: Arc<dyn ChannelStore>) -> Self {
        self.channel_store = Arc::new(OriginBoundChannelStore::with_wallet(
            store,
            self.origin.clone(),
            self.wallet_scope(),
        ));
        if self.store_pins_origin() {
            self.origin_configured = true;
        }
        self
    }

    /// Whether the channel store keeps only one HTTP origin's channels and
    /// this provider is bound to that origin, which pins it as
    /// [`with_origin`](Self::with_origin) does.
    pub(crate) fn store_pins_origin(&self) -> bool {
        let store_origin = self.channel_store.store_origin();
        store_origin.is_some() && *self.origin.lock().unwrap() == store_origin
    }

    /// Pin this provider to the HTTP origin of `origin` before its first
    /// request, as mppx's session `origin` parameter does.
    ///
    /// Requests to any other origin are refused, and a challenge's server
    /// snapshot may then recover a channel this provider has not stored.
    /// Without the pin, a provider bound to an HTTP origin by its requests
    /// only recovers a channel already in the channel store, so that server
    /// cannot make it adopt a channel. As in mppx, the check needs an HTTP
    /// origin: a provider no request has bound, such as one used only through
    /// a bare `pay` or a non-HTTP MCP resource, still recovers from a
    /// snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if `origin` is not an HTTP(S) URL, or the provider
    /// is already bound to another origin.
    pub fn with_origin(mut self, origin: &reqwest::Url) -> Result<Self, MppError> {
        self.bind_origin(origin.as_str())?;
        self.origin_configured = true;
        Ok(self)
    }

    /// Binds this provider to `url`'s HTTP origin on first use and refuses
    /// any other origin afterwards, so a session's channel hints, vouchers and
    /// stored channels only ever reach the service that opened them.
    pub(crate) fn bind_origin(&self, url: &str) -> Result<(), MppError> {
        let url = reqwest::Url::parse(url)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
            .ok_or_else(|| {
                MppError::InvalidConfig("session payments require an HTTP origin".into())
            })?;
        let origin = url.origin().ascii_serialization();
        let mut bound = self.origin.lock().unwrap();
        match bound.as_ref() {
            Some(bound) if *bound != origin => Err(MppError::InvalidConfig(
                "session payment origin mismatch".into(),
            )),
            Some(_) => Ok(()),
            None => {
                *bound = Some(origin);
                Ok(())
            }
        }
    }

    /// Like [`Self::bind_origin`] for a URL the provider sends nothing to,
    /// such as an MCP resource: an HTTP(S) URL binds, and any other URL
    /// leaves the provider unbound, so its stored channels' origins still
    /// guard their reuse.
    pub(crate) fn bind_http_origin(&self, url: &str) -> Result<(), MppError> {
        match reqwest::Url::parse(url) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => self.bind_origin(url),
            _ => Ok(()),
        }
    }

    /// Whether this provider holds the channel named by `channel_id_hex`,
    /// in any hex spelling.
    fn holds_channel_hex(&self, channel_id_hex: &str) -> bool {
        let Ok(channel_id) = channel_id_hex.parse::<B256>() else {
            return false;
        };
        self.channel_id_to_key
            .lock()
            .unwrap()
            .contains_key(&channel_id.to_string())
    }

    /// Whether this provider is already bound to `url`'s HTTP origin. Never
    /// binds, so a request that only reads state cannot claim the provider.
    pub(super) fn is_bound_to(&self, url: &str) -> bool {
        let Some(url) = reqwest::Url::parse(url)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
        else {
            return false;
        };
        self.origin.lock().unwrap().as_deref() == Some(url.origin().ascii_serialization().as_str())
    }

    /// How this provider holds `challenge`'s payment with `credential`, if at
    /// all: through its pending lease, on the credential's channel or not, or
    /// only by knowing the channel. Commit and rollback go to the strongest
    /// holder, so they release the lease that blocks later payments.
    pub(crate) fn payment_hold(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Option<PaymentHold> {
        let channel_id = Self::credential_channel_id(credential);
        let knows_channel = channel_id
            .as_deref()
            .is_some_and(|id| self.knows_channel(id));
        let leases = self.pending_payment_leases.lock().unwrap();
        match leases.get(&challenge.id) {
            Some(lease) => {
                let on_channel = match (&lease.channel_id, &channel_id) {
                    (Some(leased), Some(paid)) => leased.eq_ignore_ascii_case(paid),
                    // A lease that recorded no channel matches through the
                    // channel this provider knows.
                    (None, Some(_)) => knows_channel,
                    _ => false,
                };
                Some(if on_channel {
                    PaymentHold::LeaseOnChannel
                } else {
                    PaymentHold::Lease
                })
            }
            None => knows_channel.then_some(PaymentHold::Channel),
        }
    }

    /// Whether this provider knows the channel `channel_id`.
    fn knows_channel(&self, channel_id: &str) -> bool {
        self.channel_id_to_key
            .lock()
            .unwrap()
            .contains_key(channel_id)
    }

    /// Send requests that carry a `Payment-Session` channel hint (the
    /// session-snapshot probe of WebSocket challenge recovery and
    /// `TempoAccountsProvider::preconnect`'s hint probe) through `client`, for example one with the caller's CA
    /// roots, client certificate, proxy or default headers.
    ///
    /// `client` must not follow redirects, for example one built with
    /// `redirect(reqwest::redirect::Policy::none())`: reqwest forwards custom
    /// headers across redirects, so the channel hint could reach another
    /// origin. Hint requests still time out after the management request
    /// timeout. Without it, a default client that follows no redirect is used.
    pub fn with_hint_client(mut self, client: reqwest::Client) -> Self {
        self.hint_client = Some(client);
        self
    }

    /// Send every RPC request (channel reads, opens, top-ups and gas
    /// estimates) through `client`, as mppx's `getClient`.
    ///
    /// Use it to set default headers the RPC needs, such as a Tempo Console
    /// API key in the `tempo-api-key` header for `https://api.tempo.xyz/rpc`
    /// (or `https://api.tempo.xyz/rpc/testnet`), or a proxy or TLS settings.
    /// RPC calls are still retried on Tempo rate limits. It does not change
    /// the client for paid HTTP requests or channel hints
    /// ([`with_hint_client`](Self::with_hint_client)).
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.rpc_provider = crate::client::tempo::rpc_provider(self.rpc_url.clone(), Some(&client));
        self.rpc_chain_id = Arc::new(tokio::sync::OnceCell::new());
        self
    }

    /// The client for requests carrying a `Payment-Session` channel hint.
    pub(crate) fn hint_client(&self) -> Result<reqwest::Client, MppError> {
        match &self.hint_client {
            Some(client) => Ok(client.clone()),
            None => default_hint_client(),
        }
    }

    /// Sends a request carrying a `Payment-Session` channel hint through
    /// [`Self::hint_client`], within the management request timeout.
    pub(crate) async fn send_hint(
        &self,
        request: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder,
        context: &str,
    ) -> Result<reqwest::Response, MppError> {
        let client = self.hint_client()?;
        with_management_timeout(self.management_timeout, context, async {
            request(&client).send().await.mpp_http(context)
        })
        .await
    }

    /// Set whether a server snapshot may recover a channel this provider has
    /// not stored, as [`Self::with_origin`] does, for a clone handed to a
    /// caller whose own configuration pins (or does not pin) the origin.
    pub(crate) fn set_origin_configured(&mut self, configured: bool) {
        self.origin_configured = configured;
    }

    pub(crate) fn set_default_deposit(&mut self, amount: Option<u128>) {
        self.default_deposit = amount;
    }

    pub(crate) fn set_top_up_amount(&mut self, amount: Option<u128>) {
        self.top_up_amount = amount;
    }

    pub(crate) fn set_max_deposit(&mut self, amount: Option<u128>) {
        self.max_deposit = amount;
    }

    pub(crate) fn set_fee_token(&mut self, token: Option<Address>) {
        self.fee_token = token;
    }

    pub(crate) fn set_prepaid_requests(&mut self, requests: u32) {
        self.prepaid_requests = requests;
    }

    pub(crate) fn set_events(&mut self, events: ClientEvents) {
        self.events = events;
    }

    pub(crate) fn set_hint_client(&mut self, client: Option<reqwest::Client>) {
        self.hint_client = client;
    }

    pub(crate) fn set_autoswap(&mut self, config: Option<AutoswapConfig>) {
        self.autoswap = config;
    }

    #[cfg(test)]
    pub(crate) fn max_deposit(&self) -> Option<u128> {
        self.max_deposit
    }

    #[cfg(test)]
    pub(crate) fn default_deposit(&self) -> Option<u128> {
        self.default_deposit
    }

    #[cfg(test)]
    pub(crate) fn top_up_amount(&self) -> Option<u128> {
        self.top_up_amount
    }

    #[cfg(test)]
    pub(crate) fn configured_fee_token(&self) -> Option<Address> {
        self.fee_token
    }

    #[cfg(test)]
    pub(crate) fn prepaid_requests(&self) -> u32 {
        self.prepaid_requests
    }

    /// Whether the caller pinned the origin with [`Self::with_origin`].
    #[cfg(test)]
    pub(crate) fn origin_configured(&self) -> bool {
        self.origin_configured
    }

    /// Whether `self` and `other` share one session's channel state.
    #[cfg(test)]
    pub(crate) fn shares_state_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.channels, &other.channels)
    }

    /// Holds a pending payment lease for `challenge_id` on `channel_id`.
    #[cfg(test)]
    pub(crate) async fn hold_test_lease(&self, challenge_id: &str, channel_id: Option<&str>) {
        let process = self.payment_lock.clone().lock_owned().await;
        // Providers may share one store: lease a key of this provider's own.
        let key = format!("{challenge_id}:{:p}", Arc::as_ptr(&self.channels));
        let store = self.channel_store.acquire(&key).await.unwrap();
        self.pending_payment_leases.lock().unwrap().insert(
            challenge_id.to_owned(),
            SessionPaymentLease {
                channel_id: channel_id.map(str::to_owned),
                payload: None,
                issuer: self.lease_issuer(),
                _process: process,
                _store: store,
            },
        );
    }

    /// A clone of this provider for a payment lease to settle through: it
    /// shares this wallet's caches, but not the lease map holding the lease.
    pub(super) fn lease_issuer(&self) -> Box<Self> {
        let mut issuer = Box::new(self.clone());
        issuer.pending_payment_leases = Arc::default();
        issuer
    }

    /// Removes the payment lease for `challenge` that `credential` holds.
    ///
    /// A Challenge offered again may be paid again while its previous
    /// credential, already released, is still unsettled: settling that
    /// previous credential must not free the new one's lease.
    pub(super) fn take_lease(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Option<SessionPaymentLease> {
        let mut leases = self.pending_payment_leases.lock().unwrap();
        let held = leases.get(&challenge.id).is_some_and(|lease| {
            lease
                .payload
                .as_ref()
                .is_none_or(|payload| *payload == credential.payload)
        });
        if held {
            leases.remove(&challenge.id)
        } else {
            None
        }
    }

    /// Whether a payment lease for `challenge_id` is pending.
    #[cfg(test)]
    pub(crate) fn has_pending_lease(&self, challenge_id: &str) -> bool {
        self.pending_payment_leases
            .lock()
            .unwrap()
            .contains_key(challenge_id)
    }

    /// Records `channel_id` as known under `key`, without its state.
    #[cfg(test)]
    pub(crate) fn know_test_channel(&self, channel_id: &str, key: &str) {
        self.channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_owned(), key.to_owned());
    }

    /// Report `channel.deposit` events to `events` when the server accepts a
    /// channel's open or a top-up, including top-ups made in the background.
    pub fn with_events(mut self, events: ClientEvents) -> Self {
        self.events = events;
        self
    }

    /// Reports an accepted deposit without waiting for the observers.
    pub(super) fn report_deposit(
        &self,
        url: &str,
        entry: &ChannelEntry,
        amount: u128,
        opened: bool,
    ) {
        let (Ok(url), Ok(runtime)) = (url.parse(), tokio::runtime::Handle::try_current()) else {
            return;
        };
        let events = self.events.clone();
        let context = DepositContext {
            url,
            channel_id: entry.channel_id.to_string(),
            currency: entry
                .descriptor
                .as_ref()
                .map(|descriptor| descriptor.token.clone()),
            amount,
            deposit: entry.deposit,
            opened,
        };
        runtime.spawn(async move {
            events.emit(ClientEvent::Deposit(context)).await;
        });
    }

    /// Set a callback for channel state changes.
    pub fn with_on_channel_update(
        mut self,
        callback: impl Fn(&ChannelEntry) + Send + Sync + 'static,
    ) -> Self {
        self.on_channel_update = Some(Arc::new(callback));
        self
    }

    /// Get a reference to the signer.
    pub fn signer(&self) -> &TempoPrimitiveSigner {
        &self.signer
    }

    pub(super) fn secp256k1_signer(
        &self,
    ) -> Result<&alloy::signers::local::PrivateKeySigner, MppError> {
        match &self.signer {
            TempoPrimitiveSigner::Secp256k1(signer) => Ok(signer),
            TempoPrimitiveSigner::P256(_) | TempoPrimitiveSigner::Accounts(_) => {
                Err(MppError::InvalidConfig(
                    "Tempo access keys require the native TIP-1034 precompile".into(),
                ))
            }
        }
    }

    /// Get the RPC URL.
    pub fn rpc_url(&self) -> &reqwest::Url {
        &self.rpc_url
    }

    /// Get a snapshot of the current channel registry.
    pub fn channels(&self) -> HashMap<String, ChannelEntry> {
        self.channels.lock().unwrap().clone()
    }
}
