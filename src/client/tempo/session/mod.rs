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
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::{
    primitives::{Address, B256, U256},
    providers::Provider,
    signers::Signer,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use tempo_alloy::primitives::transaction::Call;
use tempo_alloy::TempoNetwork;

use self::channel_ops::{
    build_credential, create_close_payload, create_open_payload,
    create_precompile_close_payload_with_descriptor_configurable,
    create_precompile_close_payload_with_descriptor_primitive,
    create_precompile_open_payload_with_voucher_signer,
    create_precompile_top_up_transaction_payload,
    create_precompile_voucher_payload_with_descriptor_configurable,
    create_precompile_voucher_payload_with_descriptor_primitive, create_voucher_payload,
    is_precompile_escrow, resolve_chain_id, resolve_escrow_with_policy, try_recover_channel,
    ChannelEntry, OpenPayloadOptions, OpenPrecompilePayloadOptions, TopUpPrecompilePayloadOptions,
};
use self::recovery::{
    can_sign_descriptor, hydrate_session_snapshot_with_opening_commitment,
    read_on_chain_channel_state, recover_stored_channel, validate_settlement_route, RecoveryScope,
};
use self::store::{
    ChannelStore, ChannelStoreLease, MemoryChannelStore, OriginBoundChannelStore,
    StoredChannelEntry,
};
use super::autoswap::{AutoswapConfig, AutoswapRoute};
use super::signing::TempoPrimitiveSigner;
use crate::client::{
    ClientEvent, ClientEvents, DepositContext, ManagementTransport, PaymentContext,
    PaymentEventFuture, PaymentProvider, PaymentUpdateContext,
};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};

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

use crate::protocol::intents::{ChargeRequest, SessionRequest};
use crate::protocol::methods::tempo::proof::sign_proof_primitive;
use crate::protocol::methods::tempo::session::{SessionCredentialPayload, TempoSessionExt};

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
/// Payments are serialized: [`pay`](PaymentProvider::pay) holds the provider's
/// payment lock until the credential is settled with
/// [`commit_payment`](PaymentProvider::commit_payment),
/// [`rollback_payment`](PaymentProvider::rollback_payment) or
/// [`abandon_payment`](PaymentProvider::abandon_payment). The HTTP helpers do
/// this for you. When calling `pay` yourself, settle every credential before
/// paying again, otherwise the next `pay` waits until its challenge expires and
/// fails with [`MppError::PaymentExpired`].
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
    /// Voucher advances on an established channel not yet settled, by
    /// challenge id: `(channel, cumulative before, cumulative signed)`.
    voucher_advances: Arc<Mutex<HashMap<String, (B256, u128, u128)>>>,
    /// Channels whose latest voucher was rejected: `(cumulative before,
    /// cumulative signed)`. The next voucher builds on the cumulative before
    /// it, so a payee answering vouchers with fresh challenges holds at most
    /// one unsettled increment rather than one per round.
    rewound_vouchers: Arc<Mutex<HashMap<B256, (u128, u128)>>>,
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

impl TempoSessionProvider {
    async fn assert_rpc_chain(&self, chain_id: u64) -> Result<(), MppError> {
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
        let rpc_provider = super::rpc_provider(url.clone(), None);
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
            max_amount_decimals: 0,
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
            voucher_advances: Arc::default(),
            rewound_vouchers: Arc::default(),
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
                    session
                        .acknowledge_accepted(
                            &event.channel_id,
                            amount(&event.accepted_cumulative)?,
                        )
                        .await?;
                    session
                        .send_voucher(
                            &client,
                            &url,
                            &event.channel_id,
                            amount(&event.required_cumulative)?,
                        )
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
    fn effective_authorized_signer(&self, payer: Address) -> Address {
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
    /// [`with_max_amount`](Self::with_max_amount) and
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

    /// Cap the per-unit session amount (the challenge `amount`) at
    /// `max_amount` in display units (e.g. `"1.5"`), parsed with the currency's
    /// `decimals`.
    ///
    /// Larger offers are skipped during selection and rejected before signing
    /// a credential or topping up a channel. Explicit closes are exempt.
    /// Requires [`with_currencies`](Self::with_currencies).
    ///
    /// # Errors
    ///
    /// Returns an error if `max_amount` is malformed or has more fractional
    /// digits than `decimals` allow (it is never rounded).
    pub fn with_max_amount(mut self, max_amount: &str, decimals: u8) -> Result<Self, MppError> {
        self.max_amount = Some(super::provider::parse_max_amount(
            "session", max_amount, decimals,
        )?);
        self.max_amount_decimals = decimals;
        Ok(self)
    }

    /// Cap the per-unit session amount at `max_atomic_amount` raw base units of
    /// the challenge currency. Checked like
    /// [`with_max_amount`](Self::with_max_amount). Requires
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
    fn price_within_caps(&self, price: u128) -> bool {
        let price = alloy::primitives::U256::from(price);
        self.max_atomic_amount.is_none_or(|max| price <= max)
            && self.max_amount.is_none_or(|max| price <= max)
    }

    fn check_policy(&self, challenge: &PaymentChallenge) -> Result<(), MppError> {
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
        let amount = crate::evm::parse_amount(&request.amount)?;
        if self.max_atomic_amount.is_some_and(|max| amount > max) {
            return Err(reject(
                "Tempo session amount exceeds max_atomic_amount".to_string(),
            ));
        }
        if self.max_amount.is_some_and(|max| amount > max) {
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
    fn is_bound_to(&self, url: &str) -> bool {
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
        self.rpc_provider = super::rpc_provider(self.rpc_url.clone(), Some(&client));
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
    fn lease_issuer(&self) -> Box<Self> {
        let mut issuer = Box::new(self.clone());
        issuer.pending_payment_leases = Arc::default();
        issuer
    }

    /// Removes the payment lease for `challenge` that `credential` holds.
    ///
    /// A Challenge offered again may be paid again while its previous
    /// credential, already released, is still unsettled: settling that
    /// previous credential must not free the new one's lease.
    fn take_lease(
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
    fn report_deposit(&self, url: &str, entry: &ChannelEntry, amount: u128, opened: bool) {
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

    fn secp256k1_signer(&self) -> Result<&alloy::signers::local::PrivateKeySigner, MppError> {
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

    fn notify_update(&self, entry: &ChannelEntry) {
        if let Some(ref cb) = self.on_channel_update {
            cb(entry);
        }
    }

    /// Whether this provider's current wallet and voucher authority control
    /// `entry`. For TIP-1034 precompile channels, both descriptor payer and
    /// authorized signer must match so a switched wallet never spends another
    /// wallet's channel deposit.
    fn controls_entry(&self, entry: &ChannelEntry) -> Result<bool, MppError> {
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

    fn assert_within_max_deposit(&self, cumulative_amount: u128) -> Result<(), MppError> {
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

    async fn autoswap_calls<P: Provider<TempoNetwork>>(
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
        let route = match super::autoswap::resolve_autoswap_route(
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
    /// the token autoswap chose for `route` ([`AutoswapConfig::fee_token_for`]),
    /// else the session currency.
    fn fee_token(&self, currency: Address, route: Option<&AutoswapRoute>) -> Address {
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
    fn session_fee_token(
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

    fn required_top_up(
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

    fn store_error(error: self::store::ChannelStoreError) -> MppError {
        MppError::InvalidConfig(format!("channel store failed: {error}"))
    }

    fn stored_entry(entry: &ChannelEntry) -> Result<StoredChannelEntry, MppError> {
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
    fn store_key(entry: &ChannelEntry) -> Result<Option<String>, MppError> {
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
    async fn merge_stored_channel(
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
    async fn reconcile_expired_open(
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

    async fn persist_channel(&self, entry: &ChannelEntry) -> Result<(), MppError> {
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

    fn credential_channel_id(credential: &PaymentCredential) -> Option<String> {
        let payload: SessionCredentialPayload =
            serde_json::from_value(credential.payload.clone()).ok()?;
        Some(match payload {
            SessionCredentialPayload::Open { channel_id, .. }
            | SessionCredentialPayload::TopUp { channel_id, .. }
            | SessionCredentialPayload::Voucher { channel_id, .. }
            | SessionCredentialPayload::Close { channel_id, .. } => channel_id,
        })
    }

    fn commit_referenced_open(&self, channel_id: &str) {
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
    async fn commit_settled(&self, credential: &PaymentCredential) -> Result<(), MppError> {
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

    /// Removes the advance `credential` made, if it is the voucher signed for `challenge`.
    fn take_voucher_advance(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Option<(B256, u128, u128)> {
        let Ok(SessionCredentialPayload::Voucher {
            channel_id,
            cumulative_amount,
            ..
        }) = credential.payload_as::<SessionCredentialPayload>()
        else {
            return None;
        };
        let mut advances = self.voucher_advances.lock().unwrap();
        let matches = advances.get(&challenge.id).is_some_and(|(id, _, signed)| {
            id.to_string().eq_ignore_ascii_case(&channel_id)
                && cumulative_amount.parse::<u128>().ok() == Some(*signed)
        });
        matches.then(|| advances.remove(&challenge.id)).flatten()
    }

    /// Undoes a rejected voucher's advance unless a later voucher built on it.
    fn rewind_voucher(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        let Some((channel_id, before, signed)) = self.take_voucher_advance(challenge, credential)
        else {
            return;
        };
        let rewound = {
            let mut channels = self.channels.lock().unwrap();
            channels
                .values_mut()
                .find(|entry| entry.channel_id == channel_id && entry.cumulative_amount == signed)
                .map(|entry| {
                    entry.cumulative_amount = before;
                    entry.clone()
                })
        };
        if let Some(entry) = rewound {
            self.rewound_vouchers
                .lock()
                .unwrap()
                .insert(channel_id, (before, signed));
            self.notify_update(&entry);
        }
    }

    fn commit_credential(&self, credential: &PaymentCredential) {
        let Some(channel_id) = Self::credential_channel_id(credential) else {
            return;
        };
        self.commit_referenced_open(&channel_id);
    }

    /// Forgets a channel whose open was never accepted. An established channel
    /// holds the payer's deposit and outlives a rejected voucher.
    async fn rollback_credential(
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

    async fn invalidate_credential(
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

    fn channel_entry(entry: StoredChannelEntry) -> Result<ChannelEntry, MppError> {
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
    fn channel_key_with_operator(
        payee: &Address,
        _operator: &Address,
        currency: &Address,
        escrow: &Address,
        chain_id: u64,
    ) -> String {
        format!("{:#x}:{:#x}:{:#x}:{chain_id}", payee, currency, escrow)
    }

    #[cfg(test)]
    fn channel_key(payee: &Address, currency: &Address, escrow: &Address, chain_id: u64) -> String {
        Self::channel_key_with_operator(payee, &Address::ZERO, currency, escrow, chain_id)
    }

    fn payment_route(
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
    fn settlement_binding(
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

    fn payment_scope_key(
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
    fn parse_operator(session_req: &SessionRequest) -> Result<Address, MppError> {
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

    fn expected_channel_key(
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

    async fn restore_precompile_channel<P>(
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

    fn check_snapshot_origin(&self, known_channel: bool) -> Result<(), MppError> {
        if !known_channel && !self.origin_configured && self.origin.lock().unwrap().is_some() {
            return Err(MppError::InvalidConfig(
                "session snapshot recovery requires an explicitly configured origin".into(),
            ));
        }
        Ok(())
    }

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
                    .find(|candidate| {
                        candidate.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME
                            && candidate.intent.as_str()
                                == crate::protocol::methods::tempo::INTENT_SESSION
                    });
                    if let Some(refreshed) = refreshed {
                        let request: SessionRequest = refreshed.request.decode()?;
                        if request.session_snapshot().is_some() {
                            return Ok(refreshed);
                        }
                    }
                }
            }
        }

        self.bootstrap_with_headers(client, url, bootstrap_headers)
            .await?;
        Ok(challenge.clone())
    }

    async fn try_bootstrap_with_headers(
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
    fn prepay(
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
    fn configurable_signer_for(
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
    fn opening_commitment_for(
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
    async fn precompile_voucher_payload(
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
    fn ensure_configurable_vouchers_supported(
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
    async fn top_up_with_lease(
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
    async fn top_up_with_management(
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
    async fn top_up_in_background(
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
    fn raise_local_deposit(&self, prepared: &PreparedTopUp, channel_id_hex: &str) -> Option<u128> {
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
    fn insert_signed_entry(&self, key: String, entry: &mut ChannelEntry) {
        let mut channels = self.channels.lock().unwrap();
        if let Some(current) = channels.get(&key) {
            if current.channel_id == entry.channel_id {
                entry.deposit = entry.deposit.max(current.deposit);
            }
        }
        channels.insert(key, entry.clone());
    }

    /// Signs a top-up against the channel's local, stored and on-chain deposit.
    async fn prepare_top_up(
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
    async fn record_top_up(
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

    async fn close_credential_for_challenge_inner(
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
    async fn send_top_up(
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
    async fn management_body(&self, mut response: reqwest::Response) -> String {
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
    async fn post_credential(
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
    fn refreshed_challenge(response: &reqwest::Response) -> Option<PaymentChallenge> {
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
        let refreshed = Self::refreshed_challenge(&resp);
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
    async fn record_stream_receipt(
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
    async fn save_server_spent(&self, channel_id: &str) {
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
    async fn acquire_management_leases(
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
        if let Some(refreshed) = Self::refreshed_challenge(&resp) {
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
    async fn forget_closed_channel(&self, entry: &ChannelEntry, key: &str) -> Result<(), MppError> {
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

    fn resolve_deposit(&self, suggested_deposit: Option<&str>) -> Result<u128, MppError> {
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
    async fn acquire_leases(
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

    async fn acquire_payment_leases(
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
    async fn acquire_funding_lock(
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

    async fn payment_credential_inner(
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
            // The durable store keeps the highest voucher ever signed; a
            // voucher the server rejected is not built upon.
            if let Some(&(before, signed)) =
                self.rewound_vouchers.lock().unwrap().get(&entry.channel_id)
            {
                if entry.cumulative_amount == signed {
                    entry.cumulative_amount = before;
                }
            }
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
                    let before = entry.cumulative_amount;
                    entry.cumulative_amount =
                        entry.cumulative_amount.checked_add(amount).ok_or_else(|| {
                            MppError::InvalidConfig("session cumulative amount overflowed".into())
                        })?;
                    self.voucher_advances.lock().unwrap().insert(
                        challenge.id.clone(),
                        (entry.channel_id, before, entry.cumulative_amount),
                    );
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
            if let Some(reason) = super::provider::policy_rejection(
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
        if let Some((channel_id, _, _)) = issuer.take_voucher_advance(challenge, credential) {
            issuer.rewound_vouchers.lock().unwrap().remove(&channel_id);
        }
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
        issuer.rewind_voucher(challenge, credential);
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
mod tests {
    use super::*;
    use alloy::signers::local::PrivateKeySigner;

    #[tokio::test]
    async fn with_http_client_sends_rpc_requests_through_it() {
        use alloy::providers::Provider;

        let (url, seen, server) = crate::client::tempo::test_rpc::spawn().await;
        let provider = TempoSessionProvider::new(PrivateKeySigner::random(), url.as_str())
            .unwrap()
            .with_http_client(crate::client::tempo::test_rpc::api_key_client());

        assert_eq!(provider.rpc_provider.get_chain_id().await.unwrap(), 4217);
        crate::client::tempo::test_rpc::assert_api_key(&seen);
        server.abort();
    }

    #[test]
    fn test_session_provider_new() {
        let signer = PrivateKeySigner::random();
        let provider =
            TempoSessionProvider::new(signer.clone(), "https://rpc.moderato.tempo.xyz").unwrap();

        assert_eq!(
            provider.rpc_url().as_str(),
            "https://rpc.moderato.tempo.xyz/"
        );
        assert_eq!(provider.signer().address(), signer.address());
    }

    #[test]
    fn repeated_realm_pins_replace_prior_realm() {
        let origin = reqwest::Url::parse("https://api.example.test").unwrap();
        let request = reqwest::Url::parse("https://api.example.test/pay").unwrap();
        let provider =
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
                .unwrap()
                .with_trusted_tempo_proof_realm(origin.clone(), "old")
                .with_trusted_tempo_proof_realm(origin, "new");
        assert_eq!(provider.trusted_tempo_proof_realms.len(), 1);
        assert_eq!(provider.trusted_tempo_proof_realm(&request), Some("new"));
    }

    #[test]
    fn test_session_provider_clones_share_rpc_client() {
        let provider =
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
                .unwrap();
        let cloned = provider.clone();

        assert!(std::ptr::eq(
            provider.rpc_provider.client(),
            cloned.rpc_provider.client()
        ));
    }

    #[test]
    fn test_session_provider_invalid_url() {
        let signer = PrivateKeySigner::random();
        let result = TempoSessionProvider::new(signer, "not a url");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_direct_session_paths_refuse_a_legacy_escaped_challenge() {
        let provider =
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
                .unwrap();
        let mut challenge = make_scoped_challenge(
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        );
        challenge.legacy_unicode_escape = true;
        let channel_id = format!("{:#x}", B256::repeat_byte(4));
        let errors = [
            provider
                .voucher_credential_for_challenge(&challenge, &channel_id, 100)
                .await
                .unwrap_err(),
            provider
                .close_credential_at_for_challenge(&challenge, &channel_id, 100)
                .await
                .unwrap_err(),
        ];
        for error in errors {
            assert!(error.is_legacy_unicode_escape(), "{error}");
        }
    }

    #[test]
    fn test_session_provider_supports() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert!(provider.supports("tempo", "session"));
        assert!(!provider.supports("tempo", "charge"));
        assert!(!provider.supports("stripe", "session"));
    }

    #[tokio::test]
    async fn test_pay_rejects_expired_challenge_before_state_mutation() {
        let provider = make_test_provider();
        let challenge = make_test_challenge().with_expires("2020-01-01T00:00:00Z");

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(matches!(err, MppError::PaymentExpired(_)));
        assert!(provider.last_challenge.lock().unwrap().is_none());
        assert!(provider.channels.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_pay_rejects_untrusted_escrow_from_challenge() {
        let provider = make_test_provider();
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x66),
        );

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(matches!(
            err,
            MppError::InvalidConfig(ref msg) if msg.contains("does not match client escrow")
        ));
        assert!(provider.channels.lock().unwrap().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
    }

    #[test]
    fn test_session_provider_builder() {
        let signer = PrivateKeySigner::random();
        let escrow: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let auth_signer: Address = "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        let swap_token = Address::repeat_byte(0x33);
        let autoswap = AutoswapConfig::new(swap_token, 100);

        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_escrow_contract(escrow)
            .with_authorized_signer(auth_signer)
            .with_max_deposit(1_000_000)
            .with_default_deposit(500_000)
            .with_autoswap(autoswap);

        assert_eq!(provider.escrow_contract, Some(escrow));
        assert_eq!(provider.authorized_signer, Some(auth_signer));
        assert_eq!(provider.max_deposit, Some(1_000_000));
        assert_eq!(provider.default_deposit, Some(500_000));
        assert_eq!(provider.autoswap().unwrap().token_in, swap_token);
        let currency = Address::repeat_byte(0x44);
        // Without a swap the session currency pays gas: token_in is only a
        // candidate the payer may not hold.
        assert_eq!(provider.fee_token(currency, None), currency);
        // After a swap that fell back to another token, that token pays gas.
        let usdc: Address = crate::protocol::methods::tempo::USDC.parse().unwrap();
        let route = AutoswapRoute {
            token_in: usdc,
            calls: Vec::new(),
        };
        assert_eq!(provider.fee_token(currency, Some(&route)), usdc);
        // An OUSD swap pays gas in OUSD.
        let ousd: Address = crate::protocol::methods::tempo::OUSD.parse().unwrap();
        let ousd_route = AutoswapRoute {
            token_in: ousd,
            calls: Vec::new(),
        };
        assert_eq!(provider.fee_token(currency, Some(&ousd_route)), ousd);
        let fee_token = Address::repeat_byte(0x55);
        assert_eq!(
            provider
                .with_fee_token(fee_token)
                .fee_token(currency, Some(&route)),
            fee_token
        );
    }

    #[test]
    fn test_resolve_deposit_suggested_and_max() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000);

        // suggested < max → use suggested
        assert_eq!(provider.resolve_deposit(Some("3000")).unwrap(), 3000);
        // suggested > max → use max
        assert_eq!(provider.resolve_deposit(Some("8000")).unwrap(), 5000);
    }

    #[test]
    fn test_resolve_deposit_suggested_only() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert_eq!(provider.resolve_deposit(Some("3000")).unwrap(), 3000);
    }

    #[test]
    fn test_resolve_deposit_max_only() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000);

        assert_eq!(provider.resolve_deposit(None).unwrap(), 5000);
    }

    #[test]
    fn test_resolve_deposit_default_only() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_default_deposit(2000);

        assert_eq!(provider.resolve_deposit(None).unwrap(), 2000);
    }

    #[test]
    fn test_resolve_deposit_none() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert!(provider.resolve_deposit(None).is_err());
    }

    #[test]
    fn need_voucher_requires_top_up_before_signing_beyond_deposit() {
        let provider = make_test_provider().with_max_deposit(1_000_000);

        assert_eq!(
            provider
                .required_top_up(12_000, 20_000, Some("500000"))
                .unwrap(),
            None
        );
        assert_eq!(
            provider
                .required_top_up(25_000, 20_000, Some("500000"))
                .unwrap(),
            Some(500_000)
        );
        assert_eq!(
            provider
                .required_top_up(900_001, 900_000, Some("500000"))
                .unwrap(),
            Some(100_000)
        );
        assert_eq!(
            provider.required_top_up(25_000, 20_000, None).unwrap(),
            Some(5_000)
        );
        assert!(provider
            .required_top_up(1_000_001, 20_000, Some("500000"))
            .is_err());
        assert!(provider
            .required_top_up(25_000, 20_000, Some("not-an-amount"))
            .is_err());
    }

    #[test]
    fn configured_top_up_amount_batches_shortfalls() {
        let provider = make_test_provider()
            .with_max_deposit(10_000_000)
            .with_top_up_amount(5_000_000);

        assert_eq!(
            provider.required_top_up(5_001, 5_000, None).unwrap(),
            Some(5_000_000)
        );
        assert_eq!(
            provider
                .required_top_up(9_500_001, 9_500_000, None)
                .unwrap(),
            Some(500_000)
        );
    }

    #[test]
    fn configured_top_up_amount_takes_precedence_over_suggested_deposit() {
        let provider = make_test_provider().with_top_up_amount(10_000);

        assert_eq!(
            provider
                .required_top_up(25_000, 20_000, Some("500000"))
                .unwrap(),
            Some(10_000)
        );
        // Never less than what the voucher needs.
        assert_eq!(
            provider
                .required_top_up(45_000, 20_000, Some("500000"))
                .unwrap(),
            Some(25_000)
        );
    }

    #[test]
    fn machine_token_scope_key_is_lowercase_like_the_stored_entry_key() {
        let payee: Address = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .unwrap();
        let escrow: Address = "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            .parse()
            .unwrap();
        let req = SessionRequest {
            amount: "1".into(),
            currency: "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
            method_details: Some(serde_json::json!({
                "chainId": 4217,
                "escrowContract": "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
                "machineTokenEnabled": true,
                "settlementRecipient": "0xDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
                "settlementToken": "0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
            })),
            ..Default::default()
        };
        let key = TempoSessionProvider::payment_scope_key(
            &req,
            payee,
            Address::ZERO,
            Address::ZERO,
            escrow,
            4217,
        )
        .unwrap();
        // The stored entry's key lowercases the adapter, so a checksummed
        // payee would put the provider's own channel in another namespace.
        assert_eq!(key, key.to_lowercase());
    }

    #[test]
    fn test_channel_key_format() {
        let payee: Address = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .unwrap();
        let currency: Address = "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
            .parse()
            .unwrap();
        let escrow: Address = "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            .parse()
            .unwrap();

        let key = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 4217);
        assert_eq!(key, key.to_lowercase());
        assert_eq!(key.matches(':').count(), 3);

        let other_chain = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 42431);
        assert_ne!(key, other_chain);
    }

    #[test]
    fn test_channels_snapshot() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        // Initially empty
        assert!(provider.channels().is_empty());

        // Insert a channel
        let entry = ChannelEntry {
            channel_id: B256::repeat_byte(0xAB),
            salt: B256::ZERO,
            cumulative_amount: 1000,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: true,
        };
        provider
            .channels
            .lock()
            .unwrap()
            .insert("test-key".to_string(), entry);

        assert_eq!(provider.channels().len(), 1);
    }

    #[test]
    fn test_on_channel_update_callback() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let signer = PrivateKeySigner::random();
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();

        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_on_channel_update(move |_entry| {
                counter_clone.fetch_add(1, Ordering::SeqCst);
            });

        let entry = ChannelEntry {
            channel_id: B256::ZERO,
            salt: B256::ZERO,
            cumulative_amount: 0,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: true,
        };

        provider.notify_update(&entry);
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        provider.notify_update(&entry);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    // --- cumulative() ---

    #[test]
    fn test_cumulative_empty_registry() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert_eq!(provider.cumulative(), 0);
    }

    #[test]
    fn test_cumulative_with_opened_channel() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        let entry = ChannelEntry {
            channel_id: B256::ZERO,
            salt: B256::ZERO,
            cumulative_amount: 42_000,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: true,
        };
        provider
            .channels
            .lock()
            .unwrap()
            .insert("key".to_string(), entry);

        assert_eq!(provider.cumulative(), 42_000);
    }

    #[test]
    fn test_cumulative_ignores_non_opened_channels() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        let entry = ChannelEntry {
            channel_id: B256::ZERO,
            salt: B256::ZERO,
            cumulative_amount: 99_000,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: false,
        };
        provider
            .channels
            .lock()
            .unwrap()
            .insert("key".to_string(), entry);

        assert_eq!(
            provider.cumulative(),
            0,
            "non-opened channels should not be counted"
        );
    }

    // --- with_signing_mode ---

    #[test]
    fn test_session_provider_with_signing_mode() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};

        let signer = PrivateKeySigner::random();
        let wallet: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet,
                key_authorization: None,
                version: KeychainVersion::V1,
            });

        assert!(matches!(
            provider.signing_mode,
            TempoSigningMode::Keychain { .. }
        ));
    }

    #[test]
    fn test_session_provider_default_signing_mode() {
        use crate::client::tempo::signing::TempoSigningMode;

        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert!(matches!(provider.signing_mode, TempoSigningMode::Direct));
    }

    // --- resolve_deposit edge cases ---

    #[test]
    fn test_resolve_deposit_invalid_suggested_falls_back() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_default_deposit(7000);

        // Non-numeric suggested should be ignored (parsed as None)
        assert_eq!(
            provider.resolve_deposit(Some("not-a-number")).unwrap(),
            7000,
            "invalid suggested should fall back to default"
        );
    }

    #[test]
    fn test_resolve_deposit_suggested_zero() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        assert_eq!(provider.resolve_deposit(Some("0")).unwrap(), 0);
    }

    #[test]
    fn test_resolve_deposit_suggested_equals_max() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000);

        assert_eq!(
            provider.resolve_deposit(Some("5000")).unwrap(),
            5000,
            "suggested == max should use that value"
        );
    }

    #[test]
    fn test_resolve_deposit_max_caps_default_without_replacing_it() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000)
            .with_default_deposit(2000);

        assert_eq!(provider.resolve_deposit(None).unwrap(), 2000);
    }

    #[test]
    fn test_resolve_deposit_max_caps_larger_default() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000)
            .with_default_deposit(8000);

        assert_eq!(provider.resolve_deposit(None).unwrap(), 5000);
    }

    // --- notify_update without callback ---

    #[test]
    fn test_notify_update_no_callback() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

        let entry = ChannelEntry {
            channel_id: B256::ZERO,
            salt: B256::ZERO,
            cumulative_amount: 0,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: true,
        };

        // Should not panic when no callback is set
        provider.notify_update(&entry);
    }

    #[test]
    fn test_session_provider_clone() {
        let signer = PrivateKeySigner::random();
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_max_deposit(5000);

        let cloned = provider.clone();
        assert!(cloned.supports("tempo", "session"));
        assert_eq!(cloned.max_deposit, Some(5000));

        // Cloned provider shares the same channel registry (Arc)
        let entry = ChannelEntry {
            channel_id: B256::ZERO,
            salt: B256::ZERO,
            cumulative_amount: 0,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: Address::ZERO,
            chain_id: 42431,
            opened: true,
        };
        provider
            .channels
            .lock()
            .unwrap()
            .insert("key".to_string(), entry);
        assert_eq!(cloned.channels().len(), 1);
    }

    #[tokio::test]
    async fn a_prepaid_request_answers_payment_need_voucher() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let provider = make_test_provider().with_prepaid_requests(2);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        provider.bind_origin(&url).unwrap();
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        challenge.realm = "127.0.0.1".into();
        provider.prepaid.lock().unwrap().insert(
            url.clone(),
            PrepaidVoucher {
                challenge,
                channel_id: channel_id.to_string(),
                spent: 1_000,
                price: 1_000,
            },
        );
        assert!(provider
            .prepaid_credential(PaymentContext {
                url: url.parse().unwrap(),
                headers: reqwest::header::HeaderMap::new(),
                http_client: None,
            })
            .await
            .is_some());

        let data = serde_json::json!({
            "channelId": channel_id.to_string(),
            "requiredCumulative": "4000",
            "acceptedCumulative": "3000",
            "deposit": "10000",
        })
        .to_string();
        provider
            .stream_event(&reqwest::Client::new(), &url, "payment-need-voucher", &data)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(posted.lock().unwrap().len(), 1);
        assert_eq!(provider.cumulative(), 4_000);
    }

    #[tokio::test]
    async fn prepaid_preferences_preserve_cumulative_authorization() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        for (preference, allowed) in [
            (Some("tempo/session;q=0"), false),
            (Some("*/*|tempo/session;q=0"), false),
            (Some("tempo/charge"), false),
            (Some("tempo/charge, tempo/session;q=0"), false),
            (Some("invalid"), false),
            (Some(""), false),
            (Some("tempo/session"), true),
            (Some("tempo/*"), true),
            (None, true),
        ] {
            let store = Arc::new(MemoryChannelStore::default());
            let updates = Arc::new(AtomicUsize::new(0));
            let observed = updates.clone();
            let provider = make_test_provider()
                .with_prepaid_requests(2)
                .with_channel_store(store.clone())
                .with_on_channel_update(move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                });
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let entry = provider.channels().into_values().next().unwrap();
            let stored = StoredChannelEntry {
                origin: Some("https://example.test".into()),
                ..TempoSessionProvider::stored_entry(&entry).unwrap()
            };
            let at = store::origin_channel_key(&stored.key(), "https://example.test");
            store.set_at(&at, &stored).await.unwrap();
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            challenge.realm = "example.test".into();
            let url = reqwest::Url::parse("https://example.test/paid").unwrap();
            // Priming binds the provider to the voucher's origin.
            provider.bind_origin(url.as_str()).unwrap();
            provider.prepaid.lock().unwrap().insert(
                url.to_string(),
                PrepaidVoucher {
                    challenge,
                    channel_id: channel_id.to_string(),
                    spent: 1_000,
                    price: 1_000,
                },
            );
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(preference) = preference {
                for value in preference.split('|') {
                    headers.append("accept-payment", value.parse().unwrap());
                }
            }
            let credential = provider
                .prepaid_credential(PaymentContext {
                    url,
                    headers,
                    http_client: None,
                })
                .await;
            assert_eq!(credential.is_some(), allowed, "{preference:?}");
            let expected = if allowed { 3_000 } else { 1_000 };
            assert_eq!(
                provider
                    .channels()
                    .values()
                    .next()
                    .unwrap()
                    .cumulative_amount,
                expected
            );
            assert_eq!(
                store.get(&at).await.unwrap().unwrap().cumulative_amount,
                expected
            );
            assert_eq!(updates.load(Ordering::SeqCst), usize::from(allowed));
        }
    }

    #[tokio::test]
    async fn receipts_cannot_prime_prepaid_above_local_authorization() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for (spent, baseline, accepted) in [
            (650, None, true),
            (9_000, None, false),
            (500, Some(600), false),
        ] {
            let provider = make_test_provider().with_prepaid_requests(2);
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let context = PaymentContext {
                url: "https://api.example.com/data".parse().unwrap(),
                headers: reqwest::header::HeaderMap::new(),
                http_client: None,
            };
            provider.bind_origin(context.url.as_str()).unwrap();
            if let Some(baseline) = baseline {
                provider
                    .spend
                    .lock()
                    .unwrap()
                    .channels
                    .insert(channel_id.to_string(), baseline);
            }
            let mut receipt = Receipt::success("tempo", channel_id.to_string());
            receipt
                .extensions
                .insert("spent".into(), serde_json::json!(spent.to_string()));
            assert_eq!(
                provider
                    .record_receipt(&context, &challenge, &receipt)
                    .is_some(),
                accepted
            );
            assert_eq!(
                provider
                    .prepaid
                    .lock()
                    .unwrap()
                    .contains_key(context.url.as_str()),
                accepted
            );
            if !accepted {
                assert!(provider.prepaid_credential(context).await.is_none());
                assert_eq!(provider.cumulative(), 1_000);
            }
        }
    }

    #[tokio::test]
    async fn prepaid_snapshot_requires_signed_spending_bound() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for (spent, signed, capped, accepted) in [
            (300, true, false, true),
            (500, true, false, false),
            (300, false, false, false),
            (300, true, true, false),
        ] {
            let mut provider = make_test_provider().with_prepaid_requests(2);
            if capped {
                provider = provider.with_max_atomic_amount(alloy::primitives::U256::from(200));
            }
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let entry = provider.channels().into_values().next().unwrap();
            if capped {
                provider
                    .spend
                    .lock()
                    .unwrap()
                    .channels
                    .insert(channel_id.to_string(), 0);
            }
            let signature = crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher_primitive(&provider.signer, channel_id, 400, 42431).await.unwrap();
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            if capped {
                request["amount"] = serde_json::json!("100");
            }
            request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
                "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
                "deposit": "10000", "descriptor": entry.descriptor,
                "escrow": TIP20_CHANNEL_RESERVE_ADDRESS, "requiredCumulative": "1000",
                "settled": "0", "spent": spent.to_string(), "units": 1,
                "highestVoucher": {"channelId": channel_id.to_string(), "cumulativeAmount": "400", "signature": alloy::hex::encode_prefixed(signature)}
            });
            if !signed {
                request["methodDetails"]["sessionSnapshot"]["highestVoucher"] =
                    serde_json::Value::Null;
            }
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            assert_eq!(
                provider.prime_prepaid("https://api.example.com/data", &challenge),
                accepted
            );
        }
    }

    #[tokio::test]
    async fn wrong_rpc_chain_rejects_open_and_preserves_recovery() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider =
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
                .unwrap();
        mock_rpc(&mut provider, &["0x1079"]);
        provider.assert_rpc_chain(4217).await.unwrap();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        assert!(provider
            .payment_credential_inner(&challenge, None)
            .await
            .unwrap_err()
            .to_string()
            .contains("chain does not match RPC"));
        assert!(provider.channels().is_empty());
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        provider.persist_channel(&entry).await.unwrap();
        let credential = PaymentCredential {
            challenge: challenge.to_echo(),
            payload: serde_json::json!({"action": "voucher", "channelId": channel_id.to_string(), "cumulativeAmount": "1000", "signature": "0x00"}),
            source: None,
        };
        assert!(provider
            .invalidate_credential(&challenge, &credential)
            .await
            .is_err());
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        assert!(provider.forget_closed_channel(&entry, &key).await.is_err());
        assert!(provider
            .channels()
            .values()
            .any(|value| value.channel_id == channel_id));
    }

    // --- shared test helpers ---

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

    #[tokio::test]
    async fn custom_header_management_credential_is_rejected_before_send() {
        let challenge = make_test_challenge().with_header("Payment-Authorization");
        let credential = PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0x00"),
        );
        let error = make_test_provider()
            .post_credential(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                &challenge,
                &credential,
                "test",
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("redirect-safe client"));
    }

    #[tokio::test]
    async fn custom_header_voucher_is_rejected_before_channel_update() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let updates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_updates = updates.clone();
        let provider = make_test_provider().with_on_channel_update(move |_| {
            observed_updates.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        *provider.last_challenge.lock().unwrap() = Some(
            make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS)
                .with_header("Payment-Authorization"),
        );

        let error = provider
            .send_voucher(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                &channel_id.to_string(),
                2_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("redirect-safe client"));
        assert_eq!(updates.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            provider
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            1_000
        );
    }

    #[tokio::test]
    async fn session_payments_are_bound_to_their_first_origin() {
        let provider = make_test_provider();
        provider
            .bind_origin("https://API.example.com:443/data")
            .unwrap();
        for url in [
            "https://evil.example/data",
            "http://api.example.com/data",
            "https://api.example.com:8443/data",
        ] {
            let error = provider.bind_origin(url).unwrap_err();
            assert!(error.to_string().contains("origin mismatch"), "{url}");
            let error = provider
                .send_voucher(&reqwest::Client::new(), url, "0xdeadbeef", 1_000)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("origin mismatch"), "{url}");
        }
        provider
            .bind_origin("https://api.example.com/another")
            .unwrap();
        // Clones are the same session and share its origin.
        assert!(provider
            .clone()
            .bind_origin("https://evil.example/data")
            .is_err());
    }

    #[test]
    fn session_payments_require_an_http_origin() {
        let provider = make_test_provider();
        for url in [
            "app://trusted/data",
            "ipfs://content/data",
            "data:text/plain,hello",
            "file:///tmp/data",
            "not a url",
        ] {
            let error = provider.bind_origin(url).unwrap_err();
            assert!(
                error.to_string().contains("require an HTTP origin"),
                "{url}"
            );
        }
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
    }

    #[tokio::test]
    async fn persisted_channel_is_not_authorized_for_another_origin() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let seeded = make_test_provider();
        seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let entry = seeded.channels().into_values().next().unwrap();
        seeded.channels.lock().unwrap().clear();
        let stored = StoredChannelEntry {
            origin: Some("https://trusted.example".into()),
            ..TempoSessionProvider::stored_entry(&entry).unwrap()
        };
        let at = store::origin_channel_key(&stored.key(), "https://trusted.example");
        let inner = Arc::new(MemoryChannelStore::default());
        inner.set_at(&at, &stored).await.unwrap();
        let provider = seeded.with_channel_store(inner.clone());
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();

        // Another origin's namespace is never read, nor its channel copied.
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        assert!(!provider.restore(&challenge).await.unwrap());
        assert!(provider.restored_channel_id(&challenge).is_none());
        let error = provider
            .channel_store
            .set(&TempoSessionProvider::stored_entry(&entry).unwrap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        assert_eq!(inner.get(&at).await.unwrap(), Some(stored));
        assert!(inner
            .get(&TempoSessionProvider::store_key(&entry).unwrap().unwrap())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn originless_stored_channel_is_kept_not_reused() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let seeded = make_test_provider();
        seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let entry = seeded.channels().into_values().next().unwrap();
        seeded.channels.lock().unwrap().clear();
        let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        assert!(stored.origin.is_none());
        let inner = Arc::new(MemoryChannelStore::default());
        inner.set(&stored).await.unwrap();
        let provider = seeded.with_channel_store(inner.clone());
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();

        // A bound provider never reuses a legacy entry: it reads as absent,
        // so nothing is restored or signed for it.
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        assert!(provider
            .channel_store
            .get(&stored.key())
            .await
            .unwrap()
            .is_none());
        assert!(!provider.restore(&challenge).await.unwrap());
        assert!(provider.restored_channel_id(&challenge).is_none());
        // Nor does it rebind or overwrite it: the channel it opens is kept
        // under its own key, and the legacy channel stays recoverable.
        let mut replacement = stored.clone();
        replacement.channel_id = B256::repeat_byte(0x77);
        provider.channel_store.set(&replacement).await.unwrap();
        assert_eq!(
            inner.get(&stored.key()).await.unwrap(),
            Some(stored.clone())
        );
        let own = store::origin_channel_key(&stored.key(), "https://api.example.com");
        let written = inner.get(&own).await.unwrap().unwrap();
        assert_eq!(written.channel_id, replacement.channel_id);
        assert_eq!(written.origin.as_deref(), Some("https://api.example.com"));
        assert_eq!(
            provider.channel_store.get(&stored.key()).await.unwrap(),
            Some(written)
        );
    }

    #[tokio::test]
    async fn restore_preserves_authorized_close_without_allowing_over_cap_payments() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for limit in [300, 400, 2_000] {
            let mut provider = make_test_provider()
                .with_channel_store(Arc::new(MemoryChannelStore::default()))
                .with_max_deposit(limit);
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 400, 10_000);
            let entry = provider.channels().into_values().next().unwrap();
            provider.channels.lock().unwrap().clear();
            provider.channel_id_to_key.lock().unwrap().clear();
            let signature = crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher_primitive(
                &provider.signer, channel_id, 400, 42431,
            ).await.unwrap();
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
                "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
                "deposit": "10000", "descriptor": entry.descriptor,
                "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                "highestVoucher": {
                    "channelId": channel_id.to_string(), "cumulativeAmount": "400",
                    "signature": alloy::hex::encode_prefixed(signature)
                },
                "requiredCumulative": "1300", "settled": "0", "spent": "300"
            });
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            if limit <= 400 {
                mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
                let error = provider.pay(&challenge).await.unwrap_err();
                assert!(error.to_string().contains("max_deposit"));
                assert!(provider.channels().is_empty());
                let key = provider.expected_channel_key(&challenge).unwrap().0;
                assert!(provider.channel_store.get(&key).await.unwrap().is_none());
            }
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            let result = provider.restore(&challenge).await;
            assert!(result.unwrap());
            assert_eq!(provider.cumulative(), 400);
            assert!(provider.restore(&challenge).await.unwrap());
            assert_eq!(provider.cumulative(), 400);
            provider.channels.lock().unwrap().clear();
            provider.channel_id_to_key.lock().unwrap().clear();
            let stored_challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            assert!(provider.restore(&stored_challenge).await.unwrap());
            assert_eq!(provider.cumulative(), 400);
            if limit < 400 {
                let error = provider
                    .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 100)
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("max_deposit"));
            }
            provider
                .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
                .await
                .unwrap();
            if limit == 2_000 {
                provider.pay(&challenge).await.unwrap();
                assert_eq!(provider.cumulative(), 1_400);
            } else {
                let error = provider.pay(&challenge).await.unwrap_err();
                assert!(error.to_string().contains("max_deposit"));
                assert_eq!(provider.cumulative(), 400);
            }
        }
    }

    #[tokio::test]
    async fn close_settles_a_cached_authorization_above_a_lowered_cap() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let provider = make_test_provider().with_max_deposit(300);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 400, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        provider
            .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
            .await
            .unwrap();
        let error = provider
            .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), Some(401))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceeds locally authorized"));
    }

    #[tokio::test]
    async fn management_error_bodies_are_byte_bounded() {
        use tokio::io::AsyncWriteExt;
        for chunked in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let headers = if chunked {
                    "HTTP/1.1 500 Internal Server Error\r\ntransfer-encoding: chunked\r\n\r\n20000\r\n"
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 131072\r\n\r\n"
                };
                socket.write_all(headers.as_bytes()).await.unwrap();
                let _ = socket.write_all(&vec![b'x'; 131_072]).await;
                // The client must stop at the byte limit without waiting for EOF.
                std::future::pending::<()>().await;
            });
            let provider = make_test_provider();
            let response = reqwest::get(url).await.unwrap();
            let body =
                tokio::time::timeout(Duration::from_secs(2), provider.management_body(response))
                    .await
                    .unwrap();
            assert_eq!(body, "x".repeat(64 * 1024));
            server.abort();
        }
    }

    #[tokio::test]
    async fn snapshot_recovery_requires_a_configured_origin() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let url = reqwest::Url::parse("https://api.example.com/data").unwrap();
        for configured in [false, true] {
            let signer = PrivateKeySigner::random();
            let seeded =
                TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
            let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
            let entry = seeded.channels().into_values().next().unwrap();
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let signature =
                crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher(
                    &signer, channel_id, 400, 42431,
                )
                .await
                .unwrap();
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
                "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
                "deposit": "10000", "descriptor": entry.descriptor,
                "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                "highestVoucher": {
                    "channelId": channel_id.to_string(), "cumulativeAmount": "400",
                    "signature": alloy::hex::encode_prefixed(&signature)
                },
                "requiredCumulative": "400", "settled": "0", "spent": "300"
            });
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();

            let store = Arc::new(MemoryChannelStore::default());
            let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
                .unwrap()
                .with_channel_store(store.clone());
            provider.rpc_chain_id.set(42431).unwrap();
            let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
            if !configured {
                // A request binds the origin, which alone does not trust a snapshot.
                provider.bind_origin(url.as_str()).unwrap();
                let error = provider.pay(&challenge).await.unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("requires an explicitly configured origin"),
                    "{error}"
                );
                assert!(store.get(&key).await.unwrap().is_none());
                assert!(provider.channels().is_empty());

                // Nor does a stored entry for the scope that holds another channel.
                let at = store::origin_channel_key(&key, "https://api.example.com");
                let mut other = TempoSessionProvider::stored_entry(&entry).unwrap();
                other.channel_id = B256::repeat_byte(0x77);
                other.origin = Some("https://api.example.com".into());
                store.set_at(&at, &other).await.unwrap();
                let error = provider.pay(&challenge).await.unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("requires an explicitly configured origin"),
                    "{error}"
                );
                assert_eq!(store.get(&at).await.unwrap(), Some(other));
                assert!(provider.channels().is_empty());

                // A stored entry for the snapshot's own channel still recovers.
                let mut own = TempoSessionProvider::stored_entry(&entry).unwrap();
                own.origin = Some("https://api.example.com".into());
                store.set_at(&at, &own).await.unwrap();
                let mut provider = provider;
                mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
                let credential = provider.pay(&challenge).await.unwrap();
                assert!(matches!(
                    credential.payload_as::<SessionCredentialPayload>().unwrap(),
                    SessionCredentialPayload::Voucher { .. }
                ));
                continue;
            }
            let mut provider = provider.with_origin(&url).unwrap();
            assert!(provider.bind_origin("https://evil.example/data").is_err());
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            let credential = provider.pay(&challenge).await.unwrap();
            assert!(matches!(
                credential.payload_as::<SessionCredentialPayload>().unwrap(),
                SessionCredentialPayload::Voucher { .. }
            ));
            assert!(store.get(&key).await.unwrap().is_none());
            let at = store::origin_channel_key(&key, "https://api.example.com");
            assert_eq!(
                store.get(&at).await.unwrap().unwrap().origin.as_deref(),
                Some("https://api.example.com")
            );
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn a_store_bound_to_an_origin_pins_the_provider_to_it() {
        let directory = std::env::temp_dir().join(format!("mpp-rs-store-{}", uuid::Uuid::new_v4()));
        let open = || -> Arc<dyn ChannelStore> {
            Arc::new(
                store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
                    namespace: "https://api.example.com".into(),
                    path: Some(directory.join("channels.db")),
                    request_url: None,
                })
                .unwrap(),
            )
        };
        let provider = |store: Arc<dyn ChannelStore>| {
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
                .unwrap()
                .with_channel_store(store)
        };
        assert!(provider(open()).origin_configured());
        assert!(!provider(Arc::new(MemoryChannelStore::default())).origin_configured());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn snapshot_naming_another_namespaces_channel_opens_a_new_one() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let url = reqwest::Url::parse("https://api.example.com/data").unwrap();
        let signer = PrivateKeySigner::random();
        let seeded = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
        let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let entry = seeded.channels().into_values().next().unwrap();
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let mut request: serde_json::Value = challenge.request.decode().unwrap();
        request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
            "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
            "deposit": "10000", "descriptor": entry.descriptor,
            "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "requiredCumulative": "400", "settled": "0", "spent": "300"
        });
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();

        // The snapshot's channel is a legacy entry without an origin.
        let legacy = TempoSessionProvider::stored_entry(&entry).unwrap();
        let inner = Arc::new(MemoryChannelStore::default());
        inner.set(&legacy).await.unwrap();
        let mut provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(inner.clone())
            .with_origin(&url)
            .unwrap();
        provider.rpc_chain_id.set(42431).unwrap();
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        // Recovery is skipped rather than failing or copying the channel: the
        // provider opens its own in its origin's namespace.
        let credential = provider.pay(&challenge).await.unwrap();
        let SessionCredentialPayload::Open {
            channel_id: opened, ..
        } = credential.payload_as::<SessionCredentialPayload>().unwrap()
        else {
            panic!("expected an opening");
        };
        assert_ne!(opened, channel_id.to_string());
        let key = legacy.key();
        assert_eq!(inner.get(&key).await.unwrap(), Some(legacy));
        let own = inner
            .get(&store::origin_channel_key(&key, "https://api.example.com"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(own.channel_id.to_string(), opened);
    }

    #[tokio::test]
    async fn binding_leaves_a_channel_used_without_an_origin_behind() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let inner = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider().with_channel_store(inner.clone());
        seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        // Written while the provider had no origin, as through a bare pay.
        let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        provider.channel_store.set(&stored).await.unwrap();
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        *provider.last_challenge.lock().unwrap() = Some(challenge.clone());

        // Closing over HTTP binds the provider, which then refuses to sign
        // for the channel before anything is sent: nothing listens there.
        let error = provider
            .close(&reqwest::Client::new(), "https://api.example.com/manage")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{error}");
        let error = provider
            .voucher_credential_for_challenge(&challenge, &entry.channel_id.to_string(), 2_000)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{error}");
        // The channel stays in the namespace without an origin.
        assert_eq!(
            inner.get(&stored.key()).await.unwrap(),
            Some(stored.clone())
        );
        assert!(inner
            .get(&store::origin_channel_key(
                &stored.key(),
                "https://api.example.com"
            ))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn restored_channel_costs_its_first_receipt_from_the_stored_spent() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let context = PaymentContext {
            url: "https://api.example.com/data".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };
        let receipt = |channel_id: B256, spent: u128| {
            let mut receipt = Receipt::success("tempo", channel_id.to_string());
            receipt
                .extensions
                .insert("spent".into(), serde_json::json!(spent.to_string()));
            receipt
        };

        // Without a recorded spent the first receipt costs the quoted 1000;
        // with one it costs the change from it.
        for (stored_spent, cost) in [(None, 1_000), (Some(600), 50)] {
            let seeded = make_test_provider();
            let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
            let entry = seeded.channels().into_values().next().unwrap();
            seeded.channels.lock().unwrap().clear();
            let store = Arc::new(MemoryChannelStore::default());
            let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
            store.set(&stored).await.unwrap();
            if let Some(spent) = stored_spent {
                store
                    .set_server_spent(&stored.key(), channel_id, spent)
                    .await
                    .unwrap();
            }
            let mut provider = seeded.with_channel_store(store.clone());
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            assert!(provider.restore(&challenge).await.unwrap());

            assert_eq!(
                provider.record_receipt(&context, &challenge, &receipt(channel_id, 650)),
                Some(cost)
            );
            let data = format!(
                r#"{{"method":"tempo","intent":"session","status":"success","timestamp":"2026-01-01T00:00:00Z","reference":"{channel_id}","challengeId":"test-id","channelId":"{channel_id}","acceptedCumulative":"1000","spent":"700"}}"#
            );
            provider
                .stream_event(
                    &reqwest::Client::new(),
                    "https://api.example.com/data",
                    "payment-receipt",
                    &data,
                )
                .unwrap()
                .await
                .unwrap();
            assert_eq!(provider.spend().spent, cost + 50);
            assert_eq!(
                store.server_spent(&stored.key(), channel_id).await.unwrap(),
                Some(700)
            );
        }
    }

    #[tokio::test]
    async fn bootstrapped_channel_costs_its_first_receipt_from_the_snapshot_spent() {
        use axum::{http::StatusCode, routing::head, Router};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher_primitive;
        use crate::protocol::methods::tempo::session::{SessionSnapshot, SnapshotVoucher};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider =
            make_test_provider().with_channel_store(Arc::new(MemoryChannelStore::default()));
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let descriptor = provider
            .channels()
            .into_values()
            .next()
            .unwrap()
            .descriptor
            .unwrap();
        provider.channels.lock().unwrap().clear();
        provider.channel_id_to_key.lock().unwrap().clear();
        let signature =
            sign_precompile_voucher_primitive(&provider.signer, channel_id, 1_000, 42431)
                .await
                .unwrap();
        let snapshot = SessionSnapshot {
            accepted_cumulative: "1000".into(),
            chain_id: 42431,
            channel_id: format!("{channel_id:#x}"),
            close_requested_at: None,
            deposit: "10000".into(),
            descriptor,
            settlement_route: None,
            escrow: format!("{TIP20_CHANNEL_RESERVE_ADDRESS:#x}"),
            highest_voucher: Some(SnapshotVoucher {
                channel_id: format!("{channel_id:#x}"),
                cumulative_amount: "1000".into(),
                signature: alloy::hex::encode_prefixed(signature),
            }),
            required_cumulative: "9000".into(),
            settled: "0".into(),
            spent: "600".into(),
            units: None,
        };
        let header = STANDARD.encode(serde_json::to_vec(&snapshot).unwrap());
        let app = Router::new().route(
            "/v1/responses",
            head(move || {
                let header = header.clone();
                async move { (StatusCode::OK, [("payment-session-snapshot", header)]) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider
            .bootstrap(&reqwest::Client::new(), &url)
            .await
            .unwrap()
            .is_none());
        assert!(provider.channels().is_empty());
        provider = provider.with_origin(&url.parse().unwrap()).unwrap();
        provider.max_deposit = Some(300);
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider
            .bootstrap(&reqwest::Client::new(), &url)
            .await
            .unwrap()
            .is_some());
        assert_eq!(provider.cumulative(), 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let key = provider.expected_channel_key(&challenge).unwrap().0;
        assert!(provider.channel_store.get(&key).await.unwrap().is_some());
        let error = provider
            .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 100)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("max_deposit"));
        let error = provider.pay(&challenge).await.unwrap_err();
        assert!(error.to_string().contains("max_deposit"));
        assert_eq!(provider.cumulative(), 1_000);
        assert_eq!(provider.channels().len(), 1);
        provider
            .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
            .await
            .unwrap();
        provider.max_deposit = Some(1_000);
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider
            .bootstrap(&reqwest::Client::new(), &url)
            .await
            .unwrap()
            .is_some());

        assert_eq!(provider.cumulative(), 1_000);
        // Once persisted in this origin, the same channel no longer needs a pin.
        provider.origin_configured = false;
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider
            .bootstrap(&reqwest::Client::new(), &url)
            .await
            .unwrap()
            .is_some());
        assert_eq!(provider.cumulative(), 1_000);

        let mut receipt = Receipt::success("tempo", channel_id.to_string());
        receipt
            .extensions
            .insert("spent".into(), serde_json::json!("650"));
        let context = PaymentContext {
            url: url.parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        assert_eq!(
            provider.record_receipt(&context, &challenge, &receipt),
            Some(50)
        );
    }

    #[tokio::test]
    async fn persisted_channels_take_the_providers_origin() {
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let inner = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider().with_channel_store(inner.clone());
        seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
        provider.persist_channel(&entry).await.unwrap();
        let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
        // It goes to the origin's namespace, not the scope key.
        assert!(inner.get(&key).await.unwrap().is_none());
        assert_eq!(
            inner
                .get(&store::origin_channel_key(&key, "https://api.example.com"))
                .await
                .unwrap()
                .unwrap()
                .origin
                .as_deref(),
            Some("https://api.example.com")
        );

        // A provider without an origin, or bound to another one, neither
        // sees nor binds to it.
        let other = make_test_provider().with_channel_store(inner.clone());
        assert!(other.channel_store.get(&key).await.unwrap().is_none());
        assert!(other.origin.lock().unwrap().is_none());
        other.bind_origin("https://evil.example/data").unwrap();
        assert!(other.channel_store.get(&key).await.unwrap().is_none());
        let error = other
            .channel_store
            .set(&TempoSessionProvider::stored_entry(&entry).unwrap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
    }

    #[tokio::test]
    async fn reading_state_never_binds_the_origin() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider().with_prepaid_requests(1);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let context = |url: &str| PaymentContext {
            url: url.parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };

        // A request with no prepaid voucher, or with one the provider was
        // never bound for, neither signs nor binds.
        assert!(provider
            .prepaid_credential(context("https://evil.example/data"))
            .await
            .is_none());
        provider.prepaid.lock().unwrap().insert(
            "https://evil.example/data".into(),
            PrepaidVoucher {
                challenge,
                channel_id: channel_id.to_string(),
                spent: 0,
                price: 1_000,
            },
        );
        assert!(provider
            .prepaid_credential(context("https://evil.example/data"))
            .await
            .is_none());
        assert_eq!(provider.cumulative(), 1_000);

        // Events that carry no payment state don't bind either.
        for name in ["message", "payment-close-ready", "ping"] {
            assert!(provider
                .stream_event(
                    &reqwest::Client::new(),
                    "https://evil.example/stream",
                    name,
                    "{}",
                )
                .is_none());
        }

        // Malformed payment events, and payment events for a channel this
        // provider does not hold, fail or do nothing without binding.
        let unknown = format!("{:#x}", B256::repeat_byte(0x99));
        let unknown_voucher = format!(
            r#"{{"channelId":"{unknown}","requiredCumulative":"2000","acceptedCumulative":"1000"}}"#
        );
        let unknown_receipt = format!(
            r#"{{"method":"tempo","intent":"session","status":"success","timestamp":"2026-01-01T00:00:00Z","reference":"{unknown}","challengeId":"c","channelId":"{unknown}","acceptedCumulative":"1000","spent":"1000"}}"#
        );
        for (name, data) in [
            ("payment-need-voucher", "not json".to_owned()),
            ("payment-receipt", "not json".to_owned()),
            ("payment-need-voucher", unknown_voucher),
            ("payment-receipt", unknown_receipt),
        ] {
            let future = provider
                .stream_event(
                    &reqwest::Client::new(),
                    "https://evil.example/stream",
                    name,
                    &data,
                )
                .expect("payment events are handled");
            let _ = future.await;
            assert!(
                !provider.is_bound_to("https://evil.example/stream"),
                "{name} {data} bound the origin"
            );
        }

        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
        assert!(provider
            .prepaid_credential(context("https://evil.example/data"))
            .await
            .is_none());
    }

    #[tokio::test]
    async fn management_requests_to_another_origin_are_refused_before_signing() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider().with_max_deposit(100_000);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        *provider.last_challenge.lock().unwrap() = Some(challenge.clone());
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
        let client = reqwest::Client::new();
        let foreign = "https://evil.example/manage";

        let error = provider.close(&client, foreign).await.unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        let error = provider
            .top_up_with_headers_for_challenge(
                &client,
                foreign,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        let error = provider
            .top_up_with_headers(
                &client,
                foreign,
                reqwest::header::HeaderMap::new(),
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        let error = provider
            .voucher_credential_with_top_up_for_challenge(
                &client,
                foreign,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                20_000,
                10_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));

        let entry = provider.channels().into_values().next().unwrap();
        assert_eq!((entry.cumulative_amount, entry.deposit), (1_000, 10_000));
        assert!(provider.channels().values().all(|entry| entry.opened));
    }

    #[tokio::test]
    async fn close_refuses_a_channel_stored_for_another_origin_before_signing() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let inner = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider().with_channel_store(inner.clone());
        seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        // The store keeps this channel for https://api.example.com, while
        // the provider holding it in memory is not bound to any origin.
        let mut stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        stored.origin = Some("https://api.example.com".into());
        let at = store::origin_channel_key(&stored.key(), "https://api.example.com");
        inner.set_at(&at, &stored).await.unwrap();
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        *provider.last_challenge.lock().unwrap() = Some(challenge);
        let client = reqwest::Client::new();

        // Nothing listens there: the close is refused before it is signed or sent.
        let error = provider
            .close(&client, "https://evil.example/manage")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{error}");
        assert_eq!(inner.get(&at).await.unwrap(), Some(stored));
    }

    #[tokio::test]
    async fn channel_hint_never_follows_a_redirect() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;
        fn record(seen: &Seen, method: &str, headers: &axum::http::HeaderMap) {
            seen.lock().unwrap().push((
                method.to_owned(),
                headers
                    .get("payment-session")
                    .map(|value| value.to_str().unwrap().to_owned()),
            ));
        }

        let elsewhere = Seen::default();
        let app = axum::Router::new().fallback({
            let seen = elsewhere.clone();
            move |method: axum::http::Method, headers: axum::http::HeaderMap| {
                record(&seen, method.as_str(), &headers);
                async { "ok" }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let service = Seen::default();
        let app = axum::Router::new().fallback({
            let seen = service.clone();
            move |method: axum::http::Method, headers: axum::http::HeaderMap| {
                record(&seen, method.as_str(), &headers);
                let target = target.clone();
                async move {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [(axum::http::header::LOCATION, target)],
                    )
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ws", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        // The caller's client follows redirects.
        let recovered = provider
            .recover_application_websocket_challenge_with_headers(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
            )
            .await
            .unwrap();
        assert_eq!(recovered.id, challenge.id);

        let hinted = service.lock().unwrap().clone();
        assert!(hinted.iter().any(|(method, hint)| method == "GET"
            && hint.as_deref() == Some(channel_id.to_string().as_str())));
        let leaked = elsewhere.lock().unwrap().clone();
        assert!(leaked.iter().all(|(_, hint)| hint.is_none()), "{leaked:?}");
    }

    #[tokio::test]
    async fn channel_hint_uses_the_configured_hint_client_within_the_management_timeout() {
        let seen = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
        let app = axum::Router::new().fallback({
            let seen = seen.clone();
            move |headers: axum::http::HeaderMap| {
                let header = |name: &str| {
                    headers
                        .get(name)
                        .map(|value| value.to_str().unwrap().to_owned())
                };
                seen.lock()
                    .unwrap()
                    .push((header("x-hint-client"), header("payment-session")));
                async {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    "late"
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pay", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-hint-client", "configured".parse().unwrap());
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut provider = make_test_provider().with_hint_client(client);
        provider.management_timeout = std::time::Duration::from_millis(200);

        let started = std::time::Instant::now();
        let error = provider
            .send_hint(
                |client| client.get(&url).header("payment-session", "0xabc"),
                "hint request failed",
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(Some("configured".to_owned()), Some("0xabc".to_owned()))]
        );
    }

    #[tokio::test]
    async fn non_http_payment_contexts_leave_the_provider_unbound() {
        struct Unused;
        impl ManagementTransport for Unused {
            fn send<'a>(
                &'a self,
                _challenge: &'a PaymentChallenge,
                _credential: &'a PaymentCredential,
            ) -> crate::client::ManagementFuture<'a> {
                Box::pin(async { Err(MppError::Http("unused".into())) })
            }
        }

        let provider = make_test_provider();
        let context = |http_client| PaymentContext {
            url: "mcp://tool".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client,
        };
        let challenge = make_test_challenge();
        for result in [
            provider.pay_with_context(&challenge, context(None)).await,
            provider
                .pay_with_management(&challenge, context(None), &Unused)
                .await,
        ] {
            let error = result.unwrap_err();
            assert!(!error.to_string().contains("HTTP origin"), "{error}");
        }
        // HTTP management to a non-HTTP URL is still refused.
        let error = provider
            .pay_with_context(&challenge, context(Some(reqwest::Client::new())))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("require an HTTP origin"));

        // Nothing was bound, so the first HTTP payment still binds.
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
        assert!(provider.bind_origin("https://evil.example/data").is_err());
        // An HTTP context binds and is checked like any request.
        let error = provider
            .pay_with_context(
                &challenge,
                PaymentContext {
                    url: "https://evil.example/data".parse().unwrap(),
                    headers: reqwest::header::HeaderMap::new(),
                    http_client: None,
                },
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
    }

    #[tokio::test]
    async fn foreign_sse_is_rejected_before_signing_or_disclosing_a_channel() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
            payee,
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ));
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();

        let data = serde_json::json!({
            "channelId": channel_id.to_string(),
            "requiredCumulative": "2000",
            "acceptedCumulative": "1000",
            "deposit": "10000",
        })
        .to_string();
        let error = provider
            .stream_event(
                &reqwest::Client::new(),
                "https://evil.example/stream",
                "payment-need-voucher",
                &data,
            )
            .unwrap()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        assert_eq!(provider.cumulative(), 1_000);

        // Restored channels are not hinted to, or primed for, another origin.
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let error = provider
            .recover_application_websocket_challenge_with_headers(
                &reqwest::Client::new(),
                "https://evil.example/ws",
                reqwest::header::HeaderMap::new(),
                &challenge,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"));
        assert!(!provider
            .clone()
            .with_prepaid_requests(1)
            .prime_prepaid("https://evil.example/data", &challenge));
    }

    fn seed_legacy_channel(provider: &TempoSessionProvider, escrow: Address) -> String {
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let key = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 42431);
        let mut entry = make_channel_entry(0x33, 1_000, true);
        entry.escrow_contract = escrow;
        entry.deposit = 1_000_000;
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(entry.channel_id.to_string(), key.clone());
        provider.channels.lock().unwrap().insert(key.clone(), entry);
        key
    }

    fn voucher_cumulative(credential: &PaymentCredential) -> String {
        use crate::protocol::methods::tempo::session::SessionCredentialPayload;
        match credential.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Voucher {
                cumulative_amount, ..
            } => cumulative_amount,
            _ => panic!("expected a voucher"),
        }
    }

    #[tokio::test]
    async fn rolled_back_voucher_does_not_raise_the_next_one() {
        let escrow = Address::repeat_byte(0x99);
        let provider = make_test_provider().with_allow_custom_escrow(true);
        let key = seed_legacy_channel(&provider, escrow);
        for id in ["first", "second", "third"] {
            let mut challenge = make_scoped_challenge(
                Address::repeat_byte(0x11),
                Address::repeat_byte(0x22),
                escrow,
            );
            challenge.id = id.into();
            let credential = provider.pay(&challenge).await.unwrap();
            assert_eq!(voucher_cumulative(&credential), "2000");
            provider
                .rollback_payment(&challenge, &credential)
                .await
                .unwrap();
        }
        let cumulative = provider.channels.lock().unwrap()[&key].cumulative_amount;
        assert_eq!(cumulative, 1_000);
    }

    #[tokio::test]
    async fn rolled_back_precompile_voucher_does_not_raise_the_next_one() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        seed_precompile_channel(&provider, payee, currency, 1_000, 1_000_000);
        for id in ["first", "second", "third"] {
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            challenge.id = id.into();
            let credential = provider.pay(&challenge).await.unwrap();
            assert_eq!(voucher_cumulative(&credential), "2000");
            provider
                .rollback_payment(&challenge, &credential)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn voucher_after_rollback_builds_on_the_committed_cumulative() {
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x99);
        let provider = make_test_provider().with_allow_custom_escrow(true);
        seed_legacy_channel(&provider, escrow);
        let challenge = |id: &str, amount: &str| {
            let mut challenge = make_scoped_challenge(payee, currency, escrow);
            challenge.id = id.into();
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            request["amount"] = serde_json::json!(amount);
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            challenge
        };

        let rejected = challenge("rejected", "1000");
        let credential = provider.pay(&rejected).await.unwrap();
        assert_eq!(voucher_cumulative(&credential), "2000");
        provider
            .rollback_payment(&rejected, &credential)
            .await
            .unwrap();

        // A larger amount builds on the cumulative before the rolled-back voucher.
        let accepted = challenge("accepted", "2500");
        let credential = provider.pay(&accepted).await.unwrap();
        assert_eq!(voucher_cumulative(&credential), "3500");
        provider
            .commit_payment(&accepted, &credential)
            .await
            .unwrap();

        // A committed voucher is built on.
        let next = challenge("next", "1000");
        let credential = provider.pay(&next).await.unwrap();
        assert_eq!(voucher_cumulative(&credential), "4500");
        provider.commit_payment(&next, &credential).await.unwrap();
        assert!(provider.rewound_vouchers.lock().unwrap().is_empty());
        assert!(provider.voucher_advances.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn http_retries_with_new_challenges_reuse_the_cumulative() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::client::fetch::PaymentExt;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x99);
        let provider = make_test_provider().with_allow_custom_escrow(true);
        let key = seed_legacy_channel(&provider, escrow);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let realm = addr.ip().to_string();
        let requests = Arc::new(AtomicUsize::new(0));
        let vouchers: Arc<Mutex<Vec<String>>> = Arc::default();
        let app = {
            let (requests, vouchers) = (requests.clone(), vouchers.clone());
            axum::Router::new().route(
                "/paid",
                axum::routing::get(move |headers: axum::http::HeaderMap| {
                    let (requests, vouchers, realm) =
                        (requests.clone(), vouchers.clone(), realm.clone());
                    async move {
                        if let Some(value) = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                        {
                            let credential =
                                crate::protocol::core::parse_authorization(value).unwrap();
                            vouchers
                                .lock()
                                .unwrap()
                                .push(voucher_cumulative(&credential));
                        }
                        // Every request gets a new Challenge and no Receipt.
                        let mut challenge = make_scoped_challenge(payee, currency, escrow);
                        challenge.id =
                            format!("challenge-{}", requests.fetch_add(1, Ordering::SeqCst));
                        challenge.realm = realm;
                        let header =
                            crate::protocol::core::format_www_authenticate(&challenge).unwrap();
                        (
                            axum::http::StatusCode::PAYMENT_REQUIRED,
                            [(axum::http::header::WWW_AUTHENTICATE, header)],
                        )
                    }
                }),
            )
        };
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let response = reqwest::Client::new()
            .get(format!("http://{addr}/paid"))
            .send_with_payment_policy(&provider, &crate::client::AcceptPaymentPolicy::Always)
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::PAYMENT_REQUIRED);
        assert_eq!(*vouchers.lock().unwrap(), ["2000", "2000", "2000"]);
        let cumulative = provider.channels.lock().unwrap()[&key].cumulative_amount;
        assert_eq!(cumulative, 1_000);
    }

    fn make_test_challenge() -> PaymentChallenge {
        PaymentChallenge::new(
            "test-id",
            "test-realm",
            "tempo",
            "session",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        )
    }

    fn make_scoped_challenge(
        payee: Address,
        currency: Address,
        escrow: Address,
    ) -> PaymentChallenge {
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
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );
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

    #[tokio::test]
    async fn invalidation_requires_chain_confirmation_before_removing_recovery_data() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for deposit in [None, Some(10_000), Some(0)] {
            let mut provider = make_test_provider();
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let entry = provider
                .channels
                .lock()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .clone();
            let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
            let key = stored.key();
            provider.channel_store.set(&stored).await.unwrap();
            let responses = deposit
                .map(channel_state_response)
                .into_iter()
                .collect::<Vec<_>>();
            mock_rpc(
                &mut provider,
                &responses.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            // This path needs only the echoed channel ID, never a new signature.
            let credential = PaymentCredential::new(
                challenge.to_echo(),
                SessionCredentialPayload::Voucher {
                    channel_id: channel_id.to_string(),
                    descriptor: None,
                    settlement_route: None,
                    cumulative_amount: "1000".into(),
                    signature: "0x00".into(),
                },
            );
            let result = provider.invalidate_payment(&challenge, &credential).await;
            let retained = deposit != Some(0);
            assert_eq!(result.is_err(), retained);
            assert_eq!(
                provider.channel_store.get(&key).await.unwrap().is_some(),
                retained
            );
            assert_eq!(!provider.channels().is_empty(), retained);
        }
    }

    #[tokio::test]
    async fn rollback_forgets_pending_open_and_keeps_established_channel() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::protocol::methods::tempo::session::{
            ChannelDescriptor, SessionCredentialPayload,
        };

        let store = Arc::new(MemoryChannelStore::default());
        let mut provider = make_test_provider().with_channel_store(store.clone());
        provider.rpc_chain_id = Arc::new(tokio::sync::OnceCell::new_with(Some(4217)));
        mock_rpc(
            &mut provider,
            &[&channel_state_response(0), &channel_state_response(0)],
        );
        let payer = provider.signer.address();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = B256::repeat_byte(0x33);
        let descriptor = ChannelDescriptor {
            payer: payer.to_string(),
            payee: payee.to_string(),
            operator: Address::ZERO.to_string(),
            token: currency.to_string(),
            salt: B256::repeat_byte(0x44).to_string(),
            authorized_signer: payer.to_string(),
            expiring_nonce_hash: B256::repeat_byte(0x55).to_string(),
        };
        let entry = ChannelEntry {
            channel_id,
            salt: B256::repeat_byte(0x44),
            cumulative_amount: 100,
            deposit: 500_000,
            descriptor: Some(descriptor),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 4217,
            opened: true,
        };
        let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        let store_key = stored.key();
        let runtime_key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            4217,
        );
        let challenge = make_test_challenge();

        store.set(&stored).await.unwrap();
        provider
            .channels
            .lock()
            .unwrap()
            .insert(runtime_key.clone(), entry.clone());
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_string(), runtime_key.clone());
        provider.pending_opens.lock().unwrap().insert(
            channel_id.to_string(),
            PendingOpen {
                payload: None,
                challenge_id: challenge.id.clone(),
                store_key: Some(store_key.clone()),
            },
        );

        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            PaymentCredential::evm_did(4217, &payer.to_string()),
            SessionCredentialPayload::Voucher {
                channel_id: channel_id.to_string(),
                descriptor: None,
                settlement_route: None,
                cumulative_amount: "100".into(),
                signature: "0x00".into(),
            },
        );

        let mut concurrent_challenge = challenge.clone();
        concurrent_challenge.id = "concurrent-voucher".into();
        provider
            .rollback_payment(&concurrent_challenge, &credential)
            .await
            .unwrap();
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);
        assert!(store.get(&store_key).await.unwrap().is_some());

        provider
            .rollback_payment(&challenge, &credential)
            .await
            .unwrap();

        assert!(provider.channels.lock().unwrap().is_empty());
        assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        assert!(store.get(&store_key).await.unwrap().is_none());

        store.set(&stored).await.unwrap();
        provider
            .channels
            .lock()
            .unwrap()
            .insert(runtime_key.clone(), entry);
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_string(), runtime_key);
        provider.pending_opens.lock().unwrap().insert(
            channel_id.to_string(),
            PendingOpen {
                payload: None,
                challenge_id: challenge.id.clone(),
                store_key: Some(store_key.clone()),
            },
        );

        provider.commit_referenced_open(&channel_id.to_string());
        provider
            .rollback_payment(&challenge, &credential)
            .await
            .unwrap();

        assert_eq!(provider.channels.lock().unwrap().len(), 1);
        assert_eq!(provider.channel_id_to_key.lock().unwrap().len(), 1);
        assert!(store.get(&store_key).await.unwrap().is_some());

        provider
            .invalidate_payment(&challenge, &credential)
            .await
            .unwrap();

        assert!(provider.channels.lock().unwrap().is_empty());
        assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        assert!(store.get(&store_key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn on_chain_settlement_resolves_a_pending_open_before_the_next_voucher() {
        use alloy::sol_types::SolValue;
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let mut provider = make_test_provider();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        provider.pending_opens.lock().unwrap().insert(
            channel_id.to_string(),
            PendingOpen {
                payload: None,
                challenge_id: "open".into(),
                store_key: None,
            },
        );
        let settled =
            alloy::primitives::Bytes::from((1_000u128, 10_000u128, 0u64).abi_encode()).to_string();
        mock_rpc(&mut provider, &[&settled]);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

        let credential = provider.pay(&challenge).await.unwrap();
        let payload: SessionCredentialPayload =
            serde_json::from_value(credential.payload.clone()).unwrap();
        assert!(
            matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "2000")
        );
        assert!(provider.pending_opens.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn streamed_acceptance_resolves_a_covered_pending_open() {
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(
            &provider,
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            500,
            1_000,
        );
        let channel = channel_id.to_string();
        provider.pending_opens.lock().unwrap().insert(
            channel.clone(),
            PendingOpen {
                payload: None,
                challenge_id: "open".into(),
                store_key: None,
            },
        );

        assert!(!provider.acknowledge_accepted(&channel, 499).await.unwrap());
        assert!(provider
            .pending_opens
            .lock()
            .unwrap()
            .contains_key(&channel));
        assert!(provider
            .acknowledge_accepted(&channel.to_uppercase().replacen("0X", "0x", 1), 500)
            .await
            .unwrap());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        assert!(!provider.acknowledge_accepted(&channel, 900).await.unwrap());
    }

    // --- send_voucher error paths ---

    #[tokio::test]
    async fn test_voucher_credential_returns_signed_cumulative_voucher() {
        use crate::protocol::methods::tempo::session::SessionCredentialPayload;

        let provider = make_test_provider().with_allow_custom_escrow(true);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x33);
        let channel_id = B256::repeat_byte(0x44);
        let channel_id_hex = channel_id.to_string();

        *provider.last_challenge.lock().unwrap() =
            Some(make_scoped_challenge(payee, currency, escrow));
        let key = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 42431);
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id_hex.clone(), key.clone());
        provider.channels.lock().unwrap().insert(
            key.clone(),
            ChannelEntry {
                channel_id,
                salt: B256::ZERO,
                cumulative_amount: 1000,
                deposit: 10_000,
                escrow_contract: escrow,
                chain_id: 42431,
                opened: true,
                descriptor: None,
                settlement_route: None,
            },
        );

        let credential = provider
            .voucher_credential(&channel_id_hex, 2000)
            .await
            .unwrap();

        match credential.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Voucher {
                channel_id,
                cumulative_amount,
                ..
            } => {
                assert_eq!(channel_id, channel_id_hex);
                assert_eq!(cumulative_amount, "2000");
            }
            other => panic!("expected voucher payload, got {other:?}"),
        }
        assert_eq!(provider.cumulative(), 2000);
    }

    #[tokio::test]
    async fn test_send_voucher_missing_challenge() {
        let provider = make_test_provider();

        let client = reqwest::Client::new();
        let err = provider
            .send_voucher(&client, "https://example.com/pay", "0xdeadbeef", 1000)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            MppError::InvalidConfig(ref msg) if msg.contains("no challenge available")
        ));
    }

    #[tokio::test]
    async fn test_send_voucher_missing_channel_id_mapping() {
        let provider = make_test_provider();
        *provider.last_challenge.lock().unwrap() = Some(make_test_challenge());

        let client = reqwest::Client::new();
        let err = provider
            .send_voucher(&client, "https://example.com/pay", "0xnosuchid", 1000)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            MppError::InvalidConfig(ref msg) if msg.contains("no channel found")
        ));
    }

    #[tokio::test]
    async fn test_send_voucher_rejects_channel_from_different_session() {
        let provider = make_test_provider().with_allow_custom_escrow(true);
        let expected_payee = Address::repeat_byte(0x11);
        let other_payee = Address::repeat_byte(0x22);
        let currency = Address::repeat_byte(0x33);
        let escrow = Address::repeat_byte(0x44);
        let channel_id = B256::repeat_byte(0x55).to_string();

        *provider.last_challenge.lock().unwrap() =
            Some(make_scoped_challenge(expected_payee, currency, escrow));

        let other_key = TempoSessionProvider::channel_key(&other_payee, &currency, &escrow, 42431);
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.clone(), other_key.clone());
        provider.channels.lock().unwrap().insert(
            other_key,
            ChannelEntry {
                channel_id: B256::repeat_byte(0x55),
                salt: B256::ZERO,
                cumulative_amount: 1000,
                deposit: 0,
                descriptor: None,
                settlement_route: None,
                escrow_contract: escrow,
                chain_id: 42431,
                opened: true,
            },
        );

        let client = reqwest::Client::new();
        let err = provider
            .send_voucher(&client, "https://example.com/pay", &channel_id, 2000)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            MppError::InvalidConfig(ref msg) if msg.contains("active session")
        ));
    }

    #[tokio::test]
    async fn need_voucher_skips_the_top_up_a_confirmed_deposit_already_covers() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        // The chain confirms the 2000 the server reports.
        mock_rpc(&mut provider, &[&channel_state_response(2_000)]);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

        // Someone else raised the deposit to 2000. No top-up may be sent, and
        // nothing listens on the management URL to accept one.
        let credential = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_500,
                2_000,
            )
            .await
            .unwrap();

        assert_eq!(credential.payload["cumulativeAmount"], "1500");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 2_000);
    }

    #[tokio::test]
    async fn need_voucher_tops_up_from_the_deposit_the_server_reports() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        mock_rpc(
            &mut provider,
            &[
                &channel_state_response(2_000),
                &channel_state_response(2_000),
                "0x4a817c800",
                "0x5208",
            ],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        // The provider holds the channel from a payment to this origin.
        provider.bind_origin(&url).unwrap();

        let credential = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                2_500,
                2_000,
            )
            .await
            .unwrap();

        // 2500 needs 500 on top of the 2000 the server holds.
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].1["action"], "topUp");
        assert_eq!(posted[0].1["additionalDeposit"], "500");
        assert_eq!(credential.payload["cumulativeAmount"], "2500");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 2_500);
    }

    #[tokio::test]
    async fn need_voucher_ignores_a_server_deposit_the_chain_does_not_confirm() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        // The server reports 5000; the chain holds only the 1000 already
        // known, read before and after the payment lock and for the top-up.
        mock_rpc(
            &mut provider,
            &[
                &channel_state_response(1_000),
                &channel_state_response(1_000),
                &channel_state_response(1_000),
                "0x4a817c800",
                "0x5208",
            ],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        provider.bind_origin(&url).unwrap();

        let credential = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_500,
                5_000,
            )
            .await
            .unwrap();

        // The 1500 voucher tops up 500 from the confirmed 1000; the reported
        // 5000 is never used or stored.
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].1["action"], "topUp");
        assert_eq!(posted[0].1["additionalDeposit"], "500");
        assert_eq!(credential.payload["cumulativeAmount"], "1500");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_500);
    }

    #[tokio::test]
    async fn need_voucher_the_known_deposit_covers_does_not_read_the_chain() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        // No RPC responses: a chain read would fail the voucher.
        let mut provider = make_test_provider();
        mock_rpc(&mut provider, &[]);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 500, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

        // The server reports more than the 1000 known, which covers 900.
        let credential = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                900,
                1_001,
            )
            .await
            .unwrap();

        assert_eq!(credential.payload["cumulativeAmount"], "900");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
    }

    #[tokio::test]
    async fn need_voucher_checks_limits_and_session_before_reading_server_deposit() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        // No RPC responses: any chain read would fail the call differently.
        let mut provider = make_test_provider().with_max_deposit(1_200);
        mock_rpc(&mut provider, &[]);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);

        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let err = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_500,
                5_000,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max_deposit"), "{err}");

        let other = make_scoped_challenge(
            Address::repeat_byte(0x99),
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        );
        let err = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &other,
                &channel_id.to_string(),
                1_100,
                5_000,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("active session"), "{err}");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
    }

    #[tokio::test]
    async fn top_up_retry_reuses_the_signed_transaction() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        for sponsored in [false, true] {
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let mut provider = make_test_provider().with_max_deposit(11_000);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            request["methodDetails"]["feePayer"] = serde_json::json!(sponsored);
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            let mut refreshed = challenge.clone();
            refreshed.id = "refreshed-id".into();
            // Only one signing pass may consume gas-price and gas-estimate RPCs.
            mock_rpc(
                &mut provider,
                &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
            );
            let (url, posted) = management_server(move |id, _| {
                if id != "refreshed-id" {
                    return (
                        StatusCode::PAYMENT_REQUIRED,
                        [("www-authenticate", refreshed.to_header().unwrap())],
                    )
                        .into_response();
                }
                StatusCode::OK.into_response()
            })
            .await;
            // A cached challenge can expire before the management request.
            // Contend the lease so even a memory store needs more than one poll.
            challenge.expires = Some("2020-01-01T00:00:00Z".into());
            provider.bind_origin(&url).unwrap();
            let (key, _) = provider.expected_channel_key(&challenge).unwrap();
            let held = provider.channel_store.acquire(&key).await.unwrap();
            let client = reqwest::Client::new();
            let channel = channel_id.to_string();
            let top_up = provider.top_up_with_headers_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel,
                1_000,
            );
            tokio::pin!(top_up);
            assert!(tokio::time::timeout(Duration::from_millis(30), &mut top_up)
                .await
                .is_err());
            drop(held);
            top_up.await.unwrap();
            let posted = posted.lock().unwrap();
            assert_eq!(posted.len(), 2);
            assert_eq!(posted[0].0, "test-id");
            assert_eq!(posted[1].0, "refreshed-id");
            assert_eq!(posted[0].1, posted[1].1);
            assert_eq!(provider.channels().values().next().unwrap().deposit, 11_000);
        }
    }

    #[tokio::test]
    async fn stalled_top_up_times_out_and_blocks_another_top_up() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_max_deposit(12_000);
        provider.management_timeout = std::time::Duration::from_millis(200);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        // One signing pass: the top-up after the stalled one is never signed.
        mock_rpc(
            &mut provider,
            &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
        );
        let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stalled = axum::Router::new().route(
            "/",
            axum::routing::post({
                let received = received.clone();
                move || {
                    received.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::future::pending::<axum::response::Response>()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, stalled).await.unwrap() });

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            provider.top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                &stalled_url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_000,
            ),
        )
        .await
        .expect("top-up must fail within its deadline")
        .unwrap_err();
        assert!(matches!(
            error,
            MppError::SessionPaymentOutcomeUnknown { .. }
        ));
        assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);

        // The server may still apply the stalled top-up, so the released
        // payment lock does not let another deposit be signed.
        let error = provider
            .top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                &stalled_url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("reconcile the pending payment"));
        assert_eq!(received.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
    }

    #[tokio::test]
    async fn failed_management_top_up_blocks_another_top_up() {
        failed_management_top_up_blocks_another_top_up_on(|| {
            MppError::Http("MCP payment management call failed".into())
        })
        .await;
        failed_management_top_up_blocks_another_top_up_on(|| MppError::UnknownPaymentOutcome {
            reference: Some("req-1".into()),
        })
        .await;
    }

    async fn failed_management_top_up_blocks_another_top_up_on(fail: fn() -> MppError) {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        struct Failing(Arc<Mutex<usize>>, fn() -> MppError);
        impl ManagementTransport for Failing {
            fn send<'a>(
                &'a self,
                _challenge: &'a PaymentChallenge,
                _credential: &'a PaymentCredential,
            ) -> crate::client::ManagementFuture<'a> {
                *self.0.lock().unwrap() += 1;
                let error = (self.1)();
                Box::pin(async move { Err(error) })
            }
        }

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_max_deposit(12_000);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        // One signing pass: the top-up after the failed one is never signed.
        mock_rpc(
            &mut provider,
            &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
        );
        let sends = Arc::new(Mutex::new(0));
        let transport = Failing(sends.clone(), fail);

        let error = provider
            .top_up_with_management(
                &transport,
                "mcp://tool",
                &challenge,
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("management call failed"));

        // The server may have received the credential, so no second deposit is signed.
        let error = provider
            .top_up_with_management(
                &transport,
                "mcp://tool",
                &challenge,
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("reconcile the pending payment"));
        assert_eq!(*sends.lock().unwrap(), 1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
    }

    #[tokio::test]
    async fn unrecorded_top_up_stops_mcp_offer_fallback() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::store::{ChannelStoreError, ChannelStoreResult};
        use crate::mcp::client::McpPayment;

        /// Reads nothing back and refuses every write, so an accepted top-up
        /// cannot be recorded.
        struct ReadOnlyStore;

        #[async_trait::async_trait]
        impl ChannelStore for ReadOnlyStore {
            async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
                Ok(None)
            }

            async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                Err(ChannelStoreError::Io("read-only".into()))
            }

            async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                Err(ChannelStoreError::Io("read-only".into()))
            }

            async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
                Ok(None)
            }

            async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
                Ok(())
            }
        }

        /// Accepts every management credential, as a server that applied the top-up.
        struct Accepting(Arc<Mutex<usize>>);
        impl ManagementTransport for Accepting {
            fn send<'a>(
                &'a self,
                _challenge: &'a PaymentChallenge,
                _credential: &'a PaymentCredential,
            ) -> crate::client::ManagementFuture<'a> {
                *self.0.lock().unwrap() += 1;
                Box::pin(async { Ok(None) })
            }
        }

        /// The fallback charge offer's provider, which must never be asked to pay.
        #[derive(Clone)]
        struct Charge(Arc<Mutex<usize>>);
        impl PaymentProvider for Charge {
            fn supports(&self, method: &str, intent: &str) -> bool {
                method == "tempo" && intent == "charge"
            }
            async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
                *self.0.lock().unwrap() += 1;
                Err(MppError::InvalidConfig("fallback offer was paid".into()))
            }
        }

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut session = make_test_provider().with_channel_store(Arc::new(ReadOnlyStore));
        // The channel's deposit is spent, so the call needs a top-up first.
        let channel_id = seed_precompile_channel(&session, payee, currency, 1_000, 1_000);
        mock_rpc(
            &mut session,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let offer = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let charge_offer = PaymentChallenge::new(
            "charge-offer",
            "test-realm",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
                "amount": "1000",
                "currency": format!("{:#x}", currency),
                "recipient": format!("{:#x}", payee),
                "methodDetails": { "chainId": 42431 }
            }))
            .unwrap(),
        );
        let sends = Arc::new(Mutex::new(0));
        let charges = Arc::new(Mutex::new(0));
        let payment = McpPayment::new(
            crate::client::MultiProvider::new()
                .with(session.clone())
                .with(Charge(charges.clone())),
            PaymentContext {
                // The offers' realm, so the session offer is not refused as cross-realm.
                url: "https://test-realm/mcp".parse().unwrap(),
                headers: reqwest::header::HeaderMap::new(),
                http_client: None,
            },
        );

        let error = payment
            .prepare_with_management(&[offer, charge_offer], &Accepting(sends.clone()))
            .await
            .err()
            .unwrap();

        assert!(
            matches!(error, MppError::SessionPaymentOutcomeUnknown { .. }),
            "{error}"
        );
        assert!(
            error.to_string().contains("could not be recorded"),
            "{error}"
        );
        assert_eq!(*sends.lock().unwrap(), 1);
        assert_eq!(*charges.lock().unwrap(), 0);
        // The accepted deposit is kept in memory, so the channel stays usable
        // and later top-ups are not blocked by the failed store write.
        assert!(!session
            .uncertain_top_ups
            .lock()
            .unwrap()
            .contains(&channel_id));
        let entry = session
            .channels()
            .into_values()
            .find(|entry| entry.channel_id == channel_id)
            .unwrap();
        assert!(entry.deposit > 1_000, "deposit {}", entry.deposit);
    }

    #[tokio::test]
    async fn top_up_error_body_read_is_bounded_by_the_management_deadline() {
        stalled_top_up_error_body(false).await;
    }

    #[tokio::test]
    async fn background_top_up_skips_stalled_error_body() {
        stalled_top_up_error_body(true).await;
    }

    async fn stalled_top_up_error_body(background: bool) {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        use tokio::io::AsyncWriteExt;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        provider.management_timeout = if background {
            Duration::from_secs(60)
        } else {
            Duration::from_millis(200)
        };
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
        );
        // Sends error headers promptly, then never sends the body.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 100000\r\n\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
            drop(socket);
        });

        let error = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let client = reqwest::Client::new();
            let headers = reqwest::header::HeaderMap::new();
            let id = channel_id.to_string();
            if background {
                provider
                    .top_up_in_background(&client, &url, headers, &challenge, &id, 1_000, 10_000)
                    .await
            } else {
                provider
                    .top_up_with_headers_for_challenge(
                        &client, &url, headers, &challenge, &id, 1_000,
                    )
                    .await
                    .map(|_| ())
            }
        })
        .await
        .expect("the error body read must end within the deadline")
        .unwrap_err();
        assert!(
            error.to_string().contains("top-up POST returned 500"),
            "{error}"
        );
        assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
    }

    #[tokio::test]
    async fn top_up_rejects_deposits_above_the_local_cap_before_signing() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider().with_max_deposit(10_000);
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let err = provider
            .top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max_deposit"), "{err}");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
    }

    #[tokio::test]
    async fn concurrent_top_ups_share_the_deposit_cap() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for independent_provider in [false, true] {
            let mut provider = make_test_provider().with_max_deposit(11_000);
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id =
                seed_precompile_channel(&provider, payee, currency, 1_000, 10_000).to_string();
            let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            mock_rpc(
                &mut provider,
                &[
                    &channel_state_response(10_000),
                    "0x4a817c800",
                    "0x5208",
                    &channel_state_response(10_000),
                ],
            );
            let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
            let client = reqwest::Client::new();
            let mut second_provider = provider.clone();
            if independent_provider {
                second_provider.payment_lock = Arc::new(tokio::sync::Mutex::new(()));
                second_provider.channels =
                    Arc::new(Mutex::new(provider.channels.lock().unwrap().clone()));
            }
            let (first, second) = tokio::join!(
                provider.top_up_with_headers_for_challenge(
                    &client,
                    &url,
                    reqwest::header::HeaderMap::new(),
                    &challenge,
                    &channel_id,
                    1_000
                ),
                second_provider.top_up_with_headers_for_challenge(
                    &client,
                    &url,
                    reqwest::header::HeaderMap::new(),
                    &challenge,
                    &channel_id,
                    1_000
                ),
            );
            assert!(first.is_ok());
            assert!(second.unwrap_err().to_string().contains("max_deposit"));
            assert_eq!(posted.lock().unwrap().len(), 1);
            assert_eq!(provider.channels().values().next().unwrap().deposit, 11_000);
        }
    }

    #[tokio::test]
    async fn concurrent_need_vouchers_fund_the_channel_once() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_max_deposit(2_000);
        // Only one signing pass is answered: a second top-up would fail.
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        let client = reqwest::Client::new();
        let channel_id = channel_id.to_string();
        let second = provider.clone();

        let (first, second) = tokio::join!(
            provider.voucher_credential_with_top_up_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_500,
                1_000,
            ),
            second.voucher_credential_with_top_up_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_500,
                1_000,
            ),
        );

        assert_eq!(first.unwrap().payload["cumulativeAmount"], "1500");
        assert_eq!(second.unwrap().payload["cumulativeAmount"], "1500");
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].1["action"], "topUp");
        let deposit = provider.channels().values().next().unwrap().deposit;
        assert!((1_500..=2_000).contains(&deposit), "{deposit}");
    }

    #[tokio::test]
    async fn slow_free_store_keeps_its_turn_on_handoff() {
        use crate::client::tempo::session::store::ChannelStoreResult;
        struct SlowStore(std::sync::atomic::AtomicUsize);
        #[async_trait::async_trait]
        impl ChannelStore for SlowStore {
            async fn acquire(&self, _: &str) -> ChannelStoreResult<Box<dyn ChannelStoreLease>> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                Ok(Box::new(()))
            }
            async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
                Ok(None)
            }
            async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                unreachable!()
            }
            async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                unreachable!()
            }
            async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
                Ok(None)
            }
            async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
                unreachable!()
            }
        }
        let store = Arc::new(SlowStore(Default::default()));
        let provider = make_test_provider().with_channel_store(store.clone());
        let held = provider.payment_lock.lock().await;
        let first = provider.acquire_leases("first");
        tokio::pin!(first);
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut first)
            .await
            .is_err());
        drop(held);
        drop(first.await.unwrap());
        assert_eq!(store.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn queued_payment_keeps_its_turn_when_scope_is_free() {
        let provider = make_test_provider();
        let held = provider.payment_lock.lock().await;
        let first = provider.acquire_leases("first");
        tokio::pin!(first);
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut first)
            .await
            .is_err());
        drop(held);
        // A later request must not overtake the waiter on the handoff poll.
        let later = provider.acquire_leases("later");
        tokio::pin!(later);
        tokio::select! {
            biased;
            lease = &mut first => drop(lease.unwrap()),
            _ = &mut later => panic!("later payment overtook the queued payment"),
        }
        drop(later.await.unwrap());
    }

    #[tokio::test]
    async fn queued_payments_on_distinct_scopes_both_progress() {
        let provider = make_test_provider();
        let process = provider.payment_lock.lock().await;
        let provider = &provider;
        let acquire = |key| async move {
            drop(provider.acquire_leases(key).await.unwrap());
        };
        let release = async {
            tokio::task::yield_now().await;
            drop(process);
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(acquire("first"), acquire("second"), release);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn queued_payment_does_not_reserve_an_idle_store_scope() {
        let provider = make_test_provider();
        let process = provider.payment_lock.lock().await;
        let payment = provider.acquire_leases("idle");
        tokio::pin!(payment);
        let wait = std::time::Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, &mut payment).await.is_err());
        let other = tokio::time::timeout(wait, provider.channel_store.acquire("idle"))
            .await
            .unwrap()
            .unwrap();
        drop(process);
        assert!(tokio::time::timeout(wait, &mut payment).await.is_err());
        assert!(provider.payment_lock.try_lock().is_ok());
        drop(other);
        assert!(tokio::time::timeout(wait, payment).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn stalled_background_read_releases_the_channel_lease() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let provider = TempoSessionProvider::new(
            PrivateKeySigner::random(),
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .unwrap()
        .with_top_up_amount(1_000);
        provider.rpc_chain_id.set(42431).unwrap();
        assert_background_timeout_releases_lease(provider).await;
    }

    #[tokio::test]
    async fn stalled_store_read_releases_the_background_lease() {
        use crate::client::tempo::session::store::ChannelStoreResult;

        struct StalledRead(MemoryChannelStore);
        #[async_trait::async_trait]
        impl ChannelStore for StalledRead {
            async fn acquire(&self, key: &str) -> ChannelStoreResult<Box<dyn ChannelStoreLease>> {
                self.0.acquire(key).await
            }
            async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
                std::future::pending().await
            }
            async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                unreachable!()
            }
            async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                unreachable!()
            }
            async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
                Ok(None)
            }
            async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
                unreachable!()
            }
        }
        let provider = make_test_provider()
            .with_top_up_amount(1_000)
            .with_channel_store(Arc::new(StalledRead(MemoryChannelStore::default())));
        assert_background_timeout_releases_lease(provider).await;
    }

    async fn assert_background_timeout_releases_lease(mut provider: TempoSessionProvider) {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        provider.management_timeout = Duration::from_millis(200);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(3),
            provider.top_up_in_background(
                &reqwest::Client::new(),
                "https://api.example.com",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &id.to_string(),
                1_000,
                500,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            matches!(error, MppError::Http(message) if message.contains("timed out preparing"))
        );
        let _lease =
            tokio::time::timeout(Duration::from_secs(1), provider.channel_store.acquire(&key))
                .await
                .unwrap()
                .unwrap();
        assert!(provider.uncertain_top_ups.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn background_top_up_rechecks_a_shared_stores_reserve_under_lease() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider().with_top_up_amount(1_000);
        let id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        let lease = provider
            .channel_store
            .acquire(&top_up_lease_key(&key))
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let channel_id = id.to_string();
        let background = provider.top_up_in_background(
            &client,
            "https://api.example.com",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_000,
            500,
        );
        tokio::pin!(background);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut background)
                .await
                .is_err()
        );
        // A queued background top-up leaves the scope's payments free: its
        // payment lease and the process lock stay available.
        drop(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                provider.channel_store.acquire(&key),
            )
            .await
            .expect("payment lease must stay free while a top-up waits")
            .unwrap(),
        );
        assert!(provider.payment_lock.try_lock().is_ok());
        let mut entry = provider.channels.lock().unwrap().get(&key).unwrap().clone();
        entry.deposit = 2_000;
        provider.persist_channel(&entry).await.unwrap();
        drop(lease);
        tokio::time::timeout(std::time::Duration::from_secs(2), background)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn background_and_foreground_top_ups_fund_the_channel_once() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_top_up_amount(1_000);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        let client = reqwest::Client::new();
        let channel_id = channel_id.to_string();

        let (background, foreground) = tokio::join!(
            provider.top_up_in_background(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_000,
                500,
            ),
            provider.voucher_credential_with_top_up_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_500,
                1_000,
            ),
        );

        background.unwrap();
        assert_eq!(foreground.unwrap().payload["cumulativeAmount"], "1500");
        assert_eq!(posted.lock().unwrap().len(), 1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 2_000);
    }

    #[tokio::test]
    async fn failed_need_voucher_top_up_is_not_retried() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (url, posted) =
            management_server(|_, _| StatusCode::INTERNAL_SERVER_ERROR.into_response()).await;

        let result = provider
            .voucher_credential_with_top_up_for_challenge(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_500,
                1_000,
            )
            .await;

        assert!(result.is_err());
        assert_eq!(posted.lock().unwrap().len(), 1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
    }

    #[tokio::test]
    async fn background_top_up_reports_only_its_own_deposit_increase() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::{ClientEvent, ClientEventKind, ClientEvents};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let events = ClientEvents::default();
        let amounts = Arc::new(Mutex::new(Vec::new()));
        let seen = amounts.clone();
        let _subscription = events.on(ClientEventKind::Deposit, move |event| {
            if let ClientEvent::Deposit(context) = event {
                seen.lock().unwrap().push((context.amount, context.deposit));
            }
            async {}
        });
        let mut provider = make_test_provider().with_events(events);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let channel_id = channel_id.to_string();
        let prepared = provider
            .prepare_top_up(
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_000,
            )
            .await
            .unwrap();
        assert_eq!(prepared.new_deposit, 2_000);
        let previous = provider.raise_local_deposit(&prepared, &channel_id);
        assert_eq!(previous, Some(1_000));
        // A foreground top-up of 1000 lands while the background one waits to
        // record, and reports its own increase.
        provider
            .channels
            .lock()
            .unwrap()
            .get_mut(&prepared.key)
            .unwrap()
            .deposit = 3_000;

        provider
            .record_top_up("https://api.example.com/", &prepared, previous)
            .await
            .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(*amounts.lock().unwrap(), vec![(1_000, 3_000)]);
    }

    #[tokio::test]
    async fn background_top_up_leaves_a_replacement_channel_deposit_alone() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let channel_id = channel_id.to_string();
        let prepared = provider
            .prepare_top_up(
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_000,
            )
            .await
            .unwrap();
        // Another channel replaced the funded one in the same scope.
        provider
            .channels
            .lock()
            .unwrap()
            .get_mut(&prepared.key)
            .unwrap()
            .channel_id = B256::repeat_byte(0x99);

        assert_eq!(provider.raise_local_deposit(&prepared, &channel_id), None);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
    }

    #[tokio::test]
    async fn funding_wait_ends_at_challenge_expiry_and_is_per_scope() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        // A stalled top-up, such as a background one, holds this scope's funding lock.
        let _stalled = provider
            .acquire_funding_lock(&key, &challenge)
            .await
            .unwrap();

        // Other payment scopes still fund.
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            provider.acquire_funding_lock("other-scope", &challenge),
        )
        .await
        .expect("another scope's funding lock must be free")
        .unwrap();

        let expires = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(300))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let expiring = challenge.clone().with_expires(expires);
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            provider.top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &expiring,
                &channel_id.to_string(),
                1_000,
            ),
        )
        .await
        .expect("the funding wait must end when the challenge expires")
        .unwrap_err();
        assert!(matches!(error, MppError::PaymentExpired(_)), "{error}");
    }

    #[tokio::test]
    async fn top_up_reconciles_stored_and_on_chain_deposits() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for (stored_deposit, chain_deposit) in [(10_900, 10_000), (10_000, 10_900)] {
            let mut provider = make_test_provider().with_max_deposit(11_000);
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let entry = provider
                .channels
                .lock()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .clone();
            let mut stored = TempoSessionProvider::stored_entry(&entry).unwrap();
            stored.deposit = stored_deposit;
            provider.bind_origin("http://127.0.0.1:1/").unwrap();
            provider.channel_store.set(&stored).await.unwrap();
            mock_rpc(&mut provider, &[&channel_state_response(chain_deposit)]);
            let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let error = provider
                .top_up_with_headers_for_challenge(
                    &reqwest::Client::new(),
                    "http://127.0.0.1:1/",
                    reqwest::header::HeaderMap::new(),
                    &challenge,
                    &channel_id.to_string(),
                    200,
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("max_deposit"), "{error}");
        }
    }

    #[tokio::test]
    async fn top_up_rejects_a_refreshed_signing_mode() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        for sponsored in [false, true] {
            let mut provider = make_test_provider();
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            let mut request: serde_json::Value = challenge.request.decode().unwrap();
            request["methodDetails"]["feePayer"] = serde_json::json!(sponsored);
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            let mut refreshed = challenge.clone();
            request["methodDetails"]["feePayer"] = serde_json::json!(!sponsored);
            refreshed.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
            mock_rpc(
                &mut provider,
                &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
            );
            let (url, posted) = management_server(move |_, _| {
                (
                    StatusCode::PAYMENT_REQUIRED,
                    [("www-authenticate", refreshed.to_header().unwrap())],
                )
                    .into_response()
            })
            .await;
            let error = provider
                .top_up_with_headers_for_challenge(
                    &reqwest::Client::new(),
                    &url,
                    reqwest::header::HeaderMap::new(),
                    &challenge,
                    &channel_id.to_string(),
                    1_000,
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("signing mode"), "{error}");
            assert_eq!(posted.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn contextual_top_up_preserves_redirect_policy_and_strips_connection_headers() {
        use axum::{
            http::{HeaderMap, StatusCode},
            routing::post,
            Router,
        };
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let received = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route(
                "/",
                post({
                    let received = received.clone();
                    move |headers: HeaderMap| {
                        received.lock().unwrap().push(headers);
                        async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/internal")]) }
                    }
                }),
            )
            .route(
                "/internal",
                post(|| async {
                    panic!("management redirect must not be followed");
                    #[allow(unreachable_code)]
                    StatusCode::OK
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for configured in [false, true] {
            let mut provider = make_test_provider().with_max_deposit(2_000);
            let payee = Address::repeat_byte(0x11);
            let currency = Address::repeat_byte(0x22);
            seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
            let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            mock_rpc(
                &mut provider,
                &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
            );
            let mut headers = HeaderMap::new();
            for (name, value) in [
                ("proxy-authorization", "private"),
                ("connection", "x-hop"),
                ("x-hop", "private"),
                ("x-routing", "preserved"),
                ("host", "paid.example.test"),
            ] {
                headers.insert(
                    reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let error = provider
                .pay_with_context(
                    &challenge,
                    PaymentContext {
                        url: url.parse().unwrap(),
                        headers,
                        http_client: configured.then_some(client),
                    },
                )
                .await
                .unwrap_err();
            if configured {
                assert!(error.to_string().contains("307"), "{error}");
                let received = received.lock().unwrap();
                assert_eq!(received.len(), 1);
                assert_eq!(received[0]["x-routing"], "preserved");
                assert_eq!(received[0]["host"], "paid.example.test");
                for name in ["proxy-authorization", "connection", "x-hop"] {
                    assert!(!received[0].contains_key(name));
                }
            } else {
                assert!(
                    error.to_string().contains("exceeds channel deposit"),
                    "{error}"
                );
                assert!(received.lock().unwrap().is_empty());
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn application_top_up_reuses_its_existing_channel_lease() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider().with_max_deposit(2_000);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        let client = reqwest::Client::new();
        let credential = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            provider.application_websocket_credential_with_top_up(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(credential.payload["cumulativeAmount"], "2000");
        assert_eq!(posted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn management_requests_answer_the_refreshed_challenge() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider();
        mock_rpc(&mut provider, &[&channel_state_response(0)]);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let expired = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        *provider.last_challenge.lock().unwrap() = Some(expired.clone());
        let mut refreshed = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        refreshed.id = "refreshed-id".into();

        // The server no longer accepts the challenge the session started with.
        let (url, posted) = management_server(move |challenge_id, payload| {
            if challenge_id != "refreshed-id" {
                return (
                    StatusCode::PAYMENT_REQUIRED,
                    [("www-authenticate", refreshed.to_header().unwrap())],
                )
                    .into_response();
            }
            if payload["action"] == "close" {
                let receipt = close_receipt(challenge_id, payload);
                return (StatusCode::OK, [("payment-receipt", receipt)]).into_response();
            }
            StatusCode::OK.into_response()
        })
        .await;
        let client = reqwest::Client::new();
        let attempts = |action: &str| -> Vec<String> {
            posted
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, payload)| payload["action"] == action)
                .map(|(challenge_id, _)| challenge_id.clone())
                .collect()
        };

        provider
            .send_voucher(&client, &url, &channel_id.to_string(), 2_000)
            .await
            .unwrap();
        assert_eq!(attempts("voucher"), ["test-id", "refreshed-id"]);

        // The accepted challenge is remembered, so the next voucher needs one request.
        provider
            .send_voucher(&client, &url, &channel_id.to_string(), 3_000)
            .await
            .unwrap();
        assert_eq!(attempts("voucher").len(), 3);

        *provider.last_challenge.lock().unwrap() = Some(expired);
        assert!(provider.close(&client, &url).await.unwrap().is_some());
        assert_eq!(attempts("close"), ["test-id", "refreshed-id"]);
        assert!(provider.channels().is_empty());
    }

    #[tokio::test]
    async fn management_requests_refuse_a_refreshed_challenge_for_another_scope() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
            payee,
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ));
        let other_payee = make_scoped_challenge(
            Address::repeat_byte(0x77),
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        );
        let (url, posted) = management_server(move |_, _| {
            (
                StatusCode::PAYMENT_REQUIRED,
                [("www-authenticate", other_payee.to_header().unwrap())],
            )
                .into_response()
        })
        .await;
        let client = reqwest::Client::new();

        let err = provider
            .send_voucher(&client, &url, &channel_id.to_string(), 2_000)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("active session"), "{err}");

        let err = provider.close(&client, &url).await.unwrap_err();
        assert!(err.to_string().contains("active session"), "{err}");

        // Nothing was signed for the other payee's challenge.
        assert_eq!(posted.lock().unwrap().len(), 2);
        assert_eq!(provider.channels().len(), 1);
    }

    #[tokio::test]
    async fn send_voucher_tops_up_before_exceeding_the_deposit() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_max_deposit(2_000);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
            payee,
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ));
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;

        provider
            .send_voucher(
                &reqwest::Client::new(),
                &url,
                &channel_id.to_string(),
                1_500,
            )
            .await
            .unwrap();

        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].1["action"], "topUp");
        assert_eq!(posted[0].1["additionalDeposit"], "500");
        assert_eq!(posted[1].1["action"], "voucher");
        assert_eq!(posted[1].1["cumulativeAmount"], "1500");
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_500);
    }

    /// Without `max_deposit` the deposit is the only limit on what a server
    /// can ask for, so `send_voucher` does not raise it.
    #[tokio::test]
    async fn send_voucher_does_not_top_up_without_max_deposit() {
        use axum::{http::StatusCode, response::IntoResponse};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider();
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
            payee,
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ));
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;

        let err = provider
            .send_voucher(
                &reqwest::Client::new(),
                &url,
                &channel_id.to_string(),
                1_500,
            )
            .await
            .unwrap_err();

        assert!(err.to_string().contains("exceeds channel deposit"), "{err}");
        assert!(posted.lock().unwrap().is_empty());
        assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
    }

    // --- close early-return paths ---

    #[tokio::test]
    async fn test_close_no_challenge_returns_none() {
        let provider = make_test_provider();

        let client = reqwest::Client::new();
        let result = provider.close(&client, "https://example.com/pay").await;

        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_close_no_open_channel_returns_none() {
        let provider = make_test_provider();
        *provider.last_challenge.lock().unwrap() = Some(make_test_challenge());

        let client = reqwest::Client::new();
        let result = provider.close(&client, "https://example.com/pay").await;

        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[tokio::test]
    async fn management_lease_preserves_a_fresh_challenges_queue_window() {
        let mut provider = make_test_provider();
        provider.management_timeout = Duration::from_millis(10);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        )
        .with_expires(
            (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        );
        let held = provider.payment_lock.lock().await;
        let leases = provider.acquire_management_leases("scope", &challenge);
        tokio::pin!(leases);
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut leases)
            .await
            .is_err());
        drop(held);
        drop(leases.await.unwrap());
    }

    #[tokio::test]
    async fn close_waits_for_leases_after_cached_challenge_expiry() {
        struct Unused;
        impl ManagementTransport for Unused {
            fn send<'a>(
                &'a self,
                _: &'a PaymentChallenge,
                _: &'a PaymentCredential,
            ) -> crate::client::ManagementFuture<'a> {
                panic!("no channel is open for this challenge")
            }
        }

        let provider = make_test_provider().with_allow_custom_escrow(true);
        let mut challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        challenge.expires = Some("2020-01-01T00:00:00Z".into());
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        *provider.last_challenge.lock().unwrap() = Some(challenge);
        let store = provider.channel_store.acquire(&key).await.unwrap();
        let process = provider.payment_lock.clone().lock_owned().await;
        let close = provider.close_with(&Unused);
        tokio::pin!(close);
        let wait = std::time::Duration::from_millis(25);
        assert!(tokio::time::timeout(wait, &mut close).await.is_err());
        drop(store);
        assert!(tokio::time::timeout(wait, &mut close).await.is_err());
        drop(process);
        assert!(close.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_close_ignores_unrelated_open_channel() {
        let provider = make_test_provider().with_allow_custom_escrow(true);
        let expected_payee = Address::repeat_byte(0x11);
        let other_payee = Address::repeat_byte(0x22);
        let currency = Address::repeat_byte(0x33);
        let escrow = Address::repeat_byte(0x44);

        *provider.last_challenge.lock().unwrap() =
            Some(make_scoped_challenge(expected_payee, currency, escrow));

        let other_key = TempoSessionProvider::channel_key(&other_payee, &currency, &escrow, 42431);
        provider.channels.lock().unwrap().insert(
            other_key,
            ChannelEntry {
                channel_id: B256::repeat_byte(0x66),
                salt: B256::ZERO,
                cumulative_amount: 1000,
                deposit: 0,
                descriptor: None,
                settlement_route: None,
                escrow_contract: escrow,
                chain_id: 42431,
                opened: true,
            },
        );

        let client = reqwest::Client::new();
        let result = provider.close(&client, "https://example.com/pay").await;

        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    // --- cumulative() behavior ---
    // Note: send_voucher's cumulative update cannot be integration-tested without
    // a mock HTTP server because the update is written back to the registry only
    // after payload creation, and the method then POSTs to a URL which would fail.

    #[test]
    fn test_cumulative_reflects_channel_state() {
        let provider = make_test_provider();
        provider
            .channels
            .lock()
            .unwrap()
            .insert("key".to_string(), make_channel_entry(0xAB, 1000, true));

        assert_eq!(provider.cumulative(), 1000);

        provider
            .channels
            .lock()
            .unwrap()
            .get_mut("key")
            .unwrap()
            .cumulative_amount = 2000;

        assert_eq!(provider.cumulative(), 2000);
    }

    #[test]
    fn test_cumulative_does_not_decrease() {
        let provider = make_test_provider();
        provider
            .channels
            .lock()
            .unwrap()
            .insert("key".to_string(), make_channel_entry(0x01, 5000, true));

        assert_eq!(provider.cumulative(), 5000);

        // Lowering cumulative_amount in the entry still reflects the stored value;
        // the "never decrease" invariant is enforced by send_voucher (line 219),
        // not by cumulative() itself.
        provider
            .channels
            .lock()
            .unwrap()
            .get_mut("key")
            .unwrap()
            .cumulative_amount = 3000;

        assert_eq!(provider.cumulative(), 3000);
    }

    #[test]
    fn test_cumulative_returns_first_opened_channel_only() {
        let provider = make_test_provider();
        {
            let mut channels = provider.channels.lock().unwrap();
            channels.insert("key-a".to_string(), make_channel_entry(0x01, 5000, true));
            channels.insert("key-b".to_string(), make_channel_entry(0x02, 9000, true));
        }

        let cum = provider.cumulative();
        // cumulative() returns the first opened channel it finds (HashMap iteration
        // order), not a sum. Verify it returns one of the two values.
        assert!(
            cum == 5000 || cum == 9000,
            "expected cumulative to be one channel's value, got: {cum}"
        );
    }

    #[test]
    fn test_channel_registry_multiple_channels() {
        let provider = make_test_provider();
        {
            let mut channels = provider.channels.lock().unwrap();
            channels.insert("key-a".to_string(), make_channel_entry(0x01, 5000, true));
            channels.insert("key-b".to_string(), make_channel_entry(0x02, 3000, false));
        }

        assert_eq!(provider.channels().len(), 2);
        assert_eq!(
            provider.cumulative(),
            5000,
            "cumulative should only count the opened channel"
        );
    }

    #[test]
    fn parse_operator_handles_missing_present_and_malformed() {
        // Missing methodDetails → ZERO.
        let req = SessionRequest::default();
        assert_eq!(
            TempoSessionProvider::parse_operator(&req).unwrap(),
            Address::ZERO
        );

        // Present → parsed.
        let op = Address::repeat_byte(0x42);
        let req = SessionRequest {
            method_details: Some(serde_json::json!({ "operator": op.to_string() })),
            ..Default::default()
        };
        assert_eq!(TempoSessionProvider::parse_operator(&req).unwrap(), op);

        // Malformed string and non-string → error.
        for v in [serde_json::json!("not-an-address"), serde_json::json!(42)] {
            let req = SessionRequest {
                method_details: Some(serde_json::json!({ "operator": v })),
                ..Default::default()
            };
            assert!(TempoSessionProvider::parse_operator(&req).is_err());
        }
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn pay_branches_to_precompile_voucher_for_existing_precompile_channel() {
        use alloy::signers::local::PrivateKeySigner;
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::channel_ops::{build_channel_descriptor, ChannelEntry};
        use crate::protocol::core::{Base64UrlJson, PaymentChallenge};
        use crate::protocol::methods::tempo::precompile_voucher::{
            compute_precompile_channel_id, sign_precompile_voucher,
        };

        let signer = PrivateKeySigner::random();
        let payer = signer.address();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let operator = Address::repeat_byte(0x33);
        let salt = B256::repeat_byte(0xab);
        let authorized_signer = payer;
        let chain_id = 42431u64;
        let expiring_nonce_hash = B256::repeat_byte(0xcd);

        let channel_id = compute_precompile_channel_id(
            payer,
            payee,
            operator,
            currency,
            salt,
            authorized_signer,
            expiring_nonce_hash,
            chain_id,
        );
        let descriptor = build_channel_descriptor(
            payer,
            payee,
            operator,
            currency,
            salt,
            authorized_signer,
            expiring_nonce_hash,
        );

        let mut provider =
            TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
        provider.rpc_chain_id.set(chain_id).unwrap();
        let unsettled = channel_state_response(10_000);
        mock_rpc(&mut provider, &[&unsettled, &unsettled, &unsettled]);

        // Pre-seed an open precompile channel under the registry key.
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
        );
        provider.channels.lock().unwrap().insert(
            key.clone(),
            ChannelEntry {
                channel_id,
                salt,
                cumulative_amount: 1_000,
                deposit: 10_000,
                descriptor: Some(descriptor.clone()),
                settlement_route: None,
                escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
                chain_id,
                opened: true,
            },
        );
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_string(), key.clone());

        let req = SessionRequest {
            amount: "500".to_string(),
            currency: currency.to_string(),
            recipient: Some(payee.to_string()),
            method_details: Some(serde_json::json!({
                "chainId": chain_id,
                "escrowContract": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                "operator": operator.to_string(),
            })),
            ..Default::default()
        };
        let challenge = PaymentChallenge::new(
            "test-challenge",
            "rpc.example.com",
            crate::protocol::methods::tempo::METHOD_NAME,
            crate::protocol::methods::tempo::INTENT_SESSION,
            Base64UrlJson::from_typed(&req).unwrap(),
        );

        // A cancelled open retains its descriptor and amount, but cannot authorize
        // a larger voucher until a receipt or recovery snapshot reconciles it.
        let entry = provider.channels.lock().unwrap().get(&key).unwrap().clone();
        provider.persist_channel(&entry).await.unwrap();
        let store_key = TempoSessionProvider::store_key(&entry).unwrap();
        provider.pending_opens.lock().unwrap().insert(
            channel_id.to_string(),
            PendingOpen {
                payload: None,
                challenge_id: challenge.id.clone(),
                store_key: store_key.clone(),
            },
        );
        let pending_credential = PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0xpending"),
        );
        provider.persist_channel(&entry).await.unwrap();
        provider.abandon_payment(&challenge, &pending_credential);
        let error = provider
            .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 1500)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("settlement reconciliation"));
        let mut restarted = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com")
            .unwrap()
            .with_channel_store(provider.channel_store.clone());
        mock_rpc(&mut restarted, &["0xa5bf", &channel_state_response(10_000)]);
        let retry = restarted.pay(&challenge).await.unwrap();
        let payload: SessionCredentialPayload =
            serde_json::from_value(retry.payload.clone()).unwrap();
        assert!(
            matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "1000")
        );
        restarted.abandon_payment(&challenge, &retry);
        assert!(restarted
            .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 1500)
            .await
            .is_err());
        for _ in 0..2 {
            let retry = provider.pay(&challenge).await.unwrap();
            let payload: SessionCredentialPayload =
                serde_json::from_value(retry.payload.clone()).unwrap();
            assert!(
                matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "1000")
            );
            provider.abandon_payment(&challenge, &retry);
        }
        let mut forged_request = req.clone();
        let mut forged_descriptor = descriptor.clone();
        forged_descriptor.payer = Address::repeat_byte(0xee).to_string();
        forged_request.method_details.as_mut().unwrap()["sessionSnapshot"] = serde_json::json!({
            "acceptedCumulative": "1000", "chainId": chain_id, "channelId": channel_id.to_string(),
            "deposit": "10000", "descriptor": forged_descriptor, "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "requiredCumulative": "1500", "settled": "0", "spent": "1000"
        });
        let mut forged_challenge = challenge.clone();
        forged_challenge.request = Base64UrlJson::from_typed(&forged_request).unwrap();
        assert!(provider.pay(&forged_challenge).await.is_err());
        forged_request.method_details.as_mut().unwrap()["sessionSnapshot"]["descriptor"] =
            serde_json::to_value(&descriptor).unwrap();
        forged_request.method_details.as_mut().unwrap()["sessionSnapshot"]["channelId"] =
            serde_json::json!(B256::repeat_byte(0xef).to_string());
        forged_challenge.request = Base64UrlJson::from_typed(&forged_request).unwrap();
        assert!(provider
            .pay(&forged_challenge)
            .await
            .unwrap_err()
            .to_string()
            .contains("does not match pending channel"));
        assert!(provider
            .pending_opens
            .lock()
            .unwrap()
            .contains_key(&channel_id.to_string()));
        let retained = provider.channels.lock().unwrap().get(&key).unwrap().clone();
        assert_eq!(retained.cumulative_amount, 1_000);
        assert_eq!(retained.descriptor, Some(descriptor.clone()));
        let stored = provider
            .channel_store
            .get(&store_key.clone().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.cumulative_amount, 1_000);
        let retry = provider.pay(&challenge).await.unwrap();
        provider.commit_payment(&challenge, &retry).await.unwrap();
        assert!(provider
            .channel_store
            .get(&store_key.clone().unwrap())
            .await
            .unwrap()
            .unwrap()
            .pending_open
            .is_none());

        let credential = provider.pay(&challenge).await.expect("pay succeeds");
        assert_eq!(provider.pending_payment_leases.lock().unwrap().len(), 1);

        // Expected: precompile EIP-712 voucher signed over cumulative 1500.
        let expected_sig = sign_precompile_voucher(&signer, channel_id, 1_500, chain_id)
            .await
            .unwrap();
        let expected_hex = alloy::hex::encode_prefixed(&expected_sig);

        match credential
            .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
            .unwrap()
        {
            crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
                signature,
                cumulative_amount,
                channel_id: cid,
                descriptor: actual_descriptor,
                ..
            } => {
                assert_eq!(cumulative_amount, "1500");
                assert_eq!(cid, channel_id.to_string());
                assert_eq!(
                    serde_json::to_value(actual_descriptor).unwrap(),
                    serde_json::to_value(Some(descriptor.clone())).unwrap()
                );
                assert_eq!(
                    signature, expected_hex,
                    "voucher must use precompile EIP-712 domain"
                );
            }
            other => panic!("expected voucher payload, got {other:?}"),
        }
        provider.abandon_payment(&challenge, &credential);
        assert!(provider.pending_payment_leases.lock().unwrap().is_empty());

        provider
            .channels
            .lock()
            .unwrap()
            .get_mut(&key)
            .unwrap()
            .cumulative_amount = 9_500;
        let socket_credential = provider
            .application_websocket_credential(&challenge)
            .await
            .expect("socket authorization satisfies its opening challenge");
        match socket_credential
            .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
            .unwrap()
        {
            crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
                cumulative_amount,
                ..
            } => assert_eq!(cumulative_amount, "10000"),
            other => panic!("expected voucher payload, got {other:?}"),
        }
        provider
            .commit_payment(&challenge, &socket_credential)
            .await
            .unwrap();

        let close_amount = 1_200;
        let expected_close_sig =
            sign_precompile_voucher(&signer, channel_id, close_amount, chain_id)
                .await
                .unwrap();
        let expected_close_hex = alloy::hex::encode_prefixed(&expected_close_sig);
        let close = provider
            .close_credential_at(&channel_id.to_string(), close_amount)
            .await
            .expect("close credential succeeds");
        match close
            .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
            .unwrap()
        {
            crate::protocol::methods::tempo::session::SessionCredentialPayload::Close {
                channel_id: actual_channel_id,
                descriptor: actual_descriptor,
                cumulative_amount,
                signature,
                ..
            } => {
                assert_eq!(actual_channel_id, channel_id.to_string());
                assert_eq!(actual_descriptor, Some(descriptor));
                assert_eq!(cumulative_amount, close_amount.to_string());
                assert_eq!(signature, expected_close_hex);
            }
            other => panic!("expected close payload, got {other:?}"),
        }

        let error = provider
            .close_credential_at(&channel_id.to_string(), 10_001)
            .await
            .expect_err("close amount above the voucher ceiling must fail");
        assert!(error
            .to_string()
            .contains("exceeds locally authorized cumulative amount"));
    }

    #[tokio::test]
    async fn pay_enforces_max_deposit_on_every_voucher() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let provider = make_test_provider().with_max_deposit(1_200);
        // The channel holds a larger deposit than this provider may authorize.
        seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(
            err.to_string().contains("exceeds local max_deposit"),
            "{err}"
        );
        assert_eq!(provider.cumulative(), 1_000);
    }

    #[tokio::test]
    async fn pay_enforces_max_deposit_on_a_recovered_legacy_channel() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use alloy::sol_types::SolValue;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x33);
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_max_deposit(1_200);
        let payer = provider.signer.address();
        let asserter = Asserter::new();
        let on_chain = (
            false,
            0u64,
            payer,
            payee,
            currency,
            Address::ZERO,
            10_000u128,
            1_000u128,
        );
        asserter.push_success(&alloy::primitives::Bytes::from(on_chain.abi_encode()));
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = PaymentChallenge::new(
            "test-id",
            "test-realm",
            "tempo",
            "session",
            crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
                "amount": "1000",
                "currency": format!("{currency:#x}"),
                "recipient": format!("{payee:#x}"),
                "methodDetails": {
                    "escrowContract": format!("{escrow:#x}"),
                    "channelId": B256::repeat_byte(0x44).to_string(),
                    "chainId": 42431
                }
            }))
            .unwrap(),
        );

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(
            err.to_string().contains("exceeds local max_deposit"),
            "{err}"
        );
        assert!(provider.channels().is_empty());
    }

    #[tokio::test]
    async fn pay_does_not_resume_a_legacy_channel_that_cannot_cover_the_request() {
        use alloy::sol_types::SolValue;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x33);

        // 500 of the deposit are left; the amount of the second request does
        // not even fit the voucher type.
        for amount in [1_000, u128::MAX] {
            let mut provider = make_test_provider().with_allow_custom_escrow(true);
            let payer = provider.signer.address();
            let on_chain = (
                false,
                0u64,
                payer,
                payee,
                currency,
                Address::ZERO,
                1_500u128,
                1_000u128,
            );
            let on_chain = alloy::primitives::Bytes::from(on_chain.abi_encode()).to_string();
            mock_rpc(&mut provider, &[&on_chain]);
            let challenge = PaymentChallenge::new(
                "test-id",
                "test-realm",
                "tempo",
                "session",
                crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
                    "amount": amount.to_string(),
                    "currency": format!("{currency:#x}"),
                    "recipient": format!("{payee:#x}"),
                    "methodDetails": {
                        "escrowContract": format!("{escrow:#x}"),
                        "channelId": B256::repeat_byte(0x44).to_string(),
                        "chainId": 42431
                    }
                }))
                .unwrap(),
            );

            // No deposit is configured, so falling through to a new channel
            // fails instead of signing a voucher above the deposit.
            let err = provider.pay(&challenge).await.unwrap_err();

            assert!(err.to_string().contains("No deposit amount"), "{err}");
            assert!(provider.channels().is_empty());
        }
    }

    #[tokio::test]
    async fn abandoned_legacy_open_retries_without_increasing_authorization() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x33);
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        use alloy::sol_types::SolValue;
        let state = alloy::primitives::Bytes::from(
            (
                false,
                0u64,
                Address::ZERO,
                Address::ZERO,
                Address::ZERO,
                Address::ZERO,
                0u128,
                0u128,
            )
                .abi_encode(),
        )
        .to_string();
        for _ in 0..3 {
            asserter.push_success(&state);
        }
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(payee, currency, escrow);

        let credential = provider.pay(&challenge).await.unwrap();

        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Open { .. }
        ));
        assert_eq!(provider.channels().len(), 1);
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

        let channel = provider.channels().values().next().unwrap().clone();
        provider.abandon_payment(&challenge, &credential);
        for _ in 0..2 {
            let retry = provider.pay(&challenge).await.unwrap();
            assert_eq!(retry.payload, credential.payload);
            provider.abandon_payment(&challenge, &retry);
        }
        let retry = provider.pay(&challenge).await.unwrap();
        provider.commit_payment(&challenge, &retry).await.unwrap();
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        let next = provider.pay(&challenge).await.unwrap();
        assert!(
            matches!(next.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { cumulative_amount, .. }
            if cumulative_amount.parse::<u128>().unwrap() > channel.cumulative_amount)
        );
        provider.abandon_payment(&challenge, &next);
    }

    #[tokio::test]
    async fn expired_open_is_replaced_only_after_chain_proves_it_unfunded() {
        use alloy::{
            providers::{mock::Asserter, ProviderBuilder},
            sol_types::SolValue,
        };
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        for native in [false, true] {
            for (timestamp, deposit, replace) in [(1, 0, false), (2, 10_000, false), (2, 0, true)] {
                let escrow = if native {
                    TIP20_CHANNEL_RESERVE_ADDRESS
                } else {
                    Address::repeat_byte(0x33)
                };
                let mut provider = make_test_provider()
                    .with_allow_custom_escrow(true)
                    .with_default_deposit(10_000);
                let asserter = Asserter::new();
                asserter.push_success(&"0x4a817c800");
                if native {
                    asserter.push_success(&"0x5208");
                }
                provider.rpc_provider = ProviderBuilder::<_, _, TempoNetwork>::default()
                    .connect_mocked_client(asserter);
                let challenge = make_scoped_challenge(
                    Address::repeat_byte(0x11),
                    Address::repeat_byte(0x22),
                    escrow,
                );
                let credential = provider.pay(&challenge).await.unwrap();
                provider.abandon_payment(&challenge, &credential);
                let (key, entry) = provider.channels().into_iter().next().unwrap();

                let unavailable = Asserter::new();
                unavailable.push_success(&serde_json::Value::Null);
                provider.rpc_provider = ProviderBuilder::<_, _, TempoNetwork>::default()
                    .connect_mocked_client(unavailable);
                assert!(matches!(
                    provider.reconcile_expired_open(&key, &entry, 1).await,
                    Err(MppError::SessionPaymentOutcomeUnknown { .. })
                ));
                assert!(provider
                    .pending_opens
                    .lock()
                    .unwrap()
                    .contains_key(&entry.channel_id.to_string()));
                assert_eq!(provider.channels().len(), 1);

                let header = tempo_alloy::rpc::TempoHeaderResponse {
                    inner: alloy::rpc::types::Header {
                        hash: B256::repeat_byte(0xee),
                        inner: tempo_alloy::primitives::TempoHeader {
                            inner: alloy::consensus::Header {
                                number: 100,
                                timestamp,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        total_difficulty: None,
                        size: None,
                    },
                    timestamp_millis: timestamp * 1000,
                };
                let block: alloy::rpc::types::Block<serde_json::Value, _> =
                    alloy::rpc::types::Block::empty(header);
                let asserter = Asserter::new();
                asserter.push_success(&block);
                if timestamp > 1 {
                    let state = if native {
                        channel_state_response(deposit)
                    } else {
                        alloy::primitives::Bytes::from(
                            (
                                false,
                                0u64,
                                Address::ZERO,
                                Address::ZERO,
                                Address::ZERO,
                                Address::ZERO,
                                deposit,
                                0u128,
                            )
                                .abi_encode(),
                        )
                        .to_string()
                    };
                    asserter.push_success(&state);
                }
                if replace {
                    asserter.push_success(&"0x4a817c800");
                    if native {
                        asserter.push_success(&"0x5208");
                    }
                }
                provider.rpc_provider = ProviderBuilder::<_, _, TempoNetwork>::default()
                    .connect_mocked_client(asserter);
                assert_eq!(
                    provider
                        .reconcile_expired_open(&key, &entry, 1)
                        .await
                        .unwrap(),
                    replace
                );
                if replace {
                    assert!(provider.channels().is_empty());
                    assert!(provider.pending_opens.lock().unwrap().is_empty());
                    let retry = provider.pay(&challenge).await.unwrap();
                    assert_ne!(
                        TempoSessionProvider::credential_channel_id(&retry),
                        TempoSessionProvider::credential_channel_id(&credential)
                    );
                    assert!(matches!(
                        retry.payload_as::<SessionCredentialPayload>().unwrap(),
                        SessionCredentialPayload::Open { .. }
                    ));
                    provider.abandon_payment(&challenge, &retry);
                } else {
                    assert_eq!(provider.channels().len(), 1);
                    let pending = provider.pending_opens.lock().unwrap();
                    assert_eq!(
                        pending
                            .get(&entry.channel_id.to_string())
                            .unwrap()
                            .payload
                            .is_some(),
                        timestamp <= 1
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn abandoned_native_open_replays_the_signed_transaction() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        for _ in 0..4 {
            asserter.push_success(&channel_state_response(0));
        }
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(payee, currency, escrow);

        let credential = provider.pay(&challenge).await.unwrap();

        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Open { .. }
        ));
        assert_eq!(provider.channels().len(), 1);
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

        let channel = provider.channels().values().next().unwrap().clone();
        provider.abandon_payment(&challenge, &credential);
        // The requested 1,000 fits, but the signed opening transaction funds 10,000.
        let limited = provider.clone().with_max_deposit(2_000);
        let err = limited.pay(&challenge).await.unwrap_err();
        assert!(err.to_string().contains("max_deposit"), "{err}");
        for _ in 0..2 {
            let retry = provider.pay(&challenge).await.unwrap();
            assert_eq!(retry.payload, credential.payload);
            provider.abandon_payment(&challenge, &retry);
        }
        let retry = provider.pay(&challenge).await.unwrap();
        provider.commit_payment(&challenge, &retry).await.unwrap();
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        let next = provider.pay(&challenge).await.unwrap();
        assert!(
            matches!(next.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { cumulative_amount, .. }
            if cumulative_amount.parse::<u128>().unwrap() > channel.cumulative_amount)
        );
        provider.abandon_payment(&challenge, &next);
    }

    #[tokio::test]
    async fn clone_for_another_wallet_does_not_replay_a_pending_native_open() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        for _ in 0..3 {
            asserter.push_success(&channel_state_response(0));
        }
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let credential = provider.pay(&challenge).await.unwrap();
        provider.abandon_payment(&challenge, &credential);

        let mut other = provider.clone();
        other.signer = make_test_provider().signer;
        let error = other.pay(&challenge).await.unwrap_err();
        assert!(
            error.to_string().contains("belongs to another wallet"),
            "{error}"
        );
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

        // The wallet that signed it still replays its own open.
        let retry = provider.pay(&challenge).await.unwrap();
        assert_eq!(retry.payload, credential.payload);
        assert_eq!(retry.source, credential.source);
        provider.abandon_payment(&challenge, &retry);
    }

    #[tokio::test]
    async fn wallet_switch_via_signing_mode_does_not_spend_previous_wallet_deposit() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        for _ in 0..2 {
            asserter.push_success(&"0x4a817c800"); // eth_gasPrice
            asserter.push_success(&"0x5208"); // eth_estimateGas
        }
        let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_authorized_signer(authorized)
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: wallet_a,
                key_authorization: None,
                version: KeychainVersion::V2,
            });
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        // Wallet A opens and commits a TIP-1034 channel.
        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().clone();
        assert_eq!(channel_a.cumulative_amount, 1_000);

        // Switching the cloned provider to wallet B with the same access key
        // must isolate in-memory channel state and open wallet B's own channel
        // instead of signing a voucher against wallet A's deposit.
        let provider_b = provider_a
            .clone()
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: wallet_b,
                key_authorization: None,
                version: KeychainVersion::V2,
            });
        assert!(provider_b.channels().is_empty());
        let open_b = provider_b.pay(&challenge).await.unwrap();
        match open_b.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Open {
                channel_id,
                descriptor,
                ..
            } => {
                let descriptor = descriptor.expect("TIP-1034 open carries descriptor");
                assert_eq!(descriptor.payer.parse::<Address>().unwrap(), wallet_b);
                assert_ne!(channel_id, channel_a.channel_id.to_string());
            }
            other => panic!("expected new Open for wallet B, got {other:?}"),
        }
        provider_b.abandon_payment(&challenge, &open_b);

        // Wallet A's cached channel stays intact and uncharged by wallet B.
        let cached_a = provider_a.channels().values().next().unwrap().clone();
        assert_eq!(cached_a.channel_id, channel_a.channel_id);
        assert_eq!(cached_a.cumulative_amount, 1_000);
    }

    #[tokio::test]
    async fn shared_channel_cache_refuses_to_spend_another_wallets_tip1034_channel() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_authorized_signer(authorized)
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: wallet_a,
                key_authorization: None,
                version: KeychainVersion::V2,
            });
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().clone();
        let channel_id_hex = channel_a.channel_id.to_string();

        // Simulate two wallet contexts sharing the same channel registry Arc.
        let mut provider_b = provider_a.clone();
        provider_b.signing_mode = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let err = provider_b.pay(&challenge).await.unwrap_err();
        assert!(
            err.to_string().contains("belongs to another wallet"),
            "{err}"
        );

        let err = provider_b
            .voucher_credential_for_challenge(&challenge, &channel_id_hex, 2_000)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("belongs to another wallet"),
            "{err}"
        );

        let err = provider_b
            .close_credential_at_for_challenge(&challenge, &channel_id_hex, 1_000)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("belongs to another wallet"),
            "{err}"
        );

        assert_eq!(provider_b.restored_channel_id(&challenge), None);
        assert_eq!(
            provider_a
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            1_000
        );
    }

    #[tokio::test]
    async fn direct_signing_with_zero_authorized_signer_reuses_and_closes_channel() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let signer = PrivateKeySigner::random();
        let payer = signer.address();

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas

        let mut provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_authorized_signer(Address::ZERO);
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let open = provider.pay(&challenge).await.unwrap();
        let channel_id_hex = match open.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Open {
                channel_id,
                descriptor,
                ..
            } => {
                let descriptor = descriptor.expect("TIP-1034 open carries descriptor");
                assert_eq!(descriptor.payer.parse::<Address>().unwrap(), payer);
                assert_eq!(
                    descriptor.authorized_signer.parse::<Address>().unwrap(),
                    Address::ZERO
                );
                channel_id
            }
            other => panic!("expected Open payload, got {other:?}"),
        };
        provider.commit_payment(&challenge, &open).await.unwrap();
        assert_eq!(
            provider.restored_channel_id(&challenge).as_deref(),
            Some(channel_id_hex.as_str())
        );

        let second = provider.pay(&challenge).await.unwrap();
        match second.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Voucher {
                channel_id,
                cumulative_amount,
                ..
            } => {
                assert_eq!(channel_id, channel_id_hex);
                assert_eq!(cumulative_amount, "2000");
            }
            other => panic!("expected Voucher payload on reuse, got {other:?}"),
        }
        provider.commit_payment(&challenge, &second).await.unwrap();

        let direct_voucher = provider
            .voucher_credential_for_challenge(&challenge, &channel_id_hex, 3_000)
            .await
            .unwrap();
        assert!(matches!(
            direct_voucher
                .payload_as::<SessionCredentialPayload>()
                .unwrap(),
            SessionCredentialPayload::Voucher { .. }
        ));

        let close = provider
            .close_credential_at_for_challenge(&challenge, &channel_id_hex, 3_000)
            .await
            .unwrap();
        assert!(matches!(
            close.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Close { .. }
        ));
    }

    #[tokio::test]
    async fn wallet_switch_preserves_previous_wallet_channel_in_shared_store() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();
        let shared_store = Arc::new(MemoryChannelStore::default());

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        for _ in 0..2 {
            asserter.push_success(&"0x4a817c800"); // eth_gasPrice
            asserter.push_success(&"0x5208"); // eth_estimateGas
        }

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_default_deposit(10_000)
                .with_channel_store(shared_store.clone())
                .with_authorized_signer(authorized)
                .with_signing_mode(mode_a.clone());
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;

        // Switching the cloned provider to wallet B opens and persists wallet B's
        // channel without overwriting wallet A's record in the shared store.
        let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
        let open_b = provider_b.pay(&challenge).await.unwrap();
        provider_b
            .commit_payment(&challenge, &open_b)
            .await
            .unwrap();
        let channel_b = provider_b.channels().values().next().unwrap().channel_id;
        assert_ne!(channel_a, channel_b);

        // Fresh providers after a restart can each restore their own channel from
        // the shared durable store.
        let mut restarted_a =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_channel_store(shared_store.clone())
                .with_authorized_signer(authorized)
                .with_signing_mode(mode_a);
        mock_rpc(
            &mut restarted_a,
            &["0xa5bf", &channel_state_response(10_000)],
        );
        assert!(restarted_a.restore(&challenge).await.unwrap());
        assert_eq!(
            restarted_a.restored_channel_id(&challenge).as_deref(),
            Some(channel_a.to_string().as_str())
        );

        let mut restarted_b = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_channel_store(shared_store.clone())
            .with_authorized_signer(authorized)
            .with_signing_mode(mode_b);
        mock_rpc(
            &mut restarted_b,
            &["0xa5bf", &channel_state_response(10_000)],
        );
        assert!(restarted_b.restore(&challenge).await.unwrap());
        assert_eq!(
            restarted_b.restored_channel_id(&challenge).as_deref(),
            Some(channel_b.to_string().as_str())
        );

        // Forgetting wallet B's channel leaves wallet A's durable record intact.
        let store_key = restarted_b.expected_channel_key(&challenge).unwrap().0;
        restarted_b
            .channel_store
            .forget(&store_key, channel_b)
            .await
            .unwrap();
        assert!(restarted_b
            .channel_store
            .get(&store_key)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            restarted_a
                .channel_store
                .get(&store_key)
                .await
                .unwrap()
                .unwrap()
                .channel_id,
            channel_a
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn unbound_provider_commits_a_native_open_to_an_origin_stamping_store() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let directory =
            std::env::temp_dir().join(format!("mpp-rs-unbound-open-{}", uuid::Uuid::new_v4()));
        // The SQLite store stamps its namespace origin on every entry it writes.
        let store = Arc::new(
            store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
                namespace: "https://api.example.com".into(),
                path: Some(directory.join("channels.db")),
                request_url: None,
            })
            .unwrap(),
        );
        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(store.clone());
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        for _ in 0..3 {
            asserter.push_success(&channel_state_response(0));
        }
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let credential = provider.pay(&challenge).await.unwrap();
        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Open { .. }
        ));
        provider
            .commit_payment(&challenge, &credential)
            .await
            .unwrap();
        assert!(provider.pending_opens.lock().unwrap().is_empty());

        // The provider adopted the stored origin, so it pays no other origin.
        let entry = provider.channels().into_values().next().unwrap();
        let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
        let stored = store.get(&key).await.unwrap().unwrap();
        assert!(stored.pending_open.is_none());
        assert_eq!(stored.origin.as_deref(), Some("https://api.example.com"));
        assert!(provider.bind_origin("https://evil.example/data").is_err());
        provider
            .bind_origin("https://api.example.com/data")
            .unwrap();
        drop(provider);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn unbound_provider_never_opens_over_a_channel_bound_under_the_scope_key() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let origin = Some("https://api.example.com".to_owned());
        let seeded = make_test_provider();
        seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let stored =
            TempoSessionProvider::stored_entry(&seeded.channels().into_values().next().unwrap())
                .unwrap();
        let key = stored.key();
        // An earlier release kept a bound provider's channel under the scope
        // key, the namespace of channels without an origin.
        let theirs = store::StoredChannelEntry { origin, ..stored };
        let inner = Arc::new(MemoryChannelStore::default());
        inner.set(&theirs).await.unwrap();

        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(inner.clone());
        // No RPC responses: the refusal comes before any opening is built.
        mock_rpc(&mut provider, &[]);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let error = provider.pay(&challenge).await.unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{error}");
        assert!(provider.channels().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        assert_eq!(inner.get(&key).await.unwrap(), Some(theirs));
    }

    #[tokio::test]
    async fn funded_native_open_retries_with_the_original_amount_voucher() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        for _ in 0..3 {
            asserter.push_success(&channel_state_response(10_000));
        }
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(payee, currency, escrow);

        let credential = provider.pay(&challenge).await.unwrap();

        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Open { .. }
        ));
        assert_eq!(provider.channels().len(), 1);
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

        let channel = provider.channels().values().next().unwrap().clone();
        provider.abandon_payment(&challenge, &credential);
        for _ in 0..2 {
            let retry = provider.pay(&challenge).await.unwrap();
            assert!(
                matches!(retry.payload_as::<SessionCredentialPayload>().unwrap(),
                SessionCredentialPayload::Voucher { cumulative_amount, .. }
                if cumulative_amount == channel.cumulative_amount.to_string())
            );
            provider.abandon_payment(&challenge, &retry);
        }
        let retry = provider.pay(&challenge).await.unwrap();
        provider.commit_payment(&challenge, &retry).await.unwrap();
        assert!(provider.pending_opens.lock().unwrap().is_empty());
        let next = provider.pay(&challenge).await.unwrap();
        assert!(
            matches!(next.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { cumulative_amount, .. }
            if cumulative_amount.parse::<u128>().unwrap() > channel.cumulative_amount)
        );
        provider.abandon_payment(&challenge, &next);
    }

    /// A switched clone shares payment leases and the payment lock, so a
    /// credential issued by the original and settled through the clone
    /// releases its lease and later payments proceed.
    #[tokio::test]
    async fn wallet_switch_shares_payment_leases() {
        let provider = make_test_provider();
        let switched = provider
            .clone()
            .with_authorized_signer(Address::repeat_byte(0x44));
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        let credential = PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 1 }));
        provider.hold_test_lease(&challenge.id, None).await;
        assert!(switched.has_pending_lease(&challenge.id));

        switched.abandon_payment(&challenge, &credential);
        assert!(!provider.has_pending_lease(&challenge.id));
        assert!(provider.payment_lock.try_lock().is_ok());
    }

    /// A credential settled through a wallet-switched clone settles against
    /// the provider that issued it: rolling it back forgets the issuer's
    /// pending open, not the clone's empty caches.
    #[tokio::test]
    async fn settling_through_a_wallet_switched_clone_updates_the_issuer() {
        let mut provider = make_test_provider();
        provider.rpc_chain_id = Arc::new(tokio::sync::OnceCell::new_with(Some(42431)));
        mock_rpc(
            &mut provider,
            &[&channel_state_response(0), &channel_state_response(0)],
        );
        let channel_id = seed_precompile_channel(
            &provider,
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            0,
            1_000,
        );
        let channel = channel_id.to_string();
        let challenge = make_test_challenge();
        provider.pending_opens.lock().unwrap().insert(
            channel.clone(),
            PendingOpen {
                payload: None,
                challenge_id: challenge.id.clone(),
                store_key: None,
            },
        );
        provider
            .hold_test_lease(&challenge.id, Some(&channel))
            .await;
        let switched = provider
            .clone()
            .with_authorized_signer(Address::repeat_byte(0x44));
        assert!(!switched.shares_state_with(&provider));
        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            PaymentCredential::evm_did(42431, &provider.signer.address().to_string()),
            SessionCredentialPayload::Voucher {
                channel_id: channel.clone(),
                descriptor: None,
                settlement_route: None,
                cumulative_amount: "100".into(),
                signature: "0x00".into(),
            },
        );

        switched
            .rollback_payment(&challenge, &credential)
            .await
            .unwrap();

        assert!(provider.pending_opens.lock().unwrap().is_empty());
        assert!(provider.channels.lock().unwrap().is_empty());
        assert!(!provider.has_pending_lease(&challenge.id));
        assert!(provider.payment_lock.try_lock().is_ok());
    }

    /// Switching wallets and back keeps a channel's unreconciled top-up, so
    /// it is not topped up again while the first outcome is unknown.
    #[test]
    fn wallet_switch_keeps_uncertain_top_ups() {
        let provider = make_test_provider();
        let channel_id = B256::repeat_byte(0x55);
        provider
            .uncertain_top_ups
            .lock()
            .unwrap()
            .insert(channel_id);
        let original = provider.signer.address();
        let switched_back = provider
            .clone()
            .with_authorized_signer(Address::repeat_byte(0x44))
            .with_authorized_signer(original);
        assert!(switched_back
            .uncertain_top_ups
            .lock()
            .unwrap()
            .contains(&channel_id));
    }

    /// Committing an issuing clone's credential through a wallet-switched clone
    /// releases both the payment lock and durable-store lease so subsequent
    /// payments on the switched clone proceed without blocking.
    #[tokio::test]
    async fn wallet_switch_commit_through_switched_clone_allows_next_payment() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();
        let shared_store = Arc::new(MemoryChannelStore::default());

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        for _ in 0..2 {
            asserter.push_success(&"0x4a817c800"); // eth_gasPrice
            asserter.push_success(&"0x5208"); // eth_estimateGas
        }

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(shared_store)
            .with_authorized_signer(authorized)
            .with_signing_mode(mode_a);
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge_a = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );
        let mut challenge_b = challenge_a.clone();
        challenge_b.id = "test-id-2".to_owned();
        assert!(challenge_b.expires.is_none());

        let open_a = provider_a.pay(&challenge_a).await.unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;
        let provider_b = provider_a.clone().with_signing_mode(mode_b);
        assert!(provider_b.has_pending_lease(&challenge_a.id));

        provider_b
            .commit_payment(&challenge_a, &open_a)
            .await
            .unwrap();
        assert!(!provider_a.has_pending_lease(&challenge_a.id));

        let open_b = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            provider_b.pay(&challenge_b),
        )
        .await
        .expect("switched clone payment must not block after committing issuing clone's credential")
        .unwrap();
        provider_b
            .commit_payment(&challenge_b, &open_b)
            .await
            .unwrap();
        let channel_b = provider_b.channels().values().next().unwrap().channel_id;
        assert_ne!(channel_a, channel_b);
    }

    /// Switching A -> B -> A restores wallet A's channel from the shared store
    /// while preserving the unreconciled top-up guard, so the round-trip clone
    /// refuses a second top-up on that channel.
    #[tokio::test]
    async fn wallet_round_trip_refuses_second_top_up_while_uncertain() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();
        let shared_store = Arc::new(MemoryChannelStore::default());

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(shared_store)
            .with_authorized_signer(authorized)
            .with_signing_mode(mode_a.clone());
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );
        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;
        provider_a
            .uncertain_top_ups
            .lock()
            .unwrap()
            .insert(channel_a);

        let mut round_trip_a = provider_a
            .clone()
            .with_signing_mode(mode_b)
            .with_signing_mode(mode_a);
        mock_rpc(&mut round_trip_a, &[&channel_state_response(10_000)]);
        assert!(round_trip_a.restore(&challenge).await.unwrap());

        let err = round_trip_a
            .prepare_top_up(
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_a.to_string(),
                5_000,
            )
            .await
            .err()
            .expect("expected top-up refusal while funding outcome is unknown");
        assert!(
            err.to_string()
                .contains("session funding outcome is unknown"),
            "unexpected error: {err}"
        );
    }

    /// When a wallet round-trip clone A -> B -> A restores and advances wallet
    /// A's native channel in the shared store, the original provider A merges
    /// the stored cumulative amount before signing its close voucher.
    #[tokio::test]
    async fn wallet_round_trip_close_uses_latest_stored_cumulative() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized = access_key.address();
        let shared_store = Arc::new(MemoryChannelStore::default());

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000)
            .with_channel_store(shared_store)
            .with_authorized_signer(authorized)
            .with_signing_mode(mode_a.clone());
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );
        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;
        assert_eq!(
            provider_a
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            1_000
        );

        let mut round_trip_a = provider_a
            .clone()
            .with_signing_mode(mode_b)
            .with_signing_mode(mode_a);
        mock_rpc(&mut round_trip_a, &[&channel_state_response(10_000)]);
        assert!(round_trip_a.restore(&challenge).await.unwrap());

        let mut second_challenge = challenge.clone();
        second_challenge.id = "test-id-2".to_owned();
        let voucher_a = round_trip_a.pay(&second_challenge).await.unwrap();
        round_trip_a
            .commit_payment(&second_challenge, &voucher_a)
            .await
            .unwrap();
        assert_eq!(
            round_trip_a
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            2_000
        );

        // Original provider A's detached cache still holds 1,000 before close.
        assert_eq!(
            provider_a
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            1_000
        );

        let close_cred = provider_a
            .close_credential(&channel_a.to_string())
            .await
            .unwrap();
        match close_cred.payload_as::<SessionCredentialPayload>().unwrap() {
            SessionCredentialPayload::Close {
                channel_id,
                cumulative_amount,
                ..
            } => {
                assert_eq!(channel_id, channel_a.to_string());
                assert_eq!(cumulative_amount, "2000");
            }
            other => panic!("expected close payload, got {other:?}"),
        }
        assert_eq!(
            provider_a
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            2_000
        );

        let exact_close = provider_a
            .close_credential_at_for_challenge(&challenge, &channel_a.to_string(), 2_000)
            .await
            .unwrap();
        match exact_close
            .payload_as::<SessionCredentialPayload>()
            .unwrap()
        {
            SessionCredentialPayload::Close {
                cumulative_amount, ..
            } => assert_eq!(cumulative_amount, "2000"),
            other => panic!("expected close payload, got {other:?}"),
        }
    }

    /// Wallet switches on an origin-bound in-memory store isolate rows by both
    /// payer and voucher signer for the same (payee, token, escrow, chain, origin).
    #[tokio::test]
    async fn wallet_switch_isolates_origin_bound_memory_store_entries() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized_a = access_key.address();
        let authorized_c = Address::repeat_byte(0xCC);
        let shared_store = Arc::new(MemoryChannelStore::default());

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        for _ in 0..3 {
            asserter.push_success(&"0x4a817c800"); // eth_gasPrice
            asserter.push_success(&"0x5208"); // eth_estimateGas
        }

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_default_deposit(10_000)
                .with_origin(&reqwest::Url::parse("https://api.example.com").unwrap())
                .unwrap()
                .with_channel_store(shared_store.clone())
                .with_authorized_signer(authorized_a)
                .with_signing_mode(mode_a.clone());
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;

        let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
        let open_b = provider_b.pay(&challenge).await.unwrap();
        provider_b
            .commit_payment(&challenge, &open_b)
            .await
            .unwrap();
        let channel_b = provider_b.channels().values().next().unwrap().channel_id;

        let provider_c = provider_a.clone().with_authorized_signer(authorized_c);
        let open_c = provider_c.pay(&challenge).await.unwrap();
        provider_c
            .commit_payment(&challenge, &open_c)
            .await
            .unwrap();
        let channel_c = provider_c.channels().values().next().unwrap().channel_id;

        assert_ne!(channel_a, channel_b);
        assert_ne!(channel_a, channel_c);
        assert_ne!(channel_b, channel_c);

        let store_key = provider_a.expected_channel_key(&challenge).unwrap().0;
        assert_eq!(
            provider_a
                .channel_store
                .get(&store_key)
                .await
                .unwrap()
                .unwrap()
                .channel_id,
            channel_a
        );
        assert_eq!(
            provider_b
                .channel_store
                .get(&store_key)
                .await
                .unwrap()
                .unwrap()
                .channel_id,
            channel_b
        );
        assert_eq!(
            provider_c
                .channel_store
                .get(&store_key)
                .await
                .unwrap()
                .unwrap()
                .channel_id,
            channel_c
        );
    }

    /// Wallet switches on a shared SQLite channel store isolate rows by payer
    /// and voucher signer for the same (payee, token, escrow, chain, origin)
    /// and survive reopening the database from disk.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn wallet_switch_isolates_sqlite_store_entries_per_wallet() {
        use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let directory = std::env::temp_dir().join(format!(
            "mpp-rs-wallet-switch-sqlite-{}",
            uuid::Uuid::new_v4()
        ));
        let db_path = directory.join("channels.db");
        let shared_store = Arc::new(
            store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
                namespace: "https://api.example.com".into(),
                path: Some(db_path.clone()),
                request_url: None,
            })
            .unwrap(),
        );

        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let wallet_a = Address::repeat_byte(0xAA);
        let wallet_b = Address::repeat_byte(0xBB);
        let access_key = PrivateKeySigner::random();
        let authorized_a = access_key.address();
        let authorized_c = Address::repeat_byte(0xCC);

        let asserter = Asserter::new();
        asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
        for _ in 0..3 {
            asserter.push_success(&"0x4a817c800"); // eth_gasPrice
            asserter.push_success(&"0x5208"); // eth_estimateGas
        }

        let mode_a = TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        };
        let mode_b = TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        };

        let mut provider_a =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_default_deposit(10_000)
                .with_channel_store(shared_store.clone())
                .with_authorized_signer(authorized_a)
                .with_signing_mode(mode_a.clone());
        provider_a.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            escrow,
        );

        let open_a = provider_a.pay(&challenge).await.unwrap();
        provider_a
            .commit_payment(&challenge, &open_a)
            .await
            .unwrap();
        let channel_a = provider_a.channels().values().next().unwrap().channel_id;

        let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
        let open_b = provider_b.pay(&challenge).await.unwrap();
        provider_b
            .commit_payment(&challenge, &open_b)
            .await
            .unwrap();
        let channel_b = provider_b.channels().values().next().unwrap().channel_id;

        let provider_c = provider_a.clone().with_authorized_signer(authorized_c);
        let open_c = provider_c.pay(&challenge).await.unwrap();
        provider_c
            .commit_payment(&challenge, &open_c)
            .await
            .unwrap();
        let channel_c = provider_c.channels().values().next().unwrap().channel_id;

        assert_ne!(channel_a, channel_b);
        assert_ne!(channel_a, channel_c);
        assert_ne!(channel_b, channel_c);

        drop(provider_c);
        drop(provider_b);
        drop(provider_a);
        drop(shared_store);

        let reopened = Arc::new(
            store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
                namespace: "https://api.example.com".into(),
                path: Some(db_path),
                request_url: None,
            })
            .unwrap(),
        );

        let mut restarted_a =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_channel_store(reopened.clone())
                .with_authorized_signer(authorized_a)
                .with_signing_mode(mode_a.clone());
        mock_rpc(
            &mut restarted_a,
            &["0xa5bf", &channel_state_response(10_000)],
        );
        assert!(restarted_a.restore(&challenge).await.unwrap());
        assert_eq!(
            restarted_a.restored_channel_id(&challenge).as_deref(),
            Some(channel_a.to_string().as_str())
        );

        let mut restarted_b =
            TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
                .unwrap()
                .with_allow_custom_escrow(true)
                .with_channel_store(reopened.clone())
                .with_authorized_signer(authorized_a)
                .with_signing_mode(mode_b);
        mock_rpc(
            &mut restarted_b,
            &["0xa5bf", &channel_state_response(10_000)],
        );
        assert!(restarted_b.restore(&challenge).await.unwrap());
        assert_eq!(
            restarted_b.restored_channel_id(&challenge).as_deref(),
            Some(channel_b.to_string().as_str())
        );

        let mut restarted_c = TempoSessionProvider::new(access_key, "https://rpc.example.com")
            .unwrap()
            .with_allow_custom_escrow(true)
            .with_channel_store(reopened.clone())
            .with_authorized_signer(authorized_c)
            .with_signing_mode(mode_a);
        mock_rpc(
            &mut restarted_c,
            &["0xa5bf", &channel_state_response(10_000)],
        );
        assert!(restarted_c.restore(&challenge).await.unwrap());
        assert_eq!(
            restarted_c.restored_channel_id(&challenge).as_deref(),
            Some(channel_c.to_string().as_str())
        );

        drop(restarted_c);
        drop(restarted_b);
        drop(restarted_a);
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A Challenge offered again may be paid again after its previous
    /// credential was released: settling the previous credential leaves the
    /// new one's payment lease held.
    #[tokio::test]
    async fn settling_a_replaced_credential_keeps_the_replacement_lease() {
        let provider = make_test_provider();
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        let replaced = PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 1 }));
        let replacement =
            PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 2 }));
        provider.hold_test_lease(&challenge.id, None).await;
        provider
            .pending_payment_leases
            .lock()
            .unwrap()
            .get_mut(&challenge.id)
            .unwrap()
            .payload = Some(replacement.payload.clone());

        provider.abandon_payment(&challenge, &replaced);
        provider
            .rollback_payment(&challenge, &replaced)
            .await
            .unwrap();
        assert!(provider.has_pending_lease(&challenge.id));

        provider
            .commit_payment(&challenge, &replacement)
            .await
            .unwrap();
        assert!(!provider.has_pending_lease(&challenge.id));
    }

    #[tokio::test]
    async fn pay_opens_a_legacy_channel_and_rolls_it_back() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let escrow = Address::repeat_byte(0x33);
        let mut provider = make_test_provider()
            .with_allow_custom_escrow(true)
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(payee, currency, escrow);

        let credential = provider.pay(&challenge).await.unwrap();

        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Open { .. }
        ));
        assert_eq!(provider.channels().len(), 1);
        assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

        provider
            .rollback_payment(&challenge, &credential)
            .await
            .unwrap();

        assert!(provider.channels().is_empty());
        assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_open_leaves_no_channel_behind() {
        use alloy::providers::{mock::Asserter, ProviderBuilder};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::store::{ChannelStoreError, ChannelStoreResult};

        struct ReadOnlyStore;

        #[async_trait::async_trait]
        impl ChannelStore for ReadOnlyStore {
            async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
                Ok(None)
            }

            async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                Err(ChannelStoreError::Io("read-only".into()))
            }

            async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
                Err(ChannelStoreError::Io("read-only".into()))
            }

            async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
                Ok(None)
            }

            async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
                Ok(())
            }
        }

        let mut provider = make_test_provider()
            .with_channel_store(Arc::new(ReadOnlyStore))
            .with_default_deposit(10_000);
        let asserter = Asserter::new();
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
        provider.rpc_provider =
            ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
        let challenge = make_scoped_challenge(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            TIP20_CHANNEL_RESERVE_ADDRESS,
        );

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(err.to_string().contains("channel store failed"), "{err}");
        assert!(provider.channels().is_empty());
        assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
        assert!(provider.pending_opens.lock().unwrap().is_empty());
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn pay_signs_native_voucher_with_accounts_sdk_p256_access_key() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::{
            session::channel_ops::{build_channel_descriptor, ChannelEntry},
            signing::{KeychainVersion, P256Jwk, TempoP256Signer, TempoSigningMode},
        };
        use crate::protocol::{
            core::{Base64UrlJson, PaymentChallenge},
            methods::tempo::precompile_voucher::{
                compute_precompile_channel_id, verify_precompile_voucher_signature,
            },
        };

        let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
            y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
            d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
        })
        .unwrap();
        let payer = Address::repeat_byte(0x10);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let operator = Address::ZERO;
        let salt = B256::repeat_byte(0xab);
        let expiring_nonce_hash = B256::repeat_byte(0xcd);
        let chain_id = 4217;
        let channel_id = compute_precompile_channel_id(
            payer,
            payee,
            operator,
            currency,
            salt,
            signer.address(),
            expiring_nonce_hash,
            chain_id,
        );
        let descriptor = build_channel_descriptor(
            payer,
            payee,
            operator,
            currency,
            salt,
            signer.address(),
            expiring_nonce_hash,
        );
        let provider = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com")
            .unwrap()
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: payer,
                key_authorization: None,
                version: KeychainVersion::V2,
            });
        provider.rpc_chain_id.set(chain_id).unwrap();
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
        );
        provider.channels.lock().unwrap().insert(
            key,
            ChannelEntry {
                channel_id,
                salt,
                cumulative_amount: 1_000,
                deposit: 10_000,
                descriptor: Some(descriptor),
                settlement_route: None,
                escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
                chain_id,
                opened: true,
            },
        );

        let request = SessionRequest {
            amount: "500".into(),
            currency: currency.to_string(),
            recipient: Some(payee.to_string()),
            method_details: Some(serde_json::json!({
                "chainId": chain_id,
                "escrowContract": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                "operator": operator.to_string(),
            })),
            ..Default::default()
        };
        let challenge = PaymentChallenge::new(
            "p256-session",
            "rpc.example.com",
            crate::protocol::methods::tempo::METHOD_NAME,
            crate::protocol::methods::tempo::INTENT_SESSION,
            Base64UrlJson::from_typed(&request).unwrap(),
        );
        let credential = provider.pay(&challenge).await.unwrap();
        let payload = credential
            .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
            .unwrap();
        let crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
            cumulative_amount,
            signature,
            ..
        } = payload
        else {
            panic!("expected voucher")
        };
        assert_eq!(cumulative_amount, "1500");
        let signature = alloy::hex::decode(signature.trim_start_matches("0x")).unwrap();
        assert!(verify_precompile_voucher_signature(
            &signature,
            signer.address(),
            channel_id,
            1_500,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
        )
        .unwrap());
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn challenge_recovery_bootstraps_before_using_durable_channel_hint() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::{
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::protocol::methods::tempo::session::{
            ChannelDescriptor, SessionSnapshot, TempoSessionMethodDetails,
        };

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let store = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider().with_channel_store(store.clone());
        let payer = provider.signer.address();
        let channel_id = B256::repeat_byte(0x33);
        let descriptor = ChannelDescriptor {
            authorized_signer: payer.to_string(),
            expiring_nonce_hash: B256::repeat_byte(0x44).to_string(),
            operator: Address::ZERO.to_string(),
            payee: payee.to_string(),
            payer: payer.to_string(),
            salt: B256::repeat_byte(0x55).to_string(),
            token: currency.to_string(),
        };
        store
            .set(&StoredChannelEntry {
                channel_id,
                cumulative_amount: 1_000,
                deposit: 10_000,
                descriptor: descriptor.clone(),
                settlement_route: None,
                escrow: TIP20_CHANNEL_RESERVE_ADDRESS,
                chain_id: 42431,
                opened: true,
                pending_open: None,
                origin: None,
            })
            .await
            .unwrap();

        let mut refreshed_request: SessionRequest = challenge.request.decode().unwrap();
        refreshed_request.method_details = Some(
            serde_json::to_value(TempoSessionMethodDetails {
                escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                channel_id: Some(channel_id.to_string()),
                min_voucher_delta: None,
                chain_id: Some(42431),
                fee_payer: Some(true),
                machine_token_enabled: None,
                fee_token: None,
                settlement_adapter: None,
                settlement_recipient: None,
                settlement_token: None,
                operator: Some(Address::ZERO.to_string()),
                session_protocol: Some("v2".into()),
                session_snapshot: Some(SessionSnapshot {
                    accepted_cumulative: "2000".into(),
                    chain_id: 42431,
                    channel_id: channel_id.to_string(),
                    close_requested_at: None,
                    deposit: "10000".into(),
                    descriptor: descriptor.clone(),
                    settlement_route: None,
                    escrow: TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                    highest_voucher: None,
                    required_cumulative: "3000".into(),
                    settled: "0".into(),
                    spent: "2000".into(),
                    units: Some(2),
                }),
            })
            .unwrap(),
        );
        let refreshed_challenge = PaymentChallenge::new(
            "refreshed-id",
            challenge.realm.clone(),
            crate::protocol::methods::tempo::METHOD_NAME,
            crate::protocol::methods::tempo::INTENT_SESSION,
            crate::protocol::core::Base64UrlJson::from_typed(&refreshed_request).unwrap(),
        );
        let refreshed_header = refreshed_challenge.to_header().unwrap();
        let get_calls = Arc::new(AtomicUsize::new(0));
        let head_calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/v1/responses",
            get({
                let get_calls = Arc::clone(&get_calls);
                move |headers: HeaderMap| {
                    let get_calls = Arc::clone(&get_calls);
                    let refreshed_header = refreshed_header.clone();
                    async move {
                        get_calls.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            headers
                                .get("payment-session")
                                .and_then(|value| value.to_str().ok()),
                            Some(channel_id.to_string().as_str())
                        );
                        (
                            StatusCode::PAYMENT_REQUIRED,
                            [("www-authenticate", refreshed_header)],
                        )
                            .into_response()
                    }
                }
            })
            .head({
                let head_calls = Arc::clone(&head_calls);
                move || {
                    let head_calls = Arc::clone(&head_calls);
                    async move {
                        head_calls.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let url = format!("http://{address}/v1/responses");

        let result = provider
            .recover_application_websocket_challenge_with_headers(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
            )
            .await
            .unwrap();

        assert_eq!(result.id, "test-id");
        assert_eq!(get_calls.load(Ordering::SeqCst), 0);
        assert_eq!(head_calls.load(Ordering::SeqCst), 1);

        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );
        provider.channels.lock().unwrap().insert(
            key.clone(),
            ChannelEntry {
                channel_id,
                salt: B256::repeat_byte(0x55),
                cumulative_amount: 1_000,
                deposit: 10_000,
                descriptor: Some(descriptor),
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

        let result = provider
            .recover_application_websocket_challenge_with_headers(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
            )
            .await
            .unwrap();

        assert_eq!(result.id, "refreshed-id");
        assert_eq!(get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(head_calls.load(Ordering::SeqCst), 1);

        let empty_provider = make_test_provider();
        let result = empty_provider
            .recover_application_websocket_challenge_with_headers(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
            )
            .await
            .unwrap();

        assert_eq!(result.id, "test-id");
        assert_eq!(get_calls.load(Ordering::SeqCst), 1);
        assert_eq!(head_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn bootstrap_authenticates_with_wallet_bound_p256_proof() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use axum::{
            http::{header::AUTHORIZATION, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::head,
            Router,
        };

        use crate::client::tempo::signing::{
            KeychainVersion, P256Jwk, TempoP256Signer, TempoSigningMode,
        };
        use crate::protocol::{
            core::{Base64UrlJson, PaymentChallenge, PaymentCredential},
            methods::tempo::proof::recover_proof_signer,
        };

        let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
            y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
            d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
        })
        .unwrap();
        let root = Address::repeat_byte(0x44);
        let chain_id = 4217;
        let challenge = PaymentChallenge::new(
            "bootstrap-proof",
            "127.0.0.1",
            crate::protocol::methods::tempo::METHOD_NAME,
            crate::protocol::methods::tempo::INTENT_CHARGE,
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "0",
                "currency": Address::repeat_byte(0x20).to_string(),
                "recipient": Address::repeat_byte(0x30).to_string(),
                "methodDetails": { "chainId": chain_id }
            }))
            .unwrap(),
        );
        let challenge_header = challenge.to_header().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let proof_valid = Arc::new(AtomicBool::new(false));
        let access_key = signer.address();
        let app = Router::new().route(
            "/v1/responses",
            head({
                let calls = calls.clone();
                let proof_valid = proof_valid.clone();
                move |headers: HeaderMap| {
                    let calls = calls.clone();
                    let proof_valid = proof_valid.clone();
                    let challenge_header = challenge_header.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let Some(authorization) = headers.get(AUTHORIZATION) else {
                            return (
                                StatusCode::PAYMENT_REQUIRED,
                                [("www-authenticate", challenge_header)],
                            )
                                .into_response();
                        };
                        let valid = authorization
                            .to_str()
                            .ok()
                            .and_then(|value| PaymentCredential::from_header(value).ok())
                            .and_then(|credential| {
                                let payload = credential.charge_payload().ok()?;
                                let source = credential.source?;
                                let recovered = recover_proof_signer(
                                    root,
                                    chain_id,
                                    "bootstrap-proof",
                                    "127.0.0.1",
                                    payload.proof_signature()?,
                                )
                                .ok()?;
                                Some(
                                    source
                                        == PaymentCredential::evm_did(chain_id, &root.to_string())
                                        && recovered == access_key,
                                )
                            })
                            .unwrap_or(false);
                        proof_valid.store(valid, Ordering::SeqCst);
                        if valid {
                            StatusCode::NO_CONTENT.into_response()
                        } else {
                            StatusCode::UNAUTHORIZED.into_response()
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: root,
                key_authorization: None,
                version: KeychainVersion::V2,
            });
        let result = provider
            .bootstrap(
                &reqwest::Client::new(),
                &format!("http://{address}/v1/responses"),
            )
            .await
            .unwrap();

        assert!(
            result.is_none(),
            "server intentionally returned no snapshot"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(proof_valid.load(Ordering::SeqCst));
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn bootstrap_checks_snapshot_response_origin_before_importing() {
        use crate::protocol::core::Base64UrlJson;
        use axum::{
            http::{header::AUTHORIZATION, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::head,
            Router,
        };

        for authenticated in [false, true] {
            for cross_origin in [false, true] {
                let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target_address = target.local_addr().unwrap();
                let target_task = tokio::spawn(async move {
                    axum::serve(
                        target,
                        Router::new().route("/snapshot", head(|| async { StatusCode::NO_CONTENT })),
                    )
                    .await
                    .unwrap();
                });
                let source = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = source.local_addr().unwrap();
                let destination = if cross_origin {
                    target_address
                } else {
                    address
                };
                let challenge = PaymentChallenge::new(
                    "bootstrap-proof",
                    "127.0.0.1",
                    "tempo",
                    "charge",
                    Base64UrlJson::from_value(&serde_json::json!({
                        "amount": "0",
                        "currency": Address::repeat_byte(0x20).to_string(),
                        "recipient": Address::repeat_byte(0x30).to_string(),
                        "methodDetails": { "chainId": 4217 }
                    }))
                    .unwrap(),
                )
                .to_header()
                .unwrap();
                let app = Router::new()
                    .route(
                        "/bootstrap",
                        head(move |headers: HeaderMap| {
                            let challenge = challenge.clone();
                            async move {
                                if authenticated && !headers.contains_key(AUTHORIZATION) {
                                    (
                                        StatusCode::PAYMENT_REQUIRED,
                                        [("www-authenticate", challenge)],
                                    )
                                        .into_response()
                                } else {
                                    (
                                        StatusCode::TEMPORARY_REDIRECT,
                                        [("location", format!("http://{destination}/snapshot"))],
                                    )
                                        .into_response()
                                }
                            }
                        }),
                    )
                    .route("/snapshot", head(|| async { StatusCode::NO_CONTENT }));
                let source_task =
                    tokio::spawn(async move { axum::serve(source, app).await.unwrap() });
                let url = format!("http://{address}/bootstrap");
                let provider = make_test_provider()
                    .with_origin(&url.parse().unwrap())
                    .unwrap();
                let result = provider
                    .try_bootstrap_with_headers(
                        &reqwest::Client::new(),
                        &url,
                        reqwest::header::HeaderMap::new(),
                    )
                    .await;
                if cross_origin {
                    assert!(result
                        .unwrap_err()
                        .to_string()
                        .contains("different HTTP origin"));
                } else {
                    assert!(result.unwrap().is_none());
                }
                assert!(provider.channels.lock().unwrap().is_empty());
                source_task.abort();
                target_task.abort();
            }
        }
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn bootstrap_treats_an_invalid_snapshot_as_a_cache_miss() {
        use axum::{http::StatusCode, routing::head, Router};

        let app = Router::new().route(
            "/v1/responses",
            head(|| async {
                (
                    StatusCode::NO_CONTENT,
                    [("payment-session-snapshot", "not-base64")],
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let provider = make_test_provider();
        let result = provider
            .bootstrap(
                &reqwest::Client::new(),
                &format!("http://{address}/v1/responses"),
            )
            .await
            .unwrap();

        assert!(result.is_none());
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn rejected_voucher_keeps_established_channel() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::{
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::channel_ops::build_channel_descriptor;
        use crate::client::Fetch;
        use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let salt = B256::repeat_byte(0x44);
        let nonce_hash = B256::repeat_byte(0x55);
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

        for (rejection, kept) in [
            (StatusCode::PAYMENT_REQUIRED, true),
            (StatusCode::INTERNAL_SERVER_ERROR, true),
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::GONE, true),
        ] {
            let store = Arc::new(MemoryChannelStore::default());
            let mut provider = make_test_provider().with_channel_store(store.clone());
            mock_rpc(&mut provider, &[&channel_state_response(100_000)]);
            let payer = provider.signer.address();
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
            let entry = ChannelEntry {
                channel_id,
                salt,
                cumulative_amount: 1_000,
                deposit: 100_000,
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
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let origin = format!("http://{address}");
            let at = store::origin_channel_key(&key, &origin);
            store
                .set_at(
                    &at,
                    &StoredChannelEntry {
                        origin: Some(origin),
                        ..TempoSessionProvider::stored_entry(&entry).unwrap()
                    },
                )
                .await
                .unwrap();
            provider.channels.lock().unwrap().insert(key.clone(), entry);
            provider
                .channel_id_to_key
                .lock()
                .unwrap()
                .insert(channel_id.to_string(), key.clone());

            let mut challenge = challenge.clone();
            challenge.realm = "127.0.0.1".into();
            let challenges = Arc::new(AtomicUsize::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let challenge = challenge.clone();
                    move |headers: HeaderMap| {
                        let mut challenge = challenge.clone();
                        let challenges = challenges.clone();
                        async move {
                            let paid = headers.contains_key("authorization");
                            if paid && rejection != StatusCode::PAYMENT_REQUIRED {
                                return rejection.into_response();
                            }
                            challenge.id =
                                format!("challenge-{}", challenges.fetch_add(1, Ordering::SeqCst));
                            (
                                StatusCode::PAYMENT_REQUIRED,
                                [("www-authenticate", challenge.to_header().unwrap())],
                            )
                                .into_response()
                        }
                    }
                }),
            );
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let result = reqwest::Client::new()
                .get(format!("http://{address}/paid"))
                .header("Accept-Payment", "tempo/session")
                .send_with_payment(&provider)
                .await;

            if !kept {
                // The retry found no channel and went on to open a new one.
                let err = result.unwrap_err().to_string();
                assert!(err.contains("No deposit amount available"), "{err}");
                assert!(provider.channels.lock().unwrap().is_empty());
                assert!(store.get(&at).await.unwrap().is_none());
                continue;
            }

            if rejection == StatusCode::GONE {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("retained descriptor"));
            } else {
                assert_eq!(result.unwrap().status(), rejection);
            }
            assert_eq!(
                store.get(&at).await.unwrap().map(|entry| entry.channel_id),
                Some(channel_id),
                "{rejection}"
            );
            let credential = provider.pay(&challenge).await.unwrap();
            assert!(
                matches!(
                    credential.payload_as::<SessionCredentialPayload>().unwrap(),
                    SessionCredentialPayload::Voucher { channel_id: reused, .. }
                        if reused == channel_id.to_string()
                ),
                "{rejection}"
            );
        }
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn close_keeps_channel_until_chain_confirms_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::{http::StatusCode, response::IntoResponse, routing::post, Router};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::channel_ops::build_channel_descriptor;
        use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let salt = B256::repeat_byte(0x44);
        let nonce_hash = B256::repeat_byte(0x55);
        let store = Arc::new(MemoryChannelStore::default());
        let mut provider = make_test_provider().with_channel_store(store.clone());
        mock_rpc(
            &mut provider,
            &[&channel_state_response(100_000), &channel_state_response(0)],
        );
        let payer = provider.signer.address();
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
        let entry = ChannelEntry {
            channel_id,
            salt,
            cumulative_amount: 1_000,
            deposit: 100_000,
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
        };
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // The channel is stored in the namespace of the origin closing it.
        let origin = format!("http://{address}");
        let at = store::origin_channel_key(&key, &origin);
        store
            .set_at(
                &at,
                &StoredChannelEntry {
                    origin: Some(origin),
                    ..TempoSessionProvider::stored_entry(&entry).unwrap()
                },
            )
            .await
            .unwrap();
        provider.channels.lock().unwrap().insert(key.clone(), entry);
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_string(), key.clone());
        *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
            payee,
            currency,
            TIP20_CHANNEL_RESERVE_ADDRESS,
        ));

        // The first close is answered without a receipt, the second one with it.
        let closes = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/close",
            post(move || {
                let closes = closes.clone();
                async move {
                    let attempt = closes.fetch_add(1, Ordering::SeqCst);
                    if attempt == 0 {
                        return StatusCode::OK.into_response();
                    }
                    if attempt >= 3 {
                        return StatusCode::GONE.into_response();
                    }
                    let receipt = Receipt::success("tempo", B256::repeat_byte(0x99).to_string());
                    (
                        StatusCode::OK,
                        [("payment-receipt", receipt.to_header().unwrap())],
                    )
                        .into_response()
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let url = format!("http://{address}/close");
        let client = reqwest::Client::new();

        assert!(provider.close(&client, &url).await.unwrap().is_none());
        assert!(provider.channels.lock().unwrap().contains_key(&key));
        assert!(store.get(&at).await.unwrap().is_some());

        assert!(provider.close(&client, &url).await.unwrap().is_some());
        assert!(provider.channels.lock().unwrap().contains_key(&key));
        assert!(store.get(&at).await.unwrap().is_some());
        mock_rpc(&mut provider, &[]);
        assert!(provider.close(&client, &url).await.unwrap().is_some());
        assert!(store.get(&at).await.unwrap().is_some());
        mock_rpc(&mut provider, &[&channel_state_response(0)]);
        assert!(provider.close(&client, &url).await.unwrap().is_none());
        assert!(provider.channels.lock().unwrap().is_empty());
        assert!(store.get(&at).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pay_stops_waiting_for_an_unsettled_payment_when_its_challenge_expires() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        use crate::client::tempo::session::channel_ops::build_channel_descriptor;
        use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let salt = B256::repeat_byte(0x44);
        let nonce_hash = B256::repeat_byte(0x55);
        let provider = make_test_provider();
        let payer = provider.signer.address();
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
        let key = TempoSessionProvider::channel_key(
            &payee,
            &currency,
            &TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );
        provider.channels.lock().unwrap().insert(
            key.clone(),
            ChannelEntry {
                channel_id,
                salt,
                cumulative_amount: 1_000,
                deposit: 100_000,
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

        let expires = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(500))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS)
            .with_expires(expires);

        // Never committed, rolled back or abandoned, so its lease stays parked.
        provider.pay(&challenge).await.unwrap();

        let second =
            tokio::time::timeout(std::time::Duration::from_secs(3), provider.pay(&challenge))
                .await
                .expect("pay must not wait forever for an unsettled payment");
        assert!(matches!(second, Err(MppError::PaymentExpired(_))));
    }

    fn policy_challenge(
        id: &str,
        amount: &str,
        currency: Address,
        recipient: Option<Address>,
    ) -> PaymentChallenge {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let mut request = serde_json::json!({
            "amount": amount,
            "currency": format!("{:#x}", currency),
            "methodDetails": {
                "escrowContract": format!("{:#x}", TIP20_CHANNEL_RESERVE_ADDRESS),
                "chainId": 42431
            }
        });
        if let Some(recipient) = recipient {
            request["recipient"] = format!("{:#x}", recipient).into();
        }
        PaymentChallenge::new(
            id,
            "test-realm",
            "tempo",
            "session",
            crate::protocol::core::Base64UrlJson::from_value(&request).unwrap(),
        )
    }

    const POLICY_PAYEE: Address = Address::repeat_byte(0x11);
    const POLICY_CURRENCY: Address = Address::repeat_byte(0x22);
    const OTHER_ADDRESS: Address = Address::repeat_byte(0x99);

    /// One provider per policy a 1000-unit offer from POLICY_PAYEE in
    /// POLICY_CURRENCY violates: its currency, its amount, its recipient.
    fn outside_policy_providers() -> Vec<(&'static str, TempoSessionProvider)> {
        vec![
            (
                "currency",
                make_test_provider().with_currencies([format!("{OTHER_ADDRESS:#x}")]),
            ),
            (
                "amount",
                make_test_provider()
                    .with_currencies([format!("{POLICY_CURRENCY:#x}")])
                    .with_max_atomic_amount(alloy::primitives::U256::from(999u64)),
            ),
            (
                "recipient",
                make_test_provider().with_expected_recipients([format!("{OTHER_ADDRESS:#x}")]),
            ),
        ]
    }

    #[test]
    fn session_max_amount_rejects_excess_fractional_digits() {
        assert!(matches!(
            make_test_provider().with_max_amount("1.0000001", 6),
            Err(MppError::InvalidConfig(_))
        ));
        let provider = make_test_provider()
            .with_max_amount("1.500000000", 6)
            .unwrap();
        assert_eq!(
            provider.max_amount,
            Some(alloy::primitives::U256::from(1_500_000u64))
        );
    }

    #[tokio::test]
    async fn session_caps_without_currencies_are_config_errors() {
        let challenge = policy_challenge("a", "1", POLICY_CURRENCY, Some(POLICY_PAYEE));
        for provider in [
            make_test_provider().with_max_amount("1", 6).unwrap(),
            make_test_provider().with_max_atomic_amount(alloy::primitives::U256::from(1u64)),
        ] {
            // Selection keeps the offer so pay surfaces the configuration error.
            assert_eq!(
                provider.select_challenge(&[&challenge]).map(|c| &c.id),
                Some(&challenge.id)
            );
            assert!(matches!(
                provider.pay(&challenge).await,
                Err(MppError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn select_challenge_skips_session_offers_outside_spending_policy() {
        let provider = make_test_provider()
            .with_currencies([format!("{POLICY_CURRENCY:#x}")
                .to_uppercase()
                .replace("0X", "0x")])
            .with_expected_recipients([format!("{POLICY_PAYEE:#x}")
                .to_uppercase()
                .replace("0X", "0x")])
            .with_max_amount("0.001", 6)
            .unwrap();
        let other_currency = policy_challenge("currency", "1", OTHER_ADDRESS, Some(POLICY_PAYEE));
        let other_recipient =
            policy_challenge("recipient", "1", POLICY_CURRENCY, Some(OTHER_ADDRESS));
        let no_recipient = policy_challenge("none", "1", POLICY_CURRENCY, None);
        let over = policy_challenge("over", "1001", POLICY_CURRENCY, Some(POLICY_PAYEE));
        let exact = policy_challenge("exact", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
        let offers = [&other_currency, &other_recipient, &no_recipient, &over];
        assert!(provider.select_challenge(&offers).is_none());
        let offers = [
            &other_currency,
            &other_recipient,
            &no_recipient,
            &over,
            &exact,
        ];
        assert_eq!(provider.select_challenge(&offers).unwrap().id, "exact");
        // Without a policy, the first offer is chosen as before.
        assert_eq!(
            make_test_provider().select_challenge(&offers).unwrap().id,
            "currency"
        );
    }

    #[tokio::test]
    async fn pay_rejects_session_offers_outside_spending_policy_before_signing() {
        struct Unused;
        impl ManagementTransport for Unused {
            fn send<'a>(
                &'a self,
                _challenge: &'a PaymentChallenge,
                _credential: &'a PaymentCredential,
            ) -> crate::client::ManagementFuture<'a> {
                Box::pin(async { Err(MppError::Http("unused".into())) })
            }
        }

        let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
        let context = || PaymentContext {
            url: "https://api.example.com/data".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: Some(reqwest::Client::new()),
        };
        for (name, provider) in outside_policy_providers() {
            for result in [
                provider.pay(&challenge).await,
                provider.pay_with_context(&challenge, context()).await,
                provider
                    .pay_with_management(&challenge, context(), &Unused)
                    .await,
            ] {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, MppError::InvalidChallenge { .. }),
                    "{name}: {error:?}"
                );
            }
            assert!(provider.last_challenge.lock().unwrap().is_none(), "{name}");
            assert!(provider.channels.lock().unwrap().is_empty(), "{name}");
            // A rejected offer must not pin the provider to its origin.
            assert!(provider.origin.lock().unwrap().is_none(), "{name}");
        }
    }

    /// Clones share the prepaid cache but not realm pins: a voucher a pinned
    /// clone cached for a foreign realm is never signed for an unpinned one.
    #[tokio::test]
    async fn cached_prepaid_vouchers_honor_each_clones_realm_pins() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let store = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider()
            .with_prepaid_requests(2)
            .with_channel_store(store.clone());
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        let stored = StoredChannelEntry {
            origin: Some("https://example.test".into()),
            ..TempoSessionProvider::stored_entry(&entry).unwrap()
        };
        store
            .set_at(
                &store::origin_channel_key(&stored.key(), "https://example.test"),
                &stored,
            )
            .await
            .unwrap();
        let url = reqwest::Url::parse("https://example.test/paid").unwrap();
        let origin = reqwest::Url::parse("https://example.test").unwrap();
        provider.bind_origin(url.as_str()).unwrap();
        let mut unpinned = provider.clone();
        unpinned.replace_trusted_tempo_proof_realms(&[]);
        let pinned = provider.with_trusted_tempo_proof_realm(origin, "realm.example");

        // The pinned clone primes the shared cache with a foreign-realm Challenge.
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        challenge.realm = "realm.example".into();
        pinned.prepaid.lock().unwrap().insert(
            url.to_string(),
            PrepaidVoucher {
                challenge,
                channel_id: channel_id.to_string(),
                spent: 1_000,
                price: 1_000,
            },
        );
        let context = |headers: reqwest::header::HeaderMap| PaymentContext {
            url: url.clone(),
            headers,
            http_client: None,
        };

        assert!(unpinned
            .prepaid_credential(context(reqwest::header::HeaderMap::new()))
            .await
            .is_none());
        assert_eq!(unpinned.cumulative(), 1_000);

        let (_, credential) = pinned
            .prepaid_credential(context(reqwest::header::HeaderMap::new()))
            .await
            .expect("the pinned clone trusts the realm");
        assert_eq!(credential.challenge.realm, "realm.example");
        assert_eq!(unpinned.cumulative(), 3_000);
    }

    #[tokio::test]
    async fn prepaid_vouchers_skip_challenges_with_unreadable_expires() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let store = Arc::new(MemoryChannelStore::default());
        let provider = make_test_provider()
            .with_prepaid_requests(2)
            .with_channel_store(store.clone());
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        let stored = StoredChannelEntry {
            origin: Some("https://example.test".into()),
            ..TempoSessionProvider::stored_entry(&entry).unwrap()
        };
        store
            .set_at(
                &store::origin_channel_key(&stored.key(), "https://example.test"),
                &stored,
            )
            .await
            .unwrap();
        let url = reqwest::Url::parse("https://example.test/paid").unwrap();
        provider.bind_origin(url.as_str()).unwrap();
        let cache = |expires: &str| {
            let mut challenge =
                make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
            challenge.expires = Some(expires.into());
            challenge.realm = "example.test".into();
            provider.prepaid.lock().unwrap().insert(
                url.to_string(),
                PrepaidVoucher {
                    challenge,
                    channel_id: channel_id.to_string(),
                    spent: 1_000,
                    price: 1_000,
                },
            );
        };
        let context = || PaymentContext {
            url: url.clone(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };

        // Matches mppx's shape, so it parses, but is not a calendar date.
        cache("2099-02-30T12:00:00Z");
        assert!(provider.prepaid_credential(context()).await.is_none());
        assert!(provider.prepaid.lock().unwrap().get(url.as_str()).is_none());
        assert_eq!(provider.cumulative(), 1_000);

        cache("2099-02-28T12:00:00Z");
        assert!(provider.prepaid_credential(context()).await.is_some());
        assert_eq!(provider.cumulative(), 3_000);
    }

    #[tokio::test]
    async fn prepaid_vouchers_respect_caps_on_the_charged_price() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        // The cached Challenge quotes 1000, within the cap; the route now charges 2000.
        let provider = make_test_provider()
            .with_prepaid_requests(2)
            .with_currencies([format!("{currency:#x}")])
            .with_max_atomic_amount(alloy::primitives::U256::from(1_500u64));
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let url = reqwest::Url::parse("https://example.test/paid").unwrap();
        provider.bind_origin(url.as_str()).unwrap();
        provider.prepaid.lock().unwrap().insert(
            url.to_string(),
            PrepaidVoucher {
                challenge: challenge.clone(),
                channel_id: channel_id.to_string(),
                spent: 1_000,
                price: 2_000,
            },
        );
        let context = || PaymentContext {
            url: url.clone(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };
        assert!(provider.prepaid_credential(context()).await.is_none());

        // A receipt at an over-cap price keeps the measured price, so no
        // prepaid voucher is signed for the URL.
        provider.prepay(
            &context(),
            &challenge,
            channel_id.to_string(),
            3_000,
            Some(1_000),
        );
        let price = || {
            provider
                .prepaid
                .lock()
                .unwrap()
                .get(url.as_str())
                .map(|v| v.price)
        };
        assert_eq!(price(), Some(2_000));
        assert!(provider.prepaid_credential(context()).await.is_none());
        // The next receipt is measured against it, not re-armed at the quote.
        provider.prepay(
            &context(),
            &challenge,
            channel_id.to_string(),
            5_000,
            Some(1_000),
        );
        assert_eq!(price(), Some(2_000));
        assert!(provider.prepaid_credential(context()).await.is_none());
        // A measured price back within the cap re-enables it.
        provider.prepay(
            &context(),
            &challenge,
            channel_id.to_string(),
            6_000,
            Some(1_000),
        );
        assert_eq!(price(), Some(1_000));
    }

    /// A clone without prepaid requests that shares the cache still moves the
    /// URL's baseline, so a prepaid sibling's next receipt prices one request.
    #[tokio::test]
    async fn receipts_on_a_non_prepaid_clone_advance_the_shared_baseline() {
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let prepaid = make_test_provider().with_prepaid_requests(2);
        let channel_id = seed_precompile_channel(&prepaid, payee, currency, 1_000, 10_000);
        let mut plain = prepaid.clone();
        plain.set_prepaid_requests(0);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let url = reqwest::Url::parse("https://example.test/paid").unwrap();
        let context = || PaymentContext {
            url: url.clone(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };
        let entry = || {
            prepaid
                .prepaid
                .lock()
                .unwrap()
                .get(url.as_str())
                .map(|v| (v.spent, v.price))
        };

        prepaid.prepay(
            &context(),
            &challenge,
            channel_id.to_string(),
            1_000,
            Some(1_000),
        );
        assert_eq!(entry(), Some((1_000, 1_000)));
        // Three requests through the clone without prepaid requests.
        for spent in [2_000, 3_000, 4_000] {
            plain.prepay(&context(), &challenge, channel_id.to_string(), spent, None);
        }
        assert_eq!(entry(), Some((4_000, 1_000)));
        prepaid.prepay(
            &context(),
            &challenge,
            channel_id.to_string(),
            5_000,
            Some(1_000),
        );
        assert_eq!(entry(), Some((5_000, 1_000)));
    }

    #[tokio::test]
    async fn top_ups_and_vouchers_reject_session_offers_outside_spending_policy() {
        let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
        let client = reqwest::Client::new();
        let url = "https://api.example.com/data";
        for (name, provider) in outside_policy_providers() {
            let provider = provider.with_max_deposit(100_000);
            let channel_id =
                seed_precompile_channel(&provider, POLICY_PAYEE, POLICY_CURRENCY, 1_000, 10_000)
                    .to_string();
            let headers = reqwest::header::HeaderMap::new;
            for result in [
                provider
                    .top_up_with_headers_for_challenge(
                        &client,
                        url,
                        headers(),
                        &challenge,
                        &channel_id,
                        1_000,
                    )
                    .await
                    .map(|_| ()),
                // The background and automatic top-ups sign through prepare_top_up.
                provider
                    .prepare_top_up(headers(), &challenge, &channel_id, 1_000)
                    .await
                    .map(|_| ()),
                provider
                    .voucher_credential_with_top_up_for_challenge(
                        &client,
                        url,
                        headers(),
                        &challenge,
                        &channel_id,
                        20_000,
                        10_000,
                    )
                    .await
                    .map(|_| ()),
                provider
                    .voucher_credential_for_challenge(&challenge, &channel_id, 2_000)
                    .await
                    .map(|_| ()),
            ] {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, MppError::InvalidChallenge { .. }),
                    "{name}: {error:?}"
                );
            }
            let entry = provider.channels().into_values().next().unwrap();
            assert_eq!((entry.cumulative_amount, entry.deposit), (1_000, 10_000));
        }
    }

    #[tokio::test]
    async fn explicit_closes_stay_allowed_outside_spending_policy() {
        let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
        for (name, provider) in outside_policy_providers() {
            let channel_id =
                seed_precompile_channel(&provider, POLICY_PAYEE, POLICY_CURRENCY, 1_000, 10_000)
                    .to_string();
            let close = provider
                .close_credential_at_for_challenge(&challenge, &channel_id, 1_000)
                .await
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert!(
                matches!(
                    close
                        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
                        .unwrap(),
                    crate::protocol::methods::tempo::session::SessionCredentialPayload::Close { .. }
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn configurable_voucher_signer_requires_server_support_before_open() {
        use crate::protocol::methods::tempo::configurable_account::{
            ConfigurableAccountConfig, ConfigurableAccountOwner,
        };
        let owner = PrivateKeySigner::random();
        let config = ConfigurableAccountConfig {
            salt: B256::repeat_byte(1),
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: owner.address(),
                weight: 1,
            }],
        };
        let account = config.account_address().unwrap();
        let signer =
            configurable::ConfigurableVoucherSigner::new(account, config, [owner]).unwrap();
        let request = |details: serde_json::Value| SessionRequest {
            amount: "1".into(),
            method_details: Some(details),
            ..Default::default()
        };

        let plain =
            TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.test.invalid")
                .unwrap();
        // Without a configurable signer nothing changes.
        plain
            .ensure_configurable_vouchers_supported(&request(serde_json::json!({})), true)
            .unwrap();

        let provider = plain.with_configurable_voucher_signer(signer);
        assert_eq!(provider.authorized_signer, Some(account));
        let err = provider
            .ensure_configurable_vouchers_supported(&request(serde_json::json!({})), true)
            .unwrap_err();
        assert!(err.to_string().contains("configurableVouchers"), "{err}");
        assert!(provider
            .ensure_configurable_vouchers_supported(
                &request(serde_json::json!({ "configurableVouchers": false })),
                true,
            )
            .is_err());
        assert!(provider
            .ensure_configurable_vouchers_supported(
                &request(serde_json::json!({ "configurableVouchers": true })),
                false,
            )
            .is_err());
        provider
            .ensure_configurable_vouchers_supported(
                &request(serde_json::json!({ "configurableVouchers": true })),
                true,
            )
            .unwrap();
    }
}
