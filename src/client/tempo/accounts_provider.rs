//! Tempo Charge provider backed by the Tempo Accounts store.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};

use alloy::{primitives::Address, providers::RootProvider};
use tempo_alloy::accounts::{
    TempoAccountsError, TempoAccountsWallet, TempoAuthorizationReservation,
};
use tempo_alloy::TempoNetwork;

use super::{
    autoswap::AutoswapConfig,
    charge::SignOptions,
    session::{store::ChannelStore, TempoSessionProvider},
    signing::{KeychainVersion, TempoSigningMode},
};
use crate::{
    client::{ClientEvents, ManagementTransport, PaymentContext, PaymentProvider},
    error::{MppError, ResultExt},
    protocol::core::{PaymentChallenge, PaymentCredential},
    protocol::intents::{ChargeRequest, SessionRequest},
    protocol::methods::tempo::{
        machine_token, network::TempoNetwork as TempoChain, TempoChargeExt, INTENT_CHARGE,
        INTENT_SESSION, METHOD_NAME,
    },
};

/// A Tempo Charge provider that selects access keys lazily from Tempo
/// Accounts.
///
/// The wallet owns account, key, signature-type, scope, and pending
/// authorization selection. Callers do not configure a signing mode.
#[derive(Clone)]
pub struct TempoAccountsProvider {
    wallet: TempoAccountsWallet,
    rpc_url: Option<reqwest::Url>,
    /// HTTP client for every RPC request; see [`Self::with_http_client`].
    http_client: Option<reqwest::Client>,
    client_id: Option<String>,
    autoswap: Option<AutoswapConfig>,
    preferred_currency: Option<Address>,
    expected_chain_id: Option<u64>,
    pending_authorizations: Arc<Mutex<HashMap<String, TempoAuthorizationReservation>>>,
    /// Token each charge was funded with, by challenge ID, until the payment flow reads it.
    funding: Arc<Mutex<HashMap<String, Address>>>,
    session: Option<AccountsSession>,
    /// Session policy, kept when the session store changes.
    session_settings: SessionSettings,
    /// Settlement RPC clients by URL, shared by clones so payments reuse connections.
    rpc_providers: Arc<Mutex<HashMap<reqwest::Url, RootProvider<TempoNetwork>>>>,
    trusted_tempo_proof_realms: Vec<(reqwest::Url, String)>,
}

#[derive(Clone)]
struct AccountsSession {
    store: Arc<dyn ChannelStore>,
    /// Session providers by pinned chain ID and request origin: clones share
    /// this cache, a clone re-pinned to another chain must not reuse another
    /// chain's key, and each service gets its own provider bound to its
    /// origin, as mppx gives each origin its own session manager. Payments
    /// without an HTTP origin share the `None` entry.
    provider: Arc<Mutex<HashMap<SessionKey, TempoSessionProvider>>>,
}

/// A cached session provider's pinned chain ID and HTTP origin, if any.
type SessionKey = (u64, Option<String>);

#[derive(Clone, Default)]
struct SessionSettings {
    default_deposit: Option<u128>,
    top_up_amount: Option<u128>,
    max_deposit: Option<u128>,
    fee_token: Option<Address>,
    prepaid_requests: Option<u32>,
    events: Option<ClientEvents>,
    hint_client: Option<reqwest::Client>,
    /// HTTP origins pinned with [`TempoAccountsProvider::with_session_origin`].
    origins: Vec<String>,
}

impl TempoAccountsProvider {
    /// Create a Charge provider from a Tempo Accounts wallet.
    ///
    /// The settlement RPC is selected from the charge's chain ID. Use
    /// [`with_rpc_url`](Self::with_rpc_url) only for a custom network.
    pub fn new(wallet: TempoAccountsWallet) -> Self {
        Self {
            wallet,
            rpc_url: None,
            http_client: None,
            client_id: None,
            autoswap: None,
            preferred_currency: None,
            expected_chain_id: None,
            pending_authorizations: Arc::new(Mutex::new(HashMap::new())),
            funding: Arc::new(Mutex::new(HashMap::new())),
            session: None,
            session_settings: SessionSettings::default(),
            rpc_providers: Arc::new(Mutex::new(HashMap::new())),
            trusted_tempo_proof_realms: Vec::new(),
        }
    }

    /// Open a specific Tempo Accounts store.
    pub fn from_store(path: impl AsRef<Path>) -> Result<Self, MppError> {
        let wallet = TempoAccountsWallet::from_store(path.as_ref())
            .mpp_config("failed to open Tempo Accounts store")?;
        Ok(Self::new(wallet))
    }

    /// Open the default Tempo Accounts store.
    pub fn from_default_store() -> Result<Self, MppError> {
        let wallet = TempoAccountsWallet::from_default_store()
            .mpp_config("failed to open Tempo Accounts store")?;
        Ok(Self::new(wallet))
    }

    /// Override the settlement RPC for custom networks.
    pub fn with_rpc_url(mut self, rpc_url: reqwest::Url) -> Self {
        self.rpc_url = Some(rpc_url);
        self
    }

    /// Send every settlement and session RPC request through `client`, as
    /// mppx's `getClient`.
    ///
    /// Use it to set default headers the RPC needs, such as a Tempo Console
    /// API key in the `tempo-api-key` header for `https://api.tempo.xyz/rpc`
    /// (or `https://api.tempo.xyz/rpc/testnet`), or a proxy or TLS settings.
    /// RPC calls are still retried on Tempo rate limits.
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        // RPC clients built without it must not be reused.
        self.rpc_providers = Arc::new(Mutex::new(HashMap::new()));
        if let Some(session) = &mut self.session {
            session.provider = Arc::new(Mutex::new(HashMap::new()));
        }
        self
    }

    /// Set an optional client identifier for attribution memos.
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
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

    /// Enable an atomic stablecoin swap before payment.
    pub fn with_autoswap(mut self, config: AutoswapConfig) -> Self {
        self.autoswap = Some(config);
        self
    }

    /// Get the autoswap configuration, if set.
    pub fn autoswap(&self) -> Option<&AutoswapConfig> {
        self.autoswap.as_ref()
    }

    /// Prefer Tempo offers funded from this currency.
    ///
    /// Among the protocol-ranked challenges, the first charge or session
    /// denominated in `currency` is selected. When `currency` is the chain's
    /// canonical machine token (MACH), a machine-token-enabled charge also
    /// qualifies, since it is paid in MACH and settled in its challenge
    /// currency. The provider falls back to the first challenge when no
    /// challenge qualifies.
    pub fn with_preferred_currency(mut self, currency: Address) -> Self {
        self.preferred_currency = Some(currency);
        self
    }

    /// Get the preferred funding currency, if configured.
    pub const fn preferred_currency(&self) -> Option<Address> {
        self.preferred_currency
    }

    /// Pin the chain ID this provider will pay on.
    ///
    /// Without a pin the provider pays on the chain the challenge names, with
    /// the Accounts key stored for that chain.
    pub fn with_expected_chain_id(mut self, chain_id: u64) -> Self {
        self.expected_chain_id = Some(chain_id);
        self
    }

    /// Get the pinned expected chain ID, if set.
    pub fn expected_chain_id(&self) -> Option<u64> {
        self.expected_chain_id
    }

    /// Get the lazy Accounts wallet.
    pub const fn wallet(&self) -> &TempoAccountsWallet {
        &self.wallet
    }

    /// Get the explicit settlement RPC override, if configured.
    pub const fn rpc_url(&self) -> Option<&reqwest::Url> {
        self.rpc_url.as_ref()
    }

    /// Build a matching session provider from the same Accounts wallet.
    ///
    /// The returned provider uses the exact access key selected for the pinned
    /// chain and delegates durable channel persistence to `channel_store`.
    pub fn session_provider(
        &self,
        channel_store: Arc<dyn ChannelStore>,
    ) -> Result<TempoSessionProvider, MppError> {
        let chain_id = self.expected_chain_id.ok_or_else(|| {
            MppError::InvalidConfig(
                "Tempo Accounts session provider requires an expected chain ID".to_owned(),
            )
        })?;
        let key = self
            .wallet
            .clone()
            .with_chain_id(chain_id)
            .active_access_key()
            .mpp_config("failed to select a Tempo Accounts session key")?;
        let account = key.account();
        let access_key = key.address();
        let key_authorization = key.key_authorization().cloned().map(Box::new);
        let rpc_url = self.settlement_rpc_url(chain_id)?;
        let mut provider = TempoSessionProvider::new(key, rpc_url.as_str())?;
        if let Some(client) = &self.http_client {
            provider = provider.with_http_client(client.clone());
        }
        let mut provider = provider
            .with_signing_mode(TempoSigningMode::Keychain {
                wallet: account,
                key_authorization,
                version: KeychainVersion::V2,
            })
            .with_authorized_signer(access_key)
            .with_channel_store(channel_store);
        for (origin, realm) in &self.trusted_tempo_proof_realms {
            provider = provider.with_trusted_tempo_proof_realm(origin.clone(), realm.clone());
        }
        if let Some(config) = &self.autoswap {
            provider = provider.with_autoswap(config.clone());
        }
        Ok(provider)
    }

    /// Enable durable payment sessions alongside one-time charges.
    ///
    /// Session settings such as the deposit apply whether they are set before
    /// or after the store. A new store starts a new session provider, so a
    /// clone given another store keeps the settings but not the channels.
    pub fn with_session_store(mut self, store: Arc<dyn ChannelStore>) -> Self {
        self.session = Some(AccountsSession {
            store,
            provider: Arc::new(Mutex::new(HashMap::new())),
        });
        self
    }

    /// Enable durable payment sessions in the shared SQLite channel store
    /// (`$TEMPO_HOME/wallet/channels.db` by default), namespaced by
    /// `service`'s origin so each service reuses its channel across processes.
    ///
    /// Call it on a configured wallet to get that service's wallet: the copy
    /// keeps the wallet's session settings with its own channels.
    #[cfg(feature = "sqlite")]
    pub fn with_sqlite_session_store(
        self,
        service: &reqwest::Url,
    ) -> Result<Self, super::session::store::ChannelStoreError> {
        let store = super::session::store::SqliteChannelStore::open(
            super::session::store::SqliteChannelStoreOptions {
                namespace: service.origin().ascii_serialization(),
                path: None,
                request_url: Some(service.to_string()),
            },
        )?;
        Ok(self.with_session_store(Arc::new(store)))
    }

    /// Prepare to pay `url` before its first request: send `body` unpaid,
    /// which opens the connection, and restore the session channel the
    /// selected challenge would pay from the store and the chain, without
    /// signing anything.
    pub async fn preconnect(
        &self,
        client: &reqwest::Client,
        url: &str,
        body: String,
    ) -> Result<(), MppError> {
        let challenges = self.probe(client, url, body.clone(), None, None).await?;
        let candidates: Vec<_> = challenges.iter().collect();
        let Some(challenge) = self
            .select_challenge(&candidates)
            .filter(|challenge| challenge.intent.as_str() == INTENT_SESSION)
        else {
            return Ok(());
        };
        // Only a realm this origin owns may name or prime a channel for it.
        let foreign_realm = |challenge: &PaymentChallenge| {
            reqwest::Url::parse(url).map_or(true, |requested| {
                crate::client::is_cross_realm_proof_with_trust(
                    challenge,
                    &requested,
                    &reqwest::header::HeaderMap::new(),
                    self.trusted_tempo_proof_realm(&requested),
                )
            })
        };
        if foreign_realm(challenge) {
            return Ok(());
        }
        let session = self.session_provider_for(challenge, Some(url))?;
        // The channel hint below names a stored channel: only to its origin.
        session.bind_origin(url)?;
        if !session.restore(challenge).await? {
            return Ok(());
        }
        let Some(channel_id) = session.restored_channel_id(challenge) else {
            return Ok(());
        };
        // Naming the channel makes the server describe it in its challenge.
        let described = self
            .probe(client, url, body, Some(&channel_id), Some(&session))
            .await?;
        for challenge in &described {
            if self.check_expected_chain(challenge).is_ok()
                && !foreign_realm(challenge)
                && session.prime_prepaid(url, challenge)
            {
                break;
            }
        }
        Ok(())
    }

    /// Sends an unpaid request and returns the payable challenges it receives.
    ///
    /// A probe that names a channel goes through `session`'s hint client,
    /// which never follows a redirect (reqwest forwards custom headers across
    /// redirects), within its management request timeout.
    async fn probe(
        &self,
        client: &reqwest::Client,
        url: &str,
        body: String,
        channel_id: Option<&str>,
        session: Option<&TempoSessionProvider>,
    ) -> Result<Vec<PaymentChallenge>, MppError> {
        let post = |client: &reqwest::Client| {
            client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
        };
        let response = match (channel_id, session) {
            (Some(channel_id), Some(session)) => {
                session
                    .send_hint(
                        |client| {
                            post(client).header("payment-session", channel_id).header(
                                crate::protocol::core::accept_payment::ACCEPT_PAYMENT_HEADER,
                                "tempo/session",
                            )
                        },
                        "preconnect probe failed",
                    )
                    .await?
            }
            (Some(_), None) => {
                return Err(MppError::InvalidConfig(
                    "a channel hint probe requires its session provider".to_owned(),
                ))
            }
            (None, _) => post(client)
                .send()
                .await
                .mpp_http("preconnect probe failed")?,
        };
        Ok(crate::protocol::core::parse_payable_challenges(
            response
                .headers()
                .get_all(reqwest::header::WWW_AUTHENTICATE)
                .iter()
                .map(|value| value.as_bytes()),
        )
        .into_iter()
        .filter_map(Result::ok)
        .filter(|challenge| self.supports(challenge.method.as_str(), challenge.intent.as_str()))
        .collect())
    }

    /// Set the deposit used when a session challenge does not suggest one.
    pub fn with_session_default_deposit(mut self, amount: u128) -> Self {
        self.session_settings.default_deposit = Some(amount);
        self
    }

    /// Set the preferred automatic session top-up size in atomic units.
    pub fn with_session_top_up_amount(mut self, amount: u128) -> Self {
        self.session_settings.top_up_amount = Some(amount);
        self
    }

    /// Cap the deposit that an automatic session may reserve.
    pub fn with_session_max_deposit(mut self, amount: u128) -> Self {
        self.session_settings.max_deposit = Some(amount);
        self
    }

    /// Keep `requests` requests' worth of session balance prepaid and send the
    /// voucher with the request. See [`TempoSessionProvider::with_prepaid_requests`].
    pub fn with_session_prepaid_requests(mut self, requests: u32) -> Self {
        self.session_settings.prepaid_requests = Some(requests);
        self
    }

    /// Report session channel opens and top-ups, including background top-ups,
    /// as `channel.deposit` events. See [`TempoSessionProvider::with_events`].
    pub fn with_session_events(mut self, events: ClientEvents) -> Self {
        self.session_settings.events = Some(events);
        self
    }

    /// Send session requests that carry a `Payment-Session` channel hint
    /// through `client`. See [`TempoSessionProvider::with_hint_client`]: `client`
    /// must not follow redirects, for example one built with
    /// `redirect(reqwest::redirect::Policy::none())`.
    pub fn with_session_hint_client(mut self, client: reqwest::Client) -> Self {
        self.session_settings.hint_client = Some(client);
        self
    }

    /// Pin the HTTP origin of `origin` for session payments before the first
    /// request to it, as [`TempoSessionProvider::with_origin`] does, so that
    /// service's server snapshot may recover a channel the session store does
    /// not hold. Pin each service separately; other origins stay unpinned.
    ///
    /// # Errors
    ///
    /// Returns an error if `origin` is not an HTTP(S) URL.
    pub fn with_session_origin(mut self, origin: &reqwest::Url) -> Result<Self, MppError> {
        let origin = http_origin(origin.as_str()).ok_or_else(|| {
            MppError::InvalidConfig("session payments require an HTTP origin".into())
        })?;
        if !self.session_settings.origins.contains(&origin) {
            self.session_settings.origins.push(origin);
        }
        Ok(self)
    }

    /// Pay gas for unsponsored session opens and top-ups in `token`.
    pub fn with_session_fee_token(mut self, token: Address) -> Self {
        self.session_settings.fee_token = Some(token);
        self
    }

    /// Get the session provider for the pinned chain, so callers can close or
    /// top up the channels it opened.
    ///
    /// Returns the one cached session provider when exactly one exists,
    /// whether bound to a service's origin by its requests or used without an
    /// origin, such as through [`PaymentProvider::pay`]. When none exists yet,
    /// returns the provider for payments without an origin. When providers
    /// for several origins are cached, it fails rather than pick one: use
    /// [`Self::session_for`] with the service's URL.
    ///
    /// Clones share channel state, so streaming transports can answer
    /// `payment-need-voucher` events and acknowledge streamed receipts for the
    /// channels opened through it.
    pub fn session(&self) -> Result<TempoSessionProvider, MppError> {
        if let (Some(session), Some(chain_id)) = (self.session.as_ref(), self.expected_chain_id) {
            let cached = session.provider.lock().map_err(|_| {
                MppError::InvalidConfig("Tempo Accounts session state is unavailable".to_owned())
            })?;
            let mut providers = cached
                .iter()
                .filter(|((chain, _), _)| *chain == chain_id)
                .map(|((_, origin), provider)| (origin, provider));
            match (providers.next(), providers.next()) {
                (Some((origin, provider)), None) => {
                    return Ok(self.session_for_caller(provider, origin.as_ref()));
                }
                (Some(_), Some(_)) => {
                    return Err(MppError::InvalidConfig(
                        "Tempo Accounts has session providers for several origins; use session_for(url) to pick the service's provider".to_owned(),
                    ))
                }
                (None, _) => {}
            }
        }
        self.configured_session_provider(None)
    }

    /// Get the session provider that pays session challenges from `url`'s
    /// HTTP origin, bound to that origin.
    ///
    /// Each origin has its own provider, so one wallet pays several services
    /// while each service keeps reusing its own channels, as mppx keeps a
    /// session manager per origin. A URL that is not HTTP(S) gets the provider
    /// of [`Self::session`].
    pub fn session_for(&self, url: &str) -> Result<TempoSessionProvider, MppError> {
        self.configured_session_provider(Some(url))
    }

    /// The session provider for paying `challenge` from `url`, which must be
    /// on the expected chain: the session key and RPC belong to that chain, so
    /// a challenge for another chain is rejected as for charges.
    fn session_provider_for(
        &self,
        challenge: &PaymentChallenge,
        url: Option<&str>,
    ) -> Result<TempoSessionProvider, MppError> {
        self.check_expected_chain(challenge)?;
        self.configured_session_provider(url)
    }

    /// The cached session provider that paid `challenge` with `credential`, so
    /// its commit or rollback reaches the origin's provider that holds it.
    ///
    /// Prefers a provider holding the challenge's pending lease on the
    /// credential's channel, then any provider holding the challenge's lease,
    /// and only then one that merely knows the channel, so the lease that
    /// blocks later payments is released. Ties go to the first origin in
    /// order, so the choice does not depend on the cache's iteration order.
    fn session_provider_holding(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<TempoSessionProvider, MppError> {
        if let (Some(session), Some(chain_id)) = (self.session.as_ref(), self.expected_chain_id) {
            let holder = session
                .provider
                .lock()
                .map_err(|_| {
                    MppError::InvalidConfig(
                        "Tempo Accounts session state is unavailable".to_owned(),
                    )
                })?
                .iter()
                .filter(|((chain, _), _)| *chain == chain_id)
                .filter_map(|((_, origin), provider)| {
                    provider
                        .payment_hold(challenge, credential)
                        .map(|hold| (hold, origin.clone(), provider))
                })
                .min_by(|(a, a_origin, _), (b, b_origin, _)| {
                    a.cmp(b).then_with(|| a_origin.cmp(b_origin))
                })
                .map(|(_, origin, provider)| self.session_for_caller(provider, origin.as_ref()));
            if let Some(provider) = holder {
                return Ok(provider);
            }
        }
        self.configured_session_provider(None)
    }

    /// Reject a session challenge for a chain other than the pinned one.
    fn check_expected_chain(&self, challenge: &PaymentChallenge) -> Result<(), MppError> {
        if let Some(expected) = self.expected_chain_id {
            let got = super::session::channel_ops::resolve_chain_id(challenge);
            if got != expected {
                return Err(MppError::ChainIdMismatch { expected, got });
            }
        }
        Ok(())
    }

    /// The session provider for requests to `url`'s HTTP origin, or for
    /// payments without one, built and cached on first use.
    fn configured_session_provider(
        &self,
        url: Option<&str>,
    ) -> Result<TempoSessionProvider, MppError> {
        let session = self.session.as_ref().ok_or_else(|| {
            MppError::UnsupportedPaymentMethod("tempo.session is not configured".to_owned())
        })?;
        let origin = url.and_then(http_origin);
        let mut cached = session.provider.lock().map_err(|_| {
            MppError::InvalidConfig("Tempo Accounts session state is unavailable".to_owned())
        })?;
        if let Some(provider) = self
            .expected_chain_id
            .and_then(|chain_id| cached.get(&(chain_id, origin.clone())))
        {
            return Ok(self.session_for_caller(provider, origin.as_ref()));
        }
        let mut provider = self.session_provider(session.store.clone())?;
        if let Some(origin) = &origin {
            provider.bind_origin(origin)?;
        }
        let caller = self.session_for_caller(&provider, origin.as_ref());
        if let Some(chain_id) = self.expected_chain_id {
            // The cache is shared by clones, which may configure different
            // spending limits, origins, realms or autoswap settings: it keeps
            // only shared channel state, and each caller applies its own policy.
            provider.replace_trusted_tempo_proof_realms(&[]);
            provider.set_origin_configured(false);
            provider.set_default_deposit(None);
            provider.set_top_up_amount(None);
            provider.set_max_deposit(None);
            provider.set_fee_token(None);
            provider.set_prepaid_requests(0);
            provider.set_events(ClientEvents::default());
            provider.set_hint_client(None);
            provider.set_autoswap(None);
            cached.insert((chain_id, origin), provider);
        }
        Ok(caller)
    }

    /// A clone of the cached session `provider` for `origin`, with this
    /// caller's session settings, spending limits, autoswap config, realm pins
    /// and its own authorization for server snapshot recovery: only an origin
    /// pinned with [`Self::with_session_origin`] on this
    /// `TempoAccountsProvider`, or the origin of a session store that keeps
    /// only that origin's channels, may recover a channel from a snapshot.
    fn session_for_caller(
        &self,
        provider: &TempoSessionProvider,
        origin: Option<&String>,
    ) -> TempoSessionProvider {
        let mut provider = provider.clone();
        let settings = &self.session_settings;
        provider.replace_trusted_tempo_proof_realms(&self.trusted_tempo_proof_realms);
        let pinned = origin.is_some_and(|origin| settings.origins.contains(origin));
        provider.set_origin_configured(pinned || provider.store_pins_origin());
        provider.set_default_deposit(settings.default_deposit);
        provider.set_top_up_amount(settings.top_up_amount);
        provider.set_max_deposit(settings.max_deposit);
        provider.set_fee_token(settings.fee_token);
        provider.set_prepaid_requests(settings.prepaid_requests.unwrap_or(0));
        provider.set_events(settings.events.clone().unwrap_or_default());
        provider.set_hint_client(settings.hint_client.clone());
        provider.set_autoswap(self.autoswap.clone());
        provider
    }

    /// Return whether the Accounts store has a locally signable key covering
    /// this charge's complete call intent.
    pub async fn has_access_key_for_challenge(
        &self,
        challenge: &PaymentChallenge,
    ) -> Result<bool, MppError> {
        let from = self
            .wallet
            .active_account()
            .mpp_config("failed to read the active Tempo account")?;
        let charge = super::provider::prepare_charge_request(
            challenge,
            self.expected_chain_id,
            self.client_id.as_deref(),
        )?;
        if charge.amount().is_zero() {
            return match self
                .wallet
                .clone()
                .with_chain_id(charge.chain_id())
                .active_access_key()
            {
                Ok(key) => Ok(key.account() == from),
                Err(TempoAccountsError::MissingAccessKey { .. }) => Ok(false),
                Err(error) => Err(error).mpp_config("failed to inspect Tempo Accounts access key"),
            };
        }

        let rpc_provider = self.settlement_provider(charge.chain_id())?;
        let charge =
            super::provider::apply_funding(charge, self.autoswap.as_ref(), &rpc_provider, from)
                .await?;
        let request = charge.accounts_request(from)?;
        self.wallet
            .has_access_key_for_request(&request)
            .mpp_config("failed to inspect Tempo Accounts access keys")
    }

    fn forget_funding(&self, challenge: &PaymentChallenge) {
        if let Ok(mut funding) = self.funding.lock() {
            funding.remove(&challenge.id);
        }
    }

    fn settlement_provider(&self, chain_id: u64) -> Result<RootProvider<TempoNetwork>, MppError> {
        let url = self.settlement_rpc_url(chain_id)?;
        let mut providers = self.rpc_providers.lock().map_err(|_| {
            MppError::InvalidConfig("Tempo settlement RPC clients are unavailable".to_owned())
        })?;
        Ok(providers
            .entry(url)
            .or_insert_with_key(|url| super::rpc_provider(url.clone(), self.http_client.as_ref()))
            .clone())
    }

    fn settlement_rpc_url(&self, chain_id: u64) -> Result<reqwest::Url, MppError> {
        if let Some(url) = &self.rpc_url {
            return Ok(url.clone());
        }
        let network = TempoChain::from_chain_id(chain_id).ok_or_else(|| {
            MppError::InvalidConfig(format!(
                "unknown chain ID {chain_id}: configure an explicit settlement RPC URL"
            ))
        })?;
        network
            .default_rpc_url()
            .parse()
            .mpp_config("invalid default Tempo RPC URL")
    }

    fn remember_authorization(
        &self,
        challenge_id: &str,
        reservation: TempoAuthorizationReservation,
    ) -> Result<(), MppError> {
        let mut pending = self.pending_authorizations.lock().map_err(|_| {
            MppError::InvalidConfig(
                "Tempo authorization lifecycle state is unavailable".to_string(),
            )
        })?;
        match pending.entry(challenge_id.to_string()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(reservation);
            }
            std::collections::hash_map::Entry::Occupied(entry) if *entry.get() == reservation => {}
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(MppError::InvalidConfig(format!(
                    "challenge {challenge_id} already has a different Tempo authorization in flight"
                )));
            }
        }
        Ok(())
    }

    /// Rolls back a charge Credential: forgets its funding and releases its
    /// key authorization reservation. Never waits, so `Drop` can call it.
    fn release_charge(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.forget_funding(challenge);
        if let Some(reservation) = self.take_authorization(challenge, credential)? {
            self.wallet
                .release_authorization(reservation)
                .mpp_config("failed to release Tempo key authorization")?;
        }
        Ok(())
    }

    fn take_authorization(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<Option<TempoAuthorizationReservation>, MppError> {
        if credential.challenge.id != challenge.id {
            return Err(MppError::InvalidConfig(
                "payment lifecycle credential does not match its challenge".to_string(),
            ));
        }
        self.pending_authorizations
            .lock()
            .map_err(|_| {
                MppError::InvalidConfig(
                    "Tempo authorization lifecycle state is unavailable".to_string(),
                )
            })
            .map(|mut pending| pending.remove(&challenge.id))
    }
}

impl PaymentProvider for TempoAccountsProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == crate::protocol::methods::tempo::METHOD_NAME
            && (intent == crate::protocol::methods::tempo::INTENT_CHARGE
                || (intent == crate::protocol::methods::tempo::INTENT_SESSION
                    && self.session.is_some()))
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

    /// Skip offers that only a hash credential could pay when servers refuse
    /// one (a `methodDetails.memo` with only `push` in `supportedModes`),
    /// then prefer one funded by the preferred currency.
    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        let payable = || {
            challenges
                .iter()
                .copied()
                .filter(|challenge| super::charge::can_pay_offer(challenge))
        };
        let first = payable().next()?;
        let Some(preferred_currency) = self.preferred_currency else {
            return Some(first);
        };
        payable()
            .find(|challenge| funded_by(challenge, preferred_currency))
            .or(Some(first))
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        challenge.ensure_payable()?;
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_for(challenge, None)?
                .pay(challenge)
                .await;
        }
        let from = self
            .wallet
            .active_account()
            .mpp_config("failed to read the active Tempo account")?;
        let charge = super::provider::prepare_charge_request(
            challenge,
            self.expected_chain_id,
            self.client_id.as_deref(),
        )?;
        let rpc_provider = self.settlement_provider(charge.chain_id())?;
        let machine_token = super::provider::machine_token_payment(&charge);
        let signed = async {
            let (charge, funding, fee_token) =
                super::provider::fund(charge, self.autoswap.as_ref(), &rpc_provider, from).await?;
            self.funding
                .lock()
                .map_err(|_| {
                    MppError::InvalidConfig("Tempo funding state is unavailable".to_owned())
                })?
                .insert(challenge.id.clone(), funding);
            charge
                .sign_with_accounts_provider_options(
                    &self.wallet,
                    &rpc_provider,
                    from,
                    SignOptions {
                        fee_token,
                        ..Default::default()
                    },
                )
                .await
        }
        .await;
        let signed = match (signed, machine_token) {
            (Ok(signed), _) => signed,
            (Err(error), Some(payment)) => {
                return Err(payment.explain(error, &rpc_provider, from).await)
            }
            (Err(error), None) => return Err(error),
        };
        let reservation = signed.authorization_reservation();
        let credential = signed.into_credential();
        if let Some(reservation) = reservation {
            if let Err(error) = self.remember_authorization(&challenge.id, reservation) {
                let _ = self.wallet.release_authorization(reservation);
                return Err(error);
            }
        }
        Ok(credential)
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_for(challenge, Some(context.url.as_str()))?
                .pay_with_context(challenge, context)
                .await;
        }
        self.pay(challenge).await
    }

    async fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> Result<PaymentCredential, MppError> {
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_for(challenge, Some(context.url.as_str()))?
                .pay_with_management(challenge, context, management)
                .await;
        }
        self.pay(challenge).await
    }

    async fn commit_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_holding(challenge, credential)?
                .commit_payment(challenge, credential)
                .await;
        }
        self.forget_funding(challenge);
        let _ = self.take_authorization(challenge, credential)?;
        Ok(())
    }

    async fn rollback_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_holding(challenge, credential)?
                .rollback_payment(challenge, credential)
                .await;
        }
        self.release_charge(challenge, credential)
    }

    async fn invalidate_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        if challenge.intent.as_str() == crate::protocol::methods::tempo::INTENT_SESSION {
            return self
                .session_provider_holding(challenge, credential)?
                .invalidate_payment(challenge, credential)
                .await;
        }
        self.rollback_payment(challenge, credential).await
    }

    fn release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        _: crate::client::sealed::Token,
    ) -> bool {
        // A session rollback waits on its channel store; abandoning keeps it.
        challenge.intent.as_str() != INTENT_SESSION
            && self.release_charge(challenge, credential).is_ok()
    }

    fn abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        if challenge.intent.as_str() == "session" {
            if let Ok(provider) = self.session_provider_holding(challenge, credential) {
                provider.abandon_payment(challenge, credential);
            }
        }
    }

    async fn prepaid_credential(
        &self,
        context: PaymentContext,
    ) -> Option<(PaymentChallenge, PaymentCredential)> {
        self.session.as_ref()?;
        let provider = self
            .configured_session_provider(Some(context.url.as_str()))
            .ok()?;
        let (challenge, credential) = provider.prepaid_credential(context).await?;
        if self.check_expected_chain(&challenge).is_err() {
            provider.abandon_payment(&challenge, &credential);
            return None;
        }
        Some((challenge, credential))
    }

    fn observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &crate::protocol::core::Receipt,
    ) {
        let _ = self.record_receipt(context, challenge, receipt);
    }

    fn funding_currency(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.funding
            .lock()
            .ok()?
            .remove(&challenge.id)
            .map(|token| token.to_string())
    }

    fn record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &crate::protocol::core::Receipt,
    ) -> Option<u128> {
        if challenge.intent.as_str() != crate::protocol::methods::tempo::INTENT_SESSION {
            return None;
        }
        self.configured_session_provider(Some(context.url.as_str()))
            .ok()?
            .record_receipt(context, challenge, receipt)
    }

    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<crate::client::PaymentEventFuture> {
        self.session.as_ref()?;
        self.configured_session_provider(Some(url))
            .ok()?
            .stream_event(client, url, name, data)
    }

    fn accept_payment_header(&self) -> Option<String> {
        Some(match self.session {
            Some(_) => "tempo/session, tempo/charge;q=0.5".to_owned(),
            None => "tempo/charge".to_owned(),
        })
    }
}

/// `url`'s origin when it is an HTTP(S) URL.
fn http_origin(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| url.origin().ascii_serialization())
}

/// Whether `challenge` is paid from `currency`: a Tempo charge or session
/// denominated in it, or a machine-token-enabled charge when `currency` is the
/// canonical machine token of the charge's chain.
fn funded_by(challenge: &PaymentChallenge, currency: Address) -> bool {
    if challenge.method.as_str() != METHOD_NAME {
        return false;
    }
    match challenge.intent.as_str() {
        INTENT_CHARGE => challenge
            .request
            .decode::<ChargeRequest>()
            .is_ok_and(|request| {
                request.currency.parse::<Address>().ok() == Some(currency)
                    || (request.machine_token_enabled()
                        && request.chain_id().and_then(machine_token::token) == Some(currency))
            }),
        INTENT_SESSION => {
            challenge
                .request
                .decode::<SessionRequest>()
                .ok()
                .and_then(|request| request.currency.parse::<Address>().ok())
                == Some(currency)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use alloy::{
        eips::eip2718::Decodable2718,
        network::NetworkWallet,
        primitives::Address,
        rpc::types::TransactionRequest,
        signers::{local::PrivateKeySigner, Signer},
        sol_types::SolCall,
    };
    use tempo_alloy::primitives::{
        transaction::{
            KeyAuthorization, KeychainVersion, PrimitiveSignature, SignatureType, TempoSignature,
        },
        AASigned,
    };

    use super::*;
    use crate::protocol::core::Base64UrlJson;
    use tempo_alloy::contracts::precompiles::ITIP20;
    use tempo_alloy::rpc::TempoTransactionRequest;

    static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(0);

    fn provider() -> (TempoAccountsProvider, std::path::PathBuf, Address) {
        let private_key = "0x1234567890123456789012345678901234567890123456789012345678901234";
        let signer = private_key.parse::<PrivateKeySigner>().unwrap();
        let account = Address::repeat_byte(0x11);
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "mpp-tempo-accounts-{}-{unique}-{sequence}.json",
            std::process::id()
        ));
        let store = serde_json::json!({
            "tempo-cli.store": {
                "state": {
                    "activeAccount": 0,
                    "chainId": 4217,
                    "accounts": [{"address": account}],
                    "accessKeys": [{
                        "access": account,
                        "address": signer.address(),
                        "chainId": 4217,
                        "keyType": "secp256k1",
                        "privateKey": private_key,
                    }],
                },
            },
        });
        std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
        let provider = TempoAccountsProvider::from_store(&path).unwrap();
        (provider, path, account)
    }

    #[test]
    fn builds_session_provider_from_the_same_accounts_key() {
        let (provider, path, _) = provider();
        let swap_token = Address::repeat_byte(0x33);
        let provider = provider
            .with_expected_chain_id(4217)
            .with_autoswap(AutoswapConfig::new(swap_token, 100));
        let expected_key = provider.wallet().active_access_key().unwrap().address();
        assert_eq!(
            provider.accept_payment_header().as_deref(),
            Some("tempo/charge")
        );
        let provider = provider
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ))
            .with_session_default_deposit(20_000)
            .with_session_top_up_amount(20_000)
            .with_session_max_deposit(1_000_000);
        assert_eq!(provider.session_settings.top_up_amount, Some(20_000));
        let session = provider.configured_session_provider(None).unwrap();

        assert!(provider.supports("tempo", "charge"));
        assert!(provider.supports("tempo", "session"));
        assert_eq!(
            provider.accept_payment_header().as_deref(),
            Some("tempo/session, tempo/charge;q=0.5")
        );
        assert!(session.supports("tempo", "session"));
        assert_eq!(session.signer().address(), expected_key);
        assert_eq!(session.autoswap().unwrap().token_in, swap_token);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cached_session_is_not_reused_after_repinning_the_chain() {
        let (provider, path, _) = provider();
        let mainnet = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let key = mainnet.session().unwrap().signer().address();

        // The store has no Moderato key, so a clone re-pinned to Moderato must
        // build its own session provider instead of reusing the mainnet one.
        let moderato = mainnet.clone().with_expected_chain_id(42431);
        assert!(moderato.session().is_err());
        assert_eq!(mainnet.session().unwrap().signer().address(), key);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cached_session_uses_updated_proof_realm_pin() {
        let (provider, path, _) = provider();
        let origin = reqwest::Url::parse("https://api.example").unwrap();
        let request = reqwest::Url::parse("https://api.example/pay").unwrap();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let initial = provider.session().unwrap();
        assert_eq!(initial.trusted_tempo_proof_realm(&request), None);

        let mut provider = provider.with_trusted_tempo_proof_realm(origin.clone(), "first");
        assert_eq!(
            provider
                .session()
                .unwrap()
                .trusted_tempo_proof_realm(&request),
            Some("first")
        );

        provider.set_trusted_tempo_proof_realm(origin, "updated".into());
        let updated = provider.session().unwrap();
        assert_eq!(updated.trusted_tempo_proof_realm(&request), Some("updated"));
        assert_eq!(provider.trusted_tempo_proof_realms.len(), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cached_session_does_not_share_realm_pins_across_account_clones() {
        let (provider, path, _) = provider();
        let origin = reqwest::Url::parse("https://api.example").unwrap();
        let request = reqwest::Url::parse("https://api.example/pay").unwrap();
        let unpinned = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let pinned = unpinned
            .clone()
            .with_trusted_tempo_proof_realm(origin, "other clone's realm");
        assert_eq!(
            pinned
                .session()
                .unwrap()
                .trusted_tempo_proof_realm(&request),
            Some("other clone's realm")
        );
        assert_eq!(
            unpinned
                .session()
                .unwrap()
                .trusted_tempo_proof_realm(&request),
            None
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn each_origin_gets_its_own_bound_session() {
        let (provider, path, _) = provider();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let first = provider.session_for("https://a.example/pay").unwrap();
        let second = provider
            .clone()
            .session_for("https://b.example/pay")
            .unwrap();

        // One wallet pays both services, each from its own bound session.
        assert!(!first.shares_state_with(&second));
        assert!(first.bind_origin("https://b.example/pay").is_err());
        second.bind_origin("https://b.example/other").unwrap();
        assert!(second.bind_origin("https://a.example/pay").is_err());

        // A service keeps reusing its cached session and channels.
        let again = provider.session_for("https://a.example/other").unwrap();
        assert!(first.shares_state_with(&again));
        let unbound = provider.session_for("mcp://tool").unwrap();
        assert!(!unbound.shares_state_with(&first));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn session_origin_pin_reaches_the_origins_session() {
        let (provider, path, _) = provider();
        let pinned = reqwest::Url::parse("https://a.example").unwrap();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ))
            .with_session_origin(&pinned)
            .unwrap();
        assert!(provider
            .clone()
            .with_session_origin(&reqwest::Url::parse("mcp://a.example").unwrap())
            .is_err());

        // The pinned service's session may recover a channel from a server
        // snapshot, as with `TempoSessionProvider::with_origin`; others may not.
        let first = provider.session_for("https://a.example/pay").unwrap();
        assert!(first.origin_configured());
        assert!(first.bind_origin("https://b.example/pay").is_err());
        assert!(provider
            .session_for("https://a.example/other")
            .unwrap()
            .origin_configured());
        assert!(!provider
            .session_for("https://b.example/pay")
            .unwrap()
            .origin_configured());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cached_session_enforces_each_clones_deposit_limits_and_settings() {
        let (provider, path, _) = provider();
        let base = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let fee_token = Address::repeat_byte(0x44);
        let swap_token = Address::repeat_byte(0x55);
        let permissive = base
            .clone()
            .with_session_default_deposit(500_000)
            .with_session_top_up_amount(200_000)
            .with_session_fee_token(fee_token)
            .with_session_prepaid_requests(3)
            .with_autoswap(AutoswapConfig::new(swap_token, 50));
        let strict = base
            .clone()
            .with_session_max_deposit(10_000)
            .with_session_default_deposit(5_000);

        for permissive_first in [true, false] {
            let (permissive_session, strict_session) = if permissive_first {
                let a = permissive.session_for("https://a.example/pay").unwrap();
                let b = strict.session_for("https://a.example/pay").unwrap();
                (a, b)
            } else {
                let b = strict.session_for("https://a.example/pay").unwrap();
                let a = permissive.session_for("https://a.example/pay").unwrap();
                (a, b)
            };

            assert!(permissive_session.shares_state_with(&strict_session));
            assert_eq!(permissive_session.max_deposit(), None);
            assert_eq!(permissive_session.default_deposit(), Some(500_000));
            assert_eq!(permissive_session.top_up_amount(), Some(200_000));
            assert_eq!(permissive_session.configured_fee_token(), Some(fee_token));
            assert_eq!(permissive_session.prepaid_requests(), 3);
            assert_eq!(
                permissive_session.autoswap().map(|cfg| cfg.token_in),
                Some(swap_token)
            );

            assert_eq!(strict_session.max_deposit(), Some(10_000));
            assert_eq!(strict_session.default_deposit(), Some(5_000));
            assert_eq!(strict_session.top_up_amount(), None);
            assert_eq!(strict_session.configured_fee_token(), None);
            assert_eq!(strict_session.prepaid_requests(), 0);
            assert!(strict_session.autoswap().is_none());

            base.session
                .as_ref()
                .unwrap()
                .provider
                .lock()
                .unwrap()
                .clear();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn strict_clone_rejects_deposit_above_cap_after_permissive_clone_cached_session() {
        let (rpc_url, _, server) = crate::client::tempo::test_rpc::spawn().await;
        let (provider, path, _) = provider();
        let permissive = provider
            .with_expected_chain_id(4217)
            .with_rpc_url(rpc_url)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ))
            .with_session_max_deposit(1_000_000);
        let strict = permissive.clone().with_session_max_deposit(10_000);

        // Permissive clone populates the shared cache first.
        let cached = permissive.session_for("https://a.example/pay").unwrap();
        assert_eq!(cached.max_deposit(), Some(1_000_000));

        // A challenge asking for 20_000 (with suggestedDeposit 50_000) exceeds
        // the strict clone's 10_000 max_deposit cap even on a cache hit.
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "20000",
            "suggestedDeposit": "50000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": { "chainId": 4217 },
        }))
        .unwrap();
        let challenge =
            PaymentChallenge::new("session-over-cap", "a.example", "tempo", "session", request);
        let context = PaymentContext {
            url: "https://a.example/pay".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };

        let error = strict
            .pay_with_context(&challenge, context)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("below request amount")
                || error.to_string().contains("max_deposit"),
            "{error}"
        );
        server.abort();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn a_session_store_bound_to_an_origin_pins_every_cached_session() {
        let (provider, path, _) = provider();
        let directory = std::env::temp_dir().join(format!("mpp-rs-store-{}", uuid::Uuid::new_v4()));
        let store = super::super::session::store::SqliteChannelStore::open(
            super::super::session::store::SqliteChannelStoreOptions {
                namespace: "https://a.example".into(),
                path: Some(directory.join("channels.db")),
                request_url: None,
            },
        )
        .unwrap();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(store));

        // The first session and the cached ones agree: the store's origin
        // pins them, whether reached through its URL or a bare `pay`.
        for _ in 0..2 {
            assert!(provider
                .session_for("https://a.example/pay")
                .unwrap()
                .origin_configured());
            assert!(provider.session().unwrap().origin_configured());
        }
        assert!(provider.session_for("https://b.example/pay").is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn snapshot_recovery_follows_each_clones_own_origin_pins() {
        let (provider, path, _) = provider();
        let pinned = reqwest::Url::parse("https://a.example").unwrap();
        let unpinned = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let pinned_clone = || unpinned.clone().with_session_origin(&pinned).unwrap();

        // Clones share the session cache whichever initializes it first, but
        // only a clone that pinned the origin may recover from a snapshot.
        for pinned_first in [true, false] {
            let (first, second) = if pinned_first {
                let first = pinned_clone().session_for("https://a.example/pay").unwrap();
                (
                    first,
                    unpinned.session_for("https://a.example/pay").unwrap(),
                )
            } else {
                let first = unpinned.session_for("https://a.example/pay").unwrap();
                (
                    first,
                    pinned_clone().session_for("https://a.example/pay").unwrap(),
                )
            };
            let (pinned_session, unpinned_session) = if pinned_first {
                (first, second)
            } else {
                (second, first)
            };
            assert!(pinned_session.shares_state_with(&unpinned_session));
            assert!(pinned_session.origin_configured());
            assert!(!unpinned_session.origin_configured());
            assert!(pinned_clone().session().unwrap().origin_configured());
            assert!(!unpinned.session().unwrap().origin_configured());

            // Start the other order from an empty cache.
            unpinned
                .session
                .as_ref()
                .unwrap()
                .provider
                .lock()
                .unwrap()
                .clear();
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn realm_pins_match_non_http_resources() {
        let (accounts, path, _) = provider();
        let signer = PrivateKeySigner::random();
        let resource = reqwest::Url::parse("mcp://target.example/tool").unwrap();
        let pin = reqwest::Url::parse("mcp://target.example").unwrap();
        let challenge = PaymentChallenge::new(
            "session-id",
            "target.example",
            "tempo",
            "session",
            Base64UrlJson::from_value(&serde_json::json!({ "amount": "100" })).unwrap(),
        );
        let headers = reqwest::header::HeaderMap::new();
        let charge = crate::client::TempoProvider::new(signer.clone(), "https://rpc.example")
            .unwrap()
            .with_trusted_tempo_proof_realm(pin.clone(), "target.example");
        let session =
            crate::client::tempo::session::TempoSessionProvider::new(signer, "https://rpc.example")
                .unwrap()
                .with_trusted_tempo_proof_realm(pin.clone(), "target.example");
        let accounts = accounts.with_trusted_tempo_proof_realm(pin, "target.example");
        let realms = [
            charge.trusted_tempo_proof_realm(&resource),
            session.trusted_tempo_proof_realm(&resource),
            accounts.trusted_tempo_proof_realm(&resource),
        ];
        for realm in realms {
            assert_eq!(realm, Some("target.example"));
            assert!(!crate::client::is_cross_realm_proof_with_trust(
                &challenge, &resource, &headers, realm,
            ));
        }
        // Another resource host, scheme or port does not reuse the pin.
        for other in [
            "mcp://other.example/tool",
            "mcps://target.example/tool",
            "mcp://target.example:9000/tool",
        ] {
            let other = reqwest::Url::parse(other).unwrap();
            assert_eq!(session.trusted_tempo_proof_realm(&other), None, "{other}");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn session_returns_the_only_cached_provider_and_refuses_to_guess() {
        let (provider, path, _) = provider();
        let provider = provider.with_expected_chain_id(4217);
        let with_store = || {
            provider.clone().with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ))
        };

        // Without cached providers, it is the provider for payments without an origin.
        let fresh = with_store();
        let unbound = fresh.session().unwrap();
        assert!(unbound.shares_state_with(&fresh.session_for("mcp://tool").unwrap()));
        assert!(unbound.shares_state_with(&fresh.session().unwrap()));

        // The one provider a service's requests used, with its channels.
        let service = with_store();
        let paid = service.session_for("https://a.example/pay").unwrap();
        assert!(service.session().unwrap().shares_state_with(&paid));

        // Several origins: the caller must name the service.
        service.session_for("https://b.example/pay").unwrap();
        match service.session() {
            Err(MppError::InvalidConfig(message)) => assert!(message.contains("session_for")),
            Err(other) => panic!("expected InvalidConfig, got {other:?}"),
            Ok(_) => panic!("expected an error for several origins"),
        }
        assert!(service
            .session_for("https://a.example/other")
            .unwrap()
            .shares_state_with(&paid));
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn commit_and_rollback_release_the_lease_holders_lease() {
        let (provider, path, _) = provider();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let channel = format!("0x{}", "ab".repeat(32));
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 4217},
        }))
        .unwrap();
        let challenge =
            PaymentChallenge::new("pending", "api.example.com", "tempo", "session", request);
        let credential = PaymentCredential::new(
            challenge.to_echo(),
            serde_json::json!({
                "action": "voucher",
                "channelId": channel,
                "cumulativeAmount": "1",
                "signature": "0x00",
            }),
        );
        // The first origin in order only knows the channel; the lease holder
        // comes later, so routing by position alone would miss it.
        let knows = provider.session_for("https://a.example/pay").unwrap();
        knows.know_test_channel(&channel, "elsewhere");
        let holder = provider.session_for("https://b.example/pay").unwrap();

        holder.hold_test_lease(&challenge.id, Some(&channel)).await;
        provider
            .commit_payment(&challenge, &credential)
            .await
            .unwrap();
        assert!(!holder.has_pending_lease(&challenge.id));

        // Two leases under one challenge ID: the one on the credential's
        // channel is released, whatever the origins' order.
        holder.hold_test_lease(&challenge.id, Some(&channel)).await;
        knows
            .hold_test_lease(&challenge.id, Some(&format!("0x{}", "cd".repeat(32))))
            .await;
        let _ = provider.rollback_payment(&challenge, &credential).await;
        assert!(!holder.has_pending_lease(&challenge.id));
        assert!(knows.has_pending_lease(&challenge.id));

        // A lease without a recorded channel still outranks knowing the channel.
        knows.abandon_payment(&challenge, &credential);
        holder.hold_test_lease(&challenge.id, None).await;
        let _ = provider.rollback_payment(&challenge, &credential).await;
        assert!(!holder.has_pending_lease(&challenge.id));
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn preconnect_hint_probe_uses_the_session_hint_client() {
        let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let app = axum::Router::new().fallback({
            let seen = seen.clone();
            move |headers: axum::http::HeaderMap| {
                seen.lock().unwrap().push(
                    headers
                        .get("x-hint-client")
                        .map(|value| value.to_str().unwrap().to_owned()),
                );
                async { "ok" }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pay", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-hint-client", "configured".parse().unwrap());
        let hint_client = reqwest::Client::builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let (provider, path, _) = provider();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_hint_client(hint_client)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let session = provider.session_for(&url).unwrap();
        provider
            .probe(
                &reqwest::Client::new(),
                &url,
                "{}".into(),
                Some("0xabc"),
                Some(&session),
            )
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Some("configured".to_owned())]);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn preconnect_channel_hint_never_follows_a_redirect() {
        let hints = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let app = axum::Router::new().fallback({
            let hints = hints.clone();
            move |headers: axum::http::HeaderMap| {
                hints.lock().unwrap().push(
                    headers
                        .get("payment-session")
                        .map(|value| value.to_str().unwrap().to_owned()),
                );
                async { "ok" }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let app = axum::Router::new().fallback(move || {
            let target = target.clone();
            async move {
                (
                    axum::http::StatusCode::TEMPORARY_REDIRECT,
                    [(axum::http::header::LOCATION, target)],
                )
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pay", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let (provider, path, _) = provider();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let session = provider.session_for(&url).unwrap();
        // The caller's client follows redirects; the unhinted probe does too.
        let client = reqwest::Client::new();
        provider
            .probe(&client, &url, "{}".into(), None, None)
            .await
            .unwrap();
        provider
            .probe(&client, &url, "{}".into(), Some("0xabc"), Some(&session))
            .await
            .unwrap();
        assert_eq!(*hints.lock().unwrap(), vec![None]);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn session_payments_follow_the_expected_chain() {
        let (provider, path, _) = provider();
        let provider = provider
            .with_expected_chain_id(4217)
            .with_session_store(Arc::new(
                super::super::session::store::MemoryChannelStore::default(),
            ));
        let session = |chain_id: u64| {
            let request = Base64UrlJson::from_value(&serde_json::json!({
                "amount": "1",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": {"chainId": chain_id},
            }))
            .unwrap();
            PaymentChallenge::new("session", "api.example.com", "tempo", "session", request)
        };

        for result in [
            provider.pay(&session(42431)).await,
            provider
                .pay_with_context(
                    &session(42431),
                    PaymentContext {
                        url: reqwest::Url::parse("https://api.example.com/pay").unwrap(),
                        headers: Default::default(),
                        http_client: None,
                    },
                )
                .await,
        ] {
            match result.unwrap_err() {
                MppError::ChainIdMismatch { expected, got } => {
                    assert_eq!((expected, got), (4217, 42431));
                }
                other => panic!("expected ChainIdMismatch, got {other:?}"),
            }
        }
        assert!(provider.session_provider_for(&session(4217), None).is_ok());
        std::fs::remove_file(path).unwrap();
    }

    fn challenge(amount: &str, fee_payer: bool) -> PaymentChallenge {
        challenge_with_currency(
            "challenge-123",
            amount,
            fee_payer,
            "0x20c0000000000000000000000000000000000000",
        )
    }

    fn challenge_with_currency(
        id: &str,
        amount: &str,
        fee_payer: bool,
        currency: &str,
    ) -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": amount,
            "currency": currency,
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 4217, "feePayer": fee_payer},
        }))
        .unwrap();
        PaymentChallenge::new(id, "api.example.com", "tempo", "charge", request)
    }

    #[test]
    fn selects_the_preferred_charge_currency() {
        let (provider, path, _) = provider();
        let preferred_currency: Address = "0x20c0000000000000000000000000000000000033"
            .parse()
            .unwrap();
        let first = challenge_with_currency(
            "first",
            "1",
            false,
            "0x20c0000000000000000000000000000000000022",
        );
        let preferred = challenge_with_currency(
            "preferred",
            "1",
            false,
            preferred_currency.to_string().as_str(),
        );
        let provider = provider.with_preferred_currency(preferred_currency);

        assert_eq!(provider.preferred_currency(), Some(preferred_currency));
        assert_eq!(
            provider
                .select_challenge(&[&first, &preferred])
                .map(|challenge| challenge.id.as_str()),
            Some("preferred")
        );
        std::fs::remove_file(path).unwrap();
    }

    fn offer(id: &str, intent: &str, currency: Address, machine_token: bool) -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1",
            "currency": currency.to_string(),
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 4217, "machineTokenEnabled": machine_token},
        }))
        .unwrap();
        PaymentChallenge::new(id, "api.example.com", "tempo", intent, request)
    }

    #[test]
    fn prefers_mach_funded_sessions_then_machine_token_charges() {
        let (provider, path, _) = provider();
        let usdc: Address = "0x20c0000000000000000000000000000000000044"
            .parse()
            .unwrap();
        let mach = crate::protocol::methods::tempo::machine_token::MACH;
        let usdc_session = offer("usdc-session", "session", usdc, false);
        let mach_session = offer("mach-session", "session", mach, false);
        let usdc_charge = offer("usdc-charge", "charge", usdc, false);
        let mach_charge = offer("mach-charge", "charge", usdc, true);
        let provider = provider.with_preferred_currency(mach);
        let selected = |challenges: &[&PaymentChallenge]| {
            provider
                .select_challenge(challenges)
                .map(|challenge| challenge.id.clone())
        };

        assert_eq!(
            selected(&[&usdc_session, &mach_session, &mach_charge]).as_deref(),
            Some("mach-session")
        );
        assert_eq!(
            selected(&[&usdc_session, &usdc_charge, &mach_charge]).as_deref(),
            Some("mach-charge")
        );
        assert_eq!(
            selected(&[&usdc_session, &usdc_charge]).as_deref(),
            Some("usdc-session")
        );
        std::fs::remove_file(path).unwrap();
    }

    fn assert_accounts_signature(signed: &AASigned, account: Address, key: Address) {
        let TempoSignature::Keychain(signature) = signed.signature() else {
            panic!("expected an Accounts keychain signature")
        };
        assert_eq!(signature.user_address, account);
        assert_eq!(signature.version, KeychainVersion::V2);
        assert_eq!(
            signature.key_id(&signed.tx().signature_hash()).unwrap(),
            key
        );
    }

    #[tokio::test]
    async fn zero_charge_uses_the_accounts_key_without_a_signing_mode() {
        let (provider, path, account) = provider();
        let credential = provider.pay(&challenge("0", false)).await.unwrap();

        assert!(credential.charge_payload().unwrap().is_proof());
        assert_eq!(
            credential.source,
            Some(PaymentCredential::evm_did(4217, &account.to_string()))
        );
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn zero_charge_selects_the_key_on_the_challenge_chain() {
        let (provider, path, _) = provider();
        let mut other_chain = challenge("0", false);
        other_chain.request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "0",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 42431},
        }))
        .unwrap();

        let error = provider.pay(&other_chain).await.unwrap_err();
        assert!(error.to_string().contains("42431"), "got: {error}");
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn challenge_preflight_checks_the_transfer_scope() {
        let (provider, path, _) = provider();
        let mut store: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        store["tempo-cli.store"]["state"]["accessKeys"][0]["scopes"] = serde_json::json!([{
            "address": "0x20c0000000000000000000000000000000000000",
            "selector": alloy::hex::encode_prefixed(ITIP20::transferWithMemoCall::SELECTOR),
            "recipients": ["0x0000000000000000000000000000000000000001"],
        }]);
        std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();

        assert!(!provider
            .has_access_key_for_challenge(&challenge("100", false))
            .await
            .unwrap());

        store["tempo-cli.store"]["state"]["accessKeys"][0]["scopes"][0]["recipients"] =
            serde_json::json!(["0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"]);
        std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();
        assert!(provider
            .has_access_key_for_challenge(&challenge("100", false))
            .await
            .unwrap());
        std::fs::remove_file(path).unwrap();
    }

    fn one_time_authorization_wallet() -> TempoAccountsWallet {
        let root = PrivateKeySigner::random();
        let signer = PrivateKeySigner::random();
        let authorization =
            KeyAuthorization::unrestricted(4217, SignatureType::Secp256k1, signer.address());
        let signature =
            alloy::signers::SignerSync::sign_hash_sync(&root, &authorization.signature_hash())
                .unwrap();
        let authorization = authorization.into_signed(PrimitiveSignature::Secp256k1(signature));
        TempoAccountsWallet::from_secp256k1(root.address(), signer, Some(authorization))
            .with_chain_id(4217)
    }

    fn push_only_challenge() -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "100",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 4217, "supportedModes": ["push"]},
        }))
        .unwrap();
        PaymentChallenge::new(
            "challenge-push",
            "api.example.com",
            "tempo",
            "charge",
            request,
        )
    }

    /// The keychain answers that the access key is not authorized yet, so
    /// signing carries the one-time key authorization.
    fn unauthorized_key_asserter() -> alloy::providers::mock::Asserter {
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&alloy::primitives::Bytes::from(vec![0u8; 32 * 8]));
        asserter
    }

    async fn push_with(
        wallet: &TempoAccountsWallet,
        asserter: alloy::providers::mock::Asserter,
    ) -> Result<super::super::charge::SignedTempoCharge, MppError> {
        let rpc = alloy::providers::ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter);
        let charge =
            super::super::charge::TempoCharge::from_challenge(&push_only_challenge()).unwrap();
        let from = wallet.active_account().unwrap();
        charge
            .sign_with_accounts_provider_options(
                wallet,
                &rpc,
                from,
                SignOptions {
                    gas_limit: Some(200_000),
                    ..Default::default()
                },
            )
            .await
    }

    /// A sponsored charge that installs the wallet's access key declares the
    /// gas an unpriced estimate measured, priced from the node, rather than
    /// a fixed limit a sponsor would refuse.
    #[tokio::test]
    async fn sponsored_charge_installing_the_key_estimates_its_gas() {
        use crate::client::tempo::charge::tx_builder::{
            assert_unpriced_key_installation_estimate, recording_provider, MEASURED_GAS_PRICE,
            MEASURED_KEY_INSTALLATION_ESTIMATE, MEASURED_SPONSORED_KEY_INSTALLATION_GAS,
        };

        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_success(&format!("{MEASURED_GAS_PRICE:#x}")); // eth_gasPrice
        asserter.push_success(&format!("{MEASURED_KEY_INSTALLATION_ESTIMATE:#x}")); // eth_estimateGas
        let (rpc, requests) = recording_provider(asserter);
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "100",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {"chainId": 4217, "feePayer": true},
        }))
        .unwrap();
        let challenge =
            PaymentChallenge::new("challenge", "api.example.com", "tempo", "charge", request)
                .with_expires(crate::expires::seconds(300));
        let signed = super::super::charge::TempoCharge::from_challenge(&challenge)
            .unwrap()
            .sign_with_accounts_provider_options(
                &wallet,
                &rpc,
                wallet.active_account().unwrap(),
                SignOptions::default(),
            )
            .await
            .unwrap();

        let envelope =
            crate::protocol::methods::tempo::FeePayerEnvelope78::decode_envelope(signed.tx_bytes())
                .unwrap();
        assert!(envelope.key_authorization.is_some());
        assert_eq!(envelope.gas_limit, MEASURED_SPONSORED_KEY_INSTALLATION_GAS);
        assert_eq!(envelope.max_fee_per_gas, 2 * MEASURED_GAS_PRICE);
        assert_eq!(envelope.max_priority_fee_per_gas, 1_000_000_000);
        assert_unpriced_key_installation_estimate(&requests);
    }

    #[tokio::test]
    async fn push_rejected_by_the_node_releases_its_one_time_authorization() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_failure(alloy_json_rpc::ErrorPayload {
            code: -32602,
            message: "invalid params".into(),
            data: None,
        });
        assert!(push_with(&wallet, asserter).await.is_err());
        assert!(wallet
            .in_flight_authorization_reservations()
            .unwrap()
            .is_empty());
    }

    /// A retrying transport may resend bytes the chain already accepted, so a
    /// nonce error is no proof the payment was refused.
    #[tokio::test]
    async fn nonce_error_keeps_its_authorization_reserved() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_failure_msg("nonce too low");
        let error = push_with(&wallet, asserter).await.unwrap_err();
        assert!(error.to_string().contains("outcome unknown (tx 0x"));
        assert_eq!(
            wallet.in_flight_authorization_reservations().unwrap().len(),
            1
        );
    }

    /// A push the node plainly refused (no receipt, key still not installed)
    /// releases its authorization so a later payment can carry it again.
    #[tokio::test]
    async fn refused_push_with_no_trace_on_chain_releases_its_authorization() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_failure_msg("insufficient funds for gas");
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&alloy::primitives::Bytes::from(vec![0u8; 32 * 8]));
        assert!(push_with(&wallet, asserter).await.is_err());
        assert!(wallet
            .in_flight_authorization_reservations()
            .unwrap()
            .is_empty());
    }

    /// A push whose transaction has a receipt used its authorization.
    #[tokio::test]
    async fn push_with_a_receipt_keeps_its_authorization_spent() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_failure_msg("nonce too low");
        asserter.push_success(&serde_json::json!({"status": "0x1"}));
        assert!(push_with(&wallet, asserter).await.is_err());
        assert_eq!(
            wallet.in_flight_authorization_reservations().unwrap().len(),
            1
        );
    }

    /// A challenge that expires before the broadcast is never paid: nothing is broadcast, and the
    /// authorization is released for the next payment.
    #[tokio::test]
    async fn expired_push_challenge_is_not_broadcast() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        let rpc = alloy::providers::ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone());
        let mut challenge = push_only_challenge();
        let expires = time::OffsetDateTime::now_utc() + time::Duration::seconds(1);
        challenge.expires = Some(
            expires
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        );
        let charge = super::super::charge::TempoCharge::from_challenge(&challenge).unwrap();
        // The challenge expires while the payment is being prepared.
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
        let from = wallet.active_account().unwrap();
        let error = charge
            .sign_with_accounts_provider_options(
                &wallet,
                &rpc,
                from,
                SignOptions {
                    gas_limit: Some(200_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");
        assert!(wallet
            .in_flight_authorization_reservations()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn pooled_push_keeps_its_authorization_reserved() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_failure(alloy_json_rpc::ErrorPayload {
            code: 4,
            message: "transaction pooled but not yet confirmed".into(),
            data: None,
        });
        // The pooled transaction has no receipt yet but the node knows it.
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&serde_json::json!({"hash": format!("0x{}", "ab".repeat(32))}));
        asserter.push_success(&alloy::primitives::Bytes::from(vec![0u8; 32 * 8]));
        let error = push_with(&wallet, asserter).await.unwrap_err();
        assert!(error.to_string().contains("outcome unknown (tx 0x"));
        assert_eq!(
            wallet.in_flight_authorization_reservations().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn landed_push_keeps_its_one_time_authorization_spent() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_success(&serde_json::json!({
            "transactionHash": format!("0x{}", "ab".repeat(32)),
            "status": "0x1",
        }));
        let signed = push_with(&wallet, asserter).await.unwrap();
        // Nothing is left for a rollback to release.
        assert!(signed.authorization_reservation().is_none());
    }

    #[tokio::test]
    async fn push_with_an_unknown_outcome_keeps_its_authorization_reserved() {
        let wallet = one_time_authorization_wallet();
        let asserter = unauthorized_key_asserter();
        asserter.push_success(&serde_json::json!({
            "transactionHash": format!("0x{}", "ab".repeat(32)),
            "status": "0x0",
        }));
        assert!(push_with(&wallet, asserter).await.is_err());
        assert_eq!(
            wallet.in_flight_authorization_reservations().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn with_http_client_sends_settlement_rpc_requests_through_it() {
        use alloy::providers::Provider;

        let (url, seen, server) = crate::client::tempo::test_rpc::spawn().await;
        let wallet = TempoAccountsWallet::from_secp256k1(
            Address::repeat_byte(0x11),
            PrivateKeySigner::random(),
            None,
        );
        let provider = TempoAccountsProvider::new(wallet)
            .with_rpc_url(url)
            .with_http_client(crate::client::tempo::test_rpc::api_key_client());

        let rpc = provider.settlement_provider(4217).unwrap();
        assert_eq!(rpc.get_chain_id().await.unwrap(), 4217);
        crate::client::tempo::test_rpc::assert_api_key(&seen);
        server.abort();
    }

    #[tokio::test]
    async fn rejected_payment_releases_its_one_time_authorization() {
        let root = PrivateKeySigner::random();
        let account = root.address();
        let signer = PrivateKeySigner::random();
        let authorization =
            KeyAuthorization::unrestricted(4217, SignatureType::Secp256k1, signer.address());
        let signature = root
            .sign_hash(&authorization.signature_hash())
            .await
            .unwrap();
        let authorization = authorization.into_signed(PrimitiveSignature::Secp256k1(signature));
        let wallet = TempoAccountsWallet::from_secp256k1(account, signer, Some(authorization))
            .with_chain_id(4217);
        let provider = TempoAccountsProvider::new(wallet.clone());
        let request = TempoTransactionRequest {
            inner: TransactionRequest {
                to: Some(Address::repeat_byte(0x22).into()),
                nonce: Some(0),
                gas: Some(100_000),
                max_fee_per_gas: Some(1),
                max_priority_fee_per_gas: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        wallet.sign_request(request.clone()).await.unwrap();
        let reservation = wallet.authorization_reservation().unwrap();
        provider
            .remember_authorization("challenge-123", reservation)
            .unwrap();
        let challenge = challenge("100", false);
        let credential =
            PaymentCredential::new(challenge.to_echo(), serde_json::json!({"test": true}));

        provider
            .rollback_payment(&challenge, &credential)
            .await
            .unwrap();
        wallet.sign_request(request).await.unwrap();
        wallet.release_authorization(reservation).unwrap();
    }

    #[tokio::test]
    async fn unsent_payment_dropped_while_waiting_releases_its_authorization() {
        let root = PrivateKeySigner::random();
        let signer = PrivateKeySigner::random();
        let authorization =
            KeyAuthorization::unrestricted(4217, SignatureType::Secp256k1, signer.address());
        let signature = root
            .sign_hash(&authorization.signature_hash())
            .await
            .unwrap();
        let authorization = authorization.into_signed(PrimitiveSignature::Secp256k1(signature));
        let wallet =
            TempoAccountsWallet::from_secp256k1(root.address(), signer, Some(authorization))
                .with_chain_id(4217);
        let provider = TempoAccountsProvider::new(wallet.clone());
        let request = TempoTransactionRequest {
            inner: TransactionRequest {
                to: Some(Address::repeat_byte(0x22).into()),
                nonce: Some(0),
                gas: Some(100_000),
                max_fee_per_gas: Some(1),
                max_priority_fee_per_gas: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        let challenge = challenge("100", false);
        let credential =
            PaymentCredential::new(challenge.to_echo(), serde_json::json!({"test": true}));
        let waiting = crate::client::flow::Waiting::default();

        // Dropped outside any runtime, as from a plain thread, while the
        // exchange waits with nothing in flight: released without waiting.
        wallet.sign_request(request.clone()).await.unwrap();
        let reservation = wallet.authorization_reservation().unwrap();
        provider
            .remember_authorization(&challenge.id, reservation)
            .unwrap();
        let mut pending = crate::client::PendingPayment::new(
            provider.clone(),
            challenge.clone(),
            credential.clone(),
        );
        pending.roll_back_if_dropped_while(Some(waiting.clone()));
        waiting.set(true);
        std::thread::spawn(move || drop(pending)).join().unwrap();
        assert!(wallet
            .in_flight_authorization_reservations()
            .unwrap()
            .is_empty());

        // Dropped after the Credential left: abandoned, so the reservation
        // stays held.
        wallet.sign_request(request).await.unwrap();
        let reservation = wallet.authorization_reservation().unwrap();
        provider
            .remember_authorization(&challenge.id, reservation)
            .unwrap();
        let mut pending =
            crate::client::PendingPayment::new(provider.clone(), challenge, credential);
        pending.roll_back_if_dropped_while(Some(waiting.clone()));
        waiting.set(false);
        drop(pending);
        assert_eq!(
            wallet.in_flight_authorization_reservations().unwrap().len(),
            1
        );
        wallet.release_authorization(reservation).unwrap();
    }

    #[tokio::test]
    async fn accounts_key_signs_a_standard_alloy_tempo_envelope() {
        let (provider, path, account) = provider();
        let key = provider.wallet().active_access_key().unwrap().address();
        let charge =
            super::super::charge::TempoCharge::from_challenge(&challenge("100", false)).unwrap();
        let rpc_provider =
            super::super::rpc_provider("https://rpc.example.com".parse().unwrap(), None);
        let signed = charge
            .sign_with_accounts_provider_options(
                provider.wallet(),
                &rpc_provider,
                account,
                SignOptions {
                    gas_limit: Some(200_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let mut encoded = signed.tx_bytes();
        let decoded = AASigned::decode_2718(&mut encoded).unwrap();
        assert_eq!(decoded.tx().chain_id, 4217);
        assert_eq!(decoded.tx().gas_limit, 200_000);
        assert_eq!(
            decoded.tx().fee_token,
            Some(
                "0x20c0000000000000000000000000000000000000"
                    .parse()
                    .unwrap()
            )
        );
        assert!(decoded.tx().fee_payer_signature.is_none());
        assert_accounts_signature(&decoded, account, key);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn settlement_rpc_follows_the_charge_chain() {
        let (provider, path, _) = provider();
        assert_eq!(
            provider.settlement_rpc_url(4217).unwrap().as_str(),
            "https://rpc.tempo.xyz/"
        );
        assert_eq!(
            provider.settlement_rpc_url(42431).unwrap().as_str(),
            "https://rpc.moderato.tempo.xyz/"
        );
        assert!(provider.settlement_rpc_url(1).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn accounts_key_signs_a_sponsored_charge_without_a_signing_mode() {
        let (provider, path, account) = provider();
        let key = provider.wallet().active_access_key().unwrap().address();
        let credential = provider.pay(&challenge("100", true)).await.unwrap();

        let payload = credential.charge_payload().unwrap();
        assert!(payload.is_transaction());
        let encoded =
            alloy::hex::decode(payload.signed_tx().unwrap().trim_start_matches("0x")).unwrap();
        let envelope =
            crate::protocol::methods::tempo::FeePayerEnvelope78::decode_envelope(&encoded).unwrap();
        assert_eq!(envelope.chain_id, 4217);
        assert_eq!(envelope.sender, account);
        assert_eq!(envelope.nonce_key, alloy::primitives::U256::MAX);
        assert!(envelope.valid_before.is_some());
        assert!(envelope.fee_token.is_none());
        assert_accounts_signature(&envelope.to_recoverable_signed(), account, key);
        assert_eq!(
            credential.source,
            Some(PaymentCredential::evm_did(4217, &account.to_string()))
        );
        std::fs::remove_file(path).unwrap();
    }
}
