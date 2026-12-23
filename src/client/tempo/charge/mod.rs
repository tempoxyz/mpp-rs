//! Tempo charge builder — a Stripe-like API for building and signing Tempo payments.
//!
//! Separates "what to pay" (parsed from the challenge) from "how to resolve
//! gas/nonce/signer" so that simple users get a 3-line path and power users
//! can inject their own nonce, gas config, and signing mode.
//!
//! # Simple path (3 lines)
//!
//! ```ignore
//! let charge = TempoCharge::from_challenge(&challenge)?;
//! let signed = charge.sign(&signer).await?;
//! let credential = signed.into_credential();
//! ```
//!
//! # Power user path
//!
//! ```ignore
//! let charge = TempoCharge::from_challenge(&challenge)?;
//! let signed = charge.sign_with_options(&signer, SignOptions {
//!     // A 2D nonce lane instead of the default expiring nonce.
//!     nonce_key: Some(U256::from(1)),
//!     nonce: Some(42),
//!     gas_limit: Some(500_000),
//!     max_fee_per_gas: Some(50_000_000_000),
//!     max_priority_fee_per_gas: Some(2_000_000_000),
//!     signing_mode: Some(TempoSigningMode::Keychain {
//!         wallet,
//!         key_authorization: None,
//!         version: KeychainVersion::V2,
//!     }),
//!     rpc_url: Some("https://rpc.tempo.xyz".to_string()),
//!     ..Default::default()
//! }).await?;
//! let credential = signed.into_credential();
//! ```

pub mod tx_builder;

use std::num::NonZeroU64;

use alloy::eips::Encodable2718;
use alloy::network::NetworkWallet;
use alloy::primitives::{Address, TxKind, U256};
use alloy::providers::Provider;
use tempo_alloy::primitives::transaction::{
    Call, SignatureType, SignedKeyAuthorization, TempoTransaction, FEE_PAYER_SIGNATURE_MARKER,
};

use self::tx_builder::{
    build_charge_credential, build_tempo_tx, estimate_gas, estimate_sponsored_gas,
    sponsored_key_installation_max_fee, TempoTxOptions,
};
use crate::client::tempo::signing::{
    build_tempo_signature, build_tempo_signature_primitive, effective_signing_hash,
    encode_signed_fee_payer_envelope, sign_and_encode_async,
    sign_and_encode_fee_payer_envelope_async, sign_and_encode_fee_payer_envelope_primitive_async,
    sign_and_encode_primitive_async, TempoPrimitiveSigner, TempoSigningMode,
};
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, PaymentPayload};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::methods::tempo::charge::TempoChargeExt;
use crate::protocol::methods::tempo::fee_token;
use crate::protocol::methods::tempo::network::TempoNetwork as TempoChain;
use crate::protocol::methods::tempo::proof;
use crate::protocol::methods::tempo::transfers::get_transfers;
use crate::protocol::methods::tempo::types::Split;
use crate::protocol::methods::tempo::{CHAIN_ID, FEE_PAYER_MIN_REMAINING_VALIDITY_SECS};
use alloy::sol_types::SolCall;
use tempo_alloy::accounts::{TempoAccountsWallet, TempoAuthorizationReservation};
use tempo_alloy::contracts::precompiles::{IFeeManager, ITIP20, TIP_FEE_MANAGER_ADDRESS};
use tempo_alloy::rpc::TempoTransactionRequest;

/// Nonce key for expiring nonce transactions, the default for every charge.
const EXPIRING_NONCE_KEY: U256 = U256::MAX;

/// Default expiring-nonce validity window (in seconds) for charge
/// transactions: `valid_before = now + EXPIRING_NONCE_VALID_BEFORE_SECS`,
/// capped at the challenge `expires`.
///
/// Matches mppx's 25 seconds. Tempo rejects expiring-nonce transactions whose
/// `valid_before` is more than 30 seconds past the block timestamp (TIP-1009,
/// `expiring_nonce_max_expiry_secs` before T11), so a wider default would make
/// every default charge unincludable.
const EXPIRING_NONCE_VALID_BEFORE_SECS: u64 = 25;

/// Encode a TIP-20 token transfer call, optionally with memo.
fn encode_transfer(
    recipient: Address,
    amount: U256,
    memo: Option<[u8; 32]>,
) -> alloy::primitives::Bytes {
    if let Some(memo_bytes) = memo {
        alloy::primitives::Bytes::from(
            ITIP20::transferWithMemoCall {
                to: recipient,
                amount,
                memo: memo_bytes.into(),
            }
            .abi_encode(),
        )
    } else {
        alloy::primitives::Bytes::from(
            ITIP20::transferCall {
                to: recipient,
                amount,
            }
            .abi_encode(),
        )
    }
}

/// Gas budget, in base units, assumed for a charge before it is prepared:
/// the default fee payer policy's `max_total_fee` (0.05 USD), as mppx's
/// `defaultFeeBudget`.
const DEFAULT_FEE_BUDGET: U256 = U256::from_limbs([50_000, 0, 0, 0]);

/// Resolve the token that pays an unsponsored charge's gas, as mppx's charge
/// client.
///
/// An explicit fee token wins. MACH is recipient-restricted and cannot pay
/// fees, so a charge the payer funds with the chain's canonical machine token
/// (`machine_token`: a MACH charge or a MACH swapper route) pays gas in the
/// first of OUSD, the network's default currency and pathUSD (for an access
/// key: pathUSD, then the default currency) whose balance covers
/// [`DEFAULT_FEE_BUDGET`], else the largest held (the budget is an estimate, so
/// a balance below it may still pay), else as [`fee_token::resolve_fee_token`]
/// falls back: pathUSD, or an unread token when pathUSD reads as zero.
/// Otherwise the payer's own choice applies ([`payer_fee_token`]).
///
/// mppx leaves the fee token unset for a sponsored charge (the fee payer
/// picks it) and an access key (whose spending limits may not cover another
/// token). This client always sets one, so those keep the charge currency, as
/// before.
#[allow(clippy::too_many_arguments)]
async fn resolve_fee_token(
    explicit: Option<Address>,
    currency: Address,
    amount: U256,
    machine_token: bool,
    fee_payer: bool,
    access_key: bool,
    chain_id: u64,
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    from: Address,
) -> Address {
    if let Some(token) = explicit {
        return token;
    }
    if fee_payer {
        return currency;
    }
    if machine_token {
        // An access key's spending limits may not cover OUSD, so it keeps the
        // earlier order.
        let tokens = if access_key {
            fee_token::access_key_fee_tokens(chain_id)
        } else {
            fee_token::default_fee_tokens(chain_id)
        };
        return fee_token::resolve_fee_token(provider, from, &tokens, DEFAULT_FEE_BUDGET, true)
            .await
            .unwrap_or(currency);
    }
    if access_key {
        return currency;
    }
    payer_fee_token(provider, from, chain_id, currency, amount).await
}

/// The fee token for a charge whose payer pays its own fees, as mppx's
/// `payerFeeToken`: the token the chain would charge without one.
///
/// That is the payer's fee-token preference when set, else the charge
/// currency. When the currency is one of the default fee tokens (OUSD, the
/// network's default currency, pathUSD) and the payer's balance of it does
/// not cover `amount` plus [`DEFAULT_FEE_BUDGET`], gas is paid in the first
/// other default fee token whose balance covers the budget. A preference or
/// balance that cannot be read keeps the currency.
async fn payer_fee_token(
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    from: Address,
    chain_id: u64,
    currency: Address,
    amount: U256,
) -> Address {
    let user_token = IFeeManager::new(TIP_FEE_MANAGER_ADDRESS, provider)
        .userTokens(from)
        .call()
        .await;
    match user_token {
        // mppx leaves the choice to the chain when the preference cannot be
        // read; this client sets the currency, as before.
        Err(_) => return currency,
        Ok(token) if !token.is_zero() => return token,
        Ok(_) => {}
    }
    let fee_tokens = fee_token::default_fee_tokens(chain_id);
    if !fee_tokens.contains(&currency) {
        return currency;
    }
    // Paying gas in the payment currency needs the amount plus gas. When the
    // payer's balance does not cover both, pay gas in the first supported fee
    // token whose balance covers it.
    match fee_token::balance_of(provider, from, currency).await {
        None => return currency,
        Some(balance) if balance >= amount.saturating_add(DEFAULT_FEE_BUDGET) => return currency,
        Some(_) => {}
    }
    for token in fee_tokens.into_iter().filter(|token| *token != currency) {
        if fee_token::balance_of(provider, from, token)
            .await
            .is_some_and(|balance| balance >= DEFAULT_FEE_BUDGET)
        {
            return token;
        }
    }
    currency
}

/// Whether a non-zero charge is paid in `push` mode.
///
/// As mppx's client with a local account, this client prefers `pull` mode
/// (`type="transaction"`: the server broadcasts) and pays in `push` mode
/// (`type="hash"`: the client broadcasts) when the challenge's
/// `supportedModes` lists only `push`. An omitted `supportedModes` allows
/// every mode.
///
/// A challenge whose request sets `methodDetails.memo` is never paid in
/// `push` mode: servers refuse hash credentials for it (req-tempo-charge-053),
/// after the transfer has settled. Such a challenge that lists only `push` is
/// an error, raised before anything is broadcast (as mppx does). A
/// fee-sponsored one is refused only on the hash path
/// ([`ensure_hash_payable`]): a Zone withdrawal still pays it.
fn resolve_push_mode(charge: &ChargeRequest) -> Result<bool, MppError> {
    let supported_modes = charge
        .method_details
        .as_ref()
        .and_then(|details| details.get("supportedModes"))
        .filter(|modes| !modes.is_null());
    let Some(supported_modes) = supported_modes else {
        return Ok(false);
    };
    let supports = |wanted: &str| {
        supported_modes
            .as_array()
            .is_some_and(|modes| modes.iter().any(|mode| mode.as_str() == Some(wanted)))
    };
    if supports("pull") {
        Ok(false)
    } else if supports("push") {
        if sets_server_memo(charge) {
            return Err(MppError::UnsupportedPaymentMethod(
                "challenge has a memo but does not support pull mode".into(),
            ));
        }
        Ok(true)
    } else {
        Err(MppError::UnsupportedPaymentMethod(
            "challenge supports no payment mode".into(),
        ))
    }
}

/// Refuse to pay `charge` with a hash when it sets `methodDetails.feePayer:
/// true`: servers refuse a hash credential for a fee-sponsored charge
/// (req-tempo-charge-031), after the transfer has settled. `push` is whether
/// [`resolve_push_mode`] chose a hash; a Zone withdrawal is not checked.
fn ensure_hash_payable(charge: &ChargeRequest, push: bool) -> Result<(), MppError> {
    if push && is_fee_sponsored(charge) {
        return Err(MppError::UnsupportedPaymentMethod(
            "challenge sponsors fees but does not support pull mode".into(),
        ));
    }
    Ok(())
}

/// Whether a charge request's `methodDetails` sets `feePayer: true`: the
/// server sponsors fees, so the charge is paid only with a transaction
/// credential.
fn is_fee_sponsored(charge: &ChargeRequest) -> bool {
    charge
        .method_details
        .as_ref()
        .and_then(|details| details.get("feePayer"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// Whether a charge request's `methodDetails` sets a server `memo`.
pub(crate) fn sets_server_memo(charge: &ChargeRequest) -> bool {
    crate::protocol::methods::tempo::transfers::sets_server_memo(charge.method_details.as_ref())
}

/// The server memo the primary transfer carries, when the request sets one
/// that is 32 bytes of hex. Any other memo, which servers on this version
/// refuse to issue, is left out, and the primary transfer carries the
/// attribution memo as it did before.
pub(crate) fn primary_server_memo(charge: &ChargeRequest) -> Option<[u8; 32]> {
    crate::protocol::methods::tempo::charge::parse_memo_bytes_checked(
        crate::protocol::methods::tempo::transfers::server_memo(charge),
    )
    .ok()
    .flatten()
}

/// Whether this client can pay `challenge` in a mode it supports: false for a
/// non-zero Tempo charge that sets `methodDetails.memo` or
/// `methodDetails.feePayer: true` and lists only `push` in `supportedModes`,
/// which only a hash credential could pay and servers refuse one for (mppx
/// `canHandleChallenge`). Providers skip such an
/// offer so another can be chosen. Other challenges, and requests that don't
/// decode, are left to [`TempoCharge::from_challenge`] to report.
pub(crate) fn can_pay_offer(challenge: &PaymentChallenge) -> bool {
    if challenge.method.as_str() != crate::protocol::methods::tempo::METHOD_NAME
        || challenge.intent.as_str() != crate::protocol::methods::tempo::INTENT_CHARGE
    {
        return true;
    }
    let Ok(charge) = challenge.request.decode::<ChargeRequest>() else {
        return true;
    };
    if !is_payable_currency(&charge) {
        return false;
    }
    if charge.amount_u256().map_or(true, |amount| amount.is_zero())
        || !(sets_server_memo(&charge) || is_fee_sponsored(&charge))
    {
        return true;
    }
    resolve_push_mode(&charge).is_ok_and(|push| ensure_hash_payable(&charge, push).is_ok())
}

/// Whether a charge's currency is one a client may pay, as mppx's
/// `isPayableCurrency`. A paid charge calls its currency to transfer it, at
/// the payer's gas cost unless sponsored, so only a TIP-20 token (an address
/// starting with `0x20c0` and ten zero bytes), whose transfer cost the
/// protocol fixes, may be that call target, as the Tempo charge spec
/// requires. A zero-amount proof calls nothing. The amount is compared as
/// text, so an oversized one is not parsed. The `0x` prefix is optional: this
/// SDK's server accepts and sends a currency without it.
pub(crate) fn is_payable_currency(charge: &ChargeRequest) -> bool {
    if charge.amount.bytes().all(|byte| byte == b'0') {
        return true;
    }
    let currency = charge.currency.as_bytes();
    let digits = match currency {
        [b'0', b'x' | b'X', digits @ ..] => digits,
        _ => currency,
    };
    digits.len() == 40
        && digits[..24].eq_ignore_ascii_case(b"20c000000000000000000000")
        && digits[24..].iter().all(u8::is_ascii_hexdigit)
}

/// Why [`is_payable_currency`] refuses `currency`, naming only its start, as
/// mppx does.
pub(crate) fn unpayable_currency_reason(currency: &str) -> String {
    let printable = |c: char| if (' '..='~').contains(&c) { c } else { '?' };
    let mut shown: String = currency.chars().take(63).map(printable).collect();
    if currency.chars().nth(66).is_some() {
        shown.push_str("...");
    } else {
        shown.extend(currency.chars().skip(63).map(printable));
    }
    format!("Tempo charge currency is not a TIP-20 token address: {shown}")
}

/// Resolve the transaction's `validBefore`: the requested timestamp, or
/// [`EXPIRING_NONCE_VALID_BEFORE_SECS`] from now, capped at the second after
/// the challenge `expires`.
fn resolve_valid_before(challenge: &PaymentChallenge, requested: Option<u64>) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    resolve_valid_before_at(challenge, requested, now)
}

fn resolve_valid_before_at(challenge: &PaymentChallenge, requested: Option<u64>, now: u64) -> u64 {
    let valid_before =
        requested.unwrap_or_else(|| now.saturating_add(EXPIRING_NONCE_VALID_BEFORE_SECS));
    let Some(expires) = challenge.expires_at() else {
        return valid_before;
    };
    // `validBefore` is an exclusive whole-second bound, so cap at the second
    // after a (possibly fractional) expiry to stay valid as long as the challenge.
    // This also keeps the cap non-zero: `0` encodes "no validBefore".
    let expires = u64::try_from(expires.unix_timestamp())
        .unwrap_or(0)
        .saturating_add(1);
    if valid_before == 0 {
        expires
    } else {
        valid_before.min(expires)
    }
}

/// Refuse to sign a fee-sponsored challenge that expires in less than
/// [`FEE_PAYER_MIN_REMAINING_VALIDITY_SECS`]: the server would refuse to
/// co-sign or broadcast the transaction, so nothing is signed or sent.
fn ensure_sponsored_expiry_floor(
    challenge: &PaymentChallenge,
    now: time::OffsetDateTime,
) -> Result<(), MppError> {
    let Some(expires) = challenge.expires_at() else {
        return Ok(());
    };
    let remaining = expires - now;
    if remaining < time::Duration::seconds(FEE_PAYER_MIN_REMAINING_VALIDITY_SECS as i64) {
        let expires_in = remaining.whole_seconds();
        return Err(MppError::bad_request(format!(
            "fee-sponsored challenge expires in {expires_in}s, less than the {FEE_PAYER_MIN_REMAINING_VALIDITY_SECS}s the server needs to co-sign and broadcast; request a new challenge"
        )));
    }
    Ok(())
}

/// Refuse to sign a fee-sponsored transaction once less than
/// [`FEE_PAYER_MIN_REMAINING_VALIDITY_SECS`] remain of the challenge expiry or
/// of its `valid_before`. The fee payer enforces the floor on the signed
/// `valid_before`, which is fixed before asynchronous preparation and signing,
/// so this re-check runs just before and again just after signing.
fn ensure_sponsorable_before_signing(
    challenge: &PaymentChallenge,
    valid_before: Option<u64>,
    now: time::OffsetDateTime,
) -> Result<(), MppError> {
    ensure_sponsored_expiry_floor(challenge, now)?;
    let Some(valid_before) = valid_before.filter(|v| *v != 0) else {
        return Ok(());
    };
    // Match the fee payer's `ensure_remaining_validity`: a fractional `now` is
    // rounded up to the next whole second before applying the floor.
    let nanos = now.unix_timestamp_nanos();
    let now_secs =
        nanos.div_euclid(1_000_000_000) + i128::from(nanos.rem_euclid(1_000_000_000) > 0);
    if i128::from(valid_before) < now_secs + i128::from(FEE_PAYER_MIN_REMAINING_VALIDITY_SECS) {
        return Err(MppError::bad_request(format!(
            "sponsored transaction preparation took too long: less than {FEE_PAYER_MIN_REMAINING_VALIDITY_SECS}s of its validity window remain, so the fee payer would reject it; request a new challenge"
        )));
    }
    Ok(())
}

fn apply_estimation_signer_hints(
    request: &mut TempoTransactionRequest,
    signing_mode: &TempoSigningMode,
    signer_address: Address,
    signature_type: SignatureType,
) {
    request.key_type = Some(signature_type);
    if matches!(signing_mode, TempoSigningMode::Keychain { .. }) {
        request.key_id = Some(signer_address);
    }
}

/// A reqwest client whose `Debug` output leaves out its default headers,
/// which can hold an API key such as `tempo-api-key`.
#[derive(Clone)]
struct RedactedClient(reqwest::Client);

impl std::fmt::Debug for RedactedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("reqwest::Client { .. }")
    }
}

/// A parsed, validated Tempo charge ready to be signed.
///
/// Created from a [`PaymentChallenge`] via [`TempoCharge::from_challenge`].
/// Contains all "what to pay" fields extracted from the challenge. The "how to sign"
/// details (nonce, gas, signer) are provided later via [`sign`](TempoCharge::sign) or
/// [`sign_with_options`](TempoCharge::sign_with_options).
#[derive(Debug, Clone)]
pub struct TempoCharge {
    challenge: PaymentChallenge,
    recipient: Address,
    currency: Address,
    amount: U256,
    memo: Option<[u8; 32]>,
    chain_id: u64,
    fee_payer: bool,
    machine_token_enabled: bool,
    splits: Option<Vec<Split>>,
    calls: Option<Vec<Call>>,
    push: bool,
    /// HTTP client for RPC requests; see [`Self::with_http_client`].
    http_client: Option<RedactedClient>,
}

impl TempoCharge {
    /// Whether the payer spends the chain's canonical machine token (MACH),
    /// either as the charge currency or through the machine-token swapper
    /// route, whose first call approves MACH.
    fn pays_in_machine_token(&self) -> bool {
        let Some(mach) = crate::protocol::methods::tempo::machine_token::token(self.chain_id)
        else {
            return false;
        };
        self.currency == mach
            || self
                .calls
                .as_ref()
                .and_then(|calls| calls.first())
                .is_some_and(|call| call.to == TxKind::Call(mach))
    }

    /// Parse and validate a [`PaymentChallenge`] into a [`TempoCharge`].
    ///
    /// Validates that the challenge is a Tempo charge, decodes the
    /// [`ChargeRequest`], and extracts all payment fields.
    ///
    /// # Errors
    ///
    /// Returns an error if the challenge is malformed, or if it is a non-zero
    /// charge whose `methodDetails.supportedModes` lists neither `pull` nor
    /// `push`. A charge that lists only `push` is paid by broadcasting the
    /// transaction and sending its hash, without fee sponsorship (see
    /// [`is_push`](Self::is_push)).
    pub fn from_challenge(challenge: &PaymentChallenge) -> Result<Self, MppError> {
        let charge = Self::parse(challenge)?;
        let request: ChargeRequest = challenge.request.decode()?;
        ensure_hash_payable(&request, charge.push)?;
        Ok(charge)
    }

    /// Parse a challenge that a Zone withdrawal pays, with a `zone`
    /// Credential: as [`from_challenge`](Self::from_challenge), except that a
    /// fee-sponsored push-only charge is accepted, since only a hash
    /// credential is refused for one.
    pub(crate) fn from_zone_challenge(challenge: &PaymentChallenge) -> Result<Self, MppError> {
        Self::parse(challenge)
    }

    fn parse(challenge: &PaymentChallenge) -> Result<Self, MppError> {
        challenge.validate_for_charge("tempo")?;

        let charge_req: ChargeRequest = challenge.request.decode()?;
        if !is_payable_currency(&charge_req) {
            return Err(MppError::InvalidChallenge {
                id: Some(challenge.id.clone()),
                reason: Some(unpayable_currency_reason(&charge_req.currency)),
            });
        }
        let details = charge_req.tempo_method_details()?;

        let recipient = charge_req.recipient_address()?;
        let currency = charge_req.currency_address()?;
        let amount = charge_req.amount_u256()?;
        let push = !amount.is_zero() && resolve_push_mode(&charge_req)?;
        // A memo the server sets goes on the primary transfer as is;
        // otherwise the challenge's attribution memo does, as in mppx.
        let memo = Some(primary_server_memo(&charge_req).unwrap_or_else(|| {
            crate::tempo::attribution::encode(&challenge.id, &challenge.realm, None)
        }));
        let chain_id = details.chain_id.unwrap_or(CHAIN_ID);
        // The client broadcasts a push payment itself and pays its own fees.
        let fee_payer = details.fee_payer() && !push;
        let machine_token_enabled = details.machine_token_enabled();
        let splits = details.splits;

        get_transfers(amount, recipient, memo, splits.as_deref())?;

        Ok(Self {
            challenge: challenge.clone(),
            recipient,
            currency,
            amount,
            memo,
            chain_id,
            fee_payer,
            machine_token_enabled,
            splits,
            calls: None,
            push,
            http_client: None,
        })
    }

    /// Whether this charge is paid in `push` mode: the signing methods that
    /// reach an RPC broadcast the transaction and return a `hash` credential.
    pub fn is_push(&self) -> bool {
        self.push
    }

    /// The RPC client the simple signing path uses: [`SignOptions::rpc_url`]
    /// or the chain's default RPC.
    fn rpc_for(
        &self,
        options: &SignOptions,
    ) -> Result<alloy::providers::RootProvider<tempo_alloy::TempoNetwork>, MppError> {
        let rpc_url = match options.rpc_url.as_deref() {
            Some(url) => url.parse().mpp_config("invalid RPC URL")?,
            None => {
                let network = TempoChain::from_chain_id(self.chain_id).ok_or_else(|| {
                    MppError::InvalidConfig(format!(
                        "unknown chain ID {}: provide rpc_url in SignOptions",
                        self.chain_id
                    ))
                })?;
                network
                    .default_rpc_url()
                    .parse()
                    .mpp_config("invalid RPC URL")?
            }
        };
        Ok(super::rpc_provider(
            rpc_url,
            self.http_client.as_ref().map(|c| &c.0),
        ))
    }

    /// Send the RPC requests of [`sign`](Self::sign),
    /// [`sign_with_options`](Self::sign_with_options) and
    /// [`sign_with_primitive_options`](Self::sign_with_primitive_options)
    /// through `client`, as mppx's `getClient`.
    ///
    /// Use it to set default headers the RPC needs, such as a Tempo Console
    /// API key in the `tempo-api-key` header for `https://api.tempo.xyz/rpc`
    /// (or `https://api.tempo.xyz/rpc/testnet`).
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(RedactedClient(client));
        self
    }

    /// Get the chain ID extracted from the challenge.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Override the chain ID (e.g. a client-pinned chain when the challenge
    /// omits `methodDetails.chainId`).
    pub(crate) fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self
    }

    /// Get the currency address.
    pub fn currency(&self) -> Address {
        self.currency
    }

    /// Get the recipient address.
    pub fn recipient(&self) -> Address {
        self.recipient
    }

    /// Get the amount.
    pub fn amount(&self) -> U256 {
        self.amount
    }

    /// Get the memo bytes, if present.
    pub fn memo(&self) -> Option<[u8; 32]> {
        self.memo
    }

    /// Set the memo bytes (e.g. an auto-generated attribution memo).
    pub fn with_memo(mut self, memo: [u8; 32]) -> Self {
        self.memo = Some(memo);
        self
    }

    /// Whether fee sponsorship is requested.
    pub fn fee_payer(&self) -> bool {
        self.fee_payer
    }

    /// Whether the challenge enables canonical machine-token funding.
    pub fn machine_token_enabled(&self) -> bool {
        self.machine_token_enabled
    }

    /// Get the splits, if present.
    pub fn splits(&self) -> Option<&[Split]> {
        self.splits.as_deref()
    }

    /// Build the transfer calls from the charge fields (primary + splits).
    fn build_transfer_calls(&self) -> Result<Vec<Call>, MppError> {
        let transfers = get_transfers(
            self.amount,
            self.recipient,
            self.memo,
            self.splits.as_deref(),
        )?;

        Ok(transfers
            .into_iter()
            .map(|t| Call {
                to: TxKind::Call(self.currency),
                value: U256::ZERO,
                input: encode_transfer(t.recipient, t.amount, t.memo),
            })
            .collect())
    }

    pub(crate) fn accounts_request(
        &self,
        from: Address,
    ) -> Result<TempoTransactionRequest, MppError> {
        let calls = match &self.calls {
            Some(calls) => calls.clone(),
            None => self.build_transfer_calls()?,
        };
        let mut request = TempoTransactionRequest {
            calls,
            ..Default::default()
        };
        request.inner.from = Some(from);
        request.inner.chain_id = Some(self.chain_id);
        Ok(request)
    }

    /// Prepend a call to the transaction's call list.
    ///
    /// Used by autoswap to insert a DEX swap call before the transfer call.
    /// The swap and transfer then execute atomically in a single AA transaction.
    pub fn with_prepended_call(mut self, call: Call) -> Result<Self, MppError> {
        if self.calls.is_none() {
            self.calls = Some(self.build_transfer_calls()?);
        }
        self.calls.as_mut().unwrap().insert(0, call);
        Ok(self)
    }

    /// Replace the payment calls with one exact atomic route.
    pub(crate) fn with_calls(mut self, calls: Vec<Call>) -> Self {
        self.calls = Some(calls);
        self
    }

    /// Turn the charge into a Zone withdrawal that pays it: `calls` on the
    /// Zone chain `chain_id`, signed and paid for by the payer, without fee
    /// sponsorship, and returned signed rather than broadcast.
    pub(crate) fn into_zone_withdrawal(mut self, chain_id: u64, calls: Vec<Call>) -> Self {
        self.chain_id = chain_id;
        self.calls = Some(calls);
        self.fee_payer = false;
        self.machine_token_enabled = false;
        self.splits = None;
        self.push = false;
        self
    }

    /// Sign the charge with default options.
    ///
    /// This is the simple path — resolves the RPC provider from chain_id,
    /// estimates gas, builds and signs the transaction. The transaction uses
    /// an expiring nonce and Tempo's static gas fees, so neither the account
    /// nonce nor the base fee is fetched. See [`SignOptions`] for the defaults.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain_id is not a known Tempo network, or if
    /// gas estimation fails.
    pub async fn sign(
        self,
        signer: &(impl alloy::signers::Signer + Clone),
    ) -> Result<SignedTempoCharge, MppError> {
        self.sign_with_options(signer, SignOptions::default()).await
    }

    /// Sign the charge with explicit options for gas, nonce, signing mode, etc.
    ///
    /// Power users use this to inject their own nonce resolution, gas bumping,
    /// keychain signing mode, and key authorization provisioning.
    ///
    /// The transaction's `validBefore` is never later than the second after
    /// the challenge `expires`, whatever [`SignOptions::valid_before`] asks for.
    pub async fn sign_with_options(
        self,
        signer: &(impl alloy::signers::Signer + Clone),
        options: SignOptions,
    ) -> Result<SignedTempoCharge, MppError> {
        let push = self.push.then(|| self.rpc_for(&options)).transpose()?;
        let challenge = self.challenge.clone();
        let signed = self
            .prepare(signer.address(), SignatureType::Secp256k1, options)
            .await?
            .sign_secp256k1(signer)
            .await?;
        match push {
            Some(provider) => signed.pushed(&challenge, &provider).await,
            None => Ok(signed),
        }
    }

    /// Sign the charge with a native Tempo primitive signer.
    ///
    /// This accepts either a secp256k1 key or an Accounts SDK-compatible P-256
    /// access key through [`TempoPrimitiveSigner`] and Alloy's existing signer
    /// interface.
    pub async fn sign_with_primitive_options(
        self,
        signer: &TempoPrimitiveSigner,
        options: SignOptions,
    ) -> Result<SignedTempoCharge, MppError> {
        let signature_type = signer.signature_type();
        let push = self.push.then(|| self.rpc_for(&options)).transpose()?;
        let challenge = self.challenge.clone();
        let signed = self
            .prepare(
                alloy::signers::Signer::address(signer),
                signature_type,
                options,
            )
            .await?
            .sign_primitive(signer)
            .await?;
        match push {
            Some(provider) => signed.pushed(&challenge, &provider).await,
            None => Ok(signed),
        }
    }

    pub(crate) async fn sign_with_primitive_provider_options(
        self,
        signer: &TempoPrimitiveSigner,
        provider: &impl Provider<tempo_alloy::TempoNetwork>,
        options: SignOptions,
    ) -> Result<SignedTempoCharge, MppError> {
        let signature_type = signer.signature_type();
        let push = self.push;
        let challenge = self.challenge.clone();
        let signed = self
            .prepare_with_provider(
                alloy::signers::Signer::address(signer),
                signature_type,
                options,
                provider,
            )
            .await?
            .sign_primitive(signer)
            .await?;
        if push {
            signed.pushed(&challenge, provider).await
        } else {
            Ok(signed)
        }
    }

    pub(crate) async fn sign_with_accounts_provider_options(
        self,
        wallet: &TempoAccountsWallet,
        provider: &impl Provider<tempo_alloy::TempoNetwork>,
        from: Address,
        options: SignOptions,
    ) -> Result<SignedTempoCharge, MppError> {
        if options.signing_mode.is_some() || options.key_authorization.is_some() {
            return Err(MppError::InvalidConfig(
                "Tempo Accounts owns access-key selection and authorization".into(),
            ));
        }

        if self.amount.is_zero() {
            let access_key = wallet
                .clone()
                .with_chain_id(self.chain_id)
                .active_access_key()
                .mpp_config("failed to select Tempo Accounts access key")?;
            if access_key.account() != from {
                return Err(MppError::InvalidConfig(
                    "the active Tempo account changed while preparing the charge".into(),
                ));
            }
            if access_key.chain_id() != self.chain_id {
                return Err(MppError::ChainIdMismatch {
                    expected: access_key.chain_id(),
                    got: self.chain_id,
                });
            }
            // An access key signs a Keychain V2 envelope naming the account,
            // as it signs transactions and as viem's access-key accounts sign
            // proofs in mppx.
            let mode = TempoSigningMode::Keychain {
                wallet: from,
                key_authorization: None,
                version: crate::client::tempo::signing::KeychainVersion::V2,
            };
            let hash = effective_signing_hash(
                proof::signing_hash(
                    from,
                    self.chain_id,
                    &self.challenge.id,
                    &self.challenge.realm,
                ),
                &mode,
            );
            let inner = alloy::signers::Signer::sign_hash(&access_key, &hash)
                .await
                .mpp_http("failed to sign proof")?;
            let signature = alloy::hex::encode_prefixed(
                build_tempo_signature_primitive(inner, &mode).to_bytes(),
            );
            let credential = PaymentCredential::with_source(
                self.challenge.to_echo(),
                proof::proof_source(from, self.chain_id),
                PaymentPayload::proof(signature),
            );
            return Ok(SignedTempoCharge {
                credential,
                tx_bytes: None,
                chain_id: self.chain_id,
                from,
                authorization_reservation: None,
            });
        }

        if self.fee_payer {
            ensure_sponsored_expiry_floor(&self.challenge, time::OffsetDateTime::now_utc())?;
        }

        let machine_token = self.pays_in_machine_token();
        let calls = match self.calls {
            Some(calls) => calls,
            None => self.build_transfer_calls()?,
        };
        let fee_token = resolve_fee_token(
            options.fee_token,
            self.currency,
            self.amount,
            machine_token,
            self.fee_payer,
            // Tempo Accounts signs transactions with an access key.
            true,
            self.chain_id,
            provider,
            from,
        )
        .await;
        let max_fee_per_gas = options
            .max_fee_per_gas
            .unwrap_or(crate::client::tempo::MAX_FEE_PER_GAS);
        let max_priority_fee_per_gas = options
            .max_priority_fee_per_gas
            .unwrap_or(crate::client::tempo::MAX_PRIORITY_FEE_PER_GAS);
        let nonce = options.nonce.unwrap_or(0);
        let nonce_key = options.nonce_key.unwrap_or(EXPIRING_NONCE_KEY);
        let valid_before = Some(resolve_valid_before(&self.challenge, options.valid_before));
        let explicit_gas = options
            .gas_limit
            .or_else(|| self.fee_payer.then_some(1_000_000));

        let mut request = TempoTransactionRequest {
            calls,
            ..Default::default()
        }
        .with_nonce_key(nonce_key);
        if self.fee_payer {
            request.set_fee_payer_signature(FEE_PAYER_SIGNATURE_MARKER);
        } else {
            request.set_fee_token(fee_token);
        }
        if let Some(valid_before) = valid_before.and_then(NonZeroU64::new) {
            request = request.with_valid_before(valid_before);
        }
        request.inner.from = Some(from);
        request.inner.chain_id = Some(self.chain_id);
        request.inner.nonce = Some(nonce);
        request.inner.gas = explicit_gas;
        request.inner.max_fee_per_gas = Some(max_fee_per_gas);
        request.inner.max_priority_fee_per_gas = Some(max_priority_fee_per_gas);

        let access_key = wallet
            .prepare_request(provider, &mut request)
            .await
            .mpp_http("failed to prepare Tempo Accounts access key")?;
        let from = access_key.account();
        // Installing the key takes millions of gas, which at
        // `MAX_FEE_PER_GAS` exceeds a sponsor's total fee budget, so a
        // sponsored charge that does is priced from the node's gas price.
        let key_installation_gas_price = if self.fee_payer
            && request.key_authorization.is_some()
            && options.max_fee_per_gas.is_none()
        {
            Some(
                provider
                    .get_gas_price()
                    .await
                    .mpp_http("failed to get gas price")?,
            )
        } else {
            None
        };
        request.inner.gas = Some(match explicit_gas {
            // A sponsored charge that installs the access key needs the gas
            // of writing its limits and call scopes too, which only an
            // estimate keeps within the sponsor's gas cap.
            Some(_) if options.gas_limit.is_none() && request.key_authorization.is_some() => {
                estimate_sponsored_gas(provider, request.clone()).await?
            }
            Some(gas_limit) => gas_limit,
            None => estimate_gas(provider, request.clone()).await?,
        });
        if let (Some(gas_price), Some(gas_limit)) = (key_installation_gas_price, request.inner.gas)
        {
            let max_fee_per_gas = sponsored_key_installation_max_fee(gas_price, gas_limit);
            request.inner.max_fee_per_gas = Some(max_fee_per_gas);
            request.inner.max_priority_fee_per_gas =
                Some(max_priority_fee_per_gas.min(max_fee_per_gas));
        }
        if self.fee_payer {
            ensure_sponsorable_before_signing(
                &self.challenge,
                valid_before,
                time::OffsetDateTime::now_utc(),
            )?;
        }
        let signed = access_key
            .sign_request(request)
            .await
            .mpp_http("failed to sign Tempo transaction")?;
        // Signing may reserve a pending one-time key authorization. Take it now so
        // an error before the credential is returned releases it: nothing was
        // handed to a transport, and a retry must be able to sign it again.
        let authorization_reservation = access_key.authorization_reservation();
        let encoded = (|| {
            if self.fee_payer {
                // A slow signer (hardware wallet, KMS) can use up the window:
                // re-check so a credential the fee payer would refuse is never
                // returned.
                ensure_sponsorable_before_signing(
                    &self.challenge,
                    valid_before,
                    time::OffsetDateTime::now_utc(),
                )?;
                encode_signed_fee_payer_envelope(signed, from)
            } else {
                Ok(signed.encoded_2718())
            }
        })();
        let tx_bytes = match encoded {
            Ok(tx_bytes) => tx_bytes,
            Err(error) => {
                if let Some(reservation) = authorization_reservation {
                    let _ = access_key.release_authorization(reservation);
                }
                return Err(error);
            }
        };
        let credential = build_charge_credential(&self.challenge, &tx_bytes, self.chain_id, from);
        let signed = SignedTempoCharge {
            credential,
            tx_bytes: Some(tx_bytes),
            chain_id: self.chain_id,
            from,
            authorization_reservation,
        };
        if !self.push {
            return Ok(signed);
        }
        let tx_hash = alloy::primitives::keccak256(signed.tx_bytes());
        match signed.push(&self.challenge, provider).await {
            // The authorization went on chain with the payment, so it is spent:
            // drop the reservation rather than leave it for a rollback to release.
            Ok(mut pushed) => {
                pushed.authorization_reservation = None;
                Ok(pushed)
            }
            Err(PushError { error, rejected }) => {
                // A node that refused the transaction proves the authorization
                // was not used. Otherwise settle the outcome from the chain:
                // keep the reservation while the transaction landed or the key
                // shows up installed, and release it when neither did, so a
                // later payment can carry the authorization again.
                if let Some(reservation) = authorization_reservation {
                    if rejected || authorization_unused(provider, tx_hash, reservation).await {
                        let _ = access_key.release_authorization(reservation);
                    }
                }
                Err(error)
            }
        }
    }

    async fn prepare(
        self,
        signer_address: Address,
        signature_type: SignatureType,
        options: SignOptions,
    ) -> Result<PreparedTempoCharge, MppError> {
        let provider = self.rpc_for(&options)?;
        self.prepare_with_provider(signer_address, signature_type, options, &provider)
            .await
    }

    async fn prepare_with_provider(
        self,
        signer_address: Address,
        signature_type: SignatureType,
        options: SignOptions,
        provider: &impl Provider<tempo_alloy::TempoNetwork>,
    ) -> Result<PreparedTempoCharge, MppError> {
        let signing_mode = options.signing_mode.unwrap_or_default();
        let from = signing_mode.from_address(signer_address);

        if self.amount.is_zero() {
            return Ok(PreparedTempoCharge {
                challenge: self.challenge,
                chain_id: self.chain_id,
                fee_payer: self.fee_payer,
                from,
                signing_mode,
                transaction: None,
            });
        }

        if self.fee_payer {
            ensure_sponsored_expiry_floor(&self.challenge, time::OffsetDateTime::now_utc())?;
        }

        let managed_key_authorization = if options.key_authorization.is_none() {
            crate::client::tempo::signing::keychain::resolve_key_authorization(
                provider,
                &signing_mode,
                signer_address,
            )
            .await?
        } else {
            None
        };
        let key_authorization = options
            .key_authorization
            .as_deref()
            .cloned()
            .or(managed_key_authorization);

        let machine_token = self.pays_in_machine_token();
        let calls = match self.calls {
            Some(c) => c,
            None => self.build_transfer_calls()?,
        };

        let fee_token = resolve_fee_token(
            options.fee_token,
            self.currency,
            self.amount,
            machine_token,
            self.fee_payer,
            matches!(signing_mode, TempoSigningMode::Keychain { .. }),
            self.chain_id,
            provider,
            from,
        )
        .await;

        // All charge payments use expiring nonces (nonceKey=MAX, nonce=0,
        // validBefore=min(now+25s, challenge expires)) so we never need a
        // nonce fetch.
        // Unless set, the max fee is a fixed ceiling above Tempo's base fee.
        let mut max_fee_per_gas = options
            .max_fee_per_gas
            .unwrap_or(crate::client::tempo::MAX_FEE_PER_GAS);
        let mut max_priority_fee_per_gas = options
            .max_priority_fee_per_gas
            .unwrap_or(crate::client::tempo::MAX_PRIORITY_FEE_PER_GAS);
        // Installing the key takes millions of gas, which at
        // `MAX_FEE_PER_GAS` exceeds a sponsor's total fee budget, so a
        // sponsored charge that does is priced from the node's gas price.
        let key_installation_gas_price =
            if self.fee_payer && key_authorization.is_some() && options.max_fee_per_gas.is_none() {
                Some(
                    provider
                        .get_gas_price()
                        .await
                        .mpp_http("failed to get gas price")?,
                )
            } else {
                None
            };

        let nonce = options.nonce.unwrap_or(0);
        let nonce_key = options.nonce_key.unwrap_or(EXPIRING_NONCE_KEY);
        let valid_before = Some(resolve_valid_before(&self.challenge, options.valid_before));

        let gas_limit = if let Some(gas) = options.gas_limit {
            gas
        } else if self.fee_payer && key_authorization.is_none() {
            // In fee-payer mode the client may hold none of the fee token, so
            // a priced eth_estimateGas would fail. Use a safe default; the
            // server co-signs and pays for gas. One that also installs the
            // key is estimated unpriced below: writing its limits and call
            // scopes costs several million gas, which a sponsor caps.
            1_000_000
        } else {
            let mut req = TempoTransactionRequest {
                calls: calls.clone(),
                key_authorization: key_authorization.clone(),
                ..Default::default()
            }
            .with_fee_token(fee_token)
            .with_nonce_key(nonce_key);

            if let Some(vb) = valid_before.and_then(NonZeroU64::new) {
                req = req.with_valid_before(vb);
            }

            req.inner.from = Some(from);
            req.inner.chain_id = Some(self.chain_id);
            req.inner.nonce = Some(nonce);
            req.inner.max_fee_per_gas = Some(max_fee_per_gas);
            req.inner.max_priority_fee_per_gas = Some(max_priority_fee_per_gas);
            apply_estimation_signer_hints(&mut req, &signing_mode, signer_address, signature_type);

            if self.fee_payer {
                estimate_sponsored_gas(provider, req).await?
            } else {
                estimate_gas(provider, req).await?
            }
        };
        if let Some(gas_price) = key_installation_gas_price {
            max_fee_per_gas = sponsored_key_installation_max_fee(gas_price, gas_limit);
            max_priority_fee_per_gas = max_priority_fee_per_gas.min(max_fee_per_gas);
        }

        // Build the key_authorization for the transaction
        let tx = build_tempo_tx(TempoTxOptions {
            calls,
            chain_id: self.chain_id,
            fee_token,
            nonce,
            nonce_key,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            fee_payer: self.fee_payer,
            valid_before,
            key_authorization,
        });

        Ok(PreparedTempoCharge {
            challenge: self.challenge,
            chain_id: self.chain_id,
            fee_payer: self.fee_payer,
            from,
            signing_mode,
            transaction: Some(tx),
        })
    }
}

struct PreparedTempoCharge {
    challenge: PaymentChallenge,
    chain_id: u64,
    fee_payer: bool,
    from: Address,
    signing_mode: TempoSigningMode,
    transaction: Option<TempoTransaction>,
}

impl PreparedTempoCharge {
    async fn sign_secp256k1(
        mut self,
        signer: &(impl alloy::signers::Signer + Clone),
    ) -> Result<SignedTempoCharge, MppError> {
        let Some(transaction) = self.transaction.take() else {
            let signature = match &self.signing_mode {
                TempoSigningMode::Direct => {
                    proof::sign_proof(
                        signer,
                        self.from,
                        self.chain_id,
                        &self.challenge.id,
                        &self.challenge.realm,
                    )
                    .await?
                }
                mode => {
                    let hash = effective_signing_hash(self.proof_hash(), mode);
                    let inner = signer
                        .sign_hash(&hash)
                        .await
                        .mpp_http("failed to sign proof")?;
                    alloy::hex::encode_prefixed(build_tempo_signature(inner, mode).to_bytes())
                }
            };
            return Ok(self.proof(signature));
        };
        let valid_before = transaction.valid_before.map(NonZeroU64::get);
        self.ensure_sponsorable(valid_before)?;
        let tx_bytes = if self.fee_payer {
            sign_and_encode_fee_payer_envelope_async(transaction, signer, &self.signing_mode)
                .await?
        } else {
            sign_and_encode_async(transaction, signer, &self.signing_mode).await?
        };
        // A slow signer (hardware wallet, KMS) can use up the window: re-check
        // so a credential the fee payer would refuse is never returned.
        self.ensure_sponsorable(valid_before)?;
        Ok(self.transaction(tx_bytes))
    }

    async fn sign_primitive(
        mut self,
        signer: &TempoPrimitiveSigner,
    ) -> Result<SignedTempoCharge, MppError> {
        let Some(transaction) = self.transaction.take() else {
            let hash = effective_signing_hash(self.proof_hash(), &self.signing_mode);
            let inner = alloy::signers::Signer::sign_hash(signer, &hash)
                .await
                .mpp_http("failed to sign proof")?;
            let signature = alloy::hex::encode_prefixed(
                build_tempo_signature_primitive(inner, &self.signing_mode).to_bytes(),
            );
            return Ok(self.proof(signature));
        };
        let valid_before = transaction.valid_before.map(NonZeroU64::get);
        self.ensure_sponsorable(valid_before)?;
        let tx_bytes = if self.fee_payer {
            sign_and_encode_fee_payer_envelope_primitive_async(
                transaction,
                signer,
                &self.signing_mode,
            )
            .await?
        } else {
            sign_and_encode_primitive_async(transaction, signer, &self.signing_mode).await?
        };
        // A slow signer (hardware wallet, KMS) can use up the window: re-check
        // so a credential the fee payer would refuse is never returned.
        self.ensure_sponsorable(valid_before)?;
        Ok(self.transaction(tx_bytes))
    }

    /// The EIP-712 digest of this zero-amount charge's proof, bound to the
    /// paying account (the wallet, for an access key).
    fn proof_hash(&self) -> alloy::primitives::B256 {
        proof::signing_hash(
            self.from,
            self.chain_id,
            &self.challenge.id,
            &self.challenge.realm,
        )
    }

    /// Wrap a proof signature as a credential. An access key's proof is a
    /// Keychain envelope naming the wallet, as viem's access-key accounts sign
    /// it in mppx.
    fn proof(self, signature: String) -> SignedTempoCharge {
        let credential = PaymentCredential::with_source(
            self.challenge.to_echo(),
            proof::proof_source(self.from, self.chain_id),
            PaymentPayload::proof(signature),
        );
        SignedTempoCharge {
            credential,
            tx_bytes: None,
            chain_id: self.chain_id,
            from: self.from,
            authorization_reservation: None,
        }
    }

    fn ensure_sponsorable(&self, valid_before: Option<u64>) -> Result<(), MppError> {
        if !self.fee_payer {
            return Ok(());
        }
        ensure_sponsorable_before_signing(
            &self.challenge,
            valid_before,
            time::OffsetDateTime::now_utc(),
        )
    }

    fn transaction(self, tx_bytes: Vec<u8>) -> SignedTempoCharge {
        let credential =
            build_charge_credential(&self.challenge, &tx_bytes, self.chain_id, self.from);
        SignedTempoCharge {
            credential,
            tx_bytes: Some(tx_bytes),
            chain_id: self.chain_id,
            from: self.from,
            authorization_reservation: None,
        }
    }
}

/// Options for controlling the signing pipeline.
///
/// Power users set these to override the defaults (nonce, gas, signing
/// mode, etc.). All fields are optional — unset fields use the defaults
/// documented on each field.
///
/// By default a charge is signed with an expiring nonce (`nonce_key` =
/// `U256::MAX`, `nonce` = 0, `valid_before` = now + 25 seconds) and Tempo's
/// static gas fees, so neither the account nonce nor the base fee is fetched.
#[derive(Debug, Clone, Default)]
pub struct SignOptions {
    /// Override the RPC URL (otherwise resolved from chain_id).
    pub rpc_url: Option<String>,
    /// Override the transaction nonce (default: `0`).
    ///
    /// The nonce is never fetched from the RPC. `0` is right for the default
    /// expiring nonce key and for the first transaction on an unused 2D nonce
    /// lane. For a [`nonce_key`](Self::nonce_key) that has been used before,
    /// including the protocol nonce (key `0`), set the lane's current nonce
    /// here or the transaction is rejected.
    pub nonce: Option<u64>,
    /// Override the nonce key (default: `U256::MAX`, the expiring nonce key).
    ///
    /// Any other key selects a sequential nonce: `U256::ZERO` is the protocol
    /// nonce and every other value a 2D nonce lane. Set [`nonce`](Self::nonce)
    /// along with it, since the lane's current nonce is not looked up.
    pub nonce_key: Option<U256>,
    /// Override the gas limit (otherwise estimated via `eth_estimateGas`, or
    /// a fixed 1,000,000 for fee-sponsored charges that install no access
    /// key, which are not estimated).
    pub gas_limit: Option<u64>,
    /// Override max fee per gas in wei (default:
    /// [`MAX_FEE_PER_GAS`](crate::client::tempo::MAX_FEE_PER_GAS), 41 gwei,
    /// or for a fee-sponsored charge that installs the access key, twice the
    /// node's gas price, lowered to keep the charge within a default sponsor's
    /// 0.05 total fee budget but never below the gas price).
    pub max_fee_per_gas: Option<u128>,
    /// Override max priority fee per gas in wei (default:
    /// [`MAX_PRIORITY_FEE_PER_GAS`](crate::client::tempo::MAX_PRIORITY_FEE_PER_GAS),
    /// 1 gwei, capped at the max fee when that comes from the node's gas price).
    pub max_priority_fee_per_gas: Option<u128>,
    /// Override the fee token address (default: the charge currency). Unused
    /// for fee-sponsored charges, where the server chooses the fee token.
    pub fee_token: Option<Address>,
    /// Override the signing mode (default: [`TempoSigningMode::Direct`]).
    pub signing_mode: Option<TempoSigningMode>,
    /// Provide a key authorization to include in the transaction.
    pub key_authorization: Option<Box<SignedKeyAuthorization>>,
    /// Override the transaction's `validBefore` as a unix timestamp (default:
    /// 25 seconds from now). Applies to every charge, fee-sponsored or not.
    pub valid_before: Option<u64>,
}

/// A signed Tempo charge, ready to be converted into a [`PaymentCredential`].
#[derive(Debug)]
pub struct SignedTempoCharge {
    credential: PaymentCredential,
    tx_bytes: Option<Vec<u8>>,
    chain_id: u64,
    from: Address,
    authorization_reservation: Option<TempoAuthorizationReservation>,
}

/// Whether a failed `eth_sendRawTransactionSync` proves the node never
/// admitted the transaction: only invalid JSON-RPC parameters (-32602) do, as
/// for session closes. Nonce, replay, funds and fee errors, EIP-7966's code 4
/// and transport failures may follow an earlier attempt that a retrying
/// transport sent and the chain accepted, so their outcome is unknown.
fn push_refused(error: &alloy::transports::TransportError) -> bool {
    error
        .as_error_resp()
        .is_some_and(|response| response.code == -32602)
}

/// Whether a push whose broadcast outcome is unknown provably left its
/// one-time key authorization unused: the node has neither a receipt for its
/// transaction nor the transaction itself (pooled), and the AccountKeychain
/// does not list the key. Any lookup that
/// fails counts as used, so the reservation stays held.
async fn authorization_unused(
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    tx_hash: alloy::primitives::B256,
    reservation: TempoAuthorizationReservation,
) -> bool {
    use tempo_alloy::provider::ext::TempoProviderExt;

    // A mined transaction has a receipt and a pooled one is still known by
    // hash: either may use the authorization.
    for method in ["eth_getTransactionReceipt", "eth_getTransactionByHash"] {
        let found: Result<Option<serde_json::Value>, _> =
            provider.raw_request(method.into(), [tx_hash]).await;
        if !matches!(found, Ok(None)) {
            return false;
        }
    }
    provider
        .get_keychain_key(reservation.account(), reservation.key_id())
        .await
        .is_ok_and(|key| key.keyId == Address::ZERO)
}

/// A 32-byte value standing in for a transaction hash or sender tag not known
/// yet.
pub(crate) const PLACEHOLDER_HASH: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Refuses a payment the client sends itself when the Credential naming it
/// would be too large for a server to read, as mppx does. Its server could
/// not redeem it, and a 402 for it could not be told apart from one for an
/// unpaid request, so paying would only move funds no server accepts.
pub(crate) fn ensure_credential_fits(credential: &PaymentCredential) -> Result<(), MppError> {
    let header = crate::protocol::core::format_authorization(credential)?;
    if header.len() > crate::protocol::core::headers::MAX_AUTHORIZATION_LEN {
        return Err(MppError::InvalidConfig(format!(
            "Credential for challenge {} would be too large to send, so it was not paid.",
            credential.challenge.id
        )));
    }
    Ok(())
}

/// A failed push broadcast. `rejected` is true only when the node answered
/// with an error, so the transaction cannot have been included.
struct PushError {
    error: MppError,
    rejected: bool,
}

impl SignedTempoCharge {
    /// Broadcast a `push` payment's transaction and answer with its hash, as
    /// mppx's client does: `{ type: "hash", hash }` with the payer as source.
    async fn pushed(
        self,
        challenge: &PaymentChallenge,
        provider: &impl Provider<tempo_alloy::TempoNetwork>,
    ) -> Result<Self, MppError> {
        self.push(challenge, provider)
            .await
            .map_err(|error| error.error)
    }

    async fn push(
        mut self,
        challenge: &PaymentChallenge,
        provider: &impl Provider<tempo_alloy::TempoNetwork>,
    ) -> Result<Self, PushError> {
        let Some(tx_bytes) = &self.tx_bytes else {
            return Ok(self);
        };
        // Signing and gas lookups took time since the challenge was checked:
        // never broadcast a payment the server would refuse as expired.
        if let Some(expires) = challenge.expires.as_deref() {
            let expired = time::OffsetDateTime::parse(
                expires,
                &time::format_description::well_known::Rfc3339,
            )
            .map_or(true, |expires_at| {
                expires_at <= time::OffsetDateTime::now_utc()
            });
            if expired {
                return Err(PushError {
                    rejected: true,
                    error: MppError::InvalidConfig(format!(
                        "challenge expired at {expires} before the push payment was broadcast"
                    )),
                });
            }
        }
        ensure_credential_fits(&PaymentCredential::with_source(
            challenge.to_echo(),
            PaymentCredential::evm_did(self.chain_id, &self.from.to_string()),
            PaymentPayload::hash(PLACEHOLDER_HASH),
        ))
        .map_err(|error| PushError {
            rejected: true,
            error,
        })?;
        let receipt: serde_json::Value = provider
            .raw_request(
                "eth_sendRawTransactionSync".into(),
                [alloy::hex::encode_prefixed(tx_bytes)],
            )
            .await
            .map_err(|error| {
                let rejected = push_refused(&error);
                // The node may have accepted the transaction: name its hash
                // so the payment can be reconciled rather than paid again.
                PushError {
                    rejected,
                    error: if rejected {
                        MppError::Http(format!("failed to broadcast push payment: {error}"))
                    } else {
                        MppError::PaymentOutcomeUnknown {
                            transaction_hash: format!(
                                "{:#x}",
                                alloy::primitives::keccak256(tx_bytes)
                            ),
                        }
                    },
                }
            })?;
        let hash = receipt
            .get("transactionHash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| PushError {
                rejected: false,
                error: MppError::PaymentOutcomeUnknown {
                    transaction_hash: format!("{:#x}", alloy::primitives::keccak256(tx_bytes)),
                },
            })?;
        if receipt.get("status").and_then(serde_json::Value::as_str) != Some("0x1") {
            return Err(PushError {
                rejected: false,
                error: if receipt.get("status").and_then(serde_json::Value::as_str) == Some("0x0") {
                    MppError::Http(format!("push payment transaction {hash} reverted"))
                } else {
                    MppError::PaymentOutcomeUnknown {
                        transaction_hash: format!("{:#x}", alloy::primitives::keccak256(tx_bytes)),
                    }
                },
            });
        }
        self.credential = PaymentCredential::with_source(
            challenge.to_echo(),
            PaymentCredential::evm_did(self.chain_id, &self.from.to_string()),
            PaymentPayload::hash(hash),
        );
        Ok(self)
    }

    /// Convert the signed charge into a [`PaymentCredential`].
    pub fn into_credential(self) -> PaymentCredential {
        self.credential
    }

    /// Get the raw signed transaction bytes.
    pub fn tx_bytes(&self) -> &[u8] {
        self.tx_bytes.as_deref().unwrap_or(&[])
    }

    /// Get the chain ID.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Get the `from` address used for signing.
    pub fn from_address(&self) -> Address {
        self.from
    }

    pub(crate) fn authorization_reservation(&self) -> Option<TempoAuthorizationReservation> {
        self.authorization_reservation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::Base64UrlJson;

    #[test]
    fn debug_output_omits_http_client_headers() {
        let charge = TempoCharge::from_challenge(&test_challenge())
            .unwrap()
            .with_http_client(crate::client::tempo::test_rpc::api_key_client());
        let debug = format!("{charge:?}");
        assert!(!debug.contains("test-key"), "{debug}");
        assert!(debug.contains("reqwest::Client { .. }"), "{debug}");
    }

    #[tokio::test]
    async fn with_http_client_sends_rpc_requests_through_it() {
        let (url, seen, server) = crate::client::tempo::test_rpc::spawn().await;
        let charge = TempoCharge::from_challenge(&test_challenge())
            .unwrap()
            .with_http_client(crate::client::tempo::test_rpc::api_key_client());
        let options = SignOptions {
            rpc_url: Some(url.to_string()),
            ..Default::default()
        };

        let rpc = charge.rpc_for(&options).unwrap();
        assert_eq!(rpc.get_chain_id().await.unwrap(), 4217);
        crate::client::tempo::test_rpc::assert_api_key(&seen);
        server.abort();
    }

    fn test_challenge() -> PaymentChallenge {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request)
    }

    fn mocked_provider(
        asserter: alloy::providers::mock::Asserter,
    ) -> impl Provider<tempo_alloy::TempoNetwork> {
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter)
    }

    fn balance(amount: u64) -> alloy::primitives::Bytes {
        alloy::primitives::Bytes::from(ITIP20::balanceOfCall::abi_encode_returns(&U256::from(
            amount,
        )))
    }

    /// A response of the mocked RPC, in call order.
    enum Rpc {
        Balance(u64),
        UserToken(Address),
        Fail,
    }

    /// A mocked provider answering `responses` in order, and its asserter
    /// to check that every response was read.
    fn provider_with(
        responses: &[Rpc],
    ) -> (
        impl Provider<tempo_alloy::TempoNetwork>,
        alloy::providers::mock::Asserter,
    ) {
        let asserter = alloy::providers::mock::Asserter::new();
        for response in responses {
            match response {
                Rpc::Balance(amount) => asserter.push_success(&balance(*amount)),
                Rpc::UserToken(token) => asserter.push_success(&alloy::primitives::Bytes::from(
                    IFeeManager::userTokensCall::abi_encode_returns(token),
                )),
                Rpc::Fail => asserter.push_failure_msg("rpc down"),
            }
        }
        (mocked_provider(asserter.clone()), asserter)
    }

    fn token(address: &str) -> Address {
        address.parse().unwrap()
    }

    /// The gas token of an unsponsored MACH charge on mainnet, whose fee
    /// tokens are OUSD, USDC.e, then pathUSD (pathUSD, then USDC.e for an
    /// access key), given the payer's balances in that order.
    async fn mach_fee_token(responses: &[Rpc], access_key: bool) -> Address {
        use crate::protocol::methods::tempo::machine_token::MACH;
        let (provider, asserter) = provider_with(responses);
        let token = resolve_fee_token(
            None,
            MACH,
            U256::from(1_000_000u64),
            true,
            false,
            access_key,
            CHAIN_ID,
            &provider,
            Address::repeat_byte(1),
        )
        .await;
        assert!(asserter.read_q().is_empty(), "every response is read");
        token
    }

    #[tokio::test]
    async fn test_mach_charge_pays_gas_in_ousd_first() {
        use crate::protocol::methods::tempo::OUSD;
        // OUSD covers the gas budget: chosen after one balance read.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(50_000)], false).await,
            token(OUSD)
        );
    }

    #[tokio::test]
    async fn test_mach_charge_skips_dust_ousd_for_token_covering_gas_budget() {
        use crate::protocol::methods::tempo::PATH_USD;
        assert_eq!(
            mach_fee_token(
                &[Rpc::Balance(1), Rpc::Balance(0), Rpc::Balance(1_000_000)],
                false
            )
            .await,
            token(PATH_USD)
        );
    }

    #[tokio::test]
    async fn test_mach_charge_falls_back_to_largest_funded_token() {
        use crate::protocol::methods::tempo::{OUSD, PATH_USD};
        // No balance covers the gas budget, an estimate: the largest is likeliest to pay.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Balance(0), Rpc::Balance(5)], false).await,
            token(PATH_USD)
        );
        // A tie keeps the first.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(5), Rpc::Balance(0), Rpc::Balance(5)], false).await,
            token(OUSD)
        );
    }

    #[tokio::test]
    async fn test_mach_charge_falls_back_to_path_usd_without_balances() {
        use crate::protocol::methods::tempo::PATH_USD;
        // Balances cannot be read.
        assert_eq!(
            mach_fee_token(&[Rpc::Fail, Rpc::Fail, Rpc::Fail], false).await,
            token(PATH_USD)
        );
        // No token is funded.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(0), Rpc::Balance(0), Rpc::Balance(0)], false).await,
            token(PATH_USD)
        );
    }

    #[tokio::test]
    async fn test_mach_charge_skips_path_usd_fallback_read_as_zero() {
        use crate::protocol::methods::tempo::{DEFAULT_CURRENCY_MAINNET, OUSD};
        // An unread OUSD beats a pathUSD read as zero.
        assert_eq!(
            mach_fee_token(&[Rpc::Fail, Rpc::Balance(0), Rpc::Balance(0)], false).await,
            token(OUSD)
        );
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(0), Rpc::Fail, Rpc::Balance(0)], false).await,
            token(DEFAULT_CURRENCY_MAINNET)
        );
    }

    #[tokio::test]
    async fn test_mach_charge_keeps_funded_token_over_unread_token() {
        use crate::protocol::methods::tempo::{OUSD, PATH_USD};
        // The gas budget is an estimate, so a held balance below it may still
        // pay: it beats an unread token other than the pathUSD fallback.
        assert_eq!(
            mach_fee_token(&[Rpc::Fail, Rpc::Balance(0), Rpc::Balance(1)], false).await,
            token(PATH_USD)
        );
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Fail, Rpc::Balance(0)], false).await,
            token(OUSD)
        );
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Fail, Rpc::Balance(1)], false).await,
            token(OUSD)
        );
        // The largest held balance beats a smaller one ahead of it.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Fail, Rpc::Balance(10_000)], false).await,
            token(PATH_USD)
        );
        // An unread pathUSD fallback still beats a balance below the budget.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Balance(0), Rpc::Fail], false).await,
            token(PATH_USD)
        );
    }

    #[tokio::test]
    async fn test_access_key_mach_charge_never_pays_gas_in_ousd() {
        use crate::protocol::methods::tempo::{DEFAULT_CURRENCY_MAINNET, PATH_USD};
        // pathUSD, then USDC.e: OUSD is never read.
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(50_000)], true).await,
            token(PATH_USD)
        );
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(1), Rpc::Balance(50_000)], true).await,
            token(DEFAULT_CURRENCY_MAINNET)
        );
        assert_eq!(
            mach_fee_token(&[Rpc::Balance(0), Rpc::Balance(0)], true).await,
            token(PATH_USD)
        );
    }

    #[test]
    fn test_pays_in_machine_token_on_canonical_deployments_only() {
        use crate::protocol::methods::tempo::machine_token::MACH;
        let charge = |currency: Address, chain_id: u64| {
            let request = Base64UrlJson::from_value(&serde_json::json!({
                "amount": "1000000",
                "currency": currency.to_string(),
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": { "chainId": chain_id }
            }))
            .unwrap();
            TempoCharge::from_challenge(&PaymentChallenge::new(
                "id",
                "api.example.com",
                "tempo",
                "charge",
                request,
            ))
            .unwrap()
        };
        let usdc: Address = crate::protocol::methods::tempo::DEFAULT_CURRENCY_MAINNET
            .parse()
            .unwrap();
        let approve_mach = Call {
            to: TxKind::Call(MACH),
            value: U256::ZERO,
            input: Default::default(),
        };

        assert!(charge(MACH, CHAIN_ID).pays_in_machine_token());
        // The same address on a chain without a canonical deployment is not MACH.
        assert!(!charge(MACH, 1337).pays_in_machine_token());
        assert!(!charge(usdc, CHAIN_ID).pays_in_machine_token());
        // A MACH swapper route funds a USDC.e charge with MACH.
        assert!(charge(usdc, CHAIN_ID)
            .with_calls(vec![approve_mach.clone()])
            .pays_in_machine_token());
        assert!(!charge(usdc, 1337)
            .with_calls(vec![approve_mach])
            .pays_in_machine_token());
    }

    /// The gas token of an unsponsored 1,000,000-unit charge in `currency`
    /// on mainnet, paid by a key that is not an access key.
    async fn payer_fee_token_for(currency: Address, responses: &[Rpc]) -> Address {
        let (provider, asserter) = provider_with(responses);
        let token = resolve_fee_token(
            None,
            currency,
            U256::from(1_000_000u64),
            false,
            false,
            false,
            CHAIN_ID,
            &provider,
            Address::repeat_byte(1),
        )
        .await;
        assert!(asserter.read_q().is_empty(), "every response is read");
        token
    }

    #[tokio::test]
    async fn test_fee_token_skips_lookup_when_explicit_sponsored_or_access_key() {
        use crate::protocol::methods::tempo::machine_token::MACH;
        // No mocked responses: any RPC call would fail the lookup.
        let provider = mocked_provider(alloy::providers::mock::Asserter::new());
        let ousd = token(crate::protocol::methods::tempo::OUSD);
        let from = Address::repeat_byte(1);
        let explicit = Address::repeat_byte(0x33);
        let amount = U256::from(1_000_000u64);

        assert_eq!(
            resolve_fee_token(
                Some(explicit),
                MACH,
                amount,
                true,
                false,
                false,
                CHAIN_ID,
                &provider,
                from
            )
            .await,
            explicit
        );
        assert_eq!(
            resolve_fee_token(None, MACH, amount, true, true, false, CHAIN_ID, &provider, from)
                .await,
            MACH
        );
        // An access key keeps paying gas in the currency.
        assert_eq!(
            resolve_fee_token(None, ousd, amount, false, false, true, CHAIN_ID, &provider, from)
                .await,
            ousd
        );
    }

    #[tokio::test]
    async fn test_payer_fee_token_uses_payer_preference() {
        let ousd = token(crate::protocol::methods::tempo::OUSD);
        let preferred = Address::repeat_byte(0x44);
        assert_eq!(
            payer_fee_token_for(ousd, &[Rpc::UserToken(preferred)]).await,
            preferred
        );
        // A preference that cannot be read keeps the currency.
        assert_eq!(payer_fee_token_for(ousd, &[Rpc::Fail]).await, ousd);
    }

    #[tokio::test]
    async fn test_payer_fee_token_pays_gas_in_currency_covering_amount_and_gas() {
        let ousd = token(crate::protocol::methods::tempo::OUSD);
        assert_eq!(
            payer_fee_token_for(
                ousd,
                &[Rpc::UserToken(Address::ZERO), Rpc::Balance(1_050_000)]
            )
            .await,
            ousd
        );
        // A balance that cannot be read keeps the currency.
        assert_eq!(
            payer_fee_token_for(ousd, &[Rpc::UserToken(Address::ZERO), Rpc::Fail]).await,
            ousd
        );
    }

    #[tokio::test]
    async fn test_payer_fee_token_pays_gas_in_first_token_covering_it_otherwise() {
        use crate::protocol::methods::tempo::{DEFAULT_CURRENCY_MAINNET, OUSD, PATH_USD};
        let ousd = token(OUSD);
        let usdc = token(DEFAULT_CURRENCY_MAINNET);
        // OUSD covers only the amount; USDC.e holds dust.
        assert_eq!(
            payer_fee_token_for(
                ousd,
                &[
                    Rpc::UserToken(Address::ZERO),
                    Rpc::Balance(1_000_000),
                    Rpc::Balance(1),
                    Rpc::Balance(50_000),
                ]
            )
            .await,
            token(PATH_USD)
        );
        // Every default fee token is checked, not only OUSD.
        assert_eq!(
            payer_fee_token_for(
                usdc,
                &[
                    Rpc::UserToken(Address::ZERO),
                    Rpc::Balance(1_000_000),
                    Rpc::Balance(50_000),
                ]
            )
            .await,
            ousd
        );
        // No other token covers gas: the currency is kept.
        assert_eq!(
            payer_fee_token_for(
                ousd,
                &[
                    Rpc::UserToken(Address::ZERO),
                    Rpc::Balance(1_000_000),
                    Rpc::Balance(0),
                    Rpc::Fail,
                ]
            )
            .await,
            ousd
        );
    }

    #[tokio::test]
    async fn test_payer_fee_token_keeps_other_currencies_without_balance_reads() {
        let other = Address::repeat_byte(0x55);
        assert_eq!(
            payer_fee_token_for(other, &[Rpc::UserToken(Address::ZERO)]).await,
            other
        );
    }

    #[test]
    fn test_from_challenge_parses_fields() {
        let challenge = test_challenge();
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        assert_eq!(charge.chain_id(), 42431);
        assert_eq!(
            charge.currency(),
            "0x20c0000000000000000000000000000000000000"
                .parse::<Address>()
                .unwrap()
        );
        assert_eq!(
            charge.recipient(),
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
                .parse::<Address>()
                .unwrap()
        );
        assert_eq!(charge.amount(), U256::from(1_000_000u64));
        assert!(!charge.fee_payer());
    }

    #[test]
    fn test_from_challenge_wrong_method() {
        let request = Base64UrlJson::from_value(&serde_json::json!({})).unwrap();
        let challenge = PaymentChallenge::new("id", "api", "stripe", "charge", request);
        assert!(TempoCharge::from_challenge(&challenge).is_err());
    }

    #[test]
    fn test_from_challenge_wrong_intent() {
        let request = Base64UrlJson::from_value(&serde_json::json!({})).unwrap();
        let challenge = PaymentChallenge::new("id", "api", "tempo", "session", request);
        assert!(TempoCharge::from_challenge(&challenge).is_err());
    }

    #[test]
    fn test_from_challenge_with_fee_payer() {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431,
                "feePayer": true
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        assert!(charge.fee_payer());
    }

    #[test]
    fn test_from_challenge_default_chain_id() {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        assert_eq!(charge.chain_id(), CHAIN_ID);
    }

    #[test]
    fn test_from_challenge_uses_the_server_memo() {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431,
                "memo": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        assert_eq!(
            charge.memo(),
            Some(
                alloy::hex::decode(
                    "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                )
                .unwrap()
                .try_into()
                .unwrap()
            )
        );
    }

    /// An empty memo, or one that is not 32 bytes of hex, sets no server memo:
    /// the primary transfer carries the attribution memo, as before.
    #[test]
    fn test_from_challenge_falls_back_to_attribution_for_other_memos() {
        for memo in ["", "0x1234", "not hex"] {
            let request = Base64UrlJson::from_value(&serde_json::json!({
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": { "chainId": 42431, "memo": memo }
            }))
            .unwrap();
            let challenge =
                PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
            let charge = TempoCharge::from_challenge(&challenge).unwrap();
            assert_eq!(
                charge.memo(),
                Some(crate::tempo::attribution::encode(
                    "test-id",
                    "api.example.com",
                    None
                )),
                "memo {memo:?}"
            );
        }
    }

    #[test]
    fn test_sign_options_default() {
        let opts = SignOptions::default();
        assert!(opts.rpc_url.is_none());
        assert!(opts.nonce.is_none());
        assert!(opts.gas_limit.is_none());
        assert!(opts.max_fee_per_gas.is_none());
        assert!(opts.max_priority_fee_per_gas.is_none());
        assert!(opts.fee_token.is_none());
        assert!(opts.signing_mode.is_none());
        assert!(opts.key_authorization.is_none());
        assert!(opts.valid_before.is_none());
        assert!(opts.nonce_key.is_none());
    }

    #[test]
    fn estimation_hints_direct_signature_type_without_key_id() {
        let signer = Address::repeat_byte(0x11);
        let mut request = TempoTransactionRequest::default();

        apply_estimation_signer_hints(
            &mut request,
            &TempoSigningMode::Direct,
            signer,
            SignatureType::Secp256k1,
        );

        assert_eq!(request.key_type, Some(SignatureType::Secp256k1));
        assert_eq!(request.key_id, None);
    }

    #[test]
    fn estimation_hints_keychain_p256_access_key() {
        use crate::client::tempo::signing::KeychainVersion;

        let signer = Address::repeat_byte(0x11);
        let wallet = Address::repeat_byte(0x22);
        let mode = TempoSigningMode::Keychain {
            wallet,
            version: KeychainVersion::V2,
            key_authorization: None,
        };
        let mut request = TempoTransactionRequest::default();

        apply_estimation_signer_hints(&mut request, &mode, signer, SignatureType::P256);

        assert_eq!(request.key_type, Some(SignatureType::P256));
        assert_eq!(request.key_id, Some(signer));
    }

    #[test]
    fn test_signed_charge_into_credential() {
        let challenge = test_challenge();
        let from: Address = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
            .parse()
            .unwrap();
        let credential = build_charge_credential(&challenge, &[0x76, 0xab, 0xcd], 42431, from);
        let signed = SignedTempoCharge {
            credential,
            tx_bytes: Some(vec![0x76, 0xab, 0xcd]),
            chain_id: 42431,
            from,
            authorization_reservation: None,
        };

        let credential = signed.into_credential();
        let tx_hex = credential
            .payload
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(tx_hex, "0x76abcd");

        let did = credential.source.as_ref().unwrap();
        assert!(did.starts_with("did:pkh:eip155:42431:"));
    }

    #[test]
    fn test_signed_charge_accessors() {
        let challenge = test_challenge();
        let from = Address::repeat_byte(0x11);
        let credential = build_charge_credential(&challenge, &[0x76], 4217, from);
        let signed = SignedTempoCharge {
            credential,
            tx_bytes: Some(vec![0x76]),
            chain_id: 4217,
            from,
            authorization_reservation: None,
        };

        assert_eq!(signed.tx_bytes(), &[0x76]);
        assert_eq!(signed.chain_id(), 4217);
        assert_eq!(signed.from_address(), from);
    }

    #[test]
    fn test_from_challenge_with_splits() {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431,
                "splits": [
                    {
                        "amount": "300000",
                        "recipient": "0x1111111111111111111111111111111111111111"
                    },
                    {
                        "amount": "200000",
                        "recipient": "0x2222222222222222222222222222222222222222",
                        "memo": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                    }
                ]
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        assert!(charge.splits().is_some());
        assert_eq!(charge.splits().unwrap().len(), 2);
        assert_eq!(charge.amount(), U256::from(1_000_000u64));
    }

    #[test]
    fn test_build_transfer_calls_with_splits() {
        let request_json = serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431,
                "splits": [
                    {
                        "amount": "300000",
                        "recipient": "0x1111111111111111111111111111111111111111"
                    }
                ]
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        let calls = charge.build_transfer_calls().unwrap();
        assert_eq!(calls.len(), 2);
    }

    #[test]
    fn test_build_transfer_calls_no_splits() {
        let challenge = test_challenge();
        let charge = TempoCharge::from_challenge(&challenge).unwrap();

        let calls = charge.build_transfer_calls().unwrap();
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn test_from_challenge_honours_supported_modes() {
        use serde_json::json;

        let cases = [
            ("1000000", json!(null), true),
            ("1000000", json!(["pull"]), true),
            ("1000000", json!(["push", "pull"]), true),
            ("1000000", json!(["push"]), true),
            ("1000000", json!([]), false),
            ("1000000", json!("pull"), false),
            // Zero-amount charges are answered with a proof, which has no mode.
            ("0", json!(["push"]), true),
        ];

        for (amount, supported_modes, payable) in cases {
            let request = Base64UrlJson::from_value(&json!({
                "amount": amount,
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": { "chainId": 42431, "supportedModes": supported_modes },
            }))
            .unwrap();
            let challenge =
                PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);

            let result = TempoCharge::from_challenge(&challenge);
            assert_eq!(
                result.is_ok(),
                payable,
                "amount {amount}, supportedModes {supported_modes}: {result:?}"
            );
        }
    }

    /// A challenge that sets `methodDetails.memo` is paid by pull, and one
    /// that offers only push can't be paid (as mppx). An empty memo is a
    /// server memo too, as the hash verifier reads it, so a push-only offer
    /// with one is refused before anything is broadcast.
    #[test]
    fn test_from_challenge_never_pushes_a_server_memo_challenge() {
        use serde_json::json;

        for memo in [format!("0x{}", "ab".repeat(32)), String::new()] {
            let cases = [
                ("1000000", json!(null), Some(false)),
                ("1000000", json!(["pull"]), Some(false)),
                ("1000000", json!(["push", "pull"]), Some(false)),
                ("1000000", json!(["push"]), None),
                // Zero-amount charges are answered with a proof, which has no mode.
                ("0", json!(["push"]), Some(false)),
            ];

            for (amount, supported_modes, push) in cases {
                let request = Base64UrlJson::from_value(&json!({
                    "amount": amount,
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                    "methodDetails": {
                        "chainId": 42431,
                        "memo": memo,
                        "supportedModes": supported_modes,
                    },
                }))
                .unwrap();
                let challenge =
                    PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request);

                let result = TempoCharge::from_challenge(&challenge);
                assert_eq!(
                    result.as_ref().ok().map(TempoCharge::is_push),
                    push,
                    "amount {amount}, supportedModes {supported_modes}: {result:?}"
                );
                assert_eq!(
                    can_pay_offer(&challenge),
                    push.is_some(),
                    "amount {amount}, supportedModes {supported_modes}"
                );
            }
        }
    }

    /// As mppx does, only a TIP-20 currency is paid: another one is refused
    /// before signing and skipped as an offer, unless the charge is a
    /// zero-amount proof.
    #[test]
    fn test_charge_currency_must_be_a_tip20_token() {
        use serde_json::json;

        let challenge = |amount: &str, currency: &str| {
            let request = Base64UrlJson::from_value(&json!({
                "amount": amount,
                "currency": currency,
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": { "chainId": 42431 },
            }))
            .unwrap();
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request)
        };
        for currency in [
            "0x1111111111111111111111111111111111111111",
            "0x20c0000000000000000000010000000000000000",
            "0x20c00000000000000000000000000000000000",
            "1111111111111111111111111111111111111111",
            "20c000000000000000000000333333333333333333",
        ] {
            let paid = challenge("500000", currency);
            assert!(!can_pay_offer(&paid), "{currency}");
            assert!(
                matches!(
                    TempoCharge::from_challenge(&paid),
                    Err(MppError::InvalidChallenge { .. })
                ),
                "{currency}"
            );
            assert!(can_pay_offer(&challenge("0", currency)), "{currency}");
        }
        for currency in [
            "0x20c0000000000000000000003333333333333333",
            "0x20C000000000000000000000ABCDEFABCDEF0123",
            "20c0000000000000000000003333333333333333",
        ] {
            let paid = challenge("500000", currency);
            assert!(can_pay_offer(&paid), "{currency}");
            assert!(TempoCharge::from_challenge(&paid).is_ok(), "{currency}");
        }
    }

    /// A fee-sponsored charge is never paid with a hash (req-tempo-charge-031):
    /// one that offers only push is refused on the hash path, while a Zone
    /// withdrawal, which pays with a `zone` Credential, still takes it.
    #[test]
    fn test_fee_sponsored_push_only_challenge_is_paid_only_by_zone() {
        use serde_json::json;

        let challenge = |supported_modes: serde_json::Value| {
            let request = Base64UrlJson::from_value(&json!({
                "amount": "1000000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": {
                    "chainId": 42431,
                    "feePayer": true,
                    "supportedModes": supported_modes,
                },
            }))
            .unwrap();
            PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request)
        };

        let push_only = challenge(json!(["push"]));
        let error = TempoCharge::from_challenge(&push_only).unwrap_err();
        assert!(error.to_string().contains("sponsors fees"), "{error}");
        assert!(!can_pay_offer(&push_only));
        TempoCharge::from_zone_challenge(&push_only).unwrap();

        let both = challenge(json!(["push", "pull"]));
        assert!(!TempoCharge::from_challenge(&both).unwrap().is_push());
        assert!(can_pay_offer(&both));
    }

    #[tokio::test]
    async fn test_valid_before_is_capped_at_challenge_expires() {
        use alloy::eips::Decodable2718;
        use tempo_alloy::primitives::transaction::AASigned;

        let signer = alloy::signers::local::PrivateKeySigner::random();
        let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;

        // `Some(0)` asks for no `validBefore` at all.
        let challenge = test_challenge().with_expires(crate::expires::seconds(5));
        let expires = challenge.expires_at().unwrap().unix_timestamp() as u64;
        assert_eq!(resolve_valid_before(&challenge, Some(0)), expires + 1);

        // (seconds until `expires`, explicit `valid_before` offset from now)
        let cases = [(5, None), (5, Some(600)), (3600, None), (3600, Some(600))];

        for (expires_in, explicit) in cases {
            let challenge = test_challenge().with_expires(crate::expires::seconds(expires_in));
            let expires = challenge.expires_at().unwrap().unix_timestamp() as u64;
            // An explicit gas limit keeps signing off the RPC.
            let options = SignOptions {
                gas_limit: Some(100_000),
                valid_before: explicit.map(|offset| now + offset),
                ..Default::default()
            };

            let signed = TempoCharge::from_challenge(&challenge)
                .unwrap()
                .sign_with_options(&signer, options)
                .await
                .unwrap();
            let tx = AASigned::decode_2718(&mut signed.tx_bytes()).unwrap();
            let valid_before = tx.tx().valid_before.unwrap().get();

            assert!(
                valid_before <= expires + 1,
                "expires in {expires_in}s, explicit {explicit:?}: validBefore is {}s past expires",
                valid_before.saturating_sub(expires)
            );
            if expires_in == 3600 {
                let requested = explicit.unwrap_or(EXPIRING_NONCE_VALID_BEFORE_SECS);
                assert!((now + requested..=now + requested + 5).contains(&valid_before));
            }
        }
    }

    #[test]
    fn test_valid_before_caps_at_second_after_challenge_expires() {
        // 2027-01-15T08:00:00Z
        const BASE: u64 = 1_800_000_000;
        let at = |minutes_seconds: &str| format!("2027-01-15T08:{minutes_seconds}Z");

        // (label, now, challenge expires, expected validBefore)
        let cases = [
            ("no challenge expiry", BASE, None, BASE + 25),
            (
                "expiry after the window",
                BASE,
                Some(at("01:00")),
                BASE + 25,
            ),
            (
                "expiry inside the window",
                BASE,
                Some(at("00:10")),
                BASE + 11,
            ),
            ("fractional expiry", BASE, Some(at("00:10.5")), BASE + 11),
            ("sub-second expiry", BASE, Some(at("00:00.5")), BASE + 1),
            (
                "whole-second expiry is now",
                BASE,
                Some(at("00:00")),
                BASE + 1,
            ),
            ("millisecond expiry", BASE, Some(at("00:00.999")), BASE + 1),
        ];

        for (label, now, expires, expected) in cases {
            let mut challenge = test_challenge();
            if let Some(expires) = expires {
                challenge = challenge.with_expires(expires);
            }
            let valid_before = resolve_valid_before_at(&challenge, None, now);
            assert_eq!(valid_before, expected, "{label}");
            // Still valid at signing time, even when the challenge expires this second.
            assert!(valid_before > now, "{label}");
        }
    }

    fn sponsored_challenge(expires_in: u64) -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1000000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": { "chainId": 42431, "feePayer": true },
        }))
        .unwrap();
        PaymentChallenge::new("test-id", "api.example.com", "tempo", "charge", request)
            .with_expires(crate::expires::seconds(expires_in))
    }

    async fn sign_valid_before(challenge: &PaymentChallenge) -> Result<u64, MppError> {
        use alloy::eips::Decodable2718;
        use tempo_alloy::primitives::transaction::AASigned;

        let signer = alloy::signers::local::PrivateKeySigner::random();
        let options = SignOptions {
            gas_limit: Some(100_000),
            ..Default::default()
        };
        let signed = TempoCharge::from_challenge(challenge)?
            .sign_with_options(&signer, options)
            .await?;
        let tx_bytes = signed.tx_bytes();
        // A sponsored credential is a fee-payer envelope; unsponsored is 2718.
        let valid_before = match AASigned::decode_2718(&mut &tx_bytes[..]) {
            Ok(tx) => tx.tx().valid_before,
            Err(_) => {
                crate::protocol::methods::tempo::FeePayerEnvelope78::decode_envelope(tx_bytes)
                    .unwrap()
                    .valid_before
                    .and_then(NonZeroU64::new)
            }
        };
        Ok(valid_before.expect("charge sets validBefore").get())
    }

    #[test]
    fn test_default_valid_before_window_is_25_seconds() {
        assert_eq!(EXPIRING_NONCE_VALID_BEFORE_SECS, 25);
        let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
        for challenge in [
            test_challenge(),
            test_challenge().with_expires(crate::expires::seconds(3600)),
            sponsored_challenge(3600),
        ] {
            let valid_before = resolve_valid_before(&challenge, None);
            assert!(
                (now + 25..=now + 26).contains(&valid_before),
                "validBefore {valid_before} is not now ({now}) + 25s"
            );
        }
    }

    /// A sponsored charge that installs its access key declares the gas an
    /// unpriced estimate measured, not a fixed limit a sponsor would refuse,
    /// and prices it from the node's gas price to stay within the sponsor's
    /// total fee budget.
    #[tokio::test]
    async fn test_sponsored_charge_installing_its_key_estimates_its_gas() {
        use super::tx_builder::{
            assert_unpriced_key_installation_estimate, recording_provider, MEASURED_GAS_PRICE,
            MEASURED_KEY_INSTALLATION_ESTIMATE, MEASURED_SPONSORED_KEY_INSTALLATION_GAS,
        };
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use tempo_alloy::primitives::transaction::{KeyAuthorization, PrimitiveSignature};

        let root = PrivateKeySigner::random();
        let key = PrivateKeySigner::random();
        let authorization =
            KeyAuthorization::unrestricted(42431, SignatureType::Secp256k1, key.address());
        let signature = root
            .sign_hash_sync(&authorization.signature_hash())
            .unwrap();
        let authorization = authorization.into_signed(PrimitiveSignature::Secp256k1(signature));

        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&format!("{MEASURED_GAS_PRICE:#x}")); // eth_gasPrice
        asserter.push_success(&format!("{MEASURED_KEY_INSTALLATION_ESTIMATE:#x}")); // eth_estimateGas
        let (provider, requests) = recording_provider(asserter);
        let options = SignOptions {
            signing_mode: Some(TempoSigningMode::Keychain {
                wallet: root.address(),
                key_authorization: None,
                version: crate::client::tempo::signing::KeychainVersion::V2,
            }),
            key_authorization: Some(Box::new(authorization)),
            ..Default::default()
        };
        let tx = TempoCharge::from_challenge(&sponsored_challenge(300))
            .unwrap()
            .prepare_with_provider(key.address(), SignatureType::Secp256k1, options, &provider)
            .await
            .unwrap()
            .transaction
            .unwrap();

        assert!(tx.key_authorization.is_some());
        assert_eq!(tx.gas_limit, MEASURED_SPONSORED_KEY_INSTALLATION_GAS);
        assert_eq!(tx.max_fee_per_gas, 2 * MEASURED_GAS_PRICE);
        assert_eq!(tx.max_priority_fee_per_gas, 1_000_000_000);
        assert_unpriced_key_installation_estimate(&requests);
    }

    #[tokio::test]
    async fn test_sponsored_valid_before_is_capped_at_challenge_expires() {
        let challenge = sponsored_challenge(20);
        let expires = challenge.expires_at().unwrap().unix_timestamp() as u64;
        // Capped at the second after the challenge expiry, as in mppx.
        assert_eq!(resolve_valid_before(&challenge, None), expires + 1);
        assert_eq!(sign_valid_before(&challenge).await.unwrap(), expires + 1);
    }

    #[tokio::test]
    async fn test_sponsored_challenge_expiring_within_floor_is_refused() {
        for expires_in in [5, 14] {
            let challenge = sponsored_challenge(expires_in);
            let error = sign_valid_before(&challenge).await.unwrap_err();
            assert!(
                matches!(error, MppError::BadRequest(_)),
                "expires in {expires_in}s: {error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("fee-sponsored challenge expires in"),
                "{error}"
            );
        }

        // Sponsored with room left still signs; unsponsored keeps signing
        // short-lived challenges, capped at the second after their expiry.
        sign_valid_before(&sponsored_challenge(20)).await.unwrap();
        let unsponsored = test_challenge().with_expires(crate::expires::seconds(5));
        let expires = unsponsored.expires_at().unwrap().unix_timestamp() as u64;
        assert_eq!(sign_valid_before(&unsponsored).await.unwrap(), expires + 1);
    }
    #[tokio::test]
    async fn test_sponsored_valid_before_within_floor_is_refused_before_signing() {
        // The fee payer enforces the floor on the signed validBefore, which is
        // fixed before preparation: a slow preparation must not sign it.
        let challenge = sponsored_challenge(300);
        let now = time::OffsetDateTime::from_unix_timestamp(
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )
        .unwrap();
        // Like the fee payer, a fractional `now` rounds up to the next second:
        // floor(now) + 15 is refused just after a whole second.
        let fractional = now + time::Duration::nanoseconds(1);
        let at_floor = (now.unix_timestamp() + 15) as u64;
        assert!(ensure_sponsorable_before_signing(&challenge, Some(at_floor), fractional).is_err());
        ensure_sponsorable_before_signing(&challenge, Some(at_floor + 1), fractional).unwrap();
        let at = |secs: i64| (now.unix_timestamp() + secs) as u64;
        let error = ensure_sponsorable_before_signing(&challenge, Some(at(14)), now).unwrap_err();
        assert!(matches!(error, MppError::BadRequest(_)), "{error:?}");
        assert!(
            error.to_string().contains("preparation took too long"),
            "{error}"
        );
        ensure_sponsorable_before_signing(&challenge, Some(at(15)), now).unwrap();
        ensure_sponsorable_before_signing(&challenge, None, now).unwrap();
        // The challenge expiry floor still applies at signing time.
        let error = ensure_sponsorable_before_signing(
            &challenge,
            Some(at(60)),
            now + time::Duration::seconds(290),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("fee-sponsored challenge expires in"),
            "{error}"
        );

        let options = SignOptions {
            valid_before: Some(at(10)),
            ..Default::default()
        };
        let signer: alloy::signers::local::PrivateKeySigner =
            "0x1234567890123456789012345678901234567890123456789012345678901234"
                .parse()
                .unwrap();
        let error = TempoCharge::from_challenge(&challenge)
            .unwrap()
            .sign_with_options(&signer, options)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("preparation took too long"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn test_zero_amount_sign_returns_proof_credential() {
        let request_json = serde_json::json!({
            "amount": "0",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
            "methodDetails": {
                "chainId": 42431
            }
        });
        let request = Base64UrlJson::from_value(&request_json).unwrap();
        let challenge =
            PaymentChallenge::new("proof-id", "api.example.com", "tempo", "charge", request);
        let signer: alloy::signers::local::PrivateKeySigner =
            "0x1234567890123456789012345678901234567890123456789012345678901234"
                .parse()
                .unwrap();

        let charge = TempoCharge::from_challenge(&challenge).unwrap();
        let signed = charge
            .sign_with_options(&signer, SignOptions::default())
            .await
            .unwrap();
        let credential = signed.into_credential();
        let payload: PaymentPayload = credential.payload_as().unwrap();
        let expected_did = PaymentCredential::evm_did(42431, &signer.address().to_string());

        assert!(payload.is_proof());
        assert!(payload.proof_signature().unwrap().starts_with("0x"));
        assert_eq!(credential.source.as_deref(), Some(expected_did.as_str()));
    }
}
