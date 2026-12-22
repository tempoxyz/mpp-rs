//! TIP-1034 channel reserve precompile sessions.
//!
//! When a session's escrow is the native channel reserve precompile, channels
//! are identified by a [`ChannelDescriptor`] rather than by escrow-contract
//! storage: every credential carries the descriptor, which must hash to the
//! claimed channel id, and on-chain state is read with `getChannelState`.
//! Vouchers are TIP-1020 primitive signatures (secp256k1, P-256 or WebAuthn),
//! so access keys authorized by Tempo Wallet can pay, and, with configurable
//! vouchers enabled, TIP-1166 `0x05` signatures. Mirrors mppx's precompile
//! session server.

use alloy::consensus::transaction::SignerRecoverable;
use alloy::consensus::SignableTransaction;
use alloy::primitives::{keccak256, Address, Bytes, TxKind, Uint, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;
use tempo_alloy::contracts::precompiles::{ITIP20ChannelReserve, TIP20_CHANNEL_RESERVE_ADDRESS};
use tempo_alloy::primitives::transaction::{
    AccountSignature, Call, PrimitiveSignature, TempoSignature,
};
use tempo_alloy::TempoNetwork;

use super::chain::OnChainChannel;
use super::{ChannelState, SessionMethod};
use crate::protocol::methods::tempo::configurable_account::MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES;
use crate::protocol::methods::tempo::precompile_voucher::{
    compute_precompile_channel_id_with_escrow,
    precompile_close_authorization_signing_hash_with_escrow, verify_configurable_account_signature,
    verify_precompile_voucher_signature_with, VoucherVerifyOptions,
    PRECOMPILE_MAX_CUMULATIVE_AMOUNT,
};
use crate::protocol::methods::tempo::session::ChannelDescriptor;
use crate::protocol::methods::tempo::voucher::verify_voucher;
use crate::protocol::traits::VerificationError;

impl<P> SessionMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    /// The channel's TIP-1166 opening commitment, looked up on chain when it is
    /// unknown (see [`find_opening_commitment`]) and then recorded on the
    /// channel and cached by channel ID, so each channel is looked up once.
    ///
    /// A missing opening commitment is unknown, never zero: a zero opening commitment accepts
    /// primitive vouchers, which the escrow does not settle on a channel bound
    /// to a configurable account. A failed lookup rejects the credential.
    /// Channels on the legacy escrow have no opening commitment.
    pub(super) async fn resolve_opening_commitment(
        &self,
        channel: &ChannelState,
    ) -> Result<Option<B256>, VerificationError> {
        if channel.opening_commitment.is_some() || !is_precompile(channel.escrow_contract) {
            return Ok(channel.opening_commitment);
        }
        let channel_id = Self::parse_channel_id(&channel.channel_id)?;
        let cached = self
            .opening_commitments
            .lock()
            .map_err(|_| VerificationError::internal("opening commitment cache poisoned"))?
            .get(&channel_id)
            .copied();
        let opening_commitment = match cached {
            Some(opening_commitment) => opening_commitment,
            None => {
                let opening_commitment = find_opening_commitment(
                    self.provider.as_ref(),
                    channel.escrow_contract,
                    channel_id,
                    channel.authorized_signer,
                )
                .await?;
                self.opening_commitments
                    .lock()
                    .map_err(|_| VerificationError::internal("opening commitment cache poisoned"))?
                    .insert(channel_id, opening_commitment);
                opening_commitment
            }
        };
        self.store
            .update_channel(
                &channel.channel_id,
                Box::new(move |current| {
                    Ok(current.map(|mut state| {
                        if state.opening_commitment.is_none() {
                            state.opening_commitment = Some(opening_commitment);
                        }
                        state
                    }))
                }),
            )
            .await?;
        Ok(Some(opening_commitment))
    }

    /// Read on-chain channel state from the legacy escrow or, given the
    /// channel's validated descriptor, from the TIP-1034 precompile.
    pub(super) async fn read_channel(
        &self,
        escrow: Address,
        channel_id: B256,
        descriptor: Option<&WireDescriptor>,
    ) -> Result<OnChainChannel, VerificationError> {
        if !is_precompile(escrow) {
            return super::chain::get_on_chain_channel(&*self.provider, escrow, channel_id).await;
        }
        let descriptor = descriptor.ok_or_else(|| {
            VerificationError::invalid_payload("descriptor required for TIP-1034 session action")
        })?;
        get_precompile_channel(&*self.provider, escrow, channel_id, descriptor).await
    }

    /// The operator the challenge names, or zero.
    pub(super) fn resolve_operator(
        details: &crate::protocol::methods::tempo::session::TempoSessionMethodDetails,
    ) -> Result<Address, VerificationError> {
        match details.operator.as_deref() {
            Some(op) => Self::parse_address(op),
            None => Ok(Address::ZERO),
        }
    }
}

/// Largest voucher signature accepted from a credential: a TIP-1020 primitive
/// (WebAuthn is the largest kind) or a TIP-1166 configurable account (`0x05`)
/// signature, which can be larger.
const MAX_SIGNATURE_BYTES: usize = {
    let primitive = 2048;
    if MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES > primitive {
        MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES
    } else {
        primitive
    }
};

pub(super) type WireDescriptor = ITIP20ChannelReserve::ChannelDescriptor;

/// Whether `escrow` is the TIP-1034 channel reserve precompile.
pub(super) fn is_precompile(escrow: Address) -> bool {
    escrow == TIP20_CHANNEL_RESERVE_ADDRESS
}

fn u96(amount: u128, field: &str) -> Result<Uint<96, 2>, VerificationError> {
    if amount > PRECOMPILE_MAX_CUMULATIVE_AMOUNT {
        return Err(VerificationError::invalid_payload(format!(
            "{field} exceeds the precompile's uint96 range"
        )));
    }
    Ok(Uint::<96, 2>::from(amount))
}

fn parse_addr(value: &str, field: &str) -> Result<Address, VerificationError> {
    value
        .parse()
        .map_err(|_| VerificationError::invalid_payload(format!("invalid descriptor {field}")))
}

fn parse_b256(value: &str, field: &str) -> Result<B256, VerificationError> {
    value
        .parse()
        .map_err(|_| VerificationError::invalid_payload(format!("invalid descriptor {field}")))
}

/// Parse a credential descriptor into the precompile's ABI struct.
pub(super) fn wire_descriptor(d: &ChannelDescriptor) -> Result<WireDescriptor, VerificationError> {
    Ok(WireDescriptor {
        payer: parse_addr(&d.payer, "payer")?,
        payee: parse_addr(&d.payee, "payee")?,
        operator: parse_addr(&d.operator, "operator")?,
        token: parse_addr(&d.token, "token")?,
        salt: parse_b256(&d.salt, "salt")?,
        authorizedSigner: parse_addr(&d.authorized_signer, "authorizedSigner")?,
        expiringNonceHash: parse_b256(&d.expiring_nonce_hash, "expiringNonceHash")?,
    })
}

/// The address that signs the channel's vouchers.
pub(super) fn voucher_signer(d: &WireDescriptor) -> Address {
    if d.authorizedSigner == Address::ZERO {
        d.payer
    } else {
        d.authorizedSigner
    }
}

/// Require a descriptor and check that it identifies `channel_id` on this
/// escrow and chain, and pays the expected payee in the expected token
/// through the expected operator (zero when the challenge names none).
pub(super) fn validate_descriptor(
    descriptor: Option<&ChannelDescriptor>,
    channel_id: B256,
    escrow: Address,
    chain_id: u64,
    expected_payee: Address,
    expected_token: Address,
    expected_operator: Address,
) -> Result<WireDescriptor, VerificationError> {
    let descriptor = descriptor.ok_or_else(|| {
        VerificationError::invalid_payload("descriptor required for TIP-1034 session action")
    })?;
    let d = wire_descriptor(descriptor)?;
    let computed = compute_precompile_channel_id_with_escrow(
        d.payer,
        d.payee,
        d.operator,
        d.token,
        d.salt,
        d.authorizedSigner,
        d.expiringNonceHash,
        escrow,
        chain_id,
    );
    if computed != channel_id {
        return Err(VerificationError::credential_mismatch(
            "channel descriptor does not match channelId",
        ));
    }
    if d.payee != expected_payee {
        return Err(VerificationError::credential_mismatch(
            "channel descriptor payee does not match session recipient",
        ));
    }
    if d.token != expected_token {
        return Err(VerificationError::credential_mismatch(
            "channel descriptor token does not match session currency",
        ));
    }
    if d.operator != expected_operator {
        return Err(VerificationError::credential_mismatch(
            "channel descriptor operator does not match session operator",
        ));
    }
    Ok(d)
}

/// Decode a signature for `escrow`'s voucher scheme: TIP-1020 primitive or
/// TIP-1166 bytes for the precompile, canonical secp256k1 for the legacy
/// escrow.
pub(super) fn parse_signature_for<P>(
    escrow: Address,
    signature: &str,
) -> Result<Vec<u8>, VerificationError> {
    if !is_precompile(escrow) {
        return SessionMethod::<P>::parse_signature(signature);
    }
    let s = signature.strip_prefix("0x").unwrap_or(signature);
    let bytes = hex::decode(s)
        .map_err(|e| VerificationError::invalid_payload(format!("Invalid signature hex: {e}")))?;
    if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::invalid_signature(
            "voucher signature has an invalid length",
        ));
    }
    Ok(bytes)
}

/// Verify a voucher with the scheme of `escrow`. `options` (configurable
/// account vouchers and the channel's opening commitment) apply only to the
/// precompile.
pub(super) fn verify_voucher_for(
    escrow: Address,
    chain_id: u64,
    channel_id: B256,
    cumulative_amount: u128,
    signature: &[u8],
    expected_signer: Address,
    options: &VoucherVerifyOptions,
) -> bool {
    if !is_precompile(escrow) {
        return verify_voucher(
            escrow,
            chain_id,
            channel_id,
            cumulative_amount,
            signature,
            expected_signer,
        );
    }
    verify_precompile_voucher_signature_with(
        signature,
        expected_signer,
        channel_id,
        cumulative_amount,
        escrow,
        chain_id,
        options,
    )
    .unwrap_or(false)
}

/// The channel authority that signed a cooperative close authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CloseAuthorizer {
    /// The channel's voucher signer, under the rules the escrow applies to its
    /// vouchers.
    VoucherSigner,
    /// A payer distinct from the voucher signer, with a primitive signature.
    /// Whether its root key still controls the account needs a chain read (see
    /// [`verify_close_authorization`]).
    Payer,
}

/// Which channel authority signed a cooperative close authorization, if any.
///
/// The voucher signer's signature follows the rules its vouchers do: with
/// `options.configurable`, a configurable account (`0x05`) signature that
/// matches the opening commitment, and a primitive signature only while the
/// opening commitment is zero. A payer distinct from the voucher signer may
/// sign with a primitive signature only.
#[allow(clippy::too_many_arguments)]
pub(super) fn close_authorizer(
    signature: &[u8],
    voucher_signer: Address,
    payer: Address,
    options: &VoucherVerifyOptions,
    channel_id: B256,
    cumulative_amount: u128,
    escrow: Address,
    chain_id: u64,
) -> Option<CloseAuthorizer> {
    let hash = precompile_close_authorization_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow,
        chain_id,
    )
    .ok()?;
    let opening_commitment = options.opening_commitment.unwrap_or_default();
    if options.configurable {
        if let Some(valid) = verify_configurable_account_signature(
            signature,
            voucher_signer,
            hash,
            opening_commitment,
        ) {
            return valid.then_some(CloseAuthorizer::VoucherSigner);
        }
    }
    let primitive = PrimitiveSignature::from_bytes(signature).ok()?;
    // As for vouchers, post-quantum signatures settle only from T15, which
    // mainnet and Moderato do not schedule.
    if primitive.to_bytes().as_ref() != signature
        || !crate::protocol::methods::tempo::proof::is_primitive_signature_type(
            primitive.signature_type(),
        )
    {
        return None;
    }
    let signer = TempoSignature::Primitive(primitive)
        .recover_signer(&hash)
        .ok()?;
    if signer == voucher_signer {
        opening_commitment
            .is_zero()
            .then_some(CloseAuthorizer::VoucherSigner)
    } else if signer == payer {
        Some(CloseAuthorizer::Payer)
    } else {
        None
    }
}

/// Verify a cooperative close authorization (see [`close_authorizer`]).
///
/// A distinct payer's primitive signature counts only while its root key still
/// controls the account: once the payer registers an account config (a nonzero
/// config commitment), the root key is retired. A failed commitment read is an
/// error, never taken to be zero.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_close_authorization<P: Provider<TempoNetwork>>(
    provider: &P,
    signature: &[u8],
    voucher_signer: Address,
    payer: Address,
    options: &VoucherVerifyOptions,
    channel_id: B256,
    cumulative_amount: u128,
    escrow: Address,
    chain_id: u64,
) -> Result<bool, VerificationError> {
    match close_authorizer(
        signature,
        voucher_signer,
        payer,
        options,
        channel_id,
        cumulative_amount,
        escrow,
        chain_id,
    ) {
        Some(CloseAuthorizer::VoucherSigner) => Ok(true),
        // At the latest block, as the close flow reads the channel: a
        // registration still pending must not refuse a valid close.
        Some(CloseAuthorizer::Payer) => {
            Ok(
                get_config_commitment_at(provider, payer, alloy::eips::BlockId::latest())
                    .await?
                    .is_zero(),
            )
        }
        None => Ok(false),
    }
}

alloy::sol! {
    #[sol(rpc)]
    interface IChannelReserveState {
        struct ChannelState {
            uint96 settled;
            uint96 deposit;
            uint32 closeRequestedAt;
        }
        function getChannelState(bytes32 channelId) external view returns (ChannelState memory);

        /// TIP-1166 (T15): `open` recorded the voucher signer's configurable
        /// account commitment, which the descriptor's salt holds.
        event OpeningCommitmentRecorded(bytes32 indexed channelId, address indexed signer, bytes32 commitment);
        /// TIP-1166 (T15): a nonzero `topUp` after the voucher signer's
        /// configuration changed.
        error SignerConfigChanged(address signer);
        /// TIP-1166 (T15): `open` with a salt other than the signer's commitment.
        error SaltNotSignerCommitment(address signer, bytes32 commitment);
    }
}

pub(super) use crate::protocol::methods::tempo::configurable_account::get_config_commitment;
use crate::protocol::methods::tempo::configurable_account::get_config_commitment_at;

/// The TIP-1166 opening commitment of an open channel whose open receipt this
/// server did not see (a reused channel, or state recorded before the field
/// existed): the commitment of the channel's `OpeningCommitmentRecorded` event, or
/// zero when the escrow emitted none.
///
/// A `signer` without a configuration commitment now had none at open, since
/// commitments never return to zero, so its opening commitment is zero without a log
/// search. Any read failure is an error: an unknown opening commitment is never taken
/// to be zero.
pub(super) async fn find_opening_commitment<P: Provider<TempoNetwork>>(
    provider: &P,
    escrow: Address,
    channel_id: B256,
    signer: Address,
) -> Result<B256, VerificationError> {
    use alloy::sol_types::SolEvent;

    if get_config_commitment(provider, signer).await?.is_zero() {
        return Ok(B256::ZERO);
    }
    let filter = alloy::rpc::types::Filter::new()
        .address(escrow)
        .event_signature(IChannelReserveState::OpeningCommitmentRecorded::SIGNATURE_HASH)
        .topic1(channel_id)
        .from_block(alloy::eips::BlockNumberOrTag::Earliest)
        .to_block(alloy::eips::BlockNumberOrTag::Latest);
    let logs = provider.get_logs(&filter).await.map_err(|e| {
        VerificationError::network_error(format!("failed to read opening commitment logs: {e}"))
    })?;
    for log in logs
        .iter()
        .filter(|log| !log.removed && log.address() == escrow)
    {
        let Ok(event) = IChannelReserveState::OpeningCommitmentRecorded::decode_log(&log.inner)
        else {
            continue;
        };
        if event.channelId != channel_id {
            continue;
        }
        if event.signer != signer || event.commitment.is_zero() {
            return Err(VerificationError::invalid_signature(
                "channel opening commitment does not match its authorized signer",
            ));
        }
        return Ok(event.commitment);
    }
    Ok(B256::ZERO)
}

/// The TIP-1166 opening commitment an open transaction's receipt reports for
/// `channel_id`: the commitment of its `OpeningCommitmentRecorded` event from
/// `escrow`, or `None` when the signer had no commitment.
pub(super) fn opening_commitment_from_logs(
    logs: &[alloy::rpc::types::Log],
    escrow: Address,
    channel_id: B256,
) -> Option<B256> {
    use alloy::sol_types::SolEvent;

    logs.iter()
        .filter(|log| log.address() == escrow)
        .find_map(|log| {
            let event =
                IChannelReserveState::OpeningCommitmentRecorded::decode_log(&log.inner).ok()?;
            (event.channelId == channel_id && !event.commitment.is_zero())
                .then_some(event.commitment)
        })
}

/// Read the precompile's `getChannelState` for `channel_id` as of `block`.
/// It needs no descriptor; a closed or withdrawn channel reads back unfunded.
pub(super) async fn get_precompile_channel_state<P: Provider<TempoNetwork>>(
    provider: &P,
    escrow: Address,
    channel_id: B256,
    block: alloy::eips::BlockId,
) -> Result<IChannelReserveState::ChannelState, VerificationError> {
    IChannelReserveState::new(escrow, provider)
        .getChannelState(channel_id)
        .block(block)
        .call()
        .await
        .map_err(|e| {
            VerificationError::network_error(format!("Failed to read on-chain channel: {e}"))
        })
}

/// Read channel state from the precompile. Parties come from the descriptor,
/// which the caller has validated against the channel id.
pub(super) async fn get_precompile_channel<P: Provider<TempoNetwork>>(
    provider: &P,
    escrow: Address,
    channel_id: B256,
    descriptor: &WireDescriptor,
) -> Result<OnChainChannel, VerificationError> {
    let state =
        get_precompile_channel_state(provider, escrow, channel_id, alloy::eips::BlockId::latest())
            .await?;
    Ok(OnChainChannel {
        payer: descriptor.payer,
        payee: descriptor.payee,
        token: descriptor.token,
        authorized_signer: descriptor.authorizedSigner,
        deposit: state.deposit.to::<u128>(),
        settled: state.settled.to::<u128>(),
        close_requested_at: u64::from(state.closeRequestedAt),
        // The precompile has no finalized flag: a closed or withdrawn channel is deleted and
        // reads back unfunded, which a lagging RPC can also return right after an open. Callers
        // reject zero-deposit reads for the request at hand instead of persisting them.
        finalized: false,
    })
}

/// Decode a client-signed Tempo transaction whose last call is `selector` on
/// the precompile (optionally after an approve + swap auto-swap prefix).
fn decode_management_call(
    tx_bytes: &[u8],
    escrow: Address,
    selector: [u8; 4],
    action: &str,
) -> Result<(tempo_alloy::primitives::AASigned, Bytes), VerificationError> {
    let tx_data = match tx_bytes.first() {
        Some(&tempo_alloy::primitives::transaction::TEMPO_TX_TYPE_ID) => &tx_bytes[1..],
        _ => tx_bytes,
    };
    let signed = tempo_alloy::primitives::AASigned::rlp_decode(&mut &tx_data[..]).map_err(|e| {
        VerificationError::invalid_payload(format!("failed to decode {action} transaction: {e}"))
    })?;
    let calls = &signed.tx().calls;
    if calls.len() != 1 && calls.len() != 3 {
        return Err(VerificationError::invalid_payload(format!(
            "TIP-1034 {action} transaction must contain one management call, optionally preceded by an auto-swap"
        )));
    }
    let call = calls.last().expect("non-empty");
    if call.to != TxKind::Call(escrow) || call.input.len() < 4 || call.input[..4] != selector {
        return Err(VerificationError::invalid_payload(format!(
            "TIP-1034 {action} transaction does not end with a precompile {action}() call"
        )));
    }
    let input = call.input.clone();
    Ok((signed, input))
}

/// `expiringNonceHash` the precompile derives for an open: keccak256 of the
/// transaction's signing encoding followed by the sender.
fn expiring_nonce_hash(tx: &tempo_alloy::primitives::TempoTransaction, sender: Address) -> B256 {
    let mut buf = Vec::with_capacity(tx.payload_len_for_signature() + 20);
    tx.encode_for_signing(&mut buf);
    buf.extend_from_slice(sender.as_slice());
    keccak256(buf)
}

/// Check a client-signed precompile open against its credential descriptor.
///
/// Returns the descriptor, the voucher signer and the deposit it opens with.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_open(
    tx_bytes: &[u8],
    descriptor: Option<&ChannelDescriptor>,
    channel_id: B256,
    escrow: Address,
    chain_id: u64,
    expected_payee: Address,
    expected_token: Address,
    expected_operator: Address,
) -> Result<(WireDescriptor, Address, u128), VerificationError> {
    let d = validate_descriptor(
        descriptor,
        channel_id,
        escrow,
        chain_id,
        expected_payee,
        expected_token,
        expected_operator,
    )?;
    let (signed, input) = decode_management_call(
        tx_bytes,
        escrow,
        ITIP20ChannelReserve::openCall::SELECTOR,
        "open",
    )?;
    let open = ITIP20ChannelReserve::openCall::abi_decode(&input).map_err(|e| {
        VerificationError::invalid_payload(format!("failed to decode open() calldata: {e}"))
    })?;
    let sender = signed
        .recover_signer()
        .map_err(|e| VerificationError::new(format!("failed to recover sender: {e}")))?;
    if sender != d.payer
        || open.payee != d.payee
        || open.operator != d.operator
        || open.token != d.token
        || open.salt != d.salt
        || open.authorizedSigner != d.authorizedSigner
    {
        return Err(VerificationError::credential_mismatch(
            "open transaction does not match the channel descriptor",
        ));
    }
    if expiring_nonce_hash(signed.tx(), sender) != d.expiringNonceHash {
        return Err(VerificationError::credential_mismatch(
            "credential expiringNonceHash does not match transaction",
        ));
    }
    let deposit = open.deposit.to::<u128>();
    if deposit == 0 {
        return Err(VerificationError::invalid_payload("open deposit is zero"));
    }
    let signer = voucher_signer(&d);
    Ok((d, signer, deposit))
}

/// Bind an opening credential's source to the payer its signed transaction
/// authenticates.
///
/// A credential without a source is accepted. Otherwise the source must name
/// the transaction's payer on this chain, proven by the transaction's
/// signature: a direct signature by the payer, an access key the transaction
/// itself authorizes (signed by the payer, for this chain, unexpired and for
/// no other account), or an access key the payer authorized earlier that is
/// neither revoked nor expired on chain. A configurable account payer signs
/// the transaction, or authorizes such a key, with an owner quorum whose
/// config must match its on-chain commitment. Signatures and owner approvals
/// must be secp256k1, P256 or WebAuthn. Mirrors mppx's
/// `assertCredentialSourceIsPayer`.
///
/// When the transaction carries a key authorization that does not prove the
/// signing key this way (it authorizes another key, installs it on another
/// account, or someone other than the payer signed it), the signing key is
/// looked up on chain as if the authorization were absent, so an
/// already-active key still authenticates the payer. A failed lookup is a
/// retryable network error, not a rejection.
pub(super) async fn verify_open_source<P: Provider<TempoNetwork>>(
    provider: &P,
    source: Option<&str>,
    chain_id: u64,
    payer: Address,
    tx_bytes: &[u8],
) -> Result<(), VerificationError> {
    let Some(source) = source else {
        return Ok(());
    };
    let parsed = crate::protocol::methods::tempo::proof::parse_proof_source(source)
        .map_err(|_| VerificationError::new("credential source is invalid"))?;
    if parsed.chain_id != chain_id {
        return Err(VerificationError::new("credential source is invalid"));
    }
    if parsed.address != payer {
        return Err(VerificationError::new(
            "credential source does not match transaction payer",
        ));
    }
    // Unavailable authorization state cannot authenticate a claimed identity.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX);
    if !signature_authenticates_payer(provider, chain_id, payer, tx_bytes, now).await? {
        return Err(VerificationError::new(
            "credential source is not authenticated by transaction signature",
        ));
    }
    Ok(())
}

async fn signature_authenticates_payer<P: Provider<TempoNetwork>>(
    provider: &P,
    chain_id: u64,
    payer: Address,
    tx_bytes: &[u8],
    now: u64,
) -> Result<bool, VerificationError> {
    use tempo_alloy::provider::ext::TempoProviderExt;

    let tx_data = match tx_bytes.first() {
        Some(&tempo_alloy::primitives::transaction::TEMPO_TX_TYPE_ID) => &tx_bytes[1..],
        _ => tx_bytes,
    };
    // Undecodable transactions and signatures cannot authenticate anyone.
    let Ok(signed) = tempo_alloy::primitives::AASigned::rlp_decode(&mut &tx_data[..]) else {
        return Ok(false);
    };
    let sig_hash = signed.signature_hash();
    let is_primitive_signature_type =
        crate::protocol::methods::tempo::proof::is_primitive_signature_type;
    if let TempoSignature::Primitive(signature) = signed.signature() {
        return Ok(is_primitive_signature_type(signature.signature_type())
            && signature
                .recover_signer(&sig_hash)
                .is_ok_and(|signer| signer == payer));
    }
    // From T14 a TIP-1107 configurable account may sign the transaction
    // directly. Naming the payer proves nothing, since anyone can approve for
    // a config of their own owners: only the payer's on-chain config
    // commitment binds the config, as mppx's `verifyConfigurableTransactionPayer`
    // checks. The commitment is read only once the offline checks pass; a
    // failed read is retryable, never an acceptance.
    if let TempoSignature::ConfigurableAccount(signature) = signed.signature() {
        return Ok(signed.tx().chain_id == chain_id
            && configurable_approvals_verify(signature, payer, sig_hash)
            && signature
                .validate_account_commitment(get_config_commitment(provider, payer).await?)
                .is_ok());
    }
    // Any other signature fails closed.
    let TempoSignature::Keychain(keychain) = signed.signature() else {
        return Ok(false);
    };
    // The same holds for a configurable account approval nested in a Keychain
    // envelope (from T14): `key_id` checks its quorum only against the config
    // the signature carries.
    if !is_primitive_signature_type(keychain.signature.signature_type())
        || keychain.user_address != payer
    {
        return Ok(false);
    }
    let Ok(access_key) = keychain.key_id(&sig_hash) else {
        return Ok(false);
    };
    if let Some(authorization) = &signed.tx().key_authorization {
        // The transaction authorizes its own access key: the payer must sign
        // that authorization, for this chain, and it must not have expired.
        // An authorization naming another account installs the key there, not
        // on the payer (the chain rejects it from T6).
        let authorizes_signing_key = authorization.key_id == access_key
            && authorization.expiry.is_none_or(|expiry| expiry.get() > now)
            && authorization.account.is_none_or(|account| account == payer);
        if let AccountSignature::Primitive(signature) = authorization.signature() {
            if authorizes_signing_key
                && is_primitive_signature_type(signature.signature_type())
                && authorization
                    .recover_signer()
                    .is_ok_and(|signer| signer == payer)
                && (authorization.chain_id == 0 || authorization.chain_id == chain_id)
            {
                return Ok(true);
            }
        }
        // From T14 the payer may be a TIP-1107 configurable account whose
        // owner quorum signs the authorization. Naming the payer proves
        // nothing, since anyone can sign for a config of their own owners:
        // only the payer's on-chain config commitment binds the config, as
        // mppx's `verifiedPayer` checks. A failed read is retryable, never
        // an acceptance. Chains with configurable accounts reject a
        // wildcard chain ID (from T1C), so this requires this chain's.
        // `if let` rather than `match`: a later caret-compatible
        // tempo-primitives may add signature variants, which fail closed.
        if let AccountSignature::ConfigurableAccount(signature) = authorization.signature() {
            if authorizes_signing_key
                && authorization.chain_id == chain_id
                && configurable_approvals_verify(signature, payer, authorization.signature_hash())
                && signature
                    .validate_account_commitment(get_config_commitment(provider, payer).await?)
                    .is_ok()
            {
                return Ok(true);
            }
        }
        // Otherwise the authorization proves nothing about the signing key:
        // require that key to be active on chain already.
    }
    let key = provider
        .get_keychain_key(payer, access_key)
        .await
        .map_err(|e| {
            VerificationError::network_error(format!("failed to look up payer access key: {e}"))
        })?;
    Ok(!key.isRevoked && key.expiry > now)
}

/// Whether `signature` names `payer` and its owner quorum approves `digest`,
/// with only secp256k1, P256 or WebAuthn approvals, as mppx accepts. Does not
/// check the account's on-chain commitment, which the caller must.
fn configurable_approvals_verify(
    signature: &tempo_alloy::primitives::transaction::ConfigurableAccountSignature,
    payer: Address,
    digest: B256,
) -> bool {
    signature.account() == payer
        && signature.signatures().iter().all(|approval| {
            crate::protocol::methods::tempo::proof::is_primitive_signature_type(
                approval.signature_type(),
            )
        })
        && signature.verify_approvals(digest).is_ok()
}

/// Check a client-signed precompile topUp for `descriptor` and `additional_deposit`.
pub(super) fn verify_top_up(
    tx_bytes: &[u8],
    descriptor: &WireDescriptor,
    escrow: Address,
    additional_deposit: u128,
) -> Result<(), VerificationError> {
    let (_, input) = decode_management_call(
        tx_bytes,
        escrow,
        ITIP20ChannelReserve::topUpCall::SELECTOR,
        "topUp",
    )?;
    let top_up = ITIP20ChannelReserve::topUpCall::abi_decode(&input).map_err(|e| {
        VerificationError::invalid_payload(format!("failed to decode topUp() calldata: {e}"))
    })?;
    if top_up.descriptor != *descriptor {
        return Err(VerificationError::new(
            "topUp transaction does not match the channel descriptor",
        ));
    }
    if top_up.additionalDeposit != u96(additional_deposit, "additionalDeposit")? {
        return Err(VerificationError::new(
            "topUp transaction amount does not match additionalDeposit",
        ));
    }
    Ok(())
}

/// Check a TIP-1034 close voucher against the channel and return the amount
/// the payee captures: what was spent, never less than already settled.
pub(super) fn validate_close(
    cumulative_amount: u128,
    spent: u128,
    on_chain_settled: u128,
    on_chain_deposit: u128,
) -> Result<u128, VerificationError> {
    if on_chain_deposit == 0 {
        return Err(VerificationError::channel_closed(
            "channel is not funded on-chain",
        ));
    }
    if cumulative_amount < spent {
        return Err(VerificationError::new(super::CLOSE_BELOW_SPENT));
    }
    if cumulative_amount < on_chain_settled {
        return Err(VerificationError::new(format!(
            "close voucher amount must be >= {on_chain_settled} (on-chain settled)"
        )));
    }
    if cumulative_amount > on_chain_deposit {
        return Err(VerificationError::amount_exceeds_deposit(
            "close voucher amount exceeds on-chain deposit",
        ));
    }
    Ok(spent.max(on_chain_settled))
}

/// The payee's cooperative close: settle `capture` of the voucher's
/// `cumulative_amount` and refund the rest of the deposit to the payer.
pub(super) fn close_call(
    escrow: Address,
    descriptor: WireDescriptor,
    cumulative_amount: u128,
    capture: u128,
    signature: &[u8],
) -> Result<Call, VerificationError> {
    let close = ITIP20ChannelReserve::closeCall::new((
        descriptor,
        u96(cumulative_amount, "cumulativeAmount")?,
        u96(capture, "captureAmount")?,
        Bytes::copy_from_slice(signature),
    ));
    Ok(Call {
        to: TxKind::Call(escrow),
        value: U256::ZERO,
        input: Bytes::from(close.abi_encode()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_cap_admits_the_largest_configurable_signature() {
        let at_cap = format!(
            "0x05{}",
            "00".repeat(MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES - 1)
        );
        assert!(parse_signature_for::<crate::server::TempoProvider>(
            TIP20_CHANNEL_RESERVE_ADDRESS,
            &at_cap
        )
        .is_ok());
        let over = format!("0x{}", "00".repeat(MAX_SIGNATURE_BYTES + 1));
        assert!(parse_signature_for::<crate::server::TempoProvider>(
            TIP20_CHANNEL_RESERVE_ADDRESS,
            &over
        )
        .is_err());
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn configurable_signer_close_authorization_verifies() {
        use crate::client::tempo::session::configurable::ConfigurableVoucherSigner;
        use crate::protocol::methods::tempo::configurable_account::tests::{config, owners};

        let keys = owners(2);
        let config = config(&keys, 2);
        let account = config.account_address().unwrap();
        let commitment = config.commitment().unwrap();
        let signer = ConfigurableVoucherSigner::new(account, config, keys).unwrap();
        let (channel_id, escrow) = (B256::repeat_byte(0xab), TIP20_CHANNEL_RESERVE_ADDRESS);
        let close = signer
            .sign_digest(
                precompile_close_authorization_signing_hash_with_escrow(
                    channel_id, 9, escrow, 42431,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        // The payer is neither the configurable account nor its owners.
        let payer = Address::repeat_byte(0x11);
        let verify = |configurable, opening_commitment| {
            close_authorizer(
                &close,
                account,
                payer,
                &VoucherVerifyOptions {
                    configurable,
                    opening_commitment: Some(opening_commitment),
                },
                channel_id,
                9,
                escrow,
                42431,
            )
        };
        assert_eq!(
            verify(true, commitment),
            Some(CloseAuthorizer::VoucherSigner)
        );
        assert_eq!(verify(true, B256::repeat_byte(0x01)), None);
        assert_eq!(verify(false, commitment), None);
    }

    fn descriptor(payee: Address, token: Address) -> ChannelDescriptor {
        ChannelDescriptor {
            payer: format!("{:#x}", Address::repeat_byte(0x11)),
            payee: format!("{payee:#x}"),
            operator: format!("{:#x}", Address::ZERO),
            token: format!("{token:#x}"),
            salt: format!("{:#x}", B256::repeat_byte(0x55)),
            authorized_signer: format!("{:#x}", Address::repeat_byte(0x66)),
            expiring_nonce_hash: format!("{:#x}", B256::repeat_byte(0x77)),
        }
    }

    fn id_of(d: &ChannelDescriptor, chain_id: u64) -> B256 {
        let w = wire_descriptor(d).unwrap();
        compute_precompile_channel_id_with_escrow(
            w.payer,
            w.payee,
            w.operator,
            w.token,
            w.salt,
            w.authorizedSigner,
            w.expiringNonceHash,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
        )
    }

    #[test]
    fn descriptor_must_identify_the_channel_and_session() {
        let payee = Address::repeat_byte(0x22);
        let token = Address::repeat_byte(0x44);
        let d = descriptor(payee, token);
        let id = id_of(&d, 42431);
        let check = |d: Option<&ChannelDescriptor>, id, chain, payee, token, operator| {
            validate_descriptor(
                d,
                id,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                chain,
                payee,
                token,
                operator,
            )
        };

        let ok = check(Some(&d), id, 42431, payee, token, Address::ZERO).unwrap();
        assert_eq!(voucher_signer(&ok), Address::repeat_byte(0x66));
        assert!(check(None, id, 42431, payee, token, Address::ZERO).is_err());
        assert!(check(Some(&d), B256::ZERO, 42431, payee, token, Address::ZERO).is_err());
        assert!(check(Some(&d), id, 4217, payee, token, Address::ZERO).is_err());
        assert!(check(Some(&d), id, 42431, token, token, Address::ZERO).is_err());
        assert!(check(Some(&d), id, 42431, payee, payee, Address::ZERO).is_err());
        assert!(check(Some(&d), id, 42431, payee, token, payee).is_err());
    }

    #[test]
    fn precompile_vouchers_accept_primitive_signatures() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let signer = PrivateKeySigner::random();
        let channel_id = B256::repeat_byte(0x01);
        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let hash = crate::protocol::methods::tempo::precompile_voucher_signing_hash_with_escrow(
            channel_id, 5, escrow, 42431,
        )
        .unwrap();
        let sig = signer.sign_hash_sync(&hash).unwrap().as_bytes().to_vec();
        assert!(verify_voucher_for(
            escrow,
            42431,
            channel_id,
            5,
            &sig,
            signer.address(),
            &VoucherVerifyOptions::default()
        ));
        assert!(!verify_voucher_for(
            escrow,
            42431,
            channel_id,
            6,
            &sig,
            signer.address(),
            &VoucherVerifyOptions::default()
        ));
        assert!(!verify_voucher_for(
            escrow,
            4217,
            channel_id,
            5,
            &sig,
            signer.address(),
            &VoucherVerifyOptions::default()
        ));
        assert!(!verify_voucher_for(
            escrow,
            42431,
            channel_id,
            5,
            &sig,
            Address::ZERO,
            &VoucherVerifyOptions::default()
        ));
    }

    #[test]
    fn close_authorization_is_distinct_from_a_voucher() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let payer = PrivateKeySigner::random();
        let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
        let channel_id = B256::repeat_byte(0x02);
        let close_hash =
            precompile_close_authorization_signing_hash_with_escrow(channel_id, 9, escrow, 42431)
                .unwrap();
        let close_sig = payer
            .sign_hash_sync(&close_hash)
            .unwrap()
            .as_bytes()
            .to_vec();
        let options = VoucherVerifyOptions::default();
        let authorizer = |voucher_signer, channel_payer| {
            close_authorizer(
                &close_sig,
                voucher_signer,
                channel_payer,
                &options,
                channel_id,
                9,
                escrow,
                42431,
            )
        };
        assert_eq!(
            authorizer(payer.address(), payer.address()),
            Some(CloseAuthorizer::VoucherSigner)
        );
        assert_eq!(
            authorizer(Address::repeat_byte(0x66), payer.address()),
            Some(CloseAuthorizer::Payer)
        );
        assert_eq!(authorizer(Address::ZERO, Address::ZERO), None);
        // A close authorization is not a voucher.
        assert!(!verify_voucher_for(
            escrow,
            42431,
            channel_id,
            9,
            &close_sig,
            payer.address(),
            &VoucherVerifyOptions::default()
        ));
    }

    #[test]
    fn voucher_signer_primitive_close_authorization_needs_zero_opening_commitment() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let signer = PrivateKeySigner::random();
        let (channel_id, escrow) = (B256::repeat_byte(0x03), TIP20_CHANNEL_RESERVE_ADDRESS);
        let close_sig = signer
            .sign_hash_sync(
                &precompile_close_authorization_signing_hash_with_escrow(
                    channel_id, 9, escrow, 42431,
                )
                .unwrap(),
            )
            .unwrap()
            .as_bytes()
            .to_vec();
        for configurable in [false, true] {
            let options = VoucherVerifyOptions {
                configurable,
                opening_commitment: Some(B256::repeat_byte(0x07)),
            };
            // The voucher signer is also the payer: its retired root key does
            // not authorize the close as the payer either.
            assert_eq!(
                close_authorizer(
                    &close_sig,
                    signer.address(),
                    signer.address(),
                    &options,
                    channel_id,
                    9,
                    escrow,
                    42431,
                ),
                None
            );
        }
    }

    #[tokio::test]
    async fn payer_close_authorization_needs_an_active_root_key() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        let payer = PrivateKeySigner::random();
        let voucher_signer = Address::repeat_byte(0x66);
        let (channel_id, escrow) = (B256::repeat_byte(0x04), TIP20_CHANNEL_RESERVE_ADDRESS);
        let close_sig = payer
            .sign_hash_sync(
                &precompile_close_authorization_signing_hash_with_escrow(
                    channel_id, 9, escrow, 42431,
                )
                .unwrap(),
            )
            .unwrap()
            .as_bytes()
            .to_vec();
        let verify = |asserter: alloy::providers::mock::Asserter| {
            let close_sig = close_sig.clone();
            let payer = payer.address();
            async move {
                let provider =
                    alloy::providers::ProviderBuilder::new_with_network::<TempoNetwork>()
                        .connect_mocked_client(asserter);
                verify_close_authorization(
                    &provider,
                    &close_sig,
                    voucher_signer,
                    payer,
                    &VoucherVerifyOptions::default(),
                    channel_id,
                    9,
                    escrow,
                    42431,
                )
                .await
            }
        };

        // No config commitment: the root key controls the account.
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&Bytes::from(B256::ZERO.to_vec()));
        assert!(verify(asserter).await.unwrap());

        // A chain without the configurable account precompile answers no data.
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&Bytes::new());
        assert!(verify(asserter).await.unwrap());

        // A registered config retired the root key.
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&Bytes::from(B256::repeat_byte(0x11).to_vec()));
        assert!(!verify(asserter).await.unwrap());

        // An unavailable commitment is an error, not zero.
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_failure_msg("unavailable");
        assert!(verify(asserter).await.is_err());
    }

    #[test]
    fn close_captures_what_was_spent() {
        assert_eq!(validate_close(50, 30, 10, 100).unwrap(), 30);
        assert_eq!(validate_close(50, 0, 20, 100).unwrap(), 20);
        assert!(validate_close(20, 30, 0, 100).is_err());
        assert!(validate_close(5, 0, 10, 100).is_err());
        assert!(validate_close(101, 0, 0, 100).is_err());
        assert!(validate_close(0, 0, 0, 0).is_err());
    }

    #[test]
    fn amounts_beyond_uint96_are_rejected() {
        assert!(u96(PRECOMPILE_MAX_CUMULATIVE_AMOUNT, "x").is_ok());
        assert!(u96(PRECOMPILE_MAX_CUMULATIVE_AMOUNT + 1, "x").is_err());
    }
}
