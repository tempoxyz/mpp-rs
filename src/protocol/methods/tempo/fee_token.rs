//! Fee-token choice shared by the Tempo client and local fee payers, as
//! mppx's `fee-token.ts`.

use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use tempo_alloy::contracts::precompiles::ITIP20;

use super::{network::TempoNetwork as KnownTempoNetwork, OUSD, PATH_USD};

fn address(token: &str) -> Address {
    token
        .parse()
        .expect("default Tempo fee token is a valid address")
}

fn push_unique(tokens: &mut Vec<Address>, token: Option<Address>) {
    if let Some(token) = token {
        if !tokens.contains(&token) {
            tokens.push(token);
        }
    }
}

fn default_currency(chain_id: u64) -> Option<Address> {
    KnownTempoNetwork::from_chain_id(chain_id).map(|network| address(network.default_currency()))
}

/// The stablecoins supported for Tempo transaction fees, in priority order:
/// OUSD, the chain's default currency (USDC.e on mainnet), then pathUSD, as
/// mppx's `defaultFeeTokens`.
pub(crate) fn default_fee_tokens(chain_id: u64) -> Vec<Address> {
    let mut tokens = Vec::with_capacity(3);
    push_unique(&mut tokens, Some(address(OUSD)));
    push_unique(&mut tokens, default_currency(chain_id));
    push_unique(&mut tokens, Some(address(PATH_USD)));
    tokens
}

/// The fee tokens tried for an access key's machine-token charge: pathUSD,
/// then the chain's default currency, as mppx's `accessKeyFeeTokens`. OUSD is
/// left out because a key's spending limits may not cover it.
#[cfg_attr(not(feature = "client"), allow(dead_code))]
pub(crate) fn access_key_fee_tokens(chain_id: u64) -> Vec<Address> {
    let mut tokens = Vec::with_capacity(2);
    push_unique(&mut tokens, Some(address(PATH_USD)));
    push_unique(&mut tokens, default_currency(chain_id));
    tokens
}

/// The fee token used when no candidate's balance can be confirmed, as mppx's
/// `fallbackFeeToken`. OUSD leads the default candidates, but a payer that
/// holds only pathUSD must keep paying in pathUSD when balance reads fail, so
/// pathUSD is preferred over a leading OUSD.
fn fallback_fee_token(tokens: &[Address]) -> Option<Address> {
    let first = *tokens.first()?;
    if first == address(OUSD) {
        let path_usd = address(PATH_USD);
        if tokens.contains(&path_usd) {
            return Some(path_usd);
        }
    }
    Some(first)
}

/// `account`'s balance of `token`, or `None` when it cannot be read.
pub(crate) async fn balance_of(
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    account: Address,
    token: Address,
) -> Option<U256> {
    ITIP20::new(token, provider)
        .balanceOf(account)
        .call()
        .await
        .ok()
}

/// Resolves a funded fee token from `tokens`, in order, as mppx's
/// `resolveFeeToken` with `prioritizeCandidates`.
///
/// Returns the first token whose balance covers `min_balance` (the
/// transaction's gas budget), else the first with any balance. Balances are
/// read one at a time and the first covering token ends the search. When a
/// balance known to be below the budget was found while another balance could
/// not be read, an unread token wins, since the short one would fail: the
/// [fallback](fallback_fee_token) when its own balance could not be read, else
/// the first unread token. Without any funded token, returns the fallback, or
/// the first token whose balance could not be read when the fallback's was
/// read as zero. Returns `None` only for an empty list.
///
/// `min_balance_is_estimate` marks `min_balance` as a fixed estimate made before
/// gas estimation, not the transaction's computed fee: a funded balance below
/// it may still pay the fee, so the largest one is kept over an unread token
/// other than the fallback, as mppx's `minBalanceIsEstimate`.
pub(crate) async fn resolve_fee_token(
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    account: Address,
    tokens: &[Address],
    min_balance: U256,
    min_balance_is_estimate: bool,
) -> Option<Address> {
    let mut funded = None;
    // The largest funded balance below an estimated budget: the likeliest to pay.
    let mut largest: Option<(Address, U256)> = None;
    let mut unread = Vec::new();
    let mut empty = Vec::new();
    for &token in tokens {
        let Some(balance) = balance_of(provider, account, token).await else {
            unread.push(token);
            continue;
        };
        if balance.is_zero() {
            empty.push(token);
            continue;
        }
        if balance >= min_balance {
            return Some(token);
        }
        funded.get_or_insert(token);
        if largest.is_none_or(|(_, most)| balance > most) {
            largest = Some((token, balance));
        }
    }
    let fallback = fallback_fee_token(tokens);
    // A fallback read as empty would fail, so a short or unread token beats it.
    let usable = fallback.filter(|token| !empty.contains(token));
    let first_unread = unread.first().copied();
    let funded = if min_balance_is_estimate {
        largest.map(|(token, _)| token).or(funded)
    } else {
        funded
    };
    match funded {
        // A short balance would fail, so an unread token beats it, except that
        // an estimated budget keeps the funded token over any but the fallback.
        Some(funded) if first_unread.is_some() => fallback
            .filter(|token| unread.contains(token))
            .or(if min_balance_is_estimate {
                Some(funded)
            } else {
                first_unread
            }),
        Some(funded) => Some(funded),
        None => usable.or(first_unread).or(fallback),
    }
}
