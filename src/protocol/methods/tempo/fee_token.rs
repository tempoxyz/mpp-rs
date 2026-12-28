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

/// Gas budget, in base units of a 6-decimal stablecoin, assumed for a
/// transaction that is not prepared yet (0.05 USD), as mppx's
/// `defaultFeeBudget`.
pub(crate) const DEFAULT_FEE_BUDGET: U256 = U256::from_limbs([50_000, 0, 0, 0]);

/// The most a transaction can charge for gas, in base units of a 6-decimal
/// stablecoin: `gas_limit * max_fee_per_gas` rounded up from attodollars, as
/// mppx's `feeBudget`.
#[cfg(feature = "server")]
pub(crate) fn max_fee(gas_limit: u64, max_fee_per_gas: u128) -> U256 {
    (U256::from(gas_limit) * U256::from(max_fee_per_gas)).div_ceil(U256::from(10u64.pow(12)))
}

/// How long a payee looks for a funded fee token before leaving the choice to
/// the chain, as mppx's `ownFeeTokenTimeoutMs`.
#[cfg(feature = "server")]
const OWN_FEE_TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The fee token `payee` names when it pays its own fee for the close of a
/// channel in `channel_token`. Preserve a funded pathUSD fallback before
/// overriding the chain with an explicit token. Otherwise try its fee-token
/// preference, the chain's default currency and the channel token (for a
/// machine-token channel, which cannot pay fees, [`default_fee_tokens`])
/// whose balance covers the prepared maximum fee.
///
/// `None` leaves the choice to the chain: for a channel token that is not a
/// default fee stablecoin, and when none is funded, the preference or its
/// balance can't be read, or the search outlasts [`OWN_FEE_TOKEN_TIMEOUT`].
#[cfg(feature = "server")]
pub(crate) async fn payee_fee_token(
    provider: &impl Provider<tempo_alloy::TempoNetwork>,
    payee: Address,
    chain_id: u64,
    channel_token: Address,
    max_fee: U256,
) -> Option<Address> {
    use tempo_alloy::contracts::precompiles::{IFeeManager, TIP_FEE_MANAGER_ADDRESS};

    let min_balance = if max_fee.is_zero() {
        DEFAULT_FEE_BUDGET
    } else {
        max_fee
    };
    let defaults = default_fee_tokens(chain_id);
    let is_machine_token = super::machine_token::token(chain_id) == Some(channel_token)
        || super::machine_token::session_addresses(chain_id)
            .is_some_and(|(token, _)| token == channel_token);
    let candidates = if is_machine_token {
        defaults
    } else if defaults.contains(&channel_token) {
        vec![channel_token]
    } else {
        return None;
    };
    let find = async {
        // Naming a token overrides the preference, so one that can't be read
        // names none.
        let preferred = IFeeManager::new(TIP_FEE_MANAGER_ADDRESS, provider)
            .userTokens(payee)
            .call()
            .await
            .ok()?;
        // An escrow close cannot infer its fee token from a TIP-20 call. When
        // the chain's first fallback already covers the fee, pinning a different
        // stablecoin would introduce a new dependency on that token's fee pool.
        let path_usd = address(PATH_USD);
        if preferred.is_zero() && balance_of(provider, payee, path_usd).await? >= min_balance {
            return None;
        }
        let mut tokens = Vec::with_capacity(candidates.len() + 2);
        push_unique(
            &mut tokens,
            Some(preferred).filter(|token| !token.is_zero()),
        );
        push_unique(&mut tokens, default_currency(chain_id));
        for token in candidates {
            push_unique(&mut tokens, Some(token));
        }
        for token in tokens {
            if preferred.is_zero() && token == path_usd {
                continue;
            }
            match balance_of(provider, payee, token).await {
                Some(balance) if balance >= min_balance => return Some(token),
                // The preference may still pay: leave it to the chain.
                None if token == preferred => return None,
                _ => {}
            }
        }
        None
    };
    tokio::time::timeout(OWN_FEE_TOKEN_TIMEOUT, find)
        .await
        .ok()
        .flatten()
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

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use alloy::primitives::Bytes;
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use alloy::sol_types::SolValue;
    use tempo_alloy::TempoNetwork;

    use crate::protocol::methods::tempo::{machine_token, CHAIN_ID};

    /// The fee token chosen for a mainnet channel in `channel_token` when the
    /// node answers `reads` in order (`None` fails the read): the payee's
    /// preference, then balances. Also returns how many answers were unread.
    async fn chosen(
        channel_token: Address,
        max_fee: U256,
        reads: &[Option<U256>],
    ) -> (Option<Address>, usize) {
        let asserter = Asserter::new();
        for read in reads {
            match read {
                Some(word) => asserter.push_success(&Bytes::from(word.abi_encode())),
                None => asserter.push_failure_msg("read failed"),
            }
        }
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone());
        let token = payee_fee_token(
            &provider,
            Address::repeat_byte(0x22),
            CHAIN_ID,
            channel_token,
            max_fee,
        )
        .await;
        let unread = asserter.read_q().len();
        (token, unread)
    }

    fn word(token: Address) -> Option<U256> {
        Some(U256::from_be_slice(token.as_slice()))
    }

    #[tokio::test]
    async fn payee_names_a_funded_fee_stablecoin() {
        let mach = machine_token::token(CHAIN_ID).unwrap();
        let (ousd, path_usd) = (address(OUSD), address(PATH_USD));
        let usdc = default_currency(CHAIN_ID).unwrap();
        let (none, short) = (Some(U256::ZERO), Some(U256::from(1)));
        let funded = Some(DEFAULT_FEE_BUDGET);

        for (label, channel_token, reads, expected) in [
            (
                "preserve funded fallback",
                path_usd,
                vec![none, funded],
                None,
            ),
            ("unreadable fallback", mach, vec![none, None], None),
            (
                "chain default after short fallback",
                mach,
                vec![none, short, funded],
                Some(usdc),
            ),
            (
                "MACH pays in OUSD",
                mach,
                vec![none, short, short, funded],
                Some(ousd),
            ),
            (
                "MACH preserves funded fallback",
                mach,
                vec![none, funded],
                None,
            ),
            (
                "the preference first",
                mach,
                vec![word(path_usd), funded],
                Some(path_usd),
            ),
            (
                "a short preference loses",
                mach,
                vec![word(path_usd), short, short, funded],
                Some(ousd),
            ),
            (
                "the channel's own stablecoin",
                ousd,
                vec![none, short, short, funded],
                Some(ousd),
            ),
            ("none funded", mach, vec![none, short, short, short], None),
            ("unreadable preference", mach, vec![None], None),
            (
                "unreadable preferred balance",
                mach,
                vec![word(path_usd), None],
                None,
            ),
            (
                "another channel token",
                Address::repeat_byte(0x33),
                vec![],
                None,
            ),
        ] {
            assert_eq!(
                chosen(channel_token, U256::ZERO, &reads).await,
                (expected, 0),
                "{label}"
            );
        }

        // A prepared fee below the preflight budget still fits.
        assert_eq!(
            chosen(mach, U256::from(2_900), &[none, Some(U256::from(2_900))]).await,
            (None, 0)
        );

        // The legacy session machine token cannot pay fees either.
        let (machine_usd, _) = machine_token::session_addresses(CHAIN_ID).unwrap();
        assert_eq!(
            chosen(machine_usd, U256::ZERO, &[none, short, short, funded]).await,
            (Some(ousd), 0)
        );

        // A balance above the default budget but below the transaction's
        // maximum fee loses: 2M gas at 50 gwei can charge 0.10 USD.
        let fee = max_fee(2_000_000, 50_000_000_000);
        assert_eq!(fee, U256::from(100_000));
        assert_eq!(
            chosen(
                mach,
                fee,
                &[none, short, Some(U256::from(70_000)), Some(fee)]
            )
            .await,
            (Some(ousd), 0)
        );
    }
}
