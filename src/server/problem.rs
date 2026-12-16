//! Payment hints for HTTP 402 problem details, as mppx's HTTP transport sends
//! them.
//!
//! A hint quotes only canonical payment terms from the Challenges, never other
//! request data, metadata or URLs, and never replaces a custom hint.

use crate::error::{PaymentErrorDetails, HINT_MALFORMED_CREDENTIAL, HINT_PAYMENT_REQUIRED};
use crate::protocol::core::{PaymentChallenge, PAYMENT_AUTHORIZATION_HEADER};

const PROBLEM_BASE: &str = "https://paymentauth.org/problems/";

const MAINNET: u64 = 4217;
const MODERATO: u64 = 42431;

/// A known Tempo stablecoin, quoted in its own units.
struct Token {
    symbol: &'static str,
    decimals: usize,
    /// Address on mainnet and Moderato, by chain ID.
    addresses: [(u64, &'static str); 2],
}

const TOKENS: [Token; 3] = [
    Token {
        symbol: "OUSD",
        decimals: 6,
        addresses: [
            (MAINNET, "0x20c0000000000000000000006a37DA5C996874BE"),
            (MODERATO, "0x20c0000000000000000000006a37DA5C996874BE"),
        ],
    },
    Token {
        symbol: "pathUSD",
        decimals: 6,
        addresses: [
            (MAINNET, "0x20c0000000000000000000000000000000000000"),
            (MODERATO, "0x20c0000000000000000000000000000000000000"),
        ],
    },
    Token {
        symbol: "USDC.e",
        decimals: 6,
        addresses: [
            (MAINNET, "0x20c000000000000000000000b9537d11c60e8b50"),
            (MODERATO, "0x20c0000000000000000000009e8d7eb59b783726"),
        ],
    },
];

/// Add a payment hint to `problem` for an HTTP response offering
/// `challenges`.
///
/// A 402 payment-required or malformed-credential problem with the default
/// hint gets one that quotes the offers and says how to retry; another 402
/// problem without a hint gets recovery guidance for its type. Custom hints,
/// other statuses and responses without challenges are unchanged.
pub(crate) fn with_payment_hint(
    mut problem: PaymentErrorDetails,
    challenges: &[PaymentChallenge],
) -> PaymentErrorDetails {
    if problem.status != 402 || challenges.is_empty() {
        return problem;
    }
    let Some(kind) = problem.problem_type.strip_prefix(PROBLEM_BASE) else {
        return problem;
    };
    let hint = problem.hint.as_deref();
    if (kind == "payment-required" && hint == Some(HINT_PAYMENT_REQUIRED))
        || (kind == "malformed-credential" && hint == Some(HINT_MALFORMED_CREDENTIAL))
    {
        problem.hint = Some(payment_hint(kind, challenges));
        return problem;
    }
    if hint.is_some() {
        return problem;
    }
    // Method-specific errors can share a problem type without sharing a variant.
    problem.hint = match kind {
        "payment-expired" | "invalid-challenge" => Some(
            "Do not reuse this Credential. Check whether the payment settled before using a fresh Challenge from WWW-Authenticate.".to_string(),
        ),
        "invalid-payload" => Some(
            "Match the Credential payload to the method and intent in WWW-Authenticate. Check whether the payment settled before retrying.".to_string(),
        ),
        "verification-failed" | "payment-insufficient" => Some(match problem.retry_after {
            None => "Check the payment status, amount and recipient with your wallet before paying again.".to_string(),
            Some(seconds) => format!(
                "Check the payment status with your wallet. Wait at least {seconds} {} before retrying. Do not pay twice.",
                if seconds == 1 { "second" } else { "seconds" }
            ),
        }),
        "payment-action-required" => Some(
            "Complete the requested action with your payment provider. Check the payment status before retrying.".to_string(),
        ),
        _ => None,
    };
    problem
}

fn payment_hint(kind: &str, challenges: &[PaymentChallenge]) -> String {
    // The effective header: `Some("Authorization")` is the default shorthand.
    let selects_payment_authorization = |challenge: &PaymentChallenge| {
        challenge.credential_header() == PAYMENT_AUTHORIZATION_HEADER
    };
    let retry = if challenges.iter().all(selects_payment_authorization) {
        format!("{PAYMENT_AUTHORIZATION_HEADER}: Payment <credential>")
    } else if !challenges.iter().any(selects_payment_authorization) {
        "Authorization: Payment <credential>".to_string()
    } else {
        "Payment <credential> in the header selected by that Challenge (default: Authorization)"
            .to_string()
    };
    if kind == "malformed-credential" {
        return format!(
            "If you already paid, check the payment status first. Otherwise, use your wallet to rebuild the Credential from WWW-Authenticate and retry with {retry}."
        );
    }
    let offers = challenges
        .iter()
        .map(offer)
        .collect::<Vec<_>>()
        .join(" or ");
    format!(
        "{offers}. Use your wallet to review one WWW-Authenticate Challenge and create a Credential. Retry the same request with {retry}. See https://mpp.dev/tools/wallet.md"
    )
}

/// One offer's price and terms, from canonical request fields only.
fn offer(challenge: &PaymentChallenge) -> String {
    let (method, intent) = (challenge.method.as_str(), challenge.intent.as_str());
    let method_ok =
        (1..=32).contains(&method.len()) && method.bytes().all(|b| b.is_ascii_lowercase());
    let intent_ok = (1..=32).contains(&intent.len())
        && intent.as_bytes()[0].is_ascii_lowercase()
        && intent
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !method_ok || !intent_ok {
        return "Payment".to_string();
    }
    let name = format!("{method}/{intent}");
    let Ok(request) = challenge.request.decode_value() else {
        return name;
    };
    let text = |key: &str| request.get(key).and_then(|value| value.as_str());
    let (Some(amount), Some(currency)) = (text("amount"), text("currency")) else {
        return name;
    };
    let amount_ok = (1..=78).contains(&amount.len()) && amount.bytes().all(|b| b.is_ascii_digit());
    let currency_ok = (currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_alphabetic()))
        || (currency.len() == 42
            && currency.starts_with("0x")
            && currency[2..].bytes().all(|b| b.is_ascii_hexdigit()));
    if !amount_ok || !currency_ok {
        return name;
    }

    let mut price = format!("{amount} base units of {currency}");
    if method == "stripe" && currency.eq_ignore_ascii_case("usd") {
        price = format!("{} USD", format_units(amount, 2));
    }
    if method == "tempo" {
        let chain_id = request
            .get("methodDetails")
            .and_then(|details| details.get("chainId"))
            .and_then(|chain_id| chain_id.as_u64());
        if let Some(chain_id @ (MAINNET | MODERATO)) = chain_id {
            let token = TOKENS.iter().find(|token| {
                token
                    .addresses
                    .iter()
                    .any(|(id, address)| *id == chain_id && address.eq_ignore_ascii_case(currency))
            });
            if let Some(token) = token {
                let testnet = if chain_id == MODERATO {
                    " (testnet)"
                } else {
                    ""
                };
                price = format!(
                    "{} {}{testnet}",
                    format_units(amount, token.decimals),
                    token.symbol
                );
            }
        }
    }

    match intent {
        "charge" => format!("{name}: {price}"),
        "session" => {
            let unit = text("unitType")
                .filter(|unit| {
                    (1..=32).contains(&unit.len())
                        && unit
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
                .unwrap_or("unit");
            format!("{name}: {price} per {unit}")
        }
        "subscription" => {
            let count = text("periodCount").filter(|count| {
                (1..=20).contains(&count.len())
                    && !count.starts_with('0')
                    && count.bytes().all(|b| b.is_ascii_digit())
            });
            match (count, text("periodUnit")) {
                (Some("1"), Some(unit @ ("day" | "week" | "month"))) => {
                    format!("{name}: {price} every {unit}")
                }
                (Some(count), Some(unit @ ("day" | "week" | "month"))) => {
                    format!("{name}: {price} every {count} {unit}s")
                }
                _ => name,
            }
        }
        _ => name,
    }
}

/// Format base units exactly, without trailing zeros: `1250000` at 6
/// decimals is `1.25`.
fn format_units(amount: &str, decimals: usize) -> String {
    let digits = amount.trim_start_matches('0');
    let digits = format!("{digits:0>width$}", width = decimals + 1);
    let (whole, fraction) = digits.split_at(digits.len() - decimals);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    }
}

#[cfg(test)]
mod tests;
