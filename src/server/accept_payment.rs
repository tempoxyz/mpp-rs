//! `Accept-Payment` negotiation for Challenges a server built itself, as
//! mppx's `AcceptPayment` in `mppx/server`.

use http_types::HeaderMap;

use crate::protocol::core::accept_payment::{self, ACCEPT_PAYMENT_HEADER};
use crate::protocol::core::PaymentChallenge;

/// Negotiates the Challenges a server built itself against a request's
/// `Accept-Payment` header, by the rules [`compose`](super::compose()) uses.
///
/// Returns the Challenges the client accepts, highest `q` first, keeping the
/// given order between equal ones. A Challenge the header doesn't name, or
/// names with `q=0`, is left out. Returns all the Challenges in the given order
/// when the header is absent, malformed or accepts none of them. Repeated
/// header lines are read as one list.
///
/// ```
/// # use http_types as http;
/// use mpp::server::accept_payment;
/// use mpp::{format_www_authenticate_many, Base64UrlJson, PaymentChallenge};
///
/// let offer = |method: &str| {
///     let request = Base64UrlJson::from_value(&serde_json::json!({ "amount": "1" })).unwrap();
///     PaymentChallenge::new(method, "api.example.com", method, "charge", request)
/// };
/// let mut headers = http::HeaderMap::new();
/// headers.insert("accept-payment", "stripe/charge, tempo/charge;q=0.5".parse().unwrap());
///
/// let offers = accept_payment::negotiate(vec![offer("tempo"), offer("stripe")], &headers);
/// assert_eq!(offers[0].method.as_str(), "stripe");
/// let www_authenticate = format_www_authenticate_many(&offers)?;
/// # assert_eq!(www_authenticate.len(), 2);
/// # Ok::<(), mpp::MppError>(())
/// ```
pub fn negotiate(challenges: Vec<PaymentChallenge>, headers: &HeaderMap) -> Vec<PaymentChallenge> {
    // A line that is not visible ASCII makes the header malformed.
    let header = headers
        .get_all(ACCEPT_PAYMENT_HEADER)
        .iter()
        .map(|value| value.to_str().ok())
        .collect::<Option<Vec<_>>>()
        .map(|lines| lines.join(", "));
    accept_payment::negotiate(challenges, header.as_deref())
}

#[cfg(test)]
mod tests {
    use http_types::HeaderValue;

    use super::*;
    use crate::protocol::core::Base64UrlJson;

    const ALPHA: (&str, &str) = ("alpha", "charge");
    const BETA: (&str, &str) = ("beta", "charge");
    const SESSION: (&str, &str) = ("beta", "session");

    /// Negotiates `offers` against `lines` of the header, and checks that
    /// `compose` gives the same answer.
    fn negotiated(
        offers: &[(&'static str, &'static str)],
        lines: &[&'static str],
    ) -> Vec<(String, String)> {
        let challenges: Vec<_> = offers
            .iter()
            .map(|(method, intent)| {
                let request =
                    Base64UrlJson::from_value(&serde_json::json!({ "amount": "1" })).unwrap();
                // Offers may share an ID.
                PaymentChallenge::new("id", "api.example.com", *method, *intent, request)
            })
            .collect();
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(ACCEPT_PAYMENT_HEADER, HeaderValue::from_static(line));
        }
        let pairs = |challenges: Vec<PaymentChallenge>| -> Vec<_> {
            challenges
                .iter()
                .map(|c| (c.method.to_string(), c.intent.to_string()))
                .collect()
        };
        let result = pairs(negotiate(challenges.clone(), &headers));
        let joined = (!lines.is_empty()).then(|| lines.join(", "));
        assert_eq!(
            result,
            pairs(crate::server::compose(challenges, joined.as_deref()))
        );
        result
    }

    fn owned(offers: &[(&str, &str)]) -> Vec<(String, String)> {
        offers
            .iter()
            .map(|(method, intent)| (method.to_string(), intent.to_string()))
            .collect()
    }

    #[test]
    fn orders_by_q_and_keeps_the_given_order_between_ties() {
        let all = [ALPHA, BETA, SESSION];
        for (header, expected) in [
            ("beta/charge, alpha/charge;q=0.5", &[BETA, ALPHA][..]),
            ("beta/session, beta/charge, alpha/charge", &all),
        ] {
            assert_eq!(negotiated(&all, &[header]), owned(expected), "{header}");
        }
        let reversed = [SESSION, BETA, ALPHA];
        assert_eq!(negotiated(&reversed, &["*/*"]), owned(&reversed));
    }

    #[test]
    fn leaves_out_challenges_the_client_does_not_accept() {
        let all = [ALPHA, BETA, SESSION];
        for (header, expected) in [
            ("beta/*", [BETA, SESSION]),
            ("*/*;q=0.5, beta/charge;q=0, beta/session", [SESSION, ALPHA]),
        ] {
            assert_eq!(negotiated(&all, &[header]), owned(&expected), "{header}");
        }
    }

    #[test]
    fn returns_every_challenge_in_order_without_a_usable_preference() {
        let all = [ALPHA, BETA, SESSION];
        for header in [
            "not a valid header",
            "beta/charge, alpha",
            "beta/charge;q=2",
            "",
            "gamma/charge",
            "*/*;q=0",
        ] {
            assert_eq!(negotiated(&all, &[header]), owned(&all), "{header:?}");
        }
        assert_eq!(negotiated(&all, &[]), owned(&all));
        assert_eq!(negotiated(&[], &["*/*"]), owned(&[]));
    }

    #[test]
    fn joins_repeated_header_lines() {
        assert_eq!(
            negotiated(&[ALPHA, BETA], &["alpha/charge;q=0.1", "beta/charge"]),
            owned(&[BETA, ALPHA])
        );
    }

    #[test]
    fn a_line_that_is_not_ascii_makes_the_header_malformed() {
        let request = Base64UrlJson::from_value(&serde_json::json!({ "amount": "1" })).unwrap();
        let offers = ["alpha", "beta"].map(|method| {
            PaymentChallenge::new(method, "api.example.com", method, "charge", request.clone())
        });
        let mut headers = HeaderMap::new();
        headers.append(ACCEPT_PAYMENT_HEADER, "beta/charge".parse().unwrap());
        headers.append(
            ACCEPT_PAYMENT_HEADER,
            HeaderValue::from_bytes(b"caf\xe9/charge").unwrap(),
        );
        let negotiated = negotiate(offers.to_vec(), &headers);
        assert_eq!(negotiated.len(), 2);
        assert_eq!(negotiated[0].id, "alpha");
    }
}
