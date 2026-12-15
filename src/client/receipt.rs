//! Reading the [`Receipt`] a server attaches to a paid response.

use reqwest::Response;

use crate::error::{MppError, Result};
use crate::protocol::core::headers::{parse_receipt, PAYMENT_RECEIPT_HEADER};
use crate::protocol::core::Receipt;

/// Extension trait for reading the `Payment-Receipt` header of a
/// `reqwest::Response`, such as the one
/// [`send_with_payment`](super::Fetch::send_with_payment) returns.
///
/// # Example
///
#[cfg_attr(feature = "tempo", doc = "```no_run")]
#[cfg_attr(not(feature = "tempo"), doc = "```ignore")]
/// use mpp::client::{Fetch, ReceiptExt, TempoProvider};
/// use mpp::PrivateKeySigner;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let signer: PrivateKeySigner = std::env::var("PRIVATE_KEY")?.parse()?;
/// let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?;
///
/// let resp = reqwest::Client::new()
///     .get("http://localhost:3000/v1/fortune")
///     .header("Accept-Payment", "tempo/charge")
///     .send_with_payment(&provider)
///     .await?;
///
/// if let Some(receipt) = resp.payment_receipt() {
///     let receipt = receipt?;
///     println!("paid in transaction {}", receipt.reference);
/// }
/// # Ok(())
/// # }
/// ```
pub trait ReceiptExt {
    /// Parses the response's `Payment-Receipt` header.
    ///
    /// Like mppx's `Receipt.fromResponse`, except that a response without the
    /// header returns `None` instead of an error, since free responses carry
    /// no receipt. Returns `Some(Err(_))` when the header is malformed.
    fn payment_receipt(&self) -> Option<Result<Receipt>>;
}

impl ReceiptExt for Response {
    fn payment_receipt(&self) -> Option<Result<Receipt>> {
        let value = self.headers().get(PAYMENT_RECEIPT_HEADER)?;
        Some(
            value
                .to_str()
                .map_err(|_| MppError::InvalidReceipt("Receipt header is not ASCII".to_string()))
                .and_then(parse_receipt),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::headers::format_receipt;

    fn response(receipt_header: Option<&[u8]>) -> Response {
        let mut builder = axum::http::Response::builder().status(200);
        if let Some(value) = receipt_header {
            builder = builder.header(PAYMENT_RECEIPT_HEADER, value);
        }
        Response::from(builder.body("ok").unwrap())
    }

    #[test]
    fn test_payment_receipt_absent() {
        assert!(response(None).payment_receipt().is_none());
    }

    #[test]
    fn test_payment_receipt_parses_header() {
        let receipt = Receipt::success("tempo", "0xtxhash");
        let header = format_receipt(&receipt).unwrap();

        let parsed = response(Some(header.as_bytes()))
            .payment_receipt()
            .expect("receipt header present")
            .expect("receipt parses");
        assert!(parsed.is_success());
        assert_eq!(parsed.method, receipt.method);
        assert_eq!(parsed.reference, "0xtxhash");
        assert_eq!(parsed.timestamp, receipt.timestamp);
    }

    #[test]
    fn test_payment_receipt_rejects_malformed_header() {
        let result = response(Some(b"not-a-receipt"))
            .payment_receipt()
            .expect("receipt header present");
        assert!(result.is_err());
    }

    #[test]
    fn test_payment_receipt_rejects_non_ascii_header() {
        let err = response(Some(&[0xff, 0xfe]))
            .payment_receipt()
            .expect("receipt header present")
            .unwrap_err();
        assert!(matches!(err, MppError::InvalidReceipt(_)));
    }
}
