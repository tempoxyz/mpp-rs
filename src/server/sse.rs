//! SSE (Server-Sent Events) utilities for metered session payments.
//!
//! Provides event formatting/parsing and helpers for building HTTP responses
//! from SSE streams.
//!
//! # Event types
//!
//! Three SSE event types are used by mpp sessions:
//! - `message` — application data
//! - `payment-need-voucher` — balance exhausted, client should send voucher
//! - `payment-receipt` — final receipt

use serde::{Deserialize, Serialize};

#[cfg(feature = "tempo")]
use super::metered::next_item;
#[cfg(feature = "tempo")]
use crate::protocol::methods::tempo::session_receipt::SessionReceipt;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// SSE event emitted when session balance is exhausted mid-session.
///
/// The client responds by sending a new voucher credential.
///
/// # Example
///
/// ```
/// use mpp::server::sse::NeedVoucherEvent;
///
/// let event = NeedVoucherEvent {
///     channel_id: "0xabc".into(),
///     required_cumulative: "2000000".into(),
///     accepted_cumulative: "1000000".into(),
///     deposit: "5000000".into(),
/// };
/// assert_eq!(event.channel_id, "0xabc");
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NeedVoucherEvent {
    pub channel_id: String,
    pub required_cumulative: String,
    pub accepted_cumulative: String,
    pub deposit: String,
}

/// Parsed SSE event (discriminated union).
///
/// # Example
///
/// ```
/// use mpp::server::sse::{parse_event, SseEvent};
///
/// let raw = "event: message\ndata: hello\n\n";
/// assert_eq!(parse_event(raw), Some(SseEvent::Message("hello".into())));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum SseEvent {
    /// Application data.
    Message(String),
    /// Balance exhausted — client should send a new voucher.
    PaymentNeedVoucher(NeedVoucherEvent),
    /// Final receipt for the session.
    #[cfg(feature = "tempo")]
    PaymentReceipt(SessionReceipt),
}

// ---------------------------------------------------------------------------
// Event formatting
// ---------------------------------------------------------------------------

/// Format a session receipt as a Server-Sent Event.
///
/// # Example
///
/// ```
/// use mpp::server::sse::format_receipt_event;
/// use mpp::protocol::methods::tempo::session_receipt::SessionReceipt;
///
/// let receipt = SessionReceipt::new(
///     "2025-01-01T00:00:00Z",
///     "ch-1",
///     "0xabc",
///     "1000000",
///     "500000",
/// );
/// let event = format_receipt_event(&receipt);
/// assert!(event.starts_with("event: payment-receipt\ndata: "));
/// assert!(event.ends_with("\n\n"));
/// ```
#[cfg(feature = "tempo")]
pub fn format_receipt_event(receipt: &SessionReceipt) -> String {
    format!(
        "event: payment-receipt\ndata: {}\n\n",
        serde_json::to_string(receipt).expect("SessionReceipt serialization cannot fail")
    )
}

/// Format a need-voucher event as a Server-Sent Event.
///
/// Emitted when the channel balance is exhausted mid-session.
///
/// # Example
///
/// ```
/// use mpp::server::sse::{format_need_voucher_event, NeedVoucherEvent};
///
/// let event = format_need_voucher_event(&NeedVoucherEvent {
///     channel_id: "0xabc".into(),
///     required_cumulative: "2000000".into(),
///     accepted_cumulative: "1000000".into(),
///     deposit: "5000000".into(),
/// });
/// assert!(event.starts_with("event: payment-need-voucher\ndata: "));
/// ```
pub fn format_need_voucher_event(event: &NeedVoucherEvent) -> String {
    format!(
        "event: payment-need-voucher\ndata: {}\n\n",
        serde_json::to_string(event).expect("NeedVoucherEvent serialization cannot fail")
    )
}

/// Format application data as a Server-Sent Event.
///
/// Multi-line data is emitted as one `data:` field per line, so line breaks
/// in `data` can never terminate the event or start a new one. `\r\n` and
/// `\r` are SSE line terminators as well and arrive as `\n`.
///
/// # Example
///
/// ```
/// use mpp::server::sse::format_message_event;
///
/// assert_eq!(format_message_event("hello"), "event: message\ndata: hello\n\n");
/// assert_eq!(
///     format_message_event("line1\nline2"),
///     "event: message\ndata: line1\ndata: line2\n\n"
/// );
/// ```
pub fn format_message_event(data: &str) -> String {
    let mut event = String::from("event: message\n");
    for line in sse_lines(data) {
        event.push_str("data: ");
        event.push_str(line);
        event.push('\n');
    }
    event.push('\n');
    event
}

/// Split on the SSE line terminators `\r\n`, `\n` and `\r`.
fn sse_lines(s: &str) -> impl Iterator<Item = &str> {
    s.split("\r\n").flat_map(|chunk| chunk.split(['\r', '\n']))
}

// ---------------------------------------------------------------------------
// Event parsing
// ---------------------------------------------------------------------------

/// Parse a raw SSE event string into a typed event.
///
/// Handles the three event types used by mpp sessions:
/// - `message` (default / no event field) — application data
/// - `payment-need-voucher` — balance exhausted
/// - `payment-receipt` — final receipt (requires `tempo` feature;
///   without it, receipt events are returned as `Message`)
///
/// Lines may end in `\n`, `\r\n` or `\r`, and the space after the field
/// colon is optional. Multiple `data:` lines are joined with `\n`.
///
/// Returns `None` if no `data:` lines are present.
///
/// # Example
///
/// ```
/// use mpp::server::sse::{parse_event, SseEvent};
///
/// let raw = "event: message\ndata: hello world\n\n";
/// assert_eq!(parse_event(raw), Some(SseEvent::Message("hello world".into())));
///
/// assert_eq!(parse_event(""), None);
/// ```
pub fn parse_event(raw: &str) -> Option<SseEvent> {
    let mut event_type = "message";
    let mut data_lines: Vec<&str> = Vec::new();

    for line in sse_lines(raw) {
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event_type = value.trim(),
            "data" => data_lines.push(value),
            _ => {}
        }
    }

    if data_lines.is_empty() {
        return None;
    }

    let data = data_lines.join("\n");

    match event_type {
        "message" => Some(SseEvent::Message(data)),
        "payment-need-voucher" => serde_json::from_str::<NeedVoucherEvent>(&data)
            .ok()
            .map(SseEvent::PaymentNeedVoucher),
        #[cfg(feature = "tempo")]
        "payment-receipt" => serde_json::from_str::<SessionReceipt>(&data)
            .ok()
            .map(SseEvent::PaymentReceipt),
        _ => Some(SseEvent::Message(data)),
    }
}

/// Check whether a content type header starts with `text/event-stream`.
///
/// Comparison is case-insensitive and ignores parameters (e.g., `charset`).
///
/// # Example
///
/// ```
/// use mpp::server::sse::is_event_stream;
///
/// assert!(is_event_stream("text/event-stream"));
/// assert!(is_event_stream("Text/Event-Stream; charset=utf-8"));
/// assert!(!is_event_stream("application/json"));
/// ```
pub fn is_event_stream(content_type: &str) -> bool {
    content_type.to_lowercase().starts_with("text/event-stream")
}

// ---------------------------------------------------------------------------
// Metered SSE stream
// ---------------------------------------------------------------------------

/// Options for [`serve`].
#[cfg(feature = "tempo")]
pub struct ServeOptions<G> {
    /// Channel store for balance tracking.
    pub store: std::sync::Arc<dyn crate::protocol::methods::tempo::session_method::ChannelStore>,
    /// Channel ID (hex).
    pub channel_id: String,
    /// Challenge ID for the receipt.
    pub challenge_id: String,
    /// Cost per tick (emitted value) in base units.
    pub tick_cost: u128,
    /// The async generator producing application data.
    pub generate: G,
    /// Polling interval in ms when `wait_for_update` is not available. Default: 100.
    pub poll_interval_ms: u64,
    /// Minimum voucher delta the session method enforces, in base units
    /// (`SessionMethodConfig::min_voucher_delta`, or the challenge's
    /// `minVoucherDelta`). Need-voucher events ask for at least this much on
    /// top of the accepted amount, so the requested voucher is not rejected
    /// as too small. Use `0` if no minimum is enforced.
    pub min_voucher_delta: u128,
    /// Check run before each value is charged and delivered, such as
    /// [`SessionMethod::stream_check`](crate::protocol::methods::tempo::session_method::SessionMethod::stream_check)
    /// for the channel's live escrow. When it fails the stream ends with the
    /// final receipt.
    pub before_charge: Option<crate::protocol::methods::tempo::session_method::StreamCheck>,
}

/// Wrap an async stream with payment metering, producing SSE event bytes.
///
/// `generate` is first polled once the channel can pay for one tick: until
/// then the stream asks for a voucher and waits, and it ends right away (with
/// the final receipt if the channel is readable) when the channel is closed
/// or missing.
///
/// For each value from `generate`:
/// 1. Deducts `tick_cost` from the channel balance atomically
/// 2. If balance sufficient, yields `event: message\ndata: {value}\n\n`
/// 3. If balance exhausted, yields `event: payment-need-voucher\n...` once
///    and waits for the client to top up
/// 4. If the deduction fails for any other reason (e.g. the channel is closed
///    or missing), yields the final `event: payment-receipt\n...` if the
///    channel is still readable, then stops
/// 5. On completion, yields a final `event: payment-receipt\n...`
///
/// Returns a [`Stream`](futures_core::Stream) that yields `String` SSE events.
#[cfg(feature = "tempo")]
pub fn serve<G>(
    options: ServeOptions<G>,
) -> std::pin::Pin<Box<dyn futures_core::Stream<Item = String> + Send>>
where
    G: futures_core::Stream<Item = String> + Send + Unpin + 'static,
{
    use super::metered::{Metered, MeteredEvent};
    use crate::protocol::methods::tempo::session_method::normalize_channel_id;

    let ServeOptions {
        store,
        channel_id,
        challenge_id,
        tick_cost,
        generate,
        poll_interval_ms,
        min_voucher_delta,
        before_charge,
    } = options;
    let channel_id = normalize_channel_id(&channel_id);

    Box::pin(async_stream::stream! {
        let events = Metered {
            store: &*store,
            channel_id: &channel_id,
            challenge_id: &challenge_id,
            tick_cost,
            generate,
            poll_interval_ms,
            min_voucher_delta,
            before_charge,
        }
        .events();
        let mut events = std::pin::pin!(events);

        while let Some(event) = next_item(&mut events).await {
            yield match event {
                MeteredEvent::Message(value) => format_message_event(&value),
                MeteredEvent::NeedVoucher(event) => format_need_voucher_event(&event),
                MeteredEvent::Receipt(receipt) => format_receipt_event(&receipt),
            };
        }
    })
}

// ---------------------------------------------------------------------------
// SSE response helpers
// ---------------------------------------------------------------------------

/// SSE response headers.
///
/// Returns the standard headers required for an SSE response:
/// `Cache-Control`, `Connection`, and `Content-Type`.
///
/// # Example
///
/// ```
/// use mpp::server::sse::sse_headers;
///
/// let headers = sse_headers();
/// assert_eq!(headers.len(), 3);
/// assert!(headers.iter().any(|(k, _)| *k == "Content-Type"));
/// ```
pub fn sse_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Cache-Control", "no-cache, no-transform"),
        ("Connection", "keep-alive"),
        ("Content-Type", "text/event-stream; charset=utf-8"),
    ]
}

/// SSE response headers for a metered session stream, carrying its receipt.
///
/// The Tempo session spec (Receipt Generation) requires a streamed response
/// to carry the `Payment-Receipt` header in its initial headers as well as
/// in its final `payment-receipt` event, so a client gets a receipt even if
/// the stream is cut off. Returns [`sse_headers`] with `private` added to
/// `Cache-Control` and `Payment-Receipt` set to `receipt`, as mppx does.
///
/// Pass the receipt from session verification (`SessionVerifyResult::receipt`):
/// its `spent` is the amount before the stream, and the final event from
/// `serve` reports what the stream spent.
///
/// # Example
///
/// ```
/// use mpp::server::sse::sse_receipt_headers;
/// use mpp::Receipt;
///
/// let receipt = Receipt::success("tempo", "0xabc");
/// let headers = sse_receipt_headers(&receipt).unwrap();
/// assert!(headers.iter().any(|(k, _)| *k == "Payment-Receipt"));
/// ```
///
/// # Errors
///
/// Returns an error if the receipt cannot be serialized.
pub fn sse_receipt_headers(
    receipt: &crate::protocol::core::Receipt,
) -> crate::error::Result<Vec<(&'static str, String)>> {
    let receipt = receipt.to_header()?;
    let mut headers: Vec<(&'static str, String)> = sse_headers()
        .into_iter()
        .map(|(name, value)| match name {
            "Cache-Control" => (
                name,
                crate::protocol::core::with_private_cache_control(Some(value)),
            ),
            _ => (name, value.to_string()),
        })
        .collect();
    headers.push(("Payment-Receipt", receipt));
    Ok(headers)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Format tests --

    #[cfg(feature = "tempo")]
    #[test]
    fn test_format_receipt_event() {
        let mut receipt =
            SessionReceipt::new("2025-01-01T00:00:00Z", "ch-1", "0xabc", "1000000", "500000");
        receipt.units = Some(5);
        let event = format_receipt_event(&receipt);
        assert!(event.starts_with("event: payment-receipt\ndata: "));
        assert!(event.ends_with("\n\n"));
        assert!(event.contains("\"challengeId\":\"ch-1\""));
    }

    #[test]
    fn test_sse_receipt_headers_carry_initial_receipt() {
        let mut receipt = crate::protocol::core::Receipt::success("tempo", "0xabc");
        receipt
            .extensions
            .insert("challengeId".into(), serde_json::json!("ch-1"));
        receipt
            .extensions
            .insert("spent".into(), serde_json::json!("0"));
        let headers = sse_receipt_headers(&receipt).unwrap();
        let get = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.as_str())
        };

        let initial =
            crate::protocol::core::Receipt::from_header(get("Payment-Receipt").unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(&initial).unwrap(),
            serde_json::to_value(&receipt).unwrap()
        );
        assert_eq!(
            get("Cache-Control"),
            Some("no-cache, no-transform, private")
        );
        assert_eq!(
            get("Content-Type"),
            Some("text/event-stream; charset=utf-8")
        );
        assert_eq!(get("Connection"), Some("keep-alive"));
    }

    #[test]
    fn test_format_need_voucher_event() {
        let nv = NeedVoucherEvent {
            channel_id: "0xabc".into(),
            required_cumulative: "2000000".into(),
            accepted_cumulative: "1000000".into(),
            deposit: "5000000".into(),
        };
        let event = format_need_voucher_event(&nv);
        assert!(event.starts_with("event: payment-need-voucher\ndata: "));
        assert!(event.ends_with("\n\n"));
        assert!(event.contains("\"channelId\":\"0xabc\""));
    }

    #[test]
    fn test_format_message_event() {
        let event = format_message_event("hello world");
        assert_eq!(event, "event: message\ndata: hello world\n\n");
    }

    #[test]
    fn test_format_message_event_multiline() {
        assert_eq!(
            format_message_event("line1\nline2\r\n\rline4\n"),
            "event: message\ndata: line1\ndata: line2\ndata: \ndata: line4\ndata: \n\n"
        );
    }

    /// Every value built from line terminators, field lookalikes and plain
    /// text must be framed as exactly one `message` event and parse back to
    /// itself (with `\r\n` / `\r` normalised to `\n`).
    #[test]
    fn test_message_event_roundtrip() {
        const FRAGMENTS: &[&str] = &[
            "\n",
            "\r",
            "\r\n",
            "text",
            " ",
            ":",
            "data: x",
            "data:",
            "event: payment-need-voucher",
            "event: payment-receipt",
            r#"data: {"channelId":"0xabc","requiredCumulative":"999999","acceptedCumulative":"0","deposit":"999999"}"#,
        ];

        let mut values = vec![String::new()];
        let mut start = 0;
        for _ in 0..4 {
            let end = values.len();
            for i in start..end {
                for fragment in FRAGMENTS {
                    values.push(format!("{}{fragment}", values[i]));
                }
            }
            start = end;
        }

        for value in values {
            let event = format_message_event(&value);

            let body = event.strip_suffix("\n\n").expect("event terminator");
            assert!(!body.contains('\r'), "{value:?} framed as {event:?}");
            let mut lines = body.split('\n');
            assert_eq!(lines.next(), Some("event: message"));
            assert!(
                lines.all(|line| line.starts_with("data: ")),
                "{value:?} framed as {event:?}"
            );

            let expected = value.replace("\r\n", "\n").replace('\r', "\n");
            assert_eq!(
                parse_event(&event),
                Some(SseEvent::Message(expected)),
                "{value:?} framed as {event:?}"
            );
        }
    }

    // -- Parse tests --

    #[test]
    fn test_parse_event_message() {
        let raw = "event: message\ndata: hello world\n\n";
        assert_eq!(
            parse_event(raw),
            Some(SseEvent::Message("hello world".into()))
        );
    }

    #[test]
    fn test_parse_event_default_message() {
        let raw = "data: no event field\n\n";
        assert_eq!(
            parse_event(raw),
            Some(SseEvent::Message("no event field".into()))
        );
    }

    #[test]
    fn test_parse_event_need_voucher() {
        let data = serde_json::json!({
            "channelId": "0xabc",
            "requiredCumulative": "2000000",
            "acceptedCumulative": "1000000",
            "deposit": "5000000"
        });
        let raw = format!("event: payment-need-voucher\ndata: {}\n\n", data);
        let parsed = parse_event(&raw);
        assert!(matches!(parsed, Some(SseEvent::PaymentNeedVoucher(_))));
        if let Some(SseEvent::PaymentNeedVoucher(nv)) = parsed {
            assert_eq!(nv.channel_id, "0xabc");
            assert_eq!(nv.required_cumulative, "2000000");
        }
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn test_parse_event_receipt() {
        let data = serde_json::json!({
            "method": "tempo",
            "intent": "session",
            "status": "success",
            "timestamp": "2025-01-01T00:00:00Z",
            "reference": "0xabc",
            "challengeId": "ch-1",
            "channelId": "0xabc",
            "acceptedCumulative": "1000000",
            "spent": "500000",
            "units": 5
        });
        let raw = format!("event: payment-receipt\ndata: {}\n\n", data);
        let parsed = parse_event(&raw);
        assert!(matches!(parsed, Some(SseEvent::PaymentReceipt(_))));
        if let Some(SseEvent::PaymentReceipt(r)) = parsed {
            assert_eq!(r.challenge_id, "ch-1");
            assert_eq!(r.units, Some(5));
            assert_eq!(r.tx_hash, None);
        }
    }

    #[test]
    fn test_parse_event_empty() {
        assert_eq!(parse_event(""), None);
        assert_eq!(parse_event("\n\n"), None);
    }

    #[test]
    fn test_parse_event_unknown_type() {
        let raw = "event: custom-type\ndata: fallback\n\n";
        assert_eq!(parse_event(raw), Some(SseEvent::Message("fallback".into())));
    }

    #[test]
    fn test_parse_event_multiline_data() {
        let raw = "event: message\ndata: line1\ndata: line2\ndata: line3\n\n";
        assert_eq!(
            parse_event(raw),
            Some(SseEvent::Message("line1\nline2\nline3".into()))
        );
    }

    #[test]
    fn test_parse_event_line_endings_and_optional_space() {
        for raw in [
            "event: message\r\ndata: line1\r\ndata: line2\r\n\r\n",
            "event: message\rdata: line1\rdata: line2\r\r",
            "event:message\ndata:line1\ndata:line2\n\n",
            ": comment\nevent: message\ndata: line1\ndata: line2\n\n",
        ] {
            assert_eq!(
                parse_event(raw),
                Some(SseEvent::Message("line1\nline2".into())),
                "{raw:?}"
            );
        }

        assert_eq!(
            parse_event("data:  two spaces\ndata\n\n"),
            Some(SseEvent::Message(" two spaces\n".into()))
        );

        let raw = "event: payment-need-voucher\r\ndata:{\"channelId\":\"0xabc\",\"requiredCumulative\":\"2\",\"acceptedCumulative\":\"1\",\"deposit\":\"5\"}\r\n\r\n";
        assert!(matches!(
            parse_event(raw),
            Some(SseEvent::PaymentNeedVoucher(_))
        ));
    }

    // -- is_event_stream tests --

    #[test]
    fn test_is_event_stream() {
        assert!(is_event_stream("text/event-stream"));
        assert!(is_event_stream("text/event-stream; charset=utf-8"));
        assert!(is_event_stream("Text/Event-Stream"));
        assert!(is_event_stream("TEXT/EVENT-STREAM; charset=utf-8"));
        assert!(!is_event_stream("application/json"));
        assert!(!is_event_stream("text/plain"));
        assert!(!is_event_stream(""));
    }

    // -- SessionReceipt tests --

    #[cfg(feature = "tempo")]
    #[test]
    fn test_session_receipt_new() {
        let mut receipt =
            SessionReceipt::new("2025-01-01T00:00:00Z", "ch-1", "0xabc", "1000000", "500000");
        receipt.units = Some(5);
        receipt.tx_hash = Some("0xtx".into());
        assert_eq!(receipt.method, "tempo");
        assert_eq!(receipt.intent, "session");
        assert_eq!(receipt.status, "success");
        assert_eq!(receipt.reference, "0xabc");
        assert_eq!(receipt.challenge_id, "ch-1");
        assert_eq!(receipt.channel_id, "0xabc");
        assert_eq!(receipt.units, Some(5));
        assert_eq!(receipt.tx_hash, Some("0xtx".into()));
        assert!(!receipt.timestamp.is_empty());
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn test_session_receipt_serialization() {
        let mut receipt =
            SessionReceipt::new("2025-01-01T00:00:00Z", "ch-1", "0xabc", "1000000", "500000");
        receipt.units = Some(5);
        let json = serde_json::to_string(&receipt).unwrap();
        assert!(json.contains("\"challengeId\":\"ch-1\""));
        assert!(json.contains("\"acceptedCumulative\":\"1000000\""));
        assert!(!json.contains("\"txHash\""));

        let roundtrip: SessionReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.challenge_id, "ch-1");
        assert_eq!(roundtrip.units, Some(5));
        assert_eq!(roundtrip.tx_hash, None);
    }

    // -- serve() metered streaming tests --

    #[cfg(feature = "tempo")]
    fn test_channel_state(
        channel_id: &str,
        voucher_amount: u128,
        deposit: u128,
    ) -> crate::protocol::methods::tempo::session_method::ChannelState {
        use crate::protocol::methods::tempo::session_method::ChannelState;
        ChannelState {
            channel_id: channel_id.to_string(),
            chain_id: 42431,
            escrow_contract: "0x5555555555555555555555555555555555555555"
                .parse()
                .unwrap(),
            payer: "0x1111111111111111111111111111111111111111"
                .parse()
                .unwrap(),
            payee: "0x2222222222222222222222222222222222222222"
                .parse()
                .unwrap(),
            token: "0x3333333333333333333333333333333333333333"
                .parse()
                .unwrap(),
            settlement_route: None,
            authorized_signer: "0x4444444444444444444444444444444444444444"
                .parse()
                .unwrap(),
            deposit,
            settled_on_chain: 0,
            highest_voucher_amount: voucher_amount,
            highest_voucher_signature: None,
            spent: 0,
            units: 0,
            finalized: false,
            closing: false,
            pending_close: None,
            close_requested_at: 0,
            created_at: "2025-01-01T00:00:00Z".to_string(),
            opening_commitment: None,
        }
    }

    #[cfg(feature = "tempo")]
    async fn collect_stream(
        mut stream: std::pin::Pin<Box<dyn futures_core::Stream<Item = String> + Send>>,
    ) -> Vec<String> {
        let mut events = Vec::new();
        while let Some(item) = next_item(&mut stream).await {
            events.push(item);
        }
        events
    }

    /// Generator yielding "a" that records whether it was ever polled.
    #[cfg(feature = "tempo")]
    fn tracked_generator() -> (
        std::pin::Pin<Box<dyn futures_core::Stream<Item = String> + Send>>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};

        let polled = std::sync::Arc::new(AtomicBool::new(false));
        let flag = polled.clone();
        let generate = Box::pin(async_stream::stream! {
            flag.store(true, Ordering::SeqCst);
            yield "a".to_string();
        });
        (generate, polled)
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_normalizes_channel_id() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let lower = format!("0x{}", "ab".repeat(32));
        store.insert(&lower, test_channel_state(&lower, 1000, 5000));

        let stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: format!("0x{}", "AB".repeat(32)),
            challenge_id: "ch-test".to_string(),
            tick_cost: 100,
            generate: Box::pin(async_stream::stream! { yield "hello".to_string(); }),
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        let events = collect_stream(stream).await;
        assert_eq!(
            parse_event(&events[0]),
            Some(SseEvent::Message("hello".into()))
        );
        match parse_event(&events[1]) {
            Some(SseEvent::PaymentReceipt(receipt)) => assert_eq!(receipt.channel_id, lower),
            other => panic!("expected a receipt, got: {other:?}"),
        }
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_stops_when_escrow_check_fails() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_escrow";
        store.insert(channel_id, test_channel_state(channel_id, 1000, 5000));

        // The escrow is healthy for the first value only.
        let checks = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = checks.clone();
        let before_charge: crate::protocol::methods::tempo::session_method::StreamCheck =
            std::sync::Arc::new(move |_| {
                let healthy = counter.fetch_add(1, Ordering::SeqCst) == 0;
                Box::pin(async move {
                    if healthy {
                        Ok(())
                    } else {
                        Err(crate::protocol::traits::VerificationError::channel_closed(
                            "channel has a pending close request",
                        ))
                    }
                })
            });

        let stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-test".to_string(),
            tick_cost: 100,
            generate: Box::pin(async_stream::stream! {
                yield "first".to_string();
                yield "must not be delivered".to_string();
            }),
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: Some(before_charge),
        });

        let events = collect_stream(stream).await;
        assert_eq!(events.len(), 2);
        assert_eq!(
            parse_event(&events[0]),
            Some(SseEvent::Message("first".into()))
        );
        assert!(matches!(
            parse_event(&events[1]),
            Some(SseEvent::PaymentReceipt(_))
        ));
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert_eq!(store.get_channel_sync(channel_id).unwrap().spent, 100);
    }

    /// While the stream waits for a voucher it does not re-run the escrow
    /// check on every poll, only once a voucher covers the charge.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_skips_escrow_check_while_waiting_for_voucher() {
        use crate::protocol::methods::tempo::session_method::{
            ChannelState, ChannelStore, InMemoryChannelStore,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_wait";
        store.insert(channel_id, test_channel_state(channel_id, 100, 5000));

        let checks = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = checks.clone();
        let before_charge: crate::protocol::methods::tempo::session_method::StreamCheck =
            std::sync::Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            });

        let store2 = store.clone();
        let handle = tokio::spawn(async move {
            collect_stream(serve(ServeOptions {
                store: store2,
                channel_id: channel_id.to_string(),
                challenge_id: "ch-wait".to_string(),
                tick_cost: 100,
                generate: Box::pin(async_stream::stream! {
                    yield "a".to_string();
                    yield "b".to_string();
                }),
                poll_interval_ms: 5,
                min_voucher_delta: 0,
                before_charge: Some(before_charge),
            }))
            .await
        });

        // "b" waits for a voucher through many poll intervals.
        tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        store
            .update_channel(
                channel_id,
                Box::new(|current: Option<ChannelState>| {
                    Ok(Some(ChannelState {
                        highest_voucher_amount: 200,
                        ..current.unwrap()
                    }))
                }),
            )
            .await
            .unwrap();

        let events = handle.await.unwrap();
        let messages: Vec<_> = events
            .iter()
            .filter_map(|e| match parse_event(e) {
                Some(SseEvent::Message(m)) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(messages, vec!["a", "b"]);
        // One check for "a", one before "b" first tried, one once covered.
        assert_eq!(checks.load(Ordering::SeqCst), 3);
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_balance_sufficient() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_ok";
        // 3 items × tick_cost 100 = 300 needed; voucher has 1000
        store.insert(channel_id, test_channel_state(channel_id, 1000, 5000));

        let gen = Box::pin(async_stream::stream! {
            yield "hello".to_string();
            yield "world".to_string();
            yield "end".to_string();
        });

        let stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-test".to_string(),
            tick_cost: 100,
            generate: gen,
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        let events = collect_stream(stream).await;

        // 3 message events + 1 receipt = 4
        assert_eq!(events.len(), 4);
        for (i, event) in events.iter().enumerate().take(3) {
            assert!(
                event.starts_with("event: message\ndata: "),
                "event {i} should be a message"
            );
        }
        assert_eq!(
            parse_event(&events[0]),
            Some(SseEvent::Message("hello".into()))
        );
        assert_eq!(
            parse_event(&events[1]),
            Some(SseEvent::Message("world".into()))
        );
        assert_eq!(
            parse_event(&events[2]),
            Some(SseEvent::Message("end".into()))
        );

        // Verify receipt
        let receipt_event = parse_event(&events[3]);
        assert!(matches!(receipt_event, Some(SseEvent::PaymentReceipt(_))));
        if let Some(SseEvent::PaymentReceipt(r)) = receipt_event {
            assert_eq!(r.challenge_id, "ch-test");
            assert_eq!(r.channel_id, channel_id);
            assert_eq!(r.accepted_cumulative, "1000");
            assert_eq!(r.spent, "300");
            assert_eq!(r.units, Some(3));
        }

        // Verify store accounting
        let ch = store.get_channel_sync(channel_id).unwrap();
        assert_eq!(ch.spent, 300);
        assert_eq!(ch.units, 3);
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_empty_generator() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_empty";
        store.insert(channel_id, test_channel_state(channel_id, 1000, 5000));

        let gen = Box::pin(async_stream::stream! {
            if false { yield String::new(); }
        });

        let stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-empty".to_string(),
            tick_cost: 100,
            generate: gen,
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        let events = collect_stream(stream).await;

        // Only the final receipt
        assert_eq!(events.len(), 1);
        let receipt_event = parse_event(&events[0]);
        assert!(matches!(receipt_event, Some(SseEvent::PaymentReceipt(_))));
        if let Some(SseEvent::PaymentReceipt(r)) = receipt_event {
            assert_eq!(r.spent, "0");
            assert_eq!(r.units, Some(0));
        }

        let ch = store.get_channel_sync(channel_id).unwrap();
        assert_eq!(ch.spent, 0);
        assert_eq!(ch.units, 0);
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_balance_exhausted_then_topup() {
        use crate::protocol::methods::tempo::session_method::{
            ChannelState, ChannelStore, InMemoryChannelStore,
        };

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_exhaust";
        // Only enough for 2 ticks (200), third will exhaust
        store.insert(channel_id, test_channel_state(channel_id, 200, 5000));

        // Use a channel to control the generator so we can observe intermediate events
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(10);
        let gen = Box::pin(async_stream::stream! {
            while let Some(val) = rx.recv().await {
                yield val;
            }
        });

        let store2 = store.clone();
        let cid = channel_id.to_string();
        let handle = tokio::spawn(async move {
            let stream = serve(ServeOptions {
                store: store2,
                channel_id: cid,
                challenge_id: "ch-exhaust".to_string(),
                tick_cost: 100,
                generate: gen,
                poll_interval_ms: 10,
                min_voucher_delta: 0,
                before_charge: None,
            });
            collect_stream(stream).await
        });

        // Send 2 items that will succeed
        tx.send("a".to_string()).await.unwrap();
        tx.send("b".to_string()).await.unwrap();
        // Send 3rd item — this will trigger need-voucher
        tx.send("c".to_string()).await.unwrap();

        // Wait for need-voucher to be emitted (store spent should be 200)
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

        // Top up: increase highest_voucher_amount
        store
            .update_channel(
                channel_id,
                Box::new(|current: Option<ChannelState>| {
                    let state = current.unwrap();
                    Ok(Some(ChannelState {
                        highest_voucher_amount: 500,
                        ..state
                    }))
                }),
            )
            .await
            .unwrap();

        // Send one more item then close
        tx.send("d".to_string()).await.unwrap();
        drop(tx);

        let events = handle.await.unwrap();

        // Verify event sequence: msg(a), msg(b), need-voucher, msg(c), msg(d), receipt
        let mut messages = Vec::new();
        let mut need_vouchers = Vec::new();
        let mut receipts = Vec::new();
        for e in &events {
            match parse_event(e) {
                Some(SseEvent::Message(m)) => messages.push(m),
                Some(SseEvent::PaymentNeedVoucher(nv)) => need_vouchers.push(nv),
                Some(SseEvent::PaymentReceipt(r)) => receipts.push(r),
                None => {}
            }
        }

        assert_eq!(messages, vec!["a", "b", "c", "d"]);
        assert_eq!(need_vouchers.len(), 1);
        // Verify need-voucher content
        let nv = &need_vouchers[0];
        assert_eq!(nv.channel_id, channel_id);
        assert_eq!(nv.deposit, "5000");

        assert_eq!(receipts.len(), 1);
        let r = &receipts[0];
        assert_eq!(r.challenge_id, "ch-exhaust");
        assert_eq!(r.spent, "400"); // 4 messages × 100
        assert_eq!(r.units, Some(4));
    }

    /// While a stream stays exhausted, neither poll ticks nor channel writes
    /// may repeat the need-voucher event; the next exhaustion asks again.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_need_voucher_once_per_exhaustion() {
        use crate::protocol::methods::tempo::session_method::{
            ChannelState, ChannelStore, InMemoryChannelStore,
        };
        use tokio::time::{timeout, Duration};

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_once";
        store.insert(channel_id, test_channel_state(channel_id, 100, 5000));

        let mut stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-once".to_string(),
            tick_cost: 100,
            generate: Box::pin(async_stream::stream! {
                for value in ["a", "b", "c"] {
                    yield value.to_string();
                }
            }),
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        let accept_voucher = |amount: Option<u128>| {
            store.update_channel(
                channel_id,
                Box::new(move |current: Option<ChannelState>| {
                    let state = current.unwrap();
                    Ok(Some(ChannelState {
                        highest_voucher_amount: amount.unwrap_or(state.highest_voucher_amount),
                        ..state
                    }))
                }),
            )
        };
        let need_voucher = |required: &str, accepted: &str| {
            Some(SseEvent::PaymentNeedVoucher(NeedVoucherEvent {
                channel_id: channel_id.to_string(),
                required_cumulative: required.to_string(),
                accepted_cumulative: accepted.to_string(),
                deposit: "5000".to_string(),
            }))
        };
        let quiet = Duration::from_millis(100);

        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), Some(SseEvent::Message("a".into())));
        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), need_voucher("200", "100"));

        // Ten poll ticks.
        let repeated = timeout(quiet, next_item(&mut stream)).await;
        assert!(repeated.is_err(), "repeated on a poll tick: {repeated:?}");
        // A write that leaves the balance exhausted wakes the stream.
        accept_voucher(None).await.unwrap();
        let repeated = timeout(quiet, next_item(&mut stream)).await;
        assert!(repeated.is_err(), "repeated on a write: {repeated:?}");

        accept_voucher(Some(200)).await.unwrap();
        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), Some(SseEvent::Message("b".into())));
        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), need_voucher("300", "200"));

        accept_voucher(Some(300)).await.unwrap();
        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), Some(SseEvent::Message("c".into())));
        let event = next_item(&mut stream).await.unwrap();
        assert!(matches!(
            parse_event(&event),
            Some(SseEvent::PaymentReceipt(_))
        ));
        assert_eq!(next_item(&mut stream).await, None);
    }

    /// The requested voucher must clear the server's minimum delta as well
    /// as the next tick, otherwise the server rejects the voucher it asked for.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_need_voucher_honours_min_voucher_delta() {
        use crate::protocol::methods::tempo::session_method::{ChannelState, InMemoryChannelStore};

        // accepted 1000, spent 950, tick 75: the next tick needs 1025.
        for (min_voucher_delta, required) in [(0, "1025"), (10, "1025"), (10_000, "11000")] {
            let store = std::sync::Arc::new(InMemoryChannelStore::new());
            let channel_id = "0xchannel_min_delta";
            store.insert(
                channel_id,
                ChannelState {
                    spent: 950,
                    ..test_channel_state(channel_id, 1000, 50_000)
                },
            );

            let mut stream = serve(ServeOptions {
                store,
                channel_id: channel_id.to_string(),
                challenge_id: "ch-min-delta".to_string(),
                tick_cost: 75,
                generate: Box::pin(async_stream::stream! { yield "a".to_string(); }),
                poll_interval_ms: 10,
                min_voucher_delta,
                before_charge: None,
            });

            match parse_event(&next_item(&mut stream).await.unwrap()) {
                Some(SseEvent::PaymentNeedVoucher(event)) => {
                    assert_eq!(event.required_cumulative, required);
                    assert_eq!(event.accepted_cumulative, "1000");
                }
                other => panic!("expected a need-voucher event, got: {other:?}"),
            }
        }
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_deduct_accounting() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_accounting";
        store.insert(channel_id, test_channel_state(channel_id, 10_000, 50_000));

        let gen = Box::pin(async_stream::stream! {
            for i in 0..5 {
                yield format!("item-{i}");
            }
        });

        let stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-acc".to_string(),
            tick_cost: 250,
            generate: gen,
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        let events = collect_stream(stream).await;

        // 5 messages + 1 receipt
        assert_eq!(events.len(), 6);

        // Verify final store state: 5 × 250 = 1250 spent, 5 units
        let ch = store.get_channel_sync(channel_id).unwrap();
        assert_eq!(ch.spent, 1250);
        assert_eq!(ch.units, 5);

        // Verify receipt matches
        if let Some(SseEvent::PaymentReceipt(r)) = parse_event(&events[5]) {
            assert_eq!(r.spent, "1250");
            assert_eq!(r.units, Some(5));
            assert_eq!(r.accepted_cumulative, "10000");
        } else {
            panic!("last event should be a receipt");
        }
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_finalized_channel_emits_receipt() {
        use crate::protocol::methods::tempo::session_method::{
            ChannelState, ChannelStore, InMemoryChannelStore,
        };

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_finalized";
        // Enough balance for several ticks, but channel starts un-finalized
        store.insert(channel_id, test_channel_state(channel_id, 1000, 5000));

        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(10);
        let gen = Box::pin(async_stream::stream! {
            while let Some(val) = rx.recv().await {
                yield val;
            }
        });

        let store2 = store.clone();
        let cid = channel_id.to_string();
        let handle = tokio::spawn(async move {
            let stream = serve(ServeOptions {
                store: store2,
                channel_id: cid,
                challenge_id: "ch-fin".to_string(),
                tick_cost: 100,
                generate: gen,
                poll_interval_ms: 10,
                min_voucher_delta: 0,
                before_charge: None,
            });
            collect_stream(stream).await
        });

        // Send 2 items that succeed
        tx.send("a".to_string()).await.unwrap();
        tx.send("b".to_string()).await.unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Finalize the channel
        store
            .update_channel(
                channel_id,
                Box::new(|current: Option<ChannelState>| {
                    let state = current.unwrap();
                    Ok(Some(ChannelState {
                        finalized: true,
                        ..state
                    }))
                }),
            )
            .await
            .unwrap();

        // Send another item — deduction should hit ChannelClosed
        tx.send("c".to_string()).await.unwrap();
        // Give the stream time to process and terminate
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
        drop(tx);

        let events = handle.await.unwrap();

        // Should have: msg(a), msg(b), receipt (stream stops before emitting "c")
        let message_count = events
            .iter()
            .filter(|e| matches!(parse_event(e), Some(SseEvent::Message(_))))
            .count();
        assert_eq!(message_count, 2, "only 2 messages before finalization");

        // Last event must be a receipt
        let last = events.last().expect("should have at least one event");
        match parse_event(last) {
            Some(SseEvent::PaymentReceipt(r)) => {
                assert_eq!(r.challenge_id, "ch-fin");
                assert_eq!(r.channel_id, channel_id);
                assert_eq!(r.spent, "200"); // 2 × 100
                assert_eq!(r.units, Some(2));
            }
            other => panic!("last event should be a receipt, got: {other:?}"),
        }
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_missing_channel_stops() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;

        let (generate, polled) = tracked_generator();

        let stream = serve(ServeOptions {
            store: std::sync::Arc::new(InMemoryChannelStore::new()),
            channel_id: "0xchannel_missing".to_string(),
            challenge_id: "ch-missing".to_string(),
            tick_cost: 100,
            generate,
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        // No voucher can create the channel, so the stream must end instead of polling.
        let events =
            tokio::time::timeout(tokio::time::Duration::from_secs(2), collect_stream(stream))
                .await
                .expect("stream must terminate when the channel does not exist");
        assert!(events.is_empty(), "unexpected events: {events:?}");
        assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A channel that is already closed gets its receipt without the
    /// generator being started.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_closed_channel_never_polls_generator() {
        use crate::protocol::methods::tempo::session_method::{ChannelState, InMemoryChannelStore};

        let channel_id = "0xchannel_closed";
        let open = test_channel_state(channel_id, 1000, 5000);
        for state in [
            ChannelState {
                finalized: true,
                ..open.clone()
            },
            ChannelState {
                closing: true,
                ..open.clone()
            },
            ChannelState {
                close_requested_at: 1,
                ..open
            },
        ] {
            let store = std::sync::Arc::new(InMemoryChannelStore::new());
            store.insert(channel_id, state);
            let (generate, polled) = tracked_generator();

            let events = collect_stream(serve(ServeOptions {
                store,
                channel_id: channel_id.to_string(),
                challenge_id: "ch-closed".to_string(),
                tick_cost: 100,
                generate,
                poll_interval_ms: 10,
                min_voucher_delta: 0,
                before_charge: None,
            }))
            .await;

            assert_eq!(events.len(), 1, "unexpected events: {events:?}");
            assert!(matches!(
                parse_event(&events[0]),
                Some(SseEvent::PaymentReceipt(receipt)) if receipt.spent == "0"
            ));
            assert!(!polled.load(std::sync::atomic::Ordering::SeqCst));
        }
    }

    /// The generator is only started once the channel can pay for the first
    /// value.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_exhausted_channel_polls_generator_after_voucher() {
        use crate::protocol::methods::tempo::session_method::{
            ChannelState, ChannelStore, InMemoryChannelStore,
        };
        use std::sync::atomic::Ordering;
        use tokio::time::{timeout, Duration};

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_unfunded";
        store.insert(channel_id, test_channel_state(channel_id, 50, 5000));
        let (generate, polled) = tracked_generator();

        let mut stream = serve(ServeOptions {
            store: store.clone(),
            channel_id: channel_id.to_string(),
            challenge_id: "ch-unfunded".to_string(),
            tick_cost: 100,
            generate,
            poll_interval_ms: 10,
            min_voucher_delta: 0,
            before_charge: None,
        });

        match parse_event(&next_item(&mut stream).await.unwrap()) {
            Some(SseEvent::PaymentNeedVoucher(event)) => {
                assert_eq!(event.required_cumulative, "100");
                assert_eq!(event.accepted_cumulative, "50");
            }
            other => panic!("expected a need-voucher event, got: {other:?}"),
        }
        let waiting = timeout(Duration::from_millis(100), next_item(&mut stream)).await;
        assert!(waiting.is_err(), "unexpected event: {waiting:?}");
        assert!(!polled.load(Ordering::SeqCst));

        store
            .update_channel(
                channel_id,
                Box::new(|current: Option<ChannelState>| {
                    Ok(current.map(|state| ChannelState {
                        highest_voucher_amount: 100,
                        ..state
                    }))
                }),
            )
            .await
            .unwrap();

        let event = next_item(&mut stream).await.unwrap();
        assert_eq!(parse_event(&event), Some(SseEvent::Message("a".into())));
        assert!(polled.load(Ordering::SeqCst));
        let event = next_item(&mut stream).await.unwrap();
        assert!(matches!(
            parse_event(&event),
            Some(SseEvent::PaymentReceipt(receipt)) if receipt.spent == "100"
        ));
        assert_eq!(next_item(&mut stream).await, None);
    }

    /// Two streams on one channel race for the same balance: the deduction
    /// is atomic, so only one of them delivers and the other asks for a
    /// voucher.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_serve_two_streams_share_one_balance() {
        use crate::protocol::methods::tempo::session_method::InMemoryChannelStore;
        use tokio::time::{timeout, Duration};

        let store = std::sync::Arc::new(InMemoryChannelStore::new());
        let channel_id = "0xchannel_shared";
        // Enough for one tick.
        store.insert(channel_id, test_channel_state(channel_id, 100, 5000));

        let mut senders = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(1);
            senders.push(tx);
            streams.push(serve(ServeOptions {
                store: store.clone(),
                channel_id: channel_id.to_string(),
                challenge_id: "ch-shared".to_string(),
                tick_cost: 100,
                generate: Box::pin(async_stream::stream! {
                    while let Some(value) = rx.recv().await {
                        yield value;
                    }
                }),
                poll_interval_ms: 10,
                min_voucher_delta: 0,
                before_charge: None,
            }));
        }

        // Both streams see the balance and wait for their generator.
        for stream in &mut streams {
            let waiting = timeout(Duration::from_millis(50), next_item(stream)).await;
            assert!(waiting.is_err(), "unexpected event: {waiting:?}");
        }
        for tx in &senders {
            tx.send("a".to_string()).await.unwrap();
        }

        let mut events = Vec::new();
        for stream in &mut streams {
            events.push(parse_event(&next_item(stream).await.unwrap()));
        }
        assert_eq!(events[0], Some(SseEvent::Message("a".into())));
        assert!(
            matches!(events[1], Some(SseEvent::PaymentNeedVoucher(_))),
            "unexpected event: {:?}",
            events[1]
        );
        assert_eq!(store.get_channel_sync(channel_id).unwrap().spent, 100);
    }

    #[test]
    fn test_need_voucher_event_serialization() {
        let event = NeedVoucherEvent {
            channel_id: "0xabc".into(),
            required_cumulative: "2000000".into(),
            accepted_cumulative: "1000000".into(),
            deposit: "5000000".into(),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("\"channelId\":\"0xabc\""));
        assert!(json.contains("\"requiredCumulative\":\"2000000\""));
        assert!(json.contains("\"acceptedCumulative\":\"1000000\""));
        assert!(json.contains("\"deposit\":\"5000000\""));

        let roundtrip: NeedVoucherEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.channel_id, "0xabc");
        assert_eq!(roundtrip.required_cumulative, "2000000");
    }
}
