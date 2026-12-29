<br>
<br>

<p align="center">
  <a href="https://mpp.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/tempoxyz/mpp/refs/heads/main/public/lockup-light.svg">
      <img alt="Machine Payments Protocol" src="https://raw.githubusercontent.com/tempoxyz/mpp/refs/heads/main/public/lockup-dark.svg" width="auto" height="120">
    </picture>
  </a>
</p>

<br>
<br>

# mpp

Rust SDK for the [**Machine Payments Protocol**](https://mpp.dev)

[![Website](https://img.shields.io/badge/website-mpp.dev-black)](https://mpp.dev)
[![Docs](https://img.shields.io/badge/docs-mpp.dev-blue)](https://mpp.dev/sdk/rust)
[![Crates.io](https://img.shields.io/crates/v/mpp.svg)](https://crates.io/crates/mpp)
[![License](https://img.shields.io/crates/l/mpp.svg)](LICENSE-MIT)

[MPP](https://mpp.dev/) (the Machine Payments Protocol) is an open standard for machine-to-machine payments, co-authored by [Tempo](https://tempo.com/) and [Stripe](https://stripe.com/). Paying for a resource over HTTP typically requires API keys, billing accounts, or checkout flows set up ahead of time. MPP lets any client, including an AI agent, an app, or a person, pay as part of the HTTP exchange using the native [`402 Payment Required` response](https://mpp.dev/protocol/http-402).

This crate is the [Rust SDK](https://mpp.dev/sdk/rust) for MPP. It supports developers building either side of a paid HTTP exchange: servers that charge for access with Tempo or Stripe, and clients that automatically handle 402 payment challenges. Typical scenarios include gating an API behind per-call payments or building an agent that pays for tools or data as it works. See the [quickstart](https://mpp.dev/quickstart) for server and client patterns.

## MPP SDKs

MPP has official SDKs in multiple languages:

| Language | Repository |
|----------|------------|
| Rust | `mpp-rs` (this repository) |
| Go | [`tempoxyz/mpp-go`](https://github.com/tempoxyz/mpp-go) |
| Python | [`tempoxyz/pympp`](https://github.com/tempoxyz/pympp) |
| TypeScript | [`wevm/mppx`](https://github.com/wevm/mppx) |
| Ruby | [`stripe/mpp-rb`](https://github.com/stripe/mpp-rb) |

## Install

The default build only selects reqwest's TLS backend. Turn on the [features](#feature-flags) for what you build:

```bash
# Axum server that charges with Tempo
cargo add mpp --features tempo,server,axum
cargo add axum serde_json
cargo add tokio --features full

# Client that pays Tempo charges
cargo add mpp --features tempo,client
cargo add reqwest
cargo add tokio --features full

# Both sides in one crate
cargo add mpp --features tempo,client,server,axum
```

The `tempo` feature pulls in [Alloy](https://github.com/alloy-rs/alloy), so the first build compiles several hundred crates and can take a few minutes.

## Quick Start

### Server (Axum + Tempo)

Features: `tempo,server,axum`. `GET /resource` costs 0.1 OUSD on Tempo testnet, and `recipient` is the address that receives payments. The server signs Challenges with `MPP_SECRET_KEY`, which must be at least 32 bytes:

```bash
export MPP_SECRET_KEY=$(openssl rand -hex 32)
```

```rust
use axum::{routing::get, Json, Router};
use mpp::protocol::methods::tempo::OUSD;
use mpp::server::axum::{ChargeConfig, MppCharge, WithReceipt};
use mpp::server::{tempo, Mpp, TempoConfig};
use serde_json::{json, Value};

// The price of one request, in OUSD.
struct Price;

impl ChargeConfig for Price {
    fn amount() -> &'static str {
        "0.1"
    }
}

// MppCharge returns the 402 Challenge until the request carries a valid Credential.
// WithReceipt adds the Payment-Receipt header to the response.
async fn resource(charge: MppCharge<Price>) -> WithReceipt<Json<Value>> {
    WithReceipt {
        body: Json(json!({ "data": "..." })),
        receipt: charge.receipt,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Reads MPP_SECRET_KEY from the environment.
    let mpp = Mpp::create(
        tempo(TempoConfig {
            recipient: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", // Your address
        })
        .chain_id(42431) // Tempo testnet (Moderato)
        .currencies([OUSD])
        .rpc_url("https://rpc.moderato.tempo.xyz")
        // Charges need a replay store. In-memory is for development: production
        // passes a store every instance shares with .store(...).
        .memory_store(),
    )?;

    let app = Router::new()
        .route("/resource", get(resource))
        .with_state(mpp);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("Listening on http://localhost:3000");
    axum::serve(listener, app).await?;
    Ok(())
}
```

The extractors read the `Mpp` from the router state. If your router has its own state type, keep an `Arc<dyn ChargeChallenger>` in it and implement `FromRef<YourState>` for `Arc<dyn ChargeChallenger>`.

### Server (Tempo, without a framework)

Features: `tempo,server`. `charge` issues Challenges and `verify_charge` checks a Credential, for servers that build their own `402` responses:

```rust
use mpp::server::{Mpp, tempo, TempoConfig};

let mpp = Mpp::create(
    tempo(TempoConfig {
        recipient: "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
    })
    .memory_store(), // development; production shares a store with .store(...)
)?;

// No Authorization header: answer 402 with one WWW-Authenticate header per Challenge.
let challenges = mpp.charge("1")?; // OUSD, then USDC.e on mainnet

// Authorization: Payment ... header present: verify it for the same amount.
let credential = mpp::parse_authorization(authorization_header)?;
let receipt = mpp.verify_charge(&credential, "1").await?;
```

Charges refuse to issue or verify until you choose where replay claims are kept: `.store(shared)` for a backend every instance shares, `.memory_store()` for development and tests, or `.without_store()` (Tempo) when something else rejects replays.

### Server (Stripe)

Features: `stripe,server`.

```rust
use mpp::server::{Mpp, stripe, StripeConfig};

let mpp = Mpp::create_stripe(
    stripe(StripeConfig {
        secret_key: "sk_test_...",
        network_id: "internal",
        payment_method_types: &["card"],
        currency: "usd",
        decimals: 2,
    })
    .memory_store(), // development; production shares a store with .store(...)
)?;

let challenge = mpp.stripe_charge("1")?;
let receipt = mpp.stripe_verify_charge(&credential, "1").await?;
```

`verify_charge` and `stripe_verify_charge` take the amount the route charges and reject a credential that was issued for a different amount, so a payment for a cheap route cannot be replayed on an expensive one served by the same `Mpp`. `broadcast_credential` skips that comparison: it accepts any challenge the `Mpp` issued, which is only safe when all of them are interchangeable.

The Axum `MppCharge` extractors can use the incoming HTTP request hostname as the challenge realm, as in mppx, and verify credentials against that same hostname. Configure `.trusted_hosts(["api.example.com"])` with the public hostnames your server accepts before enabling this behavior: clients control the HTTP `Host` header, so unlisted hosts continue to use the configured or environment-detected realm. An explicit `.realm(...)` or `MPP_REALM` overrides the request hostname. Direct `Mpp::charge` calls have no HTTP request and continue to use the configured or environment-detected realm; set it to the public hostname when accepting zero-amount Tempo proofs from clients that check the request origin.

If the endpoint already uses `Authorization` (API keys, Bearer tokens), create the server with `requires_auth(true)`. Challenges then advertise `header="Payment-Authorization"`. The reqwest `send_with_payment` and `PaymentMiddleware` APIs reject those challenges before paying: they accept caller-owned clients and cannot enforce a safe redirect policy for the custom credential header. Use a transport that sends credential-bearing requests with redirects disabled until these APIs support a verified redirect-safe client.

```rust
let mpp = Mpp::create(tempo(config).requires_auth(true))?;
```

### Client (Tempo)

Features: `tempo,client`. `send_with_payment` answers a `402` by paying one of its Challenges and retrying the request. This client pays the [paid ping demo](https://mpp.dev/api/ping/paid) (0.1 pathUSD on Tempo testnet) with the key in `MPP_PRIVATE_KEY`; to pay the server above, change the URL to `http://localhost:3000/resource`:

```rust
use mpp::client::{Fetch, ReceiptExt, TempoProvider};
use mpp::protocol::methods::tempo::{OUSD, PATH_USD};
use mpp::{Amount, PrivateKeySigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A hex private key, with or without 0x.
    let signer: PrivateKeySigner = std::env::var("MPP_PRIVATE_KEY")?.parse()?;
    let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")? // Tempo testnet (Moderato)
        .with_currencies([OUSD, PATH_USD]) // Stablecoins this client pays with
        .with_max_charge(Amount::parse_units("0.10", 6)?); // Pay at most 0.10 per request

    let response = reqwest::Client::new()
        .get("https://mpp.dev/api/ping/paid")
        // TempoProvider advertises tempo/charge; set an Accept-Payment header to override.
        .send_with_payment(&provider)
        .await?;

    println!("Status: {}", response.status());
    if let Some(receipt) = response.payment_receipt() {
        println!("Reference: {}", receipt?.reference);
    }
    println!("Body: {}", response.text().await?);
    Ok(())
}
```

Fund the payer's address on the Moderato testnet with the [faucet](https://tempo.com/developers/docs/quickstart/faucet), or from the command line with [Foundry](https://getfoundry.sh):

```bash
cast rpc tempo_fundAddress <address> --rpc-url https://rpc.moderato.tempo.xyz
```

To pay from every request a reqwest client sends, add the `middleware` feature and `cargo add reqwest-middleware`, then wrap the client in `PaymentMiddleware`:

```rust
use mpp::client::{PaymentMiddleware, TempoProvider};
use mpp::PrivateKeySigner;
use reqwest_middleware::ClientBuilder;

let signer: PrivateKeySigner = std::env::var("MPP_PRIVATE_KEY")?.parse()?;
let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?;
let client = ClientBuilder::new(reqwest::Client::new())
    .with(PaymentMiddleware::new(provider))
    .build();

// The provider advertises tempo/charge; an Accept-Payment header on a request overrides it.
let resp = client.get("http://localhost:3000/resource").send().await?;
```

### Client (Stripe)

Features: `stripe,client`.

```rust
use mpp::client::{Fetch, StripeProvider};
use mpp::protocol::methods::stripe::CreateTokenResult;

let provider = StripeProvider::new(|params| {
    Box::pin(async move {
        // Proxy SPT creation through your backend (requires Stripe secret key)
        let resp = reqwest::Client::new()
            .post("https://my-server.com/api/create-spt")
            .json(&params)
            .send().await?.json::<serde_json::Value>().await?;
        Ok(CreateTokenResult::from(resp["spt"].as_str().unwrap().to_string()))
    })
});

let resp = reqwest::Client::new()
    .get("https://api.example.com/paid")
    .send_with_payment(&provider)
    .await?;
```

### WebSocket

Features: `ws` and a payment method such as `tempo`.

```rust
use mpp::server::ws::{WsMessage, WsResponse};

// Server: parse incoming WS message, send challenge/receipt
let msg: WsMessage = serde_json::from_str(&text)?;
if let WsMessage::Credential { credential } = msg {
    let parsed = mpp::parse_authorization(&credential)?;
    let receipt = mpp.verify_charge(&parsed, "0.01").await?; // the amount this socket charges
    let resp = WsResponse::Receipt {
        receipt: serde_json::to_value(&receipt)?,
    };
    socket.send(resp.to_text()).await;
}

// Client: detect challenge, send credential
let msg: mpp::client::ws::WsServerMessage = serde_json::from_str(&text)?;
if let WsServerMessage::Challenge { challenge, .. } = msg {
    let cred_msg = serde_json::json!({
        "type": "credential",
        "credential": auth_string,
    });
    ws.send(cred_msg.to_string()).await;
}
```

WSS (WebSocket Secure) is handled at the connection layer. The transport itself is protocol-agnostic. On the server, terminate TLS via a reverse proxy (nginx, Cloudflare) or use `axum-server` with rustls. On the client, `tokio-tungstenite` supports `wss://` URLs via its `native-tls` or `rustls` features:

```toml
tokio-tungstenite = { version = "0.26", features = ["rustls-tls-webpki-roots"] }
```

## Feature Flags

| Feature | Description |
|---------|-------------|
| `client` | Client-side payment providers (`PaymentProvider` trait, `Fetch` extension) |
| `server` | Server-side payment verification (`ChargeMethod` trait) |
| `tempo` | [Tempo](https://tempo.com) blockchain support (includes `evm`) |
| `stripe` | [Stripe](https://stripe.com) payment support via SPTs |
| `evm` | Shared EVM utilities (Address, U256, parsing) |
| `middleware` | reqwest-middleware support with `PaymentMiddleware` (implies `client`) |
| `tower` | Tower middleware for server-side integration |
| `axum` | Axum extractor support for server-side convenience |
| `ws` | WebSocket transport for bidirectional session payments |
| `utils` | Hex/random utilities for development and testing |

## Payment Methods

MPP supports multiple [payment methods](https://mpp.dev/payment-methods) through one protocol: [Tempo](https://mpp.dev/payment-methods/tempo), [Stripe](https://mpp.dev/payment-methods/stripe), [Lightning](https://mpp.dev/payment-methods/lightning), [Card](https://mpp.dev/payment-methods/card), and [custom methods](https://mpp.dev/payment-methods/custom). The server advertises which methods it accepts, and the client chooses which one to pay with. This SDK implements Tempo (charge and session intents) and Stripe (charge intent via Shared Payment Tokens).

## Protocol

Built on the ["Payment" HTTP Authentication Scheme](https://paymentauth.org/). The source specifications are maintained in [`tempoxyz/mpp-specs`](https://github.com/tempoxyz/mpp-specs). See [mpp.dev/protocol](https://mpp.dev/protocol) for the protocol overview or [paymentauth.org](https://paymentauth.org/) for the wire format.

## Contributing

```
git clone https://github.com/tempoxyz/mpp-rs
cd mpp-rs
cargo test
```

## Security

See [`SECURITY.md`](./SECURITY.md) for reporting vulnerabilities.

## License

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT License](./LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in these crates by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.

### Payment policy and store migration

HTTP payment helpers default to `AcceptPaymentPolicy::Always`, as mppx does outside a browser: the provider advertises the methods it supports (`tempo/charge` for `TempoProvider`) on requests that set no `Accept-Payment` header, and a header the request sets wins. Reqwest client default headers cannot be inspected by middleware, so the provider's header overrides them. A request-level `q=0` remains an opt-out. `Explicit` pays only requests that carry their own preference, and `Disabled` prevents all automatic payment, even with an explicit header. Origin policies authorize automatic payment only for matching origins unless a request supplies its own preference.

`ChannelStoreAdapter` and charge replay protection take an `AtomicStore`. Implement `AtomicStore::update_raw` as a transaction or conditional write shared by every client using the backend; a read followed by a write is unsafe. `MemoryStore`, `FileStore` and `SqlStore` implement it. A custom store whose `update_raw` returns `StoreError::AtomicUnsupported` fails closed on channel updates. Concurrent conflicts fail before resource delivery and must be retried against fresh state.

An unconfirmed channel open must be reconciled through a valid receipt or the session recovery flow before increasing its voucher authorization. Cancellation preserves the channel descriptor and durable balance for recovery; it does not erase potentially funded state.

Pending session opens retain their original authorized cumulative amount across
retries and Rust SQLite-store restarts. A retry can resubmit that amount; it cannot
increase it until a matching payment receipt or validated recovery snapshot is
accepted. For native sessions, `bootstrap` can reconcile a matching server
snapshot. Streaming voucher increases and top-ups are refused while an opening
is unresolved. Retain the channel descriptor and use `close` to recover a funded
channel if the server cannot reconcile it. Do not share an unresolved channel
with older SDK versions that do not preserve the pending-open marker.
