//! A local forward proxy that pays for `402 Payment Required` responses.
//!
//! [`ForwardProxy`] lets programs that know nothing about MPP, such as `curl`,
//! pay for MPP services. Point them at the proxy with the variables from
//! [`ForwardProxy::environment`]: the proxy then terminates TLS for the origins
//! its [`AcceptPaymentPolicy`] allows, with certificates from its own
//! certificate authority, pays any `402` challenge with the provider for that
//! origin, retries the request and streams the response back. Every other host
//! passes through an untouched `CONNECT` tunnel.

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full, StreamBody};
use hyper::{
    body::Incoming,
    header::{
        HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST, PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
    },
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
    upgrade::Upgraded,
    HeaderMap, Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use reqwest::Url;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tokio_rustls::{
    rustls::{
        crypto::CryptoProvider,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

use super::{
    send_with_exchange, AcceptPaymentPolicy, ClientEvent, ClientEvents, FlowError,
    PaymentEventFuture, PaymentFailedContext, PaymentProvider, DEFAULT_MAX_PAYMENT_RETRIES,
};
use crate::error::{MppError, ResultExt};

type Body = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

type Providers<P> = Box<dyn Fn(&Url) -> Result<P, String> + Send + Sync>;

/// Most payment events the proxy answers at once across all origins. Each
/// origin also answers only one at a time, shared by all of its streams.
const MAX_EVENT_WORK: usize = 16;

/// Longest a payment event holds its stream, queue time included, and longest
/// its work holds its permits once it starts. Work still waiting or running
/// then goes on without the stream, so a slow origin never freezes a stream
/// for longer than this.
const EVENT_WORK_DEADLINE: Duration = Duration::from_secs(30);

/// Headers that describe one connection rather than the request (RFC 9110
/// section 7.6.1), plus the legacy `Proxy-Connection`.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A local HTTP forward proxy that pays for `402 Payment Required` responses.
///
/// [`bind`](Self::bind) takes a loopback port and generates a certificate
/// authority that lives only in this process. [`spawn`](Self::spawn) writes it,
/// with the system's trusted roots, to a PEM bundle and starts the proxy. Give
/// child processes [`environment`](Self::environment) once `spawn` returns.
///
/// Loading the system's roots is the slow step (about 150 ms on macOS), so
/// `bind` leaves it to `spawn`: a caller learns the environment at once and
/// can run `spawn` off its startup path.
///
/// Clients authenticate with a random token carried in the proxy URL, so other
/// local users cannot spend through the proxy.
pub struct ForwardProxy<P> {
    listener: std::net::TcpListener,
    address: SocketAddr,
    token: String,
    certificates: PathBuf,
    root: CertificateDer<'static>,
    authority: CertificateAuthority,
    providers: Providers<P>,
    events: ClientEvents,
    bypass: Vec<String>,
}

impl<P: PaymentProvider + 'static> ForwardProxy<P> {
    /// Bind a proxy on a free loopback port that pays with the provider
    /// `providers` returns for each origin. Each origin's provider is created
    /// once, on its first request.
    ///
    /// A rustls [`CryptoProvider`] must be installed as the process default.
    pub fn bind<E: std::fmt::Display>(
        providers: impl Fn(&Url) -> Result<P, E> + Send + Sync + 'static,
    ) -> Result<Self, MppError> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let (authority, root) = CertificateAuthority::generate()?;
        let certificates =
            std::env::temp_dir().join(format!("mpp-forward-proxy-{}.pem", std::process::id()));
        Ok(Self {
            listener,
            address,
            token: uuid::Uuid::new_v4().simple().to_string(),
            certificates,
            root,
            authority,
            providers: Box::new(move |url| providers(url).map_err(|error| error.to_string())),
            events: ClientEvents::default(),
            bypass: Vec::new(),
        })
    }

    /// Hosts that clients reach directly instead of through the proxy, such as
    /// endpoints the process already pays for itself.
    #[must_use]
    pub fn bypass(mut self, hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.bypass.extend(hosts.into_iter().map(Into::into));
        self
    }

    /// Payment lifecycle events for every request the proxy pays.
    #[must_use]
    pub fn events(mut self, events: ClientEvents) -> Self {
        self.events = events;
        self
    }

    /// The loopback address the proxy listens on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The PEM bundle of the proxy's certificate authority and the system's
    /// trusted roots, which [`spawn`](Self::spawn) writes.
    pub fn certificates(&self) -> &Path {
        &self.certificates
    }

    /// Environment variables that route a process's HTTP clients through the
    /// proxy and make them trust its certificates: the `HTTP_PROXY` and
    /// `HTTPS_PROXY` family, `NO_PROXY` extended with loopback and the bypassed
    /// hosts, `NODE_USE_ENV_PROXY` for Node.js's built-in clients, and
    /// `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` and
    /// `NODE_EXTRA_CA_CERTS` pointing at [`certificates`](Self::certificates),
    /// which exists once [`spawn`](Self::spawn) returns.
    pub fn environment(&self) -> Vec<(&'static str, String)> {
        let proxy = format!("http://mpp:{}@{}", self.token, self.address);
        let mut bypass: Vec<String> = ["NO_PROXY", "no_proxy"]
            .into_iter()
            .filter_map(|name| std::env::var(name).ok())
            .flat_map(|hosts| {
                hosts
                    .split(',')
                    .map(|host| host.trim().to_owned())
                    .collect::<Vec<_>>()
            })
            .chain(["localhost", "127.0.0.1", "::1"].map(String::from))
            .chain(self.bypass.iter().cloned())
            .filter(|host| !host.is_empty())
            .collect();
        bypass.sort();
        bypass.dedup();
        let bypass = bypass.join(",");
        let certificates = self.certificates.display().to_string();
        vec![
            ("HTTP_PROXY", proxy.clone()),
            ("HTTPS_PROXY", proxy.clone()),
            ("http_proxy", proxy.clone()),
            ("https_proxy", proxy),
            ("NO_PROXY", bypass.clone()),
            ("no_proxy", bypass),
            ("NODE_USE_ENV_PROXY", "1".to_owned()),
            ("SSL_CERT_FILE", certificates.clone()),
            ("CURL_CA_BUNDLE", certificates.clone()),
            ("REQUESTS_CA_BUNDLE", certificates.clone()),
            ("NODE_EXTRA_CA_CERTS", certificates),
        ]
    }

    /// Write the [`certificates`](Self::certificates) bundle, then serve the
    /// proxy on a dedicated thread with its own Tokio runtime.
    ///
    /// Connections queue until `policy` resolves; it decides which origins the
    /// proxy intercepts and pays, for example
    /// [`AcceptPaymentPolicy::Origins`] with the services from
    /// [`directory::service_urls`](super::directory::service_urls).
    pub fn spawn(
        self,
        policy: impl Future<Output = AcceptPaymentPolicy> + Send + 'static,
    ) -> Result<(), MppError> {
        let native = rustls_native_certs::load_native_certs();
        if native.certs.is_empty() {
            return Err(MppError::InvalidConfig(format!(
                "no trusted root certificates to bundle with the proxy's: {:?}",
                native.errors
            )));
        }
        let bundle: String = std::iter::once(&self.root)
            .chain(&native.certs)
            .map(|certificate| pem(certificate))
            .collect();
        std::fs::write(&self.certificates, bundle)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        self.listener.set_nonblocking(true)?;
        let listener = {
            let _runtime = runtime.enter();
            tokio::net::TcpListener::from_std(self.listener)?
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .build()
            .mpp_http("failed to build the proxy's HTTP client")?;
        let authorization = HeaderValue::from_str(&format!(
            "Basic {}",
            STANDARD.encode(format!("mpp:{}", self.token))
        ))
        .mpp_config("invalid proxy credentials")?;
        let (authority, providers, events) = (self.authority, self.providers, self.events);
        std::thread::Builder::new()
            .name("mpp-forward-proxy".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let proxy = Arc::new(Proxy {
                        client,
                        policy: policy.await,
                        events,
                        authorization,
                        authority,
                        providers,
                        paying: Mutex::default(),
                        origin_work: Mutex::default(),
                        event_work: Arc::new(Semaphore::new(MAX_EVENT_WORK)),
                        event_deadline: EVENT_WORK_DEADLINE,
                    });
                    loop {
                        let Ok((stream, _)) = listener.accept().await else {
                            continue;
                        };
                        let proxy = proxy.clone();
                        tokio::spawn(async move {
                            let service = service_fn(move |request| {
                                let proxy = proxy.clone();
                                async move { Ok::<_, Infallible>(proxy.handle(request).await) }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .with_upgrades()
                                .await;
                        });
                    }
                })
            })?;
        Ok(())
    }
}

struct Proxy<P> {
    client: reqwest::Client,
    policy: AcceptPaymentPolicy,
    events: ClientEvents,
    authorization: HeaderValue,
    authority: CertificateAuthority,
    providers: Providers<P>,
    paying: Mutex<HashMap<String, P>>,
    /// One permit per paying origin: its streams answer payment events in turn.
    origin_work: Mutex<HashMap<String, Arc<Semaphore>>>,
    event_work: Arc<Semaphore>,
    event_deadline: Duration,
}

impl<P: PaymentProvider + 'static> Proxy<P> {
    async fn handle(self: Arc<Self>, mut request: Request<Incoming>) -> Response<Body> {
        let authorized = request
            .headers()
            .get(PROXY_AUTHORIZATION)
            .is_some_and(|value| bool::from(value.as_bytes().ct_eq(self.authorization.as_bytes())));
        if !authorized {
            let mut response = respond(
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "proxy authentication required",
            );
            response.headers_mut().insert(
                PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"mpp\""),
            );
            return response;
        }
        if request.method() != Method::CONNECT {
            return match Url::parse(&request.uri().to_string()) {
                Ok(url) if url.scheme() == "http" => self.forward(request, url).await,
                _ => respond(
                    StatusCode::BAD_REQUEST,
                    "expected CONNECT or an absolute http:// URL",
                ),
            };
        }
        let Some(authority) = request.uri().authority().cloned() else {
            return respond(StatusCode::BAD_REQUEST, "CONNECT needs host:port");
        };
        let upgrade = hyper::upgrade::on(&mut request);
        let intercept =
            Url::parse(&format!("https://{authority}/")).is_ok_and(|url| self.policy.allows(&url));
        if intercept {
            tokio::spawn(async move {
                if let Ok(upgraded) = upgrade.await {
                    self.intercept(upgraded, authority).await;
                }
            });
            return Response::new(empty());
        }
        match tokio::net::TcpStream::connect(authority.as_str()).await {
            Ok(mut server) => {
                tokio::spawn(async move {
                    if let Ok(upgraded) = upgrade.await {
                        let _ =
                            tokio::io::copy_bidirectional(&mut TokioIo::new(upgraded), &mut server)
                                .await;
                    }
                });
                Response::new(empty())
            }
            Err(error) => respond(StatusCode::BAD_GATEWAY, &format!("{authority}: {error}")),
        }
    }

    async fn intercept(self: Arc<Self>, upgraded: Upgraded, authority: Authority) {
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let Ok(config) = self.authority.server_config(host) else {
            return;
        };
        let Ok(stream) = TlsAcceptor::from(config)
            .accept(TokioIo::new(upgraded))
            .await
        else {
            return;
        };
        let service = service_fn(move |request: Request<Incoming>| {
            let proxy = self.clone();
            let url = request
                .uri()
                .path_and_query()
                .map_or("/", |path| path.as_str())
                .to_owned();
            let url = Url::parse(&format!("https://{authority}{url}"));
            async move {
                Ok::<_, Infallible>(match url {
                    Ok(url) => proxy.forward(request, url).await,
                    Err(error) => respond(StatusCode::BAD_REQUEST, &error.to_string()),
                })
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    async fn forward(&self, request: Request<Incoming>, url: Url) -> Response<Body> {
        match self.pay(request, url).await {
            Ok(response) => response,
            Err((status, message)) => respond(status, &message),
        }
    }

    async fn pay(
        &self,
        request: Request<Incoming>,
        url: Url,
    ) -> Result<Response<Body>, (StatusCode, String)> {
        let (mut parts, body) = request.into_parts();
        let body = body
            .collect()
            .await
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?
            .to_bytes();
        let caller_preferences = parts.headers.contains_key("accept-payment");
        strip_hop_by_hop(&mut parts.headers);
        // A Connection nomination may remove the caller's local payment policy.
        let stripped_policy = caller_preferences && !parts.headers.contains_key("accept-payment");
        parts.headers.remove(HOST);
        let mut forwarded = reqwest::Request::new(parts.method, url.clone());
        *forwarded.headers_mut() = parts.headers;
        *forwarded.body_mut() = Some(body.into());
        let provider = match !stripped_policy && self.policy.allows(&url) {
            true => Some(
                self.provider(&url)
                    .map_err(|error| (StatusCode::BAD_GATEWAY, error))?,
            ),
            false => None,
        };
        let response = if let Some(provider) = &provider {
            send_with_exchange(
                &mut self.client.clone(),
                forwarded,
                provider,
                &self.policy,
                &self.events,
                DEFAULT_MAX_PAYMENT_RETRIES,
            )
            .await
            .map_err(|error| match error {
                FlowError::Payment(error) => (
                    StatusCode::PAYMENT_REQUIRED,
                    format!("MPP payment failed: {error}"),
                ),
                FlowError::Send(error) => (StatusCode::BAD_GATEWAY, error.to_string()),
            })?
        } else {
            self.client
                .execute(forwarded)
                .await
                .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?
        };
        let stream = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"));
        let channel = response
            .extensions()
            .get::<super::flow::PaidStream>()
            .cloned();
        let mut response = Response::<reqwest::Body>::from(response);
        strip_hop_by_hop(response.headers_mut());
        *response.version_mut() = parts.version;
        Ok(match provider.filter(|_| stream).zip(channel) {
            Some((provider, channel)) => {
                response.map(|body| self.answer_events(body, provider, url, channel))
            }
            None => response.map(|body| body.map_err(Into::into).boxed_unsync()),
        })
    }

    /// Passes a paid event stream through unchanged, answering its payment
    /// events, such as an mppx session's `payment-need-voucher`, in order before
    /// forwarding the frame that carries them. The work belongs to the body: a
    /// slow payment holds back the stream, and dropping the body cancels it.
    fn answer_events(
        &self,
        mut body: reqwest::Body,
        provider: P,
        url: Url,
        channel: super::flow::PaidStream,
    ) -> Body {
        let (client, events) = (self.client.clone(), self.events.clone());
        let (origin_work, event_work) = (self.origin_work(&url), self.event_work.clone());
        let deadline = self.event_deadline;
        let mut stream = ServerSentEvents::default();
        let paid = match &channel {
            super::flow::PaidStream::TempoSession(_) => ("tempo".to_owned(), "session".to_owned()),
            super::flow::PaidStream::Other(method, intent) => (method.clone(), intent.clone()),
        };
        let frames = async_stream::try_stream! {
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                let accepted: Vec<_> = frame
                    .data_ref()
                    .map(|data| stream.push(data))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(name, data)| accepts_event(&channel, name, data))
                    .collect();
                // Forward the frame first, so its records never wait on payment
                // work. Then answer its events one at a time before reading the
                // next frame, so each stream has at most one event in progress.
                yield frame;
                for (name, data) in accepted {
                    let Some(work) = provider.stream_event_for(
                        (paid.0.as_str(), paid.1.as_str()),
                        &client,
                        url.as_str(),
                        &name,
                        &data,
                    ) else {
                        continue;
                    };
                    answer_event(
                        work,
                        origin_work.clone(),
                        event_work.clone(),
                        deadline,
                        events.clone(),
                    )
                    .await;
                }
            }
        };
        StreamBody::new(frames)
            .map_err(|error: reqwest::Error| error.into())
            .boxed_unsync()
    }

    fn origin_work(&self, url: &Url) -> Arc<Semaphore> {
        let origin = url.origin().ascii_serialization();
        self.origin_work
            .lock()
            .unwrap()
            .entry(origin)
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone()
    }

    fn provider(&self, url: &Url) -> Result<P, String> {
        let origin = url.origin().ascii_serialization();
        let mut paying = self.paying.lock().unwrap();
        if let Some(provider) = paying.get(&origin) {
            return Ok(provider.clone());
        }
        let provider = (self.providers)(url)?;
        paying.insert(origin, provider.clone());
        Ok(provider)
    }
}

struct CertificateAuthority {
    issuer: Issuer<'static, KeyPair>,
    key: KeyPair,
    crypto: Arc<CryptoProvider>,
    configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    fn generate() -> Result<(Self, CertificateDer<'static>), MppError> {
        let crypto = CryptoProvider::get_default().cloned().ok_or_else(|| {
            MppError::InvalidConfig(
                "install a default rustls CryptoProvider before binding a ForwardProxy".into(),
            )
        })?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "MPP forward proxy");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().mpp_config("failed to generate the proxy CA key")?;
        let root = params
            .self_signed(&key)
            .mpp_config("failed to sign the proxy CA")?
            .der()
            .clone();
        Ok((
            Self {
                issuer: Issuer::new(params, key),
                key: KeyPair::generate().mpp_config("failed to generate the proxy key")?,
                crypto,
                configs: Mutex::default(),
            },
            root,
        ))
    }

    fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, MppError> {
        let mut configs = self.configs.lock().unwrap();
        if let Some(config) = configs.get(host) {
            return Ok(config.clone());
        }
        let mut params =
            CertificateParams::new(vec![host.to_owned()]).mpp_config("invalid intercepted host")?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params
            .signed_by(&self.key, &self.issuer)
            .mpp_config("failed to sign a proxy certificate")?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(self.crypto.clone())
            .with_safe_default_protocol_versions()
            .mpp_config("unsupported TLS versions")?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .mpp_config("invalid proxy certificate")?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        configs.insert(host.to_owned(), config.clone());
        Ok(config)
    }
}

/// Named events parsed from a `text/event-stream` body as it arrives.
#[derive(Default)]
struct ServerSentEvents {
    buffer: Vec<u8>,
    name: Option<String>,
    data: Vec<String>,
}

impl ServerSentEvents {
    fn push(&mut self, chunk: &[u8]) -> Vec<(String, String)> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            let field = |prefix: &str| {
                line.strip_prefix(prefix)
                    .map(|value| value.strip_prefix(' ').unwrap_or(value).to_owned())
            };
            if line.is_empty() {
                let data = std::mem::take(&mut self.data).join("\n");
                events.extend(self.name.take().map(|name| (name, data)));
            } else if let Some(name) = field("event:") {
                self.name = Some(name);
            } else if let Some(data) = field("data:") {
                self.data.push(data);
            }
        }
        events
    }
}

fn accepts_event(stream: &super::flow::PaidStream, name: &str, data: &str) -> bool {
    use super::flow::PaidStream;
    let session_event = matches!(name, "payment-need-voucher" | "payment-receipt");
    match stream {
        // Application events pass through untouched. Only inspect bounded
        // payment messages on the proxy runtime.
        PaidStream::TempoSession(channel) => {
            session_event && data.len() <= 64 * 1024 && matches_channel(data, channel)
        }
        // Other methods define their own event names and payloads.
        PaidStream::Other(..) => true,
    }
}

fn matches_channel(data: &str, expected: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Event {
        #[serde(rename = "channelId")]
        channel: String,
    }
    serde_json::from_str::<Event>(data).is_ok_and(|event| {
        let id = event.channel.as_str();
        fn digits(s: &str) -> &str {
            s.strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s)
        }
        id.eq_ignore_ascii_case(expected)
            || (digits(expected).len() == 64
                && digits(expected).bytes().all(|c| c.is_ascii_hexdigit())
                && digits(id).eq_ignore_ascii_case(digits(expected)))
    })
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// PEM-encode a certificate with 64-character lines (RFC 7468 section 2).
fn pem(certificate: &CertificateDer<'_>) -> String {
    let encoded = STANDARD.encode(certificate);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----");
    for (index, character) in encoded.chars().enumerate() {
        if index % 64 == 0 {
            pem.push('\n');
        }
        pem.push(character);
    }
    pem.push_str("\n-----END CERTIFICATE-----\n");
    pem
}

fn respond(status: StatusCode, message: &str) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from(format!("{message}\n")))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}

fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// Answers one payment event in its own task, so closing the stream can't
/// cancel a payment partway. The task takes the origin's permit, then a
/// global one, so one origin can't hold every global permit. The stream
/// waits for the task until `deadline`, queue time included, then reads
/// on; the task keeps waiting for its permits, so every event's work runs.
/// Once it starts, the work keeps the permits until it ends or `deadline`
/// passes, then finishes without them. The task reports its own failure, so
/// it is reported even after the stream closes.
async fn answer_event(
    mut work: PaymentEventFuture,
    origin: Arc<Semaphore>,
    global: Arc<Semaphore>,
    deadline: Duration,
    events: ClientEvents,
) {
    let held_until = tokio::time::Instant::now() + deadline;
    let reporter = events.clone();
    let task = tokio::spawn(async move {
        let result = async {
            let permits = (origin.acquire_owned().await, global.acquire_owned().await);
            let end = tokio::time::Instant::now() + deadline;
            match tokio::time::timeout_at(end, &mut work).await {
                Ok(result) => result,
                Err(_) => {
                    drop(permits);
                    work.await
                }
            }
        }
        .await;
        if let Err(error) = result {
            payment_failed(&reporter, error.to_string()).await;
        }
    });
    if let Ok(Err(error)) = tokio::time::timeout_at(held_until, task).await {
        payment_failed(&events, format!("payment event failed: {error}")).await;
    }
}

async fn payment_failed(events: &ClientEvents, error: String) {
    events
        .emit(ClientEvent::PaymentFailed(PaymentFailedContext::new(
            None, error,
        )))
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_events_must_match_the_paid_channel() {
        let paid = super::super::flow::PaidStream::TempoSession("0xab".into());
        let data = r#"{"channelId":"0xab"}"#;
        assert!(accepts_event(&paid, "payment-receipt", data));
        assert!(!accepts_event(&paid, "application", data));
        assert!(!accepts_event(
            &paid,
            "payment-need-voucher",
            &format!("{data}{}", " ".repeat(65536))
        ));
        let other = super::super::flow::PaidStream::Other("custom".into(), "stream".into());
        assert!(accepts_event(&other, "custom-payment", "plain text"));
        assert!(accepts_event(&other, "payment-need-voucher", "{}"));
        assert!(accepts_event(&other, "payment-receipt", "{}"));
        assert!(matches_channel(r#"{"channelId":"0xAB"}"#, "0xab"));
        assert!(!matches_channel(r#"{"channelId":"0xCD"}"#, "0xab"));
        let id = "ab".repeat(32);
        let event = serde_json::json!({"channelId": id.to_uppercase()}).to_string();
        assert!(matches_channel(&event, &format!("0x{id}")));
        assert!(!matches_channel(&event, &format!("0x{}", "cd".repeat(32))));
        assert!(!matches_channel("{}", "0xab"));
        assert!(!matches_channel("not json", "0xab"));
    }

    use crate::client::{ClientEventKind, PaymentEventFuture};
    use crate::protocol::core::{PaymentChallenge, PaymentCredential};
    use futures_util::{poll, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// A provider whose voucher work waits for a permit, as a voucher POST
    /// waits on an origin that holds its response.
    #[derive(Clone)]
    struct EventProvider {
        created: Arc<AtomicUsize>,
        active: Arc<AtomicUsize>,
        finished: Arc<AtomicUsize>,
        release: Arc<Semaphore>,
        fail: bool,
    }

    impl EventProvider {
        fn new() -> Self {
            Self {
                created: Arc::new(AtomicUsize::new(0)),
                active: Arc::new(AtomicUsize::new(0)),
                finished: Arc::new(AtomicUsize::new(0)),
                release: Arc::new(Semaphore::new(0)),
                fail: false,
            }
        }
    }

    struct ActiveWork(Arc<AtomicUsize>);

    impl Drop for ActiveWork {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl PaymentProvider for EventProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            (method, intent) == ("tempo", "session")
        }

        async fn pay(&self, _challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            unreachable!("these tests only answer stream events")
        }

        fn stream_event(
            &self,
            _client: &reqwest::Client,
            _url: &str,
            name: &str,
            _data: &str,
        ) -> Option<PaymentEventFuture> {
            if name != "payment-need-voucher" {
                return None;
            }
            self.created.fetch_add(1, Ordering::SeqCst);
            let provider = self.clone();
            Some(Box::pin(async move {
                provider.active.fetch_add(1, Ordering::SeqCst);
                let _active = ActiveWork(provider.active.clone());
                provider.release.acquire().await.unwrap().forget();
                provider.finished.fetch_add(1, Ordering::SeqCst);
                if provider.fail {
                    Err(MppError::InvalidConfig("payment failed".into()))
                } else {
                    Ok(())
                }
            }))
        }
    }

    fn channel() -> String {
        format!("0x{}", "01".repeat(32))
    }

    fn proxy(provider: EventProvider) -> Proxy<EventProvider> {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
        Proxy {
            client: reqwest::Client::new(),
            policy: AcceptPaymentPolicy::Always,
            events: ClientEvents::default(),
            authorization: HeaderValue::from_static("unused"),
            authority: CertificateAuthority::generate().unwrap().0,
            providers: Box::new(move |_| Ok(provider.clone())),
            paying: Mutex::default(),
            origin_work: Mutex::default(),
            event_work: Arc::new(Semaphore::new(MAX_EVENT_WORK)),
            event_deadline: EVENT_WORK_DEADLINE,
        }
    }

    /// Lets spawned event work run up to its next wait.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// Polls a body once and expects a frame: a frame goes through before
    /// its payment events are answered.
    async fn forwards_frame(body: &mut Body) {
        assert!(matches!(
            poll!(body.frame()),
            std::task::Poll::Ready(Some(Ok(_)))
        ));
    }

    fn answer(proxy: &Proxy<EventProvider>, url: &str, body: reqwest::Body) -> Body {
        let url = Url::parse(url).unwrap();
        let paid = super::super::flow::PaidStream::TempoSession(channel());
        proxy.answer_events(body, proxy.provider(&url).unwrap(), url, paid)
    }

    fn voucher(amount: u128) -> String {
        format!(
            "event: payment-need-voucher\ndata: {{\"channelId\":\"{}\",\"acceptedCumulative\":\"2\",\"requiredCumulative\":\"{amount}\"}}\n\n",
            channel()
        )
    }

    #[tokio::test]
    async fn event_burst_holds_back_the_next_frame_and_lets_started_work_finish() {
        let provider = EventProvider::new();
        let proxy = proxy(provider.clone());
        // Repeated equal and lower amounts, many of them in one frame.
        let burst = format!("{}{}", voucher(2), voucher(1)).repeat(64);
        let reads = Arc::new(AtomicUsize::new(0));
        let count = reads.clone();
        let chunks = futures_util::stream::iter([
            Ok::<_, Infallible>(Bytes::from(burst)),
            Ok(Bytes::from(voucher(2))),
        ])
        .inspect(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
        });
        let mut body = answer(
            &proxy,
            "https://paid.example/stream",
            reqwest::Body::wrap(StreamBody::new(
                chunks.map(|chunk| chunk.map(hyper::body::Frame::data)),
            )),
        );

        forwards_frame(&mut body).await;
        for _ in 0..3 {
            assert!(poll!(body.frame()).is_pending());
            settle().await;
            assert_eq!(provider.created.load(Ordering::SeqCst), 1);
            assert_eq!(provider.active.load(Ordering::SeqCst), 1);
            assert_eq!(reads.load(Ordering::SeqCst), 1);
        }
        provider.release.add_permits(1);
        settle().await;
        assert!(poll!(body.frame()).is_pending());
        settle().await;
        assert_eq!(provider.created.load(Ordering::SeqCst), 2);
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);
        assert_eq!(provider.finished.load(Ordering::SeqCst), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        // Closing the stream stops answering its events but lets the one in
        // progress finish, keeping its permits until then.
        drop(body);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK - 1);
        provider.release.add_permits(128);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(provider.finished.load(Ordering::SeqCst), 2);
        assert_eq!(provider.created.load(Ordering::SeqCst), 2);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
    }

    #[tokio::test]
    async fn event_work_takes_turns_per_origin_without_blocking_other_origins() {
        let provider = EventProvider::new();
        let proxy = proxy(provider.clone());
        let mut first = answer(&proxy, "https://paid.example/one", voucher(2).into());
        let mut second = answer(&proxy, "https://paid.example/two", voucher(2).into());
        let mut other = answer(&proxy, "https://other.example/one", voucher(2).into());

        forwards_frame(&mut first).await;
        assert!(poll!(first.frame()).is_pending());
        forwards_frame(&mut second).await;
        assert!(poll!(second.frame()).is_pending());
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);
        forwards_frame(&mut other).await;
        assert!(poll!(other.frame()).is_pending());
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 2);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK - 2);

        let plain = "event: message\ndata: still responsive\n\n";
        let body = answer(&proxy, "https://paid.example/plain", plain.into());
        let bytes = tokio::time::timeout(Duration::from_secs(1), body.collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(bytes.as_ref(), plain.as_bytes());

        // The closed stream's work keeps its origin's turn until it finishes.
        drop(first);
        settle().await;
        assert!(poll!(second.frame()).is_pending());
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 2);
        assert_eq!(provider.finished.load(Ordering::SeqCst), 0);
        provider.release.add_permits(1);
        settle().await;
        assert!(poll!(second.frame()).is_pending());
        settle().await;
        assert_eq!(provider.finished.load(Ordering::SeqCst), 1);
        assert_eq!(provider.active.load(Ordering::SeqCst), 2);

        drop((second, other));
        provider.release.add_permits(2);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
    }

    #[tokio::test]
    async fn event_work_is_bounded_across_origins() {
        let provider = EventProvider::new();
        let proxy = proxy(provider.clone());
        let mut bodies: Vec<_> = (0..=MAX_EVENT_WORK)
            .map(|index| {
                answer(
                    &proxy,
                    &format!("https://origin-{index}.example/stream"),
                    voucher(2).into(),
                )
            })
            .collect();
        for body in &mut bodies {
            forwards_frame(body).await;
            assert!(poll!(body.frame()).is_pending());
        }
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), MAX_EVENT_WORK);
        assert_eq!(proxy.event_work.available_permits(), 0);

        // A closed stream's work still holds its permit until it finishes.
        drop(bodies.remove(0));
        settle().await;
        assert!(poll!(bodies.last_mut().unwrap().frame()).is_pending());
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), MAX_EVENT_WORK);
        assert_eq!(provider.finished.load(Ordering::SeqCst), 0);
        provider.release.add_permits(1);
        settle().await;
        assert_eq!(provider.finished.load(Ordering::SeqCst), 1);
        assert_eq!(provider.active.load(Ordering::SeqCst), MAX_EVENT_WORK);
        assert_eq!(proxy.event_work.available_permits(), 0);

        drop(bodies);
        provider.release.add_permits(2 * MAX_EVENT_WORK);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
    }

    #[tokio::test]
    async fn stalled_event_work_gives_up_the_stream_and_permits_at_the_deadline() {
        let mut provider = EventProvider::new();
        provider.fail = true;
        let mut proxy = proxy(provider.clone());
        proxy.event_deadline = Duration::from_millis(50);
        let failures = Arc::new(AtomicUsize::new(0));
        let count = failures.clone();
        let _subscription = proxy.events.on(ClientEventKind::PaymentFailed, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async {}
        });
        let url = "https://paid.example/stream";
        let data = voucher(2);
        let body = answer(&proxy, url, data.clone().into());
        let bytes = tokio::time::timeout(Duration::from_secs(1), body.collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(bytes.as_ref(), data.as_bytes());

        // The work goes on without the stream or its permits, and reports its
        // own failure when it ends.
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);
        assert_eq!(failures.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
        let origin = proxy.origin_work(&Url::parse(url).unwrap());
        assert_eq!(origin.available_permits(), 1);
        provider.release.add_permits(1);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(failures.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn event_work_queued_past_the_deadline_still_runs() {
        let provider = EventProvider::new();
        let mut proxy = proxy(provider.clone());
        proxy.event_deadline = Duration::from_millis(50);
        proxy.event_work = Arc::new(Semaphore::new(1));
        let (paid, other) = (
            "https://paid.example/stream",
            "https://other.example/stream",
        );
        let mut bodies: Vec<_> = (0..2)
            .map(|_| answer(&proxy, paid, voucher(2).into()))
            .collect();
        for body in &mut bodies {
            forwards_frame(body).await;
            assert!(poll!(body.frame()).is_pending());
        }
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);

        // Another origin's event takes the global permit before the second
        // event gets it, so the second waits for its turn past the deadline.
        // Its work still starts once the other origin's gives up the permit.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut late = answer(&proxy, other, voucher(2).into());
        forwards_frame(&mut late).await;
        assert!(poll!(late.frame()).is_pending());
        bodies.push(late);
        tokio::time::sleep(Duration::from_millis(250)).await;
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 3);
        provider.release.add_permits(3);
        settle().await;
        assert_eq!(provider.finished.load(Ordering::SeqCst), 3);
        drop(bodies);
    }

    #[tokio::test]
    async fn a_stream_waits_for_queued_event_work_at_most_until_the_deadline() {
        let provider = EventProvider::new();
        let mut proxy = proxy(provider.clone());
        proxy.event_deadline = Duration::from_millis(50);
        let url = "https://paid.example/stream";
        let mut bodies: Vec<_> = (0..3)
            .map(|_| answer(&proxy, url, voucher(2).into()))
            .collect();
        for body in &mut bodies {
            forwards_frame(body).await;
            assert!(poll!(body.frame()).is_pending());
        }
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);

        // The third event is still queued behind the second at the deadline.
        // Its stream reads on and ends, and the work still runs later.
        tokio::time::sleep(Duration::from_millis(75)).await;
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 2);
        let ended = tokio::time::timeout(Duration::from_millis(10), bodies[2].frame()).await;
        assert!(matches!(ended, Ok(None)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 3);
        provider.release.add_permits(3);
        settle().await;
        assert_eq!(provider.finished.load(Ordering::SeqCst), 3);
        drop(bodies);
    }

    #[tokio::test]
    async fn records_go_through_first_and_failures_are_reported_after_the_stream_closes() {
        let mut provider = EventProvider::new();
        provider.fail = true;
        let proxy = proxy(provider.clone());
        let failures = Arc::new(AtomicUsize::new(0));
        let count = failures.clone();
        let _subscription = proxy.events.on(ClientEventKind::PaymentFailed, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async {}
        });
        let data = format!("event: message\ndata: paid record\n\n{}", voucher(2));
        let mut body = answer(&proxy, "https://paid.example/stream", data.clone().into());

        // The record arrives while the voucher work still waits.
        let frame = poll!(body.frame());
        let std::task::Poll::Ready(Some(Ok(frame))) = frame else {
            panic!("expected the frame before its payment work");
        };
        assert_eq!(frame.into_data().unwrap().as_ref(), data.as_bytes());
        assert!(poll!(body.frame()).is_pending());
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 1);

        drop(body);
        provider.release.add_permits(1);
        settle().await;
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(failures.load(Ordering::SeqCst), 1);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
    }

    #[tokio::test]
    async fn failed_event_work_is_reported_and_the_stream_is_unchanged() {
        let mut provider = EventProvider::new();
        provider.fail = true;
        provider.release.add_permits(2);
        let proxy = proxy(provider.clone());
        let failures = Arc::new(AtomicUsize::new(0));
        let count = failures.clone();
        let _subscription = proxy.events.on(ClientEventKind::PaymentFailed, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async {}
        });
        let data = format!("{}{}", voucher(2), voucher(1));
        let body = answer(&proxy, "https://paid.example/stream", data.clone().into());
        let bytes = tokio::time::timeout(Duration::from_secs(1), body.collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(bytes.as_ref(), data.as_bytes());
        assert_eq!(failures.load(Ordering::SeqCst), 2);
        assert_eq!(provider.active.load(Ordering::SeqCst), 0);
        assert_eq!(proxy.event_work.available_permits(), MAX_EVENT_WORK);
    }
}
