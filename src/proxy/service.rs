use crate::protocol::core::PaymentCredential;
use crate::proxy::headers::scrub_request_headers;
use serde_json::{json, Value};

/// Canonical proxy→upstream request-header pipeline: generic scrub, then
/// per-service strip/inject. Reversing the order would drop the injected
/// `Authorization`.
pub fn apply_proxy_request_headers(service: &Service, headers: &mut Vec<(String, String)>) {
    scrub_request_headers(headers);
    service.apply_request_headers(headers);
}

/// A proxied upstream service with route definitions.
#[derive(Debug, Clone)]
pub struct Service {
    /// Unique identifier used as the URL prefix (e.g., `"openai"` → `/{id}/...`).
    pub id: String,
    /// Base URL of the upstream service.
    pub base_url: String,
    /// Route definitions.
    pub routes: Vec<Route>,
    /// Headers to inject on upstream requests, in the order they are sent.
    pub headers: Vec<(String, String)>,
    /// Caller-supplied request headers to drop before forwarding (vendor-specific
    /// strips on top of [`crate::proxy::headers::scrub_request_headers`]).
    pub strip_request_headers: Vec<String>,
    /// Human-readable title.
    pub title: Option<String>,
    /// Human-readable description.
    pub description: Option<String>,
}

/// A route definition mapping a pattern to payment requirements.
#[derive(Debug, Clone)]
pub struct Route {
    /// HTTP method (e.g., "POST", "GET"). None means any method.
    pub method: Option<String>,
    /// URL path pattern (e.g., "/v1/chat/completions").
    pub path: String,
    /// The original pattern string (e.g., "POST /v1/chat/completions").
    pub pattern: String,
    /// Endpoint configuration.
    pub endpoint: Endpoint,
    /// Discovery metadata emitted in the generated OpenAPI document.
    pub docs: RouteDocs,
}

/// Per-route discovery metadata emitted in the proxy's generated
/// `/openapi.json`, for paid and free routes alike.
///
/// Created with [`RouteDocs::new`] and passed to
/// [`ServiceBuilder::route_with_docs`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RouteDocs {
    /// Short summary of the operation (OpenAPI `summary`).
    pub summary: Option<String>,
    /// OpenAPI request body object (OpenAPI `requestBody`).
    pub request_body: Option<Value>,
    /// OpenAPI parameter objects (OpenAPI `parameters`). A parameter with the
    /// same `name` and `in` as one derived from a `:param` segment replaces it.
    pub parameters: Vec<Value>,
    /// Discovery offers emitted in `x-payment-info` instead of the one derived
    /// from a paid endpoint, for a price that depends on the request (omit
    /// `amount` for a price computed per request; discovery publishes it as
    /// `null`). Ignored on free routes. The route's 402 Challenge stays
    /// authoritative.
    pub offers: Option<Vec<Value>>,
    /// Leaves the route out of the generated OpenAPI document. The route still
    /// serves requests.
    pub hidden: bool,
}

impl RouteDocs {
    /// Empty route metadata.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the operation summary.
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Set the OpenAPI request body object.
    pub fn with_request_body(mut self, request_body: Value) -> Self {
        self.request_body = Some(request_body);
        self
    }

    /// Set the OpenAPI parameter objects.
    pub fn with_parameters(mut self, parameters: Vec<Value>) -> Self {
        self.parameters = parameters;
        self
    }

    /// Set the discovery offers advertised for a paid route.
    pub fn with_offers(mut self, offers: Vec<Value>) -> Self {
        self.offers = Some(offers);
        self
    }

    /// Leave the route out of the generated OpenAPI document.
    pub fn hidden(mut self) -> Self {
        self.hidden = true;
        self
    }
}

/// Endpoint payment configuration.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// Free passthrough — no payment required.
    Free,
    /// Payment required with these parameters.
    Paid(PaidEndpoint),
}

/// Payment parameters for a paid endpoint.
///
/// Created with [`PaidEndpoint::new`]; the optional fields have `with_*`
/// setters.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PaidEndpoint {
    /// Payment method (e.g., "tempo", "stripe").
    pub method: String,
    /// Payment intent (e.g., "charge", "session").
    pub intent: String,
    /// Amount in atomic units (e.g., "50000").
    pub amount: String,
    /// Number of decimal places for human-readable conversion (e.g., 6 means
    /// 50000 atomic units = 0.05).
    pub decimals: Option<u8>,
    /// Currency identifier (e.g., a contract address).
    pub currency: Option<String>,
    /// Unit type for session payments (e.g., "token", "request").
    pub unit_type: Option<String>,
    /// Description.
    pub description: Option<String>,
}

impl PaidEndpoint {
    /// Payment parameters for `amount` atomic units paid with `method` and
    /// `intent`.
    pub fn new(
        method: impl Into<String>,
        intent: impl Into<String>,
        amount: impl Into<String>,
    ) -> Self {
        Self {
            method: method.into(),
            intent: intent.into(),
            amount: amount.into(),
            decimals: None,
            currency: None,
            unit_type: None,
            description: None,
        }
    }

    /// Set the number of decimal places of `amount`.
    pub fn with_decimals(mut self, decimals: u8) -> Self {
        self.decimals = Some(decimals);
        self
    }

    /// Set the currency identifier.
    pub fn with_currency(mut self, currency: impl Into<String>) -> Self {
        self.currency = Some(currency.into());
        self
    }

    /// Set the unit type for session payments.
    pub fn with_unit_type(mut self, unit_type: impl Into<String>) -> Self {
        self.unit_type = Some(unit_type.into());
        self
    }

    /// Set the description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

impl Service {
    /// Start building a new service.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(id: impl Into<String>, base_url: impl Into<String>) -> ServiceBuilder {
        ServiceBuilder {
            id: id.into(),
            base_url: base_url.into(),
            routes: Vec::new(),
            headers: Vec::new(),
            strip_request_headers: Vec::new(),
            title: None,
            description: None,
        }
    }

    /// Drop `strip_request_headers`, then upsert `headers`. Prefer
    /// [`apply_proxy_request_headers`] which composes this with the generic scrub.
    pub fn apply_request_headers(&self, headers: &mut Vec<(String, String)>) {
        headers.retain(|(name, _)| {
            !self
                .strip_request_headers
                .iter()
                .any(|s| s.eq_ignore_ascii_case(name))
        });
        for (name, value) in &self.headers {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            headers.push((name.clone(), value.clone()));
        }
    }
}

/// Builder for constructing a [`Service`].
#[derive(Debug)]
pub struct ServiceBuilder {
    id: String,
    base_url: String,
    routes: Vec<Route>,
    headers: Vec<(String, String)>,
    strip_request_headers: Vec<String>,
    title: Option<String>,
    description: Option<String>,
}

impl ServiceBuilder {
    /// Inject an `Authorization: Bearer {token}` header on upstream requests.
    pub fn bearer(self, token: impl Into<String>) -> Self {
        self.header("Authorization", format!("Bearer {}", token.into()))
    }

    /// Inject a custom header on upstream requests.
    ///
    /// Headers are injected in the order they are added. Adding a name again,
    /// in any letter case, replaces the earlier value.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&name));
        self.headers.push((name, value.into()));
        self
    }

    /// Mark a caller-supplied request header to drop before forwarding (e.g. `Stripe-Account`).
    pub fn strip_request_header(mut self, name: impl Into<String>) -> Self {
        self.strip_request_headers.push(name.into());
        self
    }

    /// Set a human-readable title for the service.
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Set a human-readable description for the service.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Add a route. `pattern` is `"METHOD /path"` or just `"/path"`.
    ///
    /// Routes are matched in the order they are added; see
    /// [`ProxyConfig::match_route`].
    pub fn route(self, pattern: &str, endpoint: Endpoint) -> Self {
        self.route_with_docs(pattern, endpoint, RouteDocs::default())
    }

    /// Add a route with discovery metadata (summary, request body, parameters,
    /// offers, hidden) for the generated OpenAPI document.
    pub fn route_with_docs(mut self, pattern: &str, endpoint: Endpoint, docs: RouteDocs) -> Self {
        let (method, path) = parse_route_pattern(pattern);
        self.routes.push(Route {
            method,
            path,
            pattern: pattern.to_string(),
            endpoint,
            docs,
        });
        self
    }

    /// Consume the builder and produce a [`Service`].
    pub fn build(self) -> Service {
        Service {
            id: self.id,
            base_url: self.base_url,
            routes: self.routes,
            headers: self.headers,
            strip_request_headers: self.strip_request_headers,
            title: self.title,
            description: self.description,
        }
    }
}

// ---------------------------------------------------------------------------
// Route pattern parsing & matching
// ---------------------------------------------------------------------------

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Parse a route pattern like `"POST /v1/chat/completions"` into (method, path).
fn parse_route_pattern(pattern: &str) -> (Option<String>, String) {
    let tokens: Vec<&str> = pattern.split_whitespace().collect();
    if tokens.len() >= 2 && HTTP_METHODS.contains(&tokens[0].to_uppercase().as_str()) {
        (Some(tokens[0].to_uppercase()), tokens[1..].join(" "))
    } else {
        (None, pattern.trim().to_string())
    }
}

/// Check if a URL path matches a route pattern path.
///
/// Supports `:param` segments as wildcards (e.g., `/v1/customers/:id` matches
/// `/v1/customers/cus_123`). A literal segment is compared with the segment as
/// it is forwarded upstream, with escapes of unreserved characters decoded (see
/// [`normalize_unreserved`]), so `/v1/customers/%73earch` matches
/// `/v1/customers/search`. A segment that matches a literal only once fully
/// decoded, such as `gpt%3Ainfo` for `gpt:info`, reaches that route on an
/// upstream that decodes paths but not on one that routes on the raw path, so
/// a path that would match a route that way matches no route at all.
/// A path never matches when a segment has a malformed escape or decodes to a
/// `/`, and a `:param` never matches a segment that a URL parser would rewrite
/// into a different path once the request is forwarded: dot segments (`.`,
/// `..`, also spelled with `%2e`) and segments containing a backslash, once
/// fully decoded. A `:param` matches a segment that decodes to bytes that
/// aren't UTF-8, such as `%FF`.
#[cfg(test)]
fn path_matches(pattern: &str, path: &str) -> bool {
    decode_path(path)
        .and_then(|segments| segments_match(pattern, &segments))
        .unwrap_or(false)
}

/// One request path segment, in the two forms route matching reads.
struct PathSegment {
    /// Fully percent-decoded, for the `:param` checks.
    decoded: Vec<u8>,
    /// As forwarded upstream, for literal segments.
    forwarded: String,
}

/// Splits `path` into its segments, or `None` when one has a malformed escape
/// or decodes to a `/` (see [`decode_segment`]). Decoded once per request, then
/// matched against each route with [`segments_match`].
fn decode_path(path: &str) -> Option<Vec<PathSegment>> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            Some(PathSegment {
                decoded: decode_segment(segment)?,
                forwarded: normalize_unreserved(segment),
            })
        })
        .collect()
}

/// Whether `path_segments` match a route pattern path, as [`path_matches`]
/// describes: `None` when the route an upstream serves for them depends on
/// whether it decodes the path, so matching must stop and refuse the path.
fn segments_match(pattern: &str, path_segments: &[PathSegment]) -> Option<bool> {
    let pat_segments = pattern.split('/').filter(|s| !s.is_empty());
    if pat_segments.clone().count() != path_segments.len() {
        return Some(false);
    }

    let mut decoded_only = false;
    for (pat, seg) in pat_segments.zip(path_segments.iter()) {
        if pat.starts_with(':') {
            if is_dot_segment(&seg.decoded) || seg.decoded.contains(&b'\\') {
                return Some(false);
            }
        } else if pat != seg.forwarded {
            if pat.as_bytes() != seg.decoded.as_slice() {
                return Some(false);
            }
            decoded_only = true;
        }
    }
    (!decoded_only).then_some(true)
}

/// Whether a decoded `segment` is `.` or `..`.
fn is_dot_segment(segment: &[u8]) -> bool {
    matches!(segment, b"." | b"..")
}

/// Percent-decodes one path segment to bytes.
///
/// Returns `None` for a malformed escape or a segment that decodes to a `/`:
/// an upstream may split it into two segments, so the proxy can't tell which
/// route it reaches. Also `None` for a segment that still holds an escape
/// once decoded, such as `%2573`: an upstream that decodes it again reads
/// another path, as mppx refuses it.
fn decode_segment(segment: &str) -> Option<Vec<u8>> {
    if !segment.contains('%') {
        return Some(segment.as_bytes().to_vec());
    }
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(hex).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let escaped = decoded
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    (!decoded.contains(&b'/') && !escaped).then_some(decoded)
}

/// `path` with each escape of an unreserved character (`A-Z`, `a-z`, `0-9`,
/// `-`, `.`, `_`, `~`) decoded, which RFC 3986 says names the same resource,
/// so an upstream that routes on the raw path reaches the route the proxy
/// matched on the decoded one: `/articles/%73earch` is forwarded as
/// `/articles/search`. Other escapes are kept as sent.
fn normalize_unreserved(path: &str) -> String {
    if !path.contains('%') {
        return path.to_string();
    }
    let bytes = path.as_bytes();
    let mut normalized = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        let unreserved = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok())
            .filter(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(byte));
        match unreserved {
            Some(byte) => {
                normalized.push(char::from(byte));
                i += 3;
            }
            None => {
                // `path` is a `str`, and only ASCII bytes are rewritten.
                let len = path[i..].chars().next().map_or(1, char::len_utf8);
                normalized.push_str(&path[i..i + len]);
                i += len;
            }
        }
    }
    normalized
}

// ---------------------------------------------------------------------------
// ProxyConfig
// ---------------------------------------------------------------------------

/// Proxy configuration holding services and optional base path.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Base path prefix to strip (e.g., "/api/proxy").
    pub base_path: Option<String>,
    /// Services to proxy.
    pub services: Vec<Service>,
    /// Human-readable title for llms.txt / discovery.
    pub title: Option<String>,
    /// Human-readable description for llms.txt / discovery.
    pub description: Option<String>,
}

/// Result of parsing a request path into service + upstream path.
#[derive(Debug, Clone)]
pub struct ParsedRoute<'a> {
    pub service: &'a Service,
    pub route: &'a Route,
    /// The path to forward upstream, below the service: the request's, with
    /// escapes of unreserved characters decoded, so `/articles/%73earch`
    /// reaches an upstream as the `/articles/search` it was matched as.
    pub upstream_path: String,
}

impl ProxyConfig {
    /// Strip the base path from a request path and return the remainder.
    ///
    /// Returns `None` if the path is not the base path or below it.
    pub fn strip_base<'a>(&self, path: &'a str) -> Option<&'a str> {
        match &self.base_path {
            None => Some(path),
            Some(base) => {
                let rest = path.strip_prefix(base.trim_end_matches('/'))?;
                (rest.is_empty() || rest.starts_with('/')).then_some(rest)
            }
        }
    }

    /// Match a request to a service and route.
    ///
    /// The `path` should be the full request path as sent, still
    /// percent-encoded (base path will be stripped): a path decoded beforehand
    /// may match another route, or none if it holds a `%` that isn't an escape.
    /// Returns the matched service, route, and the upstream path portion.
    ///
    /// Routes are tried in registration order and the first match wins, so a
    /// pattern shadows any later route it also matches. Register specific
    /// routes before broader `:param` or any-method ones.
    pub fn match_route<'a>(&'a self, method: &str, path: &str) -> Option<ParsedRoute<'a>> {
        let stripped = self.strip_base(path)?;
        let (service_id, upstream_path) = parse_path(stripped)?;

        let service = self.services.iter().find(|s| s.id == service_id)?;

        let route = match_route(&service.routes, method, &upstream_path)?;

        Some(ParsedRoute {
            service,
            route,
            upstream_path: normalize_unreserved(&upstream_path),
        })
    }

    /// Match a session credential POST to its paid route for local verification.
    ///
    /// Session lifecycle operations and SSE voucher updates POST to the protected
    /// URL even when its upstream route uses another method. Callers must verify
    /// the credential and handle this request locally; it must never be forwarded
    /// to the upstream service.
    pub fn match_session_credential_route<'a>(
        &'a self,
        method: &str,
        path: &str,
        credential: &PaymentCredential,
    ) -> Option<ParsedRoute<'a>> {
        if !method.eq_ignore_ascii_case("POST") || !credential.challenge.intent.is_session() {
            return None;
        }

        match credential.payload.get("action")?.as_str()? {
            "open" | "topUp" | "voucher" | "close" => {}
            _ => return None,
        }

        let stripped = self.strip_base(path)?;
        let (service_id, upstream_path) = parse_path(stripped)?;
        let service = self
            .services
            .iter()
            .find(|service| service.id == service_id)?;
        let segments = decode_path(&upstream_path)?;
        let mut route = None;
        for candidate in &service.routes {
            if matches!(
                &candidate.endpoint,
                Endpoint::Paid(endpoint) if endpoint.intent.eq_ignore_ascii_case("session")
            ) && segments_match(&candidate.path, &segments)?
            {
                route = Some(candidate);
                break;
            }
        }
        let route = route?;

        Some(ParsedRoute {
            service,
            route,
            upstream_path: normalize_unreserved(&upstream_path),
        })
    }

    /// Handle discovery requests (`GET /services`, `GET /services/{id}`, `GET /llms.txt`).
    ///
    /// Returns `Some(value)` if the request is a discovery request, where `value` is
    /// a JSON payload or `None` for llms.txt (use [`to_llms_txt`] instead).
    pub fn handle_discovery(&self, method: &str, path: &str) -> Option<DiscoveryResponse> {
        if !method.eq_ignore_ascii_case("GET") {
            return None;
        }

        let stripped = self.strip_base(path)?;

        if stripped == "/openapi.json" || stripped == "/openapi.json/" {
            return Some(DiscoveryResponse::Json(generate_openapi(self)));
        }

        if stripped == "/llms.txt" {
            let open_api_path = match &self.base_path {
                Some(base) => format!("{}/openapi.json", base.trim_end_matches('/')),
                None => "/openapi.json".to_string(),
            };
            let options = LlmsTxtOptions {
                title: self.title.as_deref(),
                description: self.description.as_deref(),
                open_api_path: Some(&open_api_path),
            };
            return Some(DiscoveryResponse::LlmsTxt(to_llms_txt_with(
                &self.services,
                Some(&options),
            )));
        }

        if stripped == "/services" || stripped == "/services/" {
            return Some(DiscoveryResponse::Json(serialize_services(&self.services)));
        }

        // /services/{id}
        let rest = stripped
            .strip_prefix("/services/")
            .map(|s| s.trim_end_matches('/'));
        if let Some(id) = rest {
            if !id.is_empty() && !id.contains('/') {
                if let Some(service) = self.services.iter().find(|s| s.id == id) {
                    return Some(DiscoveryResponse::Json(serialize_service(service)));
                }
            }
        }

        None
    }
}

/// Response from a discovery endpoint.
#[derive(Debug, Clone)]
pub enum DiscoveryResponse {
    /// JSON payload (for `/services` and `/services/{id}`).
    Json(Value),
    /// Plain-text llms.txt content.
    LlmsTxt(String),
}

// ---------------------------------------------------------------------------
// Path parsing helpers
// ---------------------------------------------------------------------------

/// Parse a stripped path into `(service_id, upstream_path)`.
///
/// E.g., `"/openai/v1/chat/completions"` → `("openai", "/v1/chat/completions")`.
fn parse_path(path: &str) -> Option<(String, String)> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let service_id = segments.first()?;
    let upstream = format!("/{}", segments[1..].join("/"));
    Some((service_id.to_string(), upstream))
}

/// Match a request against routes by method + path.
fn match_route<'a>(routes: &'a [Route], method: &str, path: &str) -> Option<&'a Route> {
    let segments = decode_path(path)?;
    for r in routes {
        if r.method
            .as_ref()
            .is_some_and(|m| !m.eq_ignore_ascii_case(method))
        {
            continue;
        }
        if segments_match(&r.path, &segments)? {
            return Some(r);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Serialization / Discovery
// ---------------------------------------------------------------------------

/// Serialize a single service for discovery responses.
pub fn serialize_service(s: &Service) -> Value {
    json!({
        "id": s.id,
        "title": s.title,
        "description": s.description,
        "baseUrl": s.base_url,
        "routes": s.routes.iter().map(|r| {
            json!({
                "method": r.method,
                "path": r.path,
                "pattern": r.pattern,
                "payment": serialize_payment(&r.endpoint),
            })
        }).collect::<Vec<_>>(),
    })
}

/// Serialize all services for the `/services` discovery endpoint.
pub fn serialize_services(services: &[Service]) -> Value {
    Value::Array(services.iter().map(serialize_service).collect())
}

fn serialize_payment(endpoint: &Endpoint) -> Value {
    match endpoint {
        Endpoint::Free => Value::Null,
        Endpoint::Paid(p) => payment_offer(p),
    }
}

/// A payment offer object as defined for `x-payment-info`.
fn payment_offer(p: &PaidEndpoint) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("intent".to_string(), json!(p.intent));
    m.insert("method".to_string(), json!(p.method));
    m.insert("amount".to_string(), json!(p.amount));
    if let Some(decimals) = p.decimals {
        m.insert("decimals".to_string(), json!(decimals));
    }
    if let Some(ref currency) = p.currency {
        m.insert("currency".to_string(), json!(currency));
    }
    if let Some(ref ut) = p.unit_type {
        m.insert("unitType".to_string(), json!(ut));
    }
    if let Some(ref desc) = p.description {
        m.insert("description".to_string(), json!(desc));
    }
    Value::Object(m)
}

/// Options for customizing llms.txt output.
pub struct LlmsTxtOptions<'a> {
    /// Override the default title.
    pub title: Option<&'a str>,
    /// Override the default description.
    pub description: Option<&'a str>,
    /// Path to the OpenAPI discovery document (default: "/openapi.json").
    pub open_api_path: Option<&'a str>,
}

/// Generate llms.txt content for LLM-friendly service discovery.
pub fn to_llms_txt(services: &[Service]) -> String {
    to_llms_txt_with(services, None)
}

/// Generate llms.txt content with optional title/description overrides.
pub fn to_llms_txt_with(services: &[Service], options: Option<&LlmsTxtOptions<'_>>) -> String {
    let title = options.and_then(|o| o.title).unwrap_or("API Proxy");
    let description = options
        .and_then(|o| o.description)
        .unwrap_or("Paid API proxy powered by [Machine Payments Protocol](https://mpp.tempo.xyz).");
    let open_api_path = options
        .and_then(|o| o.open_api_path)
        .unwrap_or("/openapi.json");

    let mut lines = vec![
        format!("# {title}"),
        String::new(),
        format!("> {description}"),
        String::new(),
    ];

    if !services.is_empty() {
        lines.push("## Services".to_string());
        lines.push(String::new());
        for s in services {
            let label = s.title.as_deref().unwrap_or(&s.id);
            match &s.description {
                Some(desc) => lines.push(format!("- {label}: {desc}")),
                None => lines.push(format!("- {label}")),
            }
        }
        lines.push(String::new());
    }

    lines.push(format!("[OpenAPI discovery]({open_api_path})"));

    lines.join("\n")
}

/// Generate an OpenAPI 3.1.0 discovery document from the proxy configuration.
///
/// Paths include the configured `base_path`, and `:param` route segments are
/// written as `{param}` path templates with matching `parameters`.
pub fn generate_openapi(config: &ProxyConfig) -> Value {
    let title = config.title.as_deref().unwrap_or("API Proxy");
    let base_path = config
        .base_path
        .as_deref()
        .map_or("", |base| base.trim_end_matches('/'));

    let mut paths = serde_json::Map::new();
    for service in &config.services {
        for route in service.routes.iter().filter(|route| !route.docs.hidden) {
            let (path, mut parameters) = openapi_path(&route.path);
            // A declared parameter with a `name` and `in` replaces the one
            // derived from a `:param` segment; every declared entry is kept,
            // including Reference Objects, which have neither.
            parameters.retain(|derived| {
                !route.docs.parameters.iter().any(|declared| {
                    declared["name"].is_string()
                        && declared["in"].is_string()
                        && declared["name"] == derived["name"]
                        && declared["in"] == derived["in"]
                })
            });
            parameters.extend(route.docs.parameters.iter().cloned());
            let path_key = format!("{base_path}/{}{path}", service.id);
            let method_key = route.method.as_deref().unwrap_or("GET").to_lowercase();

            let mut operation = serde_json::Map::new();
            if let Some(summary) = route.docs.summary.as_deref().filter(|s| !s.is_empty()) {
                operation.insert("summary".to_string(), json!(summary));
            }
            if !parameters.is_empty() {
                operation.insert("parameters".to_string(), Value::Array(parameters));
            }
            // OpenAPI requires a Request Body object, so skip null and other shapes.
            if let Some(request_body) = route.docs.request_body.as_ref().filter(|v| v.is_object()) {
                operation.insert("requestBody".to_string(), request_body.clone());
            }

            let mut responses = serde_json::Map::new();
            if let Endpoint::Paid(p) = &route.endpoint {
                responses.insert(
                    "402".to_string(),
                    json!({ "description": "Payment Required" }),
                );

                let offers = match route.docs.offers.as_deref() {
                    Some(offers) if !offers.is_empty() => offers
                        .iter()
                        .map(|offer| {
                            let mut offer = offer.clone();
                            if let Value::Object(fields) = &mut offer {
                                fields.entry("amount").or_insert(Value::Null);
                            }
                            offer
                        })
                        .collect(),
                    _ => vec![payment_offer(p)],
                };
                operation.insert("x-payment-info".to_string(), json!({ "offers": offers }));
            }
            responses.insert(
                "200".to_string(),
                json!({ "description": "Successful response" }),
            );
            operation.insert("responses".to_string(), Value::Object(responses));

            let path_entry = paths.entry(&path_key).or_insert_with(|| json!({}));
            path_entry[&method_key] = Value::Object(operation);
        }
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": title,
            "version": "1.0.0",
        },
        "paths": Value::Object(paths),
    })
}

/// Rewrite `:param` route segments as OpenAPI `{param}` templates and return
/// the path parameter objects they require.
fn openapi_path(route_path: &str) -> (String, Vec<Value>) {
    let mut parameters = Vec::new();
    let path = route_path
        .split('/')
        .map(|segment| match segment.strip_prefix(':') {
            Some(name) if !name.is_empty() => {
                parameters.push(json!({
                    "name": name,
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string" },
                }));
                format!("{{{name}}}")
            }
            _ => segment.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/");
    (path, parameters)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service() -> Service {
        Service::new("openai", "https://api.openai.com")
            .bearer("sk-test")
            .route(
                "POST /v1/chat/completions",
                Endpoint::Paid(
                    PaidEndpoint::new("tempo", "charge", "50000")
                        .with_decimals(6)
                        .with_currency("0x20c0000000000000000000000000000000000001")
                        .with_description("Chat completion"),
                ),
            )
            .route("GET /v1/models", Endpoint::Free)
            .build()
    }

    fn test_config() -> ProxyConfig {
        ProxyConfig {
            base_path: None,
            services: vec![test_service()],
            title: None,
            description: None,
        }
    }

    #[test]
    fn test_parse_route_pattern() {
        let (method, path) = parse_route_pattern("POST /v1/chat/completions");
        assert_eq!(method.as_deref(), Some("POST"));
        assert_eq!(path, "/v1/chat/completions");

        let (method, path) = parse_route_pattern("/v1/models");
        assert!(method.is_none());
        assert_eq!(path, "/v1/models");
    }

    #[test]
    fn test_path_matches() {
        assert!(path_matches("/v1/chat/completions", "/v1/chat/completions"));
        assert!(!path_matches("/v1/chat/completions", "/v1/models"));
        assert!(path_matches("/v1/customers/:id", "/v1/customers/cus_123"));
        assert!(!path_matches(
            "/v1/customers/:id",
            "/v1/customers/cus_123/charges"
        ));
    }

    #[test]
    fn test_service_builder() {
        let svc = test_service();
        assert_eq!(svc.id, "openai");
        assert_eq!(svc.base_url, "https://api.openai.com");
        assert_eq!(svc.routes.len(), 2);
        assert_eq!(
            svc.headers,
            [("Authorization".to_string(), "Bearer sk-test".to_string())]
        );
    }

    #[test]
    fn test_service_builder_custom_header() {
        let svc = Service::new("anthropic", "https://api.anthropic.com")
            .header("x-api-key", "sk-ant-test")
            .route("POST /v1/messages", Endpoint::Free)
            .build();
        assert_eq!(
            svc.headers,
            [("x-api-key".to_string(), "sk-ant-test".to_string())]
        );
    }

    #[test]
    fn test_request_headers_are_injected_in_insertion_order() {
        let names: Vec<String> = (0..16).map(|i| format!("x-injected-{i}")).collect();
        let mut builder = Service::new("api", "https://api.example.com").bearer("first");
        for name in &names {
            builder = builder.header(name, "value");
        }
        // Same header in another letter case: the last value wins.
        let svc = builder.header("authorization", "Basic last").build();

        let mut headers = vec![("Authorization".to_string(), "Payment caller".to_string())];
        svc.apply_request_headers(&mut headers);

        let mut expected: Vec<(String, String)> = names
            .into_iter()
            .map(|name| (name, "value".to_string()))
            .collect();
        expected.push(("authorization".to_string(), "Basic last".to_string()));
        assert_eq!(headers, expected);
    }

    #[test]
    fn test_match_route() {
        let config = test_config();

        let m = config.match_route("POST", "/openai/v1/chat/completions");
        assert!(m.is_some());
        let m = m.unwrap();
        assert_eq!(m.service.id, "openai");
        assert_eq!(m.route.pattern, "POST /v1/chat/completions");
        assert_eq!(m.upstream_path, "/v1/chat/completions");
    }

    #[test]
    fn test_match_route_with_base_path() {
        let config = ProxyConfig {
            base_path: Some("/api/proxy".to_string()),
            services: vec![test_service()],
            title: None,
            description: None,
        };

        let m = config.match_route("POST", "/api/proxy/openai/v1/chat/completions");
        assert!(m.is_some());

        let m = config.match_route("POST", "/openai/v1/chat/completions");
        assert!(m.is_none());
    }

    #[test]
    fn test_match_route_not_found() {
        let config = test_config();

        assert!(config.match_route("POST", "/openai/v1/unknown").is_none());
        assert!(config.match_route("GET", "/unknown/v1/models").is_none());
        assert!(config.match_route("DELETE", "/openai/v1/models").is_none());
    }

    #[test]
    fn test_match_route_rejects_method_mismatch_for_paid_route() {
        let svc = Service::new("api", "https://api.example.com")
            .route(
                "GET /v1/stream",
                Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "0.05")),
            )
            .build();

        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };

        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(
                config.match_route(method, "/api/v1/stream").is_none(),
                "{method} must not match a GET-only paid route"
            );
        }

        assert!(config.match_route("GET", "/api/v1/stream").is_some());
    }

    #[test]
    fn test_match_route_rejects_method_mismatch_for_free_route() {
        let config = test_config();

        for method in ["POST", "PUT", "DELETE", "PATCH"] {
            assert!(
                config.match_route(method, "/openai/v1/models").is_none(),
                "{method} must not match a GET-only free route"
            );
        }
    }

    #[test]
    fn test_session_credential_posts_use_local_only_route_matcher() {
        use crate::protocol::core::{
            Base64UrlJson, ChallengeEcho, IntentName, MethodName, PaymentCredential,
        };

        let service = Service::new("api", "https://api.example.com")
            .route(
                "GET /v1/stream",
                Endpoint::Paid(
                    PaidEndpoint::new("tempo", "session", "1000").with_unit_type("token"),
                ),
            )
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![service],
            title: None,
            description: None,
        };
        let challenge = ChallengeEcho {
            id: "challenge".into(),
            realm: "test".into(),
            method: MethodName::new("tempo"),
            intent: IntentName::new("session"),
            request: Base64UrlJson::default(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };

        assert!(config.match_route("POST", "/api/v1/stream").is_none());
        for action in ["open", "topUp", "voucher", "close"] {
            let credential =
                PaymentCredential::new(challenge.clone(), serde_json::json!({ "action": action }));
            assert!(config
                .match_session_credential_route("POST", "/api/v1/stream", &credential)
                .is_some());
            assert!(config
                .match_session_credential_route("GET", "/api/v1/stream", &credential)
                .is_none());
        }

        let invalid =
            PaymentCredential::new(challenge, serde_json::json!({ "action": "arbitraryPost" }));
        assert!(config
            .match_session_credential_route("POST", "/api/v1/stream", &invalid)
            .is_none());
    }

    #[test]
    fn test_discovery_services() {
        let config = test_config();

        let resp = config.handle_discovery("GET", "/services");
        assert!(resp.is_some());
        if let Some(DiscoveryResponse::Json(v)) = resp {
            let arr = v.as_array().unwrap();
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["id"], "openai");
        }
    }

    #[test]
    fn test_discovery_single_service() {
        let config = test_config();

        let resp = config.handle_discovery("GET", "/services/openai");
        assert!(resp.is_some());
        if let Some(DiscoveryResponse::Json(v)) = resp {
            assert_eq!(v["id"], "openai");
        }

        assert!(config
            .handle_discovery("GET", "/services/unknown")
            .is_none());
    }

    #[test]
    fn test_discovery_llms_txt() {
        let config = test_config();

        let resp = config.handle_discovery("GET", "/llms.txt");
        assert!(resp.is_some());
        if let Some(DiscoveryResponse::LlmsTxt(txt)) = resp {
            assert!(txt.contains("# API Proxy"));
            assert!(txt.contains("- openai"));
            assert!(txt.contains("[OpenAPI discovery](/openapi.json)"));
        }
    }

    #[test]
    fn test_discovery_not_get() {
        let config = test_config();

        assert!(config.handle_discovery("POST", "/services").is_none());
    }

    #[test]
    fn test_serialize_service() {
        let svc = test_service();
        let v = serialize_service(&svc);
        assert_eq!(v["id"], "openai");
        assert!(v["title"].is_null());
        assert!(v["description"].is_null());
        let routes = v["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["pattern"], "POST /v1/chat/completions");
        assert!(routes[0]["payment"].is_object());
        assert_eq!(routes[0]["payment"]["intent"], "charge");
        assert_eq!(routes[0]["payment"]["method"], "tempo");
        assert_eq!(routes[0]["payment"]["amount"], "50000");
        assert_eq!(routes[0]["payment"]["decimals"], 6);
        assert_eq!(
            routes[0]["payment"]["currency"],
            "0x20c0000000000000000000000000000000000001"
        );
        assert_eq!(routes[1]["pattern"], "GET /v1/models");
        assert!(routes[1]["payment"].is_null());
    }

    #[test]
    fn test_llms_txt_with_services() {
        let services = vec![test_service()];
        let txt = to_llms_txt(&services);
        assert!(txt.contains("# API Proxy"));
        assert!(txt.contains("## Services"));
        assert!(txt.contains("- openai"));
        assert!(txt.contains("[OpenAPI discovery](/openapi.json)"));
        // No per-route details (matches mppx toLlmsTxt)
        assert!(!txt.contains("charge"));
        assert!(!txt.contains("50000"));
    }

    #[test]
    fn test_param_route_matching() {
        let svc = Service::new("stripe", "https://api.stripe.com")
            .bearer("sk-test")
            .route("GET /v1/customers/:id", Endpoint::Free)
            .build();

        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };

        let m = config.match_route("GET", "/stripe/v1/customers/cus_123");
        assert!(m.is_some());
        assert_eq!(m.unwrap().upstream_path, "/v1/customers/cus_123");
    }

    #[test]
    fn test_match_route_first_registered_wins() {
        let svc = Service::new("stripe", "https://api.stripe.com")
            .route("GET /v1/customers/search", Endpoint::Free)
            .route("GET /v1/customers/:id", Endpoint::Free)
            .route("GET /v1/customers/me", Endpoint::Free)
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };

        let pattern = |path| {
            config
                .match_route("GET", path)
                .unwrap()
                .route
                .pattern
                .as_str()
        };
        assert_eq!(
            pattern("/stripe/v1/customers/search"),
            "GET /v1/customers/search"
        );
        assert_eq!(pattern("/stripe/v1/customers/me"), "GET /v1/customers/:id");
    }

    #[test]
    fn test_param_route_rejects_dot_segments() {
        let svc = Service::new("stripe", "https://api.stripe.com")
            .route("GET /v1/customers/:id", Endpoint::Free)
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };

        for id in [
            "..",
            ".",
            "%2e%2e",
            "%2E%2E",
            ".%2e",
            "%2e.",
            "%2e",
            "..\\admin",
        ] {
            let path = format!("/stripe/v1/customers/{id}");
            assert!(
                config.match_route("GET", &path).is_none(),
                "{path} must not match a :param route"
            );
        }

        for id in ["...", "cus_1.2", ".well-known", "%2e%2e%2e"] {
            let path = format!("/stripe/v1/customers/{id}");
            assert!(config.match_route("GET", &path).is_some(), "{path}");
        }
    }

    #[test]
    fn test_upstream_path_decodes_unreserved_escapes() {
        let paid = || Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "100"));
        let svc = Service::new("news", "https://news.example.com")
            .route("GET /articles/search", Endpoint::Free)
            .route("GET /articles/search:info", Endpoint::Free)
            .route("GET /articles/:id", paid())
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };
        let parsed = |path: &str| {
            let m = config.match_route("GET", path).unwrap();
            (m.route.path.clone(), m.upstream_path)
        };

        // Priced as the free route, and forwarded as it, so an upstream that
        // routes on the raw path doesn't serve the paid one.
        assert_eq!(
            parsed("/news/articles/%73earch"),
            ("/articles/search".into(), "/articles/search".into())
        );
        assert_eq!(
            parsed("/news/articles/%7E%61-%5F.%30"),
            ("/articles/:id".into(), "/articles/~a-_.0".into())
        );
        // Other escapes are forwarded as sent. One that matches a literal
        // route only once decoded reaches it on an upstream that decodes
        // paths, but `:id` on one that routes on the raw path: no route.
        for path in [
            "/news/articles/%73earch%3Ainfo",
            "/news/articles/search%3ainfo",
        ] {
            assert!(config.match_route("GET", path).is_none(), "{path}");
        }
        assert_eq!(
            parsed("/news/articles/search:info"),
            (
                "/articles/search:info".into(),
                "/articles/search:info".into()
            )
        );
        assert_eq!(
            parsed("/news/articles/a%20b%E9%3a"),
            ("/articles/:id".into(), "/articles/a%20b%E9%3a".into())
        );
        assert_eq!(
            parsed("/news/articles/caf\u{e9}"),
            ("/articles/:id".into(), "/articles/caf\u{e9}".into())
        );
    }

    #[test]
    fn test_routes_match_decoded_path_segments() {
        let paid = || Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "100"));
        let svc = Service::new("news", "https://news.example.com")
            .route("GET /articles/scoped/", paid())
            .route("GET /articles/search", paid())
            .route("GET /articles/:id/full", paid())
            .route("GET /articles/:id", Endpoint::Free)
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };
        let pattern = |path: &str| {
            config
                .match_route("GET", path)
                .map(|m| m.route.path.clone())
        };

        assert_eq!(
            pattern("/news/articles/%73earch").as_deref(),
            Some("/articles/search")
        );
        // A slash-terminated route matches with or without the slash, before
        // the free fallback.
        for path in ["/news/articles/scoped", "/news/articles/scoped/"] {
            assert_eq!(
                pattern(path).as_deref(),
                Some("/articles/scoped/"),
                "{path}"
            );
        }
        assert_eq!(
            pattern("/news/articles/%61%62%63").as_deref(),
            Some("/articles/:id")
        );
        assert_eq!(
            pattern("/news/articles/a%20b").as_deref(),
            Some("/articles/:id")
        );
        // A `:param` takes an ID that isn't UTF-8 once decoded.
        assert_eq!(
            pattern("/news/articles/id%E9").as_deref(),
            Some("/articles/:id")
        );
        assert_eq!(
            pattern("/news/articles/%ff/full").as_deref(),
            Some("/articles/:id/full")
        );
        for path in [
            "/news/articles/123%2ffull",
            "/news/articles/123%2Ffull",
            "/news/articles/x%2f..%2f..%2fadmin",
            "/news/articles/x%5cadmin",
            "/news/articles/%zz",
            "/news/articles/%2",
            "/news/articles/%+1",
            "/news/%ff/search",
            // Escaped twice: an upstream that decodes again reads `search`.
            "/news/articles/%2573earch",
            "/news/articles/%2573earch/full",
            "/news/articles/%252e%252e",
        ] {
            assert_eq!(pattern(path), None, "{path} must not match a route");
        }
    }

    #[test]
    fn test_base_path_requires_segment_boundary() {
        let config = ProxyConfig {
            base_path: Some("/api".to_string()),
            services: vec![test_service()],
            title: None,
            description: None,
        };

        assert_eq!(
            config.strip_base("/api/openai/v1/models"),
            Some("/openai/v1/models")
        );
        assert_eq!(config.strip_base("/api"), Some(""));
        assert_eq!(config.strip_base("/apiopenai/v1/models"), None);
        assert!(config.match_route("GET", "/apiopenai/v1/models").is_none());
    }

    #[test]
    fn test_discovery_with_base_path() {
        let config = ProxyConfig {
            base_path: Some("/api/proxy".to_string()),
            services: vec![test_service()],
            title: None,
            description: None,
        };

        assert!(config
            .handle_discovery("GET", "/api/proxy/services")
            .is_some());
        assert!(config.handle_discovery("GET", "/services").is_none());
    }

    #[test]
    fn test_service_builder_title_description() {
        let svc = Service::new("test", "https://example.com")
            .title("Test Service")
            .description("A test service")
            .build();
        assert_eq!(svc.title.as_deref(), Some("Test Service"));
        assert_eq!(svc.description.as_deref(), Some("A test service"));

        let v = serialize_service(&svc);
        assert_eq!(v["title"], "Test Service");
        assert_eq!(v["description"], "A test service");
    }

    #[test]
    fn test_to_llms_txt_with_custom_title_description() {
        let svc = Service::new("openai", "https://api.openai.com")
            .title("OpenAI")
            .description("Chat completions and embeddings.")
            .route("GET /v1/models", Endpoint::Free)
            .build();
        let options = LlmsTxtOptions {
            title: Some("My AI Gateway"),
            description: Some("A paid proxy for LLM and AI services."),
            open_api_path: None,
        };
        let txt = to_llms_txt_with(std::slice::from_ref(&svc), Some(&options));
        assert!(txt.contains("# My AI Gateway"));
        assert!(txt.contains("> A paid proxy for LLM and AI services."));
        assert!(!txt.contains("# API Proxy"));
        // title fallback: service title used over id
        assert!(txt.contains("- OpenAI: Chat completions and embeddings."));
        // default openapi link
        assert!(txt.contains("[OpenAPI discovery](/openapi.json)"));
    }

    #[test]
    fn test_to_llms_txt_defaults() {
        let txt = to_llms_txt(&[]);
        assert!(txt.contains("# API Proxy"));
        assert!(txt.contains("[OpenAPI discovery](/openapi.json)"));
        assert!(!txt.contains("## Services"));

        // custom openapi path
        let options = LlmsTxtOptions {
            title: None,
            description: None,
            open_api_path: Some("/api/proxy/openapi.json"),
        };
        let txt = to_llms_txt_with(&[], Some(&options));
        assert!(txt.contains("[OpenAPI discovery](/api/proxy/openapi.json)"));
    }

    #[test]
    fn test_discovery_llms_txt_custom_title() {
        let config = ProxyConfig {
            base_path: None,
            services: vec![test_service()],
            title: Some("My Gateway".to_string()),
            description: Some("Custom description.".to_string()),
        };
        let resp = config.handle_discovery("GET", "/llms.txt");
        if let Some(DiscoveryResponse::LlmsTxt(txt)) = resp {
            assert!(txt.contains("# My Gateway"));
            assert!(txt.contains("> Custom description."));
        } else {
            panic!("expected LlmsTxt");
        }
    }

    #[test]
    fn test_generate_openapi() {
        let config = test_config();
        let doc = generate_openapi(&config);

        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["title"], "API Proxy");
        assert_eq!(doc["info"]["version"], "1.0.0");

        let paths = doc["paths"].as_object().unwrap();
        assert_eq!(paths.len(), 2);

        // Paid route
        let paid = &paths["/openai/v1/chat/completions"]["post"];
        assert!(paid["responses"]["402"].is_object());
        assert!(paid["responses"]["200"].is_object());
        assert!(paid["parameters"].is_null());
        assert_eq!(
            paid["x-payment-info"],
            json!({
                "offers": [{
                    "intent": "charge",
                    "method": "tempo",
                    "amount": "50000",
                    "decimals": 6,
                    "currency": "0x20c0000000000000000000000000000000000001",
                    "description": "Chat completion",
                }],
            })
        );

        // Free route
        let free = &paths["/openai/v1/models"]["get"];
        assert!(free["responses"]["200"].is_object());
        assert!(free["responses"]["402"].is_null());
        assert!(free["x-payment-info"].is_null());

        // Empty config
        let empty = ProxyConfig {
            base_path: None,
            services: vec![],
            title: Some("Custom".to_string()),
            description: None,
        };
        let doc = generate_openapi(&empty);
        assert_eq!(doc["info"]["title"], "Custom");
        assert!(doc["paths"].as_object().unwrap().is_empty());
    }

    #[test]
    fn test_generate_openapi_base_path_and_path_params() {
        let svc = Service::new("stripe", "https://api.stripe.com")
            .route(
                "GET /v1/customers/:id/charges/:charge",
                Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "100")),
            )
            .route("GET /v1/customers/:id", Endpoint::Free)
            .build();
        let config = ProxyConfig {
            base_path: Some("/api/proxy/".to_string()),
            services: vec![svc],
            title: None,
            description: None,
        };
        let doc = generate_openapi(&config);
        let paths = doc["paths"].as_object().unwrap();
        // OpenAPI gives the order of `paths` no meaning.
        let mut path_keys: Vec<_> = paths.keys().collect();
        path_keys.sort();
        assert_eq!(
            path_keys,
            [
                "/api/proxy/stripe/v1/customers/{id}",
                "/api/proxy/stripe/v1/customers/{id}/charges/{charge}",
            ]
        );

        let path_param = |name: &str| json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string" } });
        assert_eq!(
            paths["/api/proxy/stripe/v1/customers/{id}/charges/{charge}"]["get"]["parameters"],
            json!([path_param("id"), path_param("charge")])
        );
        assert_eq!(
            paths["/api/proxy/stripe/v1/customers/{id}"]["get"]["parameters"],
            json!([path_param("id")])
        );
    }

    #[test]
    fn test_discovery_openapi_json() {
        let config = test_config();

        let resp = config.handle_discovery("GET", "/openapi.json");
        assert!(resp.is_some());
        if let Some(DiscoveryResponse::Json(v)) = resp {
            assert_eq!(v["openapi"], "3.1.0");
            assert!(v["paths"]
                .as_object()
                .unwrap()
                .contains_key("/openai/v1/chat/completions"));
        } else {
            panic!("expected Json");
        }

        // trailing slash
        assert!(config.handle_discovery("GET", "/openapi.json/").is_some());

        // POST should not match
        assert!(config.handle_discovery("POST", "/openapi.json").is_none());
    }

    #[test]
    fn test_generate_openapi_route_summary_and_request_body() {
        let request_body = json!({
            "content": {
                "application/json": {
                    "schema": { "properties": { "prompt": { "type": "string" } }, "type": "object" },
                },
            },
            "required": true,
        });
        let svc = Service::new("api", "https://api.example.com")
            .route_with_docs(
                "GET /v1/models",
                Endpoint::Free,
                RouteDocs::new().with_summary("List models"),
            )
            .route_with_docs(
                "POST /v1/generate",
                Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "1")),
                RouteDocs::new()
                    .with_summary("Generate text")
                    .with_request_body(request_body.clone()),
            )
            .route_with_docs(
                "POST /v1/validate",
                Endpoint::Free,
                RouteDocs::new()
                    .with_summary("Validate a prompt")
                    .with_request_body(request_body.clone()),
            )
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };
        let doc = generate_openapi(&config);
        let paths = &doc["paths"];

        let generate = &paths["/api/v1/generate"]["post"];
        assert_eq!(generate["summary"], "Generate text");
        assert_eq!(generate["requestBody"], request_body);
        assert!(generate["x-payment-info"].is_object());

        assert_eq!(
            paths["/api/v1/validate"]["post"],
            json!({
                "requestBody": request_body,
                "responses": { "200": { "description": "Successful response" } },
                "summary": "Validate a prompt",
            })
        );

        let models = &paths["/api/v1/models"]["get"];
        assert_eq!(models["summary"], "List models");
        assert!(models.get("requestBody").is_none());
    }

    #[test]
    fn test_generate_openapi_hidden_routes_parameters_and_offers() {
        let parameters = vec![json!({
            "in": "query",
            "name": "q",
            "required": true,
            "schema": { "type": "string" },
        })];
        let offers = vec![
            json!({ "currency": "0x01", "intent": "charge", "method": "tempo" }),
            json!({
                "amount": null,
                "currency": "0x01",
                "intent": "session",
                "method": "tempo",
                "unitType": "request",
            }),
        ];
        let id_param = json!({
            "description": "Item ID",
            "in": "path",
            "name": "id",
            "required": true,
            "schema": { "type": "string" },
        });
        let refs = vec![
            json!({ "$ref": "https://example.com/api.json#/components/parameters/Cursor" }),
            json!({ "$ref": "https://example.com/api.json#/components/parameters/Limit" }),
        ];
        let svc = Service::new("api", "https://api.example.com")
            .route_with_docs(
                "GET /v1/internal",
                Endpoint::Free,
                RouteDocs::new().hidden(),
            )
            .route_with_docs(
                "GET /v1/search",
                Endpoint::Free,
                RouteDocs::new()
                    .with_summary("Search")
                    .with_parameters(parameters.clone()),
            )
            .route_with_docs(
                "GET /v1/items/:id",
                Endpoint::Free,
                RouteDocs::new().with_parameters(vec![id_param.clone()]),
            )
            .route_with_docs(
                "GET /v1/pages",
                Endpoint::Free,
                RouteDocs::new().with_parameters(refs.clone()),
            )
            .route_with_docs(
                "POST /v1/generate",
                Endpoint::Paid(PaidEndpoint::new("tempo", "charge", "1")),
                RouteDocs::new().with_offers(offers.clone()),
            )
            .route_with_docs(
                "POST /v1/free",
                Endpoint::Free,
                RouteDocs::new().with_offers(offers.clone()),
            )
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };
        let doc = generate_openapi(&config);
        let paths = &doc["paths"];

        assert!(paths.get("/api/v1/internal").is_none());
        assert_eq!(
            paths["/api/v1/search"]["get"]["parameters"],
            json!(parameters)
        );
        assert_eq!(
            paths["/api/v1/items/{id}"]["get"]["parameters"],
            json!([id_param])
        );
        assert_eq!(paths["/api/v1/pages"]["get"]["parameters"], json!(refs));
        // An offer without an amount publishes it as `null`.
        let mut published = offers.clone();
        published[0]["amount"] = Value::Null;
        assert_eq!(
            paths["/api/v1/generate"]["post"]["x-payment-info"],
            json!({ "offers": published })
        );
        assert!(paths["/api/v1/free"]["post"]
            .get("x-payment-info")
            .is_none());

        // A hidden route still serves requests.
        assert!(config.match_route("GET", "/api/v1/internal").is_some());
    }

    #[test]
    fn test_generate_openapi_skips_non_object_request_body() {
        for request_body in [Value::Null, json!("schema"), json!([])] {
            let svc = Service::new("svc", "https://api.example.com")
                .route_with_docs(
                    "POST /v1/search",
                    Endpoint::Free,
                    RouteDocs::new().with_request_body(request_body),
                )
                .build();
            let config = ProxyConfig {
                base_path: None,
                services: vec![svc],
                title: None,
                description: None,
            };
            let doc = generate_openapi(&config);
            let op = &doc["paths"]["/svc/v1/search"]["post"];
            assert!(op.get("requestBody").is_none(), "{op}");
        }
    }

    #[test]
    fn test_documented_free_route_is_a_free_passthrough() {
        let svc = Service::new("api", "https://api.example.com")
            .route_with_docs(
                "GET /v1/models",
                Endpoint::Free,
                RouteDocs::new().with_summary("List models"),
            )
            .build();
        let config = ProxyConfig {
            base_path: None,
            services: vec![svc],
            title: None,
            description: None,
        };
        let parsed = config.match_route("GET", "/api/v1/models").unwrap();
        assert!(matches!(parsed.route.endpoint, Endpoint::Free));
        assert_eq!(parsed.upstream_path, "/v1/models");
    }
}
