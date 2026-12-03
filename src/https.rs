//! HTTPS-only mode, as mppx's `requireHttps` option.
//!
//! In HTTPS-only mode a server answers `400` instead of issuing a
//! Challenge or accepting a Credential for a request that did not arrive over
//! HTTPS, and a client refuses to send a Credential to a plain `http:` or
//! `ws:` URL. Loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) stay
//! allowed in both, except that a client refuses a plain `http:` loopback URL
//! that an environment proxy (`HTTP_PROXY`, `ALL_PROXY`) would carry.
//! The mode is on when [`REQUIRE_HTTPS_ENV_VAR`] is `1` or `true`, unless
//! the server or client sets it explicitly.
//!
//! A server sees the scheme only in an absolute request URI, which HTTP/1.1
//! clients don't send. Behind a TLS-terminating proxy, have the proxy set
//! `X-Forwarded-Proto`. A server that terminates TLS itself marks its
//! requests with [`Tls`], for example with `.layer(axum::Extension(Tls))`
//! outside the payment layer.

use std::net::IpAddr;

/// Environment variable that turns HTTPS-only mode on (`1` or `true`).
pub const REQUIRE_HTTPS_ENV_VAR: &str = "MPP_REQUIRE_HTTPS";

/// The reason a server in HTTPS-only mode gives in its `400` problem.
pub const HTTPS_REQUIRED_REASON: &str = "Payment requires HTTPS";

/// Request extension marking a request that arrived over a TLS connection
/// the server terminates itself. HTTPS-only mode allows a request carrying
/// it, whatever its URI and headers say.
///
/// Insert it only for connections that are TLS, for example with
/// `.layer(axum::Extension(mpp::https::Tls))` on the router served over TLS,
/// outside the payment layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tls;

/// Whether [`REQUIRE_HTTPS_ENV_VAR`] turns HTTPS-only mode on: its value,
/// trimmed and lowercased, is `1` or `true`.
pub fn required() -> bool {
    std::env::var(REQUIRE_HTTPS_ENV_VAR).is_ok_and(|value| {
        let value = value.trim().to_ascii_lowercase();
        value == "1" || value == "true"
    })
}

/// Whether `host` is a loopback host: `localhost`, an IPv4 address in
/// `127.0.0.0/8`, or the IPv6 loopback address (bracketed or not, in any
/// spelling). A port after the host is ignored.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let host = if let Some(rest) = host.strip_prefix('[') {
        // A bracketed IPv6 literal, with an optional port after it.
        match rest.split_once(']') {
            Some((address, _port)) => address,
            None => return false,
        }
    } else if host.matches(':').count() == 1 {
        // A host name or IPv4 address with a port.
        host.split(':').next().unwrap_or_default()
    } else {
        host
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Whether a server request arrived over HTTPS, as mppx decides: the first
/// `X-Forwarded-Proto` value is `https` or, without that header, the
/// request's scheme is `https` or its host is loopback.
///
/// Behind a TLS-terminating proxy, have the proxy set `X-Forwarded-Proto`.
pub fn allows_request(
    forwarded_proto: Option<&str>,
    scheme: Option<&str>,
    host: Option<&str>,
) -> bool {
    if let Some(forwarded) = forwarded_proto {
        return forwarded
            .split(',')
            .next()
            .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"));
    }
    scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        || host.is_some_and(is_loopback_host)
}

/// Whether a client in HTTPS-only mode may send a Credential to a URL with
/// this scheme and host: any scheme but `http` and `ws`, or a loopback
/// host. A plain `http:` loopback URL is refused when an environment proxy
/// would carry it (`HTTP_PROXY` or `ALL_PROXY` is set and `NO_PROXY`
/// lists neither `*` nor the host), since the proxy would see the Credential.
/// A proxy set on the HTTP client itself is not visible here: don't use one
/// for plain `http:` loopback URLs in this mode.
pub fn allows_url(scheme: &str, host: Option<&str>) -> bool {
    let env = |names: [&str; 2]| {
        names.iter().find_map(|name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
    };
    allows_url_with_proxy(
        scheme,
        host,
        env(["HTTP_PROXY", "http_proxy"])
            .or_else(|| env(["ALL_PROXY", "all_proxy"]))
            .is_some(),
        env(["NO_PROXY", "no_proxy"]).as_deref(),
    )
}

/// [`allows_url`] with the proxy environment given: whether an HTTP proxy
/// is set, and the `NO_PROXY` list.
fn allows_url_with_proxy(
    scheme: &str,
    host: Option<&str>,
    http_proxy: bool,
    no_proxy: Option<&str>,
) -> bool {
    let http = scheme.eq_ignore_ascii_case("http");
    if !http && !scheme.eq_ignore_ascii_case("ws") {
        return true;
    }
    let Some(host) = host.filter(|host| is_loopback_host(host)) else {
        return false;
    };
    let proxied = http
        && http_proxy
        && !no_proxy.is_some_and(|list| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            list.split(',').map(str::trim).any(|entry| {
                entry == "*"
                    || entry
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .eq_ignore_ascii_case(host)
            })
        });
    !proxied
}

/// Whether a server request, given by its URI, headers and extensions,
/// arrived over HTTPS: it carries [`Tls`], or [`allows_request`] allows it.
/// The host is the URI's, else the `Host` header's. An unreadable
/// `X-Forwarded-Proto` counts as not `https`.
#[cfg(feature = "server")]
pub fn allows_http_request(
    uri: &http_types::Uri,
    headers: &http_types::HeaderMap,
    extensions: &http_types::Extensions,
) -> bool {
    if extensions.get::<Tls>().is_some() {
        return true;
    }
    let host = uri
        .authority()
        .map(|authority| authority.as_str().rsplit('@').next().unwrap_or_default())
        .or_else(|| headers.get("host").and_then(|value| value.to_str().ok()));
    // A present but unreadable header must not read as absent.
    let forwarded = headers
        .get("x-forwarded-proto")
        .map(|value| value.to_str().unwrap_or_default());
    allows_request(forwarded, uri.scheme_str(), host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hosts() {
        for host in [
            "localhost",
            "LOCALHOST:8080",
            "127.0.0.1",
            "127.1.2.3:443",
            "::1",
            "[::1]",
            "[::1]:8080",
            "[0:0:0:0:0:0:0:1]:8080",
            "[0::1]",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "example.com",
            "10.0.0.1",
            "128.0.0.1",
            "127.0.0.1.example.com",
            "localhost.example.com",
            "[::2]",
            "[::1",
            "",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
    }

    #[test]
    fn requests_over_https_or_loopback_are_allowed() {
        assert!(allows_request(None, Some("https"), Some("example.com")));
        assert!(allows_request(None, None, Some("127.0.0.1:8080")));
        assert!(!allows_request(None, Some("http"), Some("10.0.0.1:80")));
        assert!(!allows_request(None, None, Some("example.com")));
        assert!(!allows_request(None, None, None));
    }

    #[test]
    fn forwarded_proto_decides_when_present() {
        assert!(allows_request(Some("https"), None, Some("10.0.0.1")));
        assert!(allows_request(Some(" HTTPS , http"), None, None));
        assert!(!allows_request(Some("http, https"), Some("https"), None));
        assert!(!allows_request(Some("http"), None, Some("localhost")));
    }

    #[test]
    fn plain_urls_are_refused_unless_loopback() {
        let allows = |scheme, host| allows_url_with_proxy(scheme, host, false, None);
        assert!(allows("https", Some("example.com")));
        assert!(allows("wss", Some("example.com")));
        assert!(allows("http", Some("localhost")));
        assert!(allows("ws", Some("[::1]")));
        assert!(!allows("http", Some("example.com")));
        assert!(!allows("HTTP", Some("10.0.0.1")));
        assert!(!allows("ws", None));
    }

    #[test]
    fn proxied_loopback_http_is_refused() {
        assert!(!allows_url_with_proxy(
            "http",
            Some("127.0.0.1"),
            true,
            None
        ));
        assert!(!allows_url_with_proxy(
            "http",
            Some("localhost"),
            true,
            Some("example.com")
        ));
        assert!(allows_url_with_proxy(
            "http",
            Some("localhost"),
            true,
            Some("example.com, LOCALHOST")
        ));
        assert!(allows_url_with_proxy(
            "http",
            Some("[::1]"),
            true,
            Some("::1")
        ));
        assert!(allows_url_with_proxy(
            "http",
            Some("127.0.0.1"),
            true,
            Some("*")
        ));
        // WebSockets don't go through the HTTP proxy.
        assert!(allows_url_with_proxy("ws", Some("127.0.0.1"), true, None));
        assert!(allows_url_with_proxy(
            "https",
            Some("example.com"),
            true,
            None
        ));
    }

    #[cfg(feature = "server")]
    #[test]
    fn http_requests_read_the_host_header() {
        let extensions = http_types::Extensions::new();
        let mut headers = http_types::HeaderMap::new();
        let uri: http_types::Uri = "/paid".parse().unwrap();
        headers.insert("host", "10.0.0.1:8080".parse().unwrap());
        assert!(!allows_http_request(&uri, &headers, &extensions));
        headers.insert("host", "127.0.0.1:8080".parse().unwrap());
        assert!(allows_http_request(&uri, &headers, &extensions));
        headers.insert("host", "10.0.0.1:8080".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(allows_http_request(&uri, &headers, &extensions));
        let absolute: http_types::Uri = "https://10.0.0.1/paid".parse().unwrap();
        assert!(allows_http_request(
            &absolute,
            &http_types::HeaderMap::new(),
            &extensions
        ));
    }

    #[cfg(feature = "server")]
    #[test]
    fn unreadable_forwarded_proto_is_not_https() {
        let mut headers = http_types::HeaderMap::new();
        headers.insert("host", "127.0.0.1".parse().unwrap());
        headers.insert(
            "x-forwarded-proto",
            http_types::HeaderValue::from_bytes(b"http\xff").unwrap(),
        );
        let uri: http_types::Uri = "https://127.0.0.1/paid".parse().unwrap();
        assert!(!allows_http_request(
            &uri,
            &headers,
            &http_types::Extensions::new()
        ));
    }

    #[cfg(feature = "server")]
    #[test]
    fn tls_marker_allows_origin_form_requests() {
        let mut headers = http_types::HeaderMap::new();
        headers.insert("host", "api.example.com".parse().unwrap());
        let uri: http_types::Uri = "/paid".parse().unwrap();
        let mut extensions = http_types::Extensions::new();
        assert!(!allows_http_request(&uri, &headers, &extensions));
        extensions.insert(Tls);
        assert!(allows_http_request(&uri, &headers, &extensions));
    }
}
