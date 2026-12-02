//! HTTPS-only mode, as mppx's `requireHttps` option.
//!
//! In HTTPS-only mode a server answers `400` instead of issuing a
//! Challenge or accepting a Credential for a request that did not arrive over
//! HTTPS, and a client refuses to send a Credential to a plain `http:` URL.
//! Loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) stay allowed in both.
//! The mode is on when [`REQUIRE_HTTPS_ENV_VAR`] is `1` or `true`, unless
//! the server or client sets it explicitly.

/// Environment variable that turns HTTPS-only mode on (`1` or `true`).
pub const REQUIRE_HTTPS_ENV_VAR: &str = "MPP_REQUIRE_HTTPS";

/// The reason a server in HTTPS-only mode gives in its `400` problem.
pub const HTTPS_REQUIRED_REASON: &str = "Payment requires HTTPS";

/// Whether [`REQUIRE_HTTPS_ENV_VAR`] turns HTTPS-only mode on: its value,
/// trimmed and lowercased, is `1` or `true`.
pub fn required() -> bool {
    std::env::var(REQUIRE_HTTPS_ENV_VAR).is_ok_and(|value| {
        let value = value.trim().to_ascii_lowercase();
        value == "1" || value == "true"
    })
}

/// Whether `host` is a loopback host: `localhost`, an IPv4 address in
/// `127.0.0.0/8`, or `::1` (bracketed or not). A port after the host is
/// ignored.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let host = if let Some(rest) = host.strip_prefix('[') {
        // A bracketed IPv6 literal, with an optional port after it.
        match rest.split_once(']') {
            Some((address, _port)) => address.to_string(),
            None => return false,
        }
    } else if host.matches(':').count() == 1 {
        // A host name or IPv4 address with a port.
        host.split(':').next().unwrap_or_default().to_string()
    } else {
        host
    };
    if host == "localhost" || host == "::1" {
        return true;
    }
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 4
        && octets[0] == "127"
        && octets.iter().all(|octet| {
            !octet.is_empty() && octet.len() <= 3 && octet.bytes().all(|byte| byte.is_ascii_digit())
        })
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
/// this scheme and host: any scheme but `http` and `ws`, or a loopback host.
pub fn allows_url(scheme: &str, host: Option<&str>) -> bool {
    let plain = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws");
    !plain || host.is_some_and(is_loopback_host)
}

/// Whether a server request, given by its URI and headers, arrived over
/// HTTPS; see [`allows_request`]. The host is the URI's, else the `Host`
/// header's.
#[cfg(feature = "server")]
pub fn allows_http_request(uri: &http_types::Uri, headers: &http_types::HeaderMap) -> bool {
    let header = |name: &str| {
        // A repeated or unreadable header is read as its first value or none.
        headers.get(name).and_then(|value| value.to_str().ok())
    };
    let host = uri
        .authority()
        .map(|authority| authority.as_str().rsplit('@').next().unwrap_or_default())
        .or_else(|| header("host"));
    allows_request(header("x-forwarded-proto"), uri.scheme_str(), host)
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
        assert!(allows_url("https", Some("example.com")));
        assert!(allows_url("wss", Some("example.com")));
        assert!(allows_url("http", Some("localhost")));
        assert!(allows_url("ws", Some("[::1]")));
        assert!(!allows_url("http", Some("example.com")));
        assert!(!allows_url("HTTP", Some("10.0.0.1")));
        assert!(!allows_url("ws", None));
    }

    #[cfg(feature = "server")]
    #[test]
    fn http_requests_read_the_host_header() {
        let mut headers = http_types::HeaderMap::new();
        let uri: http_types::Uri = "/paid".parse().unwrap();
        headers.insert("host", "10.0.0.1:8080".parse().unwrap());
        assert!(!allows_http_request(&uri, &headers));
        headers.insert("host", "127.0.0.1:8080".parse().unwrap());
        assert!(allows_http_request(&uri, &headers));
        headers.insert("host", "10.0.0.1:8080".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(allows_http_request(&uri, &headers));
        let absolute: http_types::Uri = "https://10.0.0.1/paid".parse().unwrap();
        assert!(allows_http_request(
            &absolute,
            &http_types::HeaderMap::new()
        ));
    }
}
