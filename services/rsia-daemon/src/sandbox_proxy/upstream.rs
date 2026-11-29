//! Resolution of the upstream proxy a sandbox proxy chain should use.
//!
//! Everything here is pure except [`SystemProxyEnv`], which reads the process
//! environment. The proxy engine consumes these items.

use std::fmt;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use url::{Host, Url};

/// The daemon environment the upstream resolver reads, or a stand-in in tests.
pub trait ProxyEnv: Send + Sync {
    /// The value of `name`, or `None` when it is unset.
    fn var(&self, name: &str) -> Option<String>;
}

/// Reads proxy settings from the process environment.
pub(crate) struct SystemProxyEnv;

impl ProxyEnv for SystemProxyEnv {
    fn var(&self, name: &str) -> Option<String> {
        // A non-UTF-8 value stays set instead of dropping out as unset, so it
        // cannot silently allow a direct dial. Most such values fail to parse
        // and the decision is `Unusable`; any that parse fail at the dial.
        lossy_value(std::env::var_os(name))
    }
}

/// Lossily converts an environment value; a non-UTF-8 value stays set.
fn lossy_value(value: Option<std::ffi::OsString>) -> Option<String> {
    value.map(|value| value.to_string_lossy().into_owned())
}

/// The scheme of the connection the sandbox is trying to make.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TargetScheme {
    Http,
    Https,
}

/// A parsed `http://` upstream proxy.
pub(crate) struct UpstreamProxy {
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl UpstreamProxy {
    /// Parses an `http://` proxy URL with no path, query, or fragment.
    ///
    /// Credentials are percent-decoded and folded into a `Basic` header. An
    /// unparsable URL, a non-HTTP scheme, a path, a query, a fragment, an empty
    /// host, port `0`, or malformed credentials are all rejected.
    pub(crate) fn parse(raw: &str) -> Result<Self, ()> {
        let url = Url::parse(raw).map_err(|_| ())?;
        if url.scheme() != "http" {
            return Err(());
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(());
        }
        let host = match url.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(addr)) => addr.to_string(),
            Some(Host::Ipv6(addr)) => addr.to_string(),
            None => return Err(()),
        };
        let port = url.port_or_known_default().ok_or(())?;
        if port == 0 {
            return Err(());
        }
        let authorization = match url.username() {
            "" if url.password().is_none() => None,
            username => {
                let user = percent_decode(username)?;
                let password = match url.password() {
                    Some(password) => percent_decode(password)?,
                    None => String::new(),
                };
                Some(format!(
                    "Basic {}",
                    STANDARD.encode(format!("{user}:{password}"))
                ))
            }
        };
        Ok(Self {
            host,
            port,
            authorization,
        })
    }

    /// The proxy host, without brackets for an IPv6 literal.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The proxy port.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// The `Proxy-Authorization` value, when the URL carried credentials.
    pub(crate) fn authorization(&self) -> Option<&str> {
        self.authorization.as_deref()
    }
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("has_credentials", &self.authorization.is_some())
            .finish_non_exhaustive()
    }
}

/// The upstream decision for one connection.
#[derive(Debug)]
pub(crate) enum UpstreamChoice {
    /// Connect directly.
    None,
    /// Chain through this upstream proxy.
    Proxy(UpstreamProxy),
    /// A proxy variable is set but unusable; fail closed.
    Unusable,
}

/// The `https://` proxy variables, lowercase first.
const HTTPS_VARS: &[&str] = &["https_proxy", "HTTPS_PROXY"];
/// The `http://` proxy variables, lowercase first.
const HTTP_VARS: &[&str] = &["http_proxy", "HTTP_PROXY"];
/// The catch-all proxy variables, lowercase first.
const ALL_VARS: &[&str] = &["all_proxy", "ALL_PROXY"];
/// Every family, most specific first.
const FAMILIES: [&[&str]; 3] = [HTTPS_VARS, HTTP_VARS, ALL_VARS];

/// The families consulted for `scheme`, most specific first.
///
/// `ALL_PROXY` is a fallback, so a specific family that is set but unparsable
/// stops the search instead of falling through to it.
fn families_for(scheme: TargetScheme) -> [&'static [&'static str]; 2] {
    match scheme {
        TargetScheme::Http => [HTTP_VARS, ALL_VARS],
        TargetScheme::Https => [HTTPS_VARS, ALL_VARS],
    }
}

/// Decides whether a connection to `host`:`port` goes direct or through an
/// upstream proxy.
///
/// `NO_PROXY` is honoured for the literal host and for any address the engine
/// resolved it to. When a proxy variable is set but cannot be parsed the
/// decision is [`UpstreamChoice::Unusable`] rather than a silent direct
/// connection.
pub(crate) fn resolve(
    env: &dyn ProxyEnv,
    scheme: TargetScheme,
    host: &str,
    port: u16,
    addrs: &[IpAddr],
) -> UpstreamChoice {
    if no_proxy_matches(env, host, port, addrs) {
        return UpstreamChoice::None;
    }
    for family in families_for(scheme) {
        if let Some((_, raw)) = first_set(env, family) {
            return match UpstreamProxy::parse(&raw) {
                Ok(proxy) => UpstreamChoice::Proxy(proxy),
                Err(()) => UpstreamChoice::Unusable,
            };
        }
    }
    UpstreamChoice::None
}

/// Names the proxy variables that are set to a value this resolver cannot use.
///
/// Only variable names are reported; values never leave the environment.
pub(crate) fn unsupported_warning(env: &dyn ProxyEnv) -> Option<String> {
    let mut names = Vec::new();
    for family in FAMILIES {
        if let Some((name, raw)) = first_set(env, family)
            && UpstreamProxy::parse(&raw).is_err()
        {
            names.push(name);
        }
    }
    if names.is_empty() {
        return None;
    }
    Some(format!(
        "an upstream proxy variable uses an unsupported value and will fail closed (only http:// is supported): {}",
        names.join(", ")
    ))
}

/// The first variable whose trimmed value is non-empty, with its name.
fn first_set(env: &dyn ProxyEnv, names: &[&'static str]) -> Option<(&'static str, String)> {
    names.iter().find_map(|name| {
        let value = env.var(name)?;
        let value = value.trim();
        (!value.is_empty()).then(|| (*name, value.to_owned()))
    })
}

fn no_proxy_matches(env: &dyn ProxyEnv, host: &str, port: u16, addrs: &[IpAddr]) -> bool {
    let Some((_, value)) = first_set(env, &["no_proxy", "NO_PROXY"]) else {
        return false;
    };
    value
        .split(',')
        .map(str::trim)
        .any(|token| !token.is_empty() && no_proxy_token_matches(token, host, port, addrs))
}

fn no_proxy_token_matches(token: &str, host: &str, port: u16, addrs: &[IpAddr]) -> bool {
    if token == "*" {
        return true;
    }
    if let Ok(ip) = token.parse::<IpAddr>() {
        return ip_matches(ip, host, addrs);
    }
    if let Some((ip, token_port)) = bracketed_ip(token) {
        let port_matches = token_port.is_none_or(|token_port| token_port == port);
        return port_matches && ip_matches(ip, host, addrs);
    }
    if let Some((token_host, token_port)) = token.rsplit_once(':') {
        let Ok(token_port) = token_port.parse::<u16>() else {
            return false;
        };
        return token_port == port
            && !token_host.is_empty()
            && host.eq_ignore_ascii_case(token_host);
    }
    matches_domain_suffix(host, strip_suffix_wildcard(token))
}

fn bracketed_ip(token: &str) -> Option<(IpAddr, Option<u16>)> {
    let (addr, rest) = token.strip_prefix('[')?.split_once(']')?;
    let ip = addr.parse::<IpAddr>().ok()?;
    let port = match rest.strip_prefix(':') {
        Some(port) => Some(port.parse::<u16>().ok()?),
        None if rest.is_empty() => None,
        None => return None,
    };
    Some((ip, port))
}

fn ip_matches(ip: IpAddr, host: &str, addrs: &[IpAddr]) -> bool {
    host.parse::<IpAddr>().is_ok_and(|host| host == ip) || addrs.contains(&ip)
}

fn strip_suffix_wildcard(token: &str) -> &str {
    token
        .strip_prefix("*.")
        .or_else(|| token.strip_prefix('.'))
        .unwrap_or(token)
}

fn matches_domain_suffix(host: &str, suffix: &str) -> bool {
    if host.eq_ignore_ascii_case(suffix) {
        return true;
    }
    let Some(start) = host.len().checked_sub(suffix.len()) else {
        return false;
    };
    let Some(tail) = host.get(start..) else {
        return false;
    };
    let Some(dot) = start.checked_sub(1) else {
        return false;
    };
    host.as_bytes().get(dot) == Some(&b'.') && tail.eq_ignore_ascii_case(suffix)
}

fn percent_decode(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte != b'%' {
            decoded.push(byte);
            index += 1;
            continue;
        }
        let high = *bytes.get(index + 1).ok_or(())?;
        let low = *bytes.get(index + 2).ok_or(())?;
        decoded.push((hex_value(high).ok_or(())? << 4) | hex_value(low).ok_or(())?);
        index += 3;
    }
    String::from_utf8(decoded).map_err(|_| ())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{
        ProxyEnv, TargetScheme, UpstreamChoice, UpstreamProxy, lossy_value, resolve,
        unsupported_warning,
    };

    struct TestEnv(Vec<(String, String)>);

    impl TestEnv {
        fn new(pairs: &[(&str, &str)]) -> Self {
            Self(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        }
    }

    impl ProxyEnv for TestEnv {
        fn var(&self, name: &str) -> Option<String> {
            self.0
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        }
    }

    fn proxy_of(choice: UpstreamChoice) -> UpstreamProxy {
        match choice {
            UpstreamChoice::Proxy(proxy) => proxy,
            other => panic!("expected an upstream proxy, got {other:?}"),
        }
    }

    #[test]
    fn the_lowercase_variable_wins_and_an_empty_value_is_unset() {
        let lower = TestEnv::new(&[("https_proxy", "http://lower.test:1")]);
        assert_eq!(
            proxy_of(resolve(&lower, TargetScheme::Https, "github.com", 443, &[])).host(),
            "lower.test"
        );

        let empty_lower =
            TestEnv::new(&[("https_proxy", ""), ("HTTPS_PROXY", "http://upper.test:2")]);
        assert_eq!(
            proxy_of(resolve(
                &empty_lower,
                TargetScheme::Https,
                "github.com",
                443,
                &[]
            ))
            .host(),
            "upper.test"
        );

        let blank = TestEnv::new(&[
            ("https_proxy", "   "),
            ("HTTPS_PROXY", "http://upper.test:2"),
        ]);
        assert_eq!(
            proxy_of(resolve(&blank, TargetScheme::Https, "github.com", 443, &[])).host(),
            "upper.test"
        );
    }

    #[test]
    fn the_target_scheme_selects_the_variable_and_all_proxy_is_the_fallback() {
        let https_only = TestEnv::new(&[("HTTPS_PROXY", "http://secure.test:1")]);
        assert_eq!(
            proxy_of(resolve(
                &https_only,
                TargetScheme::Https,
                "github.com",
                443,
                &[]
            ))
            .host(),
            "secure.test"
        );
        assert!(matches!(
            resolve(&https_only, TargetScheme::Http, "github.com", 80, &[]),
            UpstreamChoice::None
        ));

        let all_only = TestEnv::new(&[("ALL_PROXY", "http://all.test:2")]);
        assert_eq!(
            proxy_of(resolve(
                &all_only,
                TargetScheme::Https,
                "github.com",
                443,
                &[]
            ))
            .host(),
            "all.test"
        );
        assert_eq!(
            proxy_of(resolve(
                &all_only,
                TargetScheme::Http,
                "github.com",
                80,
                &[]
            ))
            .host(),
            "all.test"
        );

        let both = TestEnv::new(&[
            ("HTTP_PROXY", "http://plain.test:3"),
            ("ALL_PROXY", "http://all.test:2"),
        ]);
        assert_eq!(
            proxy_of(resolve(&both, TargetScheme::Http, "github.com", 80, &[])).host(),
            "plain.test"
        );
        assert_eq!(
            proxy_of(resolve(&both, TargetScheme::Https, "github.com", 443, &[])).host(),
            "all.test"
        );

        let bad_specific = TestEnv::new(&[
            ("HTTPS_PROXY", "socks5://127.0.0.1:9"),
            ("ALL_PROXY", "http://all.test:2"),
        ]);
        assert!(matches!(
            resolve(&bad_specific, TargetScheme::Https, "github.com", 443, &[]),
            UpstreamChoice::Unusable
        ));
    }

    #[test]
    fn no_proxy_matches_suffixes_ports_wildcards_and_resolved_addresses() {
        let direct = |no_proxy: &str, host: &str, port: u16, addrs: &[IpAddr]| {
            let env = TestEnv::new(&[
                ("HTTPS_PROXY", "http://upstream.test:3128"),
                ("NO_PROXY", no_proxy),
            ]);
            matches!(
                resolve(&env, TargetScheme::Https, host, port, addrs),
                UpstreamChoice::None
            )
        };
        assert!(direct("example.com", "example.com", 443, &[]));
        assert!(direct("example.com", "api.example.com", 443, &[]));
        assert!(!direct("example.com", "badexample.com", 443, &[]));
        assert!(direct(".example.com", "api.example.com", 443, &[]));
        assert!(direct("*.example.com", "example.com", 443, &[]));
        assert!(direct("Example.COM", "api.example.com", 443, &[]));
        assert!(direct("example.com:443", "example.com", 443, &[]));
        assert!(!direct("example.com:443", "example.com", 80, &[]));
        assert!(!direct("example.com:443", "api.example.com", 443, &[]));
        assert!(direct("*", "anything.test", 1, &[]));
        assert!(direct("127.0.0.1", "127.0.0.1", 443, &[]));
        assert!(direct("::1", "::1", 443, &[]));
        assert!(direct("[::1]", "::1", 443, &[]));
        assert!(direct("[::1]:8080", "::1", 8080, &[]));
        assert!(!direct("[::1]:8080", "::1", 443, &[]));
        // A token whose port is not a number matches nothing and must not panic.
        assert!(!direct("example.com:abc", "example.com", 443, &[]));
        assert!(!direct("[::1]:abc", "::1", 443, &[]));
        assert!(direct(
            "127.0.0.1",
            "localhost",
            443,
            &[IpAddr::from([127, 0, 0, 1])]
        ));
        assert!(!direct("not a token", "example.com", 443, &[]));
    }

    #[test]
    fn a_no_proxy_match_is_decided_before_the_proxy_variable_is_parsed() {
        // A NO_PROXY match forces a direct dial even when the proxy value is
        // unusable; only a non-match reaches `Unusable`.
        let env = TestEnv::new(&[
            ("NO_PROXY", "example.com"),
            ("HTTPS_PROXY", "socks5://127.0.0.1:1080"),
        ]);
        assert!(matches!(
            resolve(&env, TargetScheme::Https, "example.com", 443, &[]),
            UpstreamChoice::None
        ));
        assert!(matches!(
            resolve(&env, TargetScheme::Https, "other.example", 443, &[]),
            UpstreamChoice::Unusable
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_value_is_not_dropped_and_still_fails_closed() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let value = lossy_value(Some(OsString::from_vec(b"http://\xff".to_vec())))
            .expect("a non-UTF-8 value must not become unset");
        let env = TestEnv::new(&[("HTTPS_PROXY", &value)]);
        assert!(matches!(
            resolve(&env, TargetScheme::Https, "example.com", 443, &[]),
            UpstreamChoice::Unusable
        ));
    }

    #[test]
    fn only_http_urls_are_usable_and_the_port_defaults_to_80() {
        assert_eq!(
            UpstreamProxy::parse("http://proxy.test").unwrap().port(),
            80
        );
        assert_eq!(
            UpstreamProxy::parse("http://proxy.test:3128/")
                .unwrap()
                .port(),
            3128
        );
        assert_eq!(
            UpstreamProxy::parse("HTTP://proxy.test:3128")
                .unwrap()
                .port(),
            3128
        );
        for raw in [
            "https://proxy.test",
            "socks5://proxy.test:3128",
            "proxy.test:3128",
            "http://proxy.test:0",
            "http://proxy.test/x",
            "http://proxy.test?q=1",
            "http://proxy.test#f",
        ] {
            assert!(UpstreamProxy::parse(raw).is_err(), "{raw}");
        }
        assert!(UpstreamProxy::parse("http://%FF@proxy.test").is_err());
    }

    #[test]
    fn credentials_become_a_basic_header_and_never_appear_in_debug() {
        let proxy = UpstreamProxy::parse("http://us%65r:p%40ss@proxy.test:3128").unwrap();
        assert_eq!(proxy.host(), "proxy.test");
        assert_eq!(proxy.authorization(), Some("Basic dXNlcjpwQHNz"));
        let debug = format!("{proxy:?}");
        assert!(
            !debug.contains("p@ss") && !debug.contains("user") && !debug.contains("proxy.test"),
            "{debug}"
        );
        assert!(!debug.contains("Basic"), "{debug}");

        assert!(UpstreamProxy::parse("http://us%zz@proxy.test").is_err());
    }

    #[test]
    fn unsupported_warnings_name_the_variable_only() {
        let env = TestEnv::new(&[("ALL_PROXY", "socks5://127.0.0.1:7890")]);
        let text = unsupported_warning(&env).expect("a warning");
        assert!(text.contains("ALL_PROXY"), "{text}");
        assert!(!text.contains("7890") && !text.contains("socks5"), "{text}");

        let fine = TestEnv::new(&[("HTTPS_PROXY", "http://proxy.test:3128")]);
        assert!(unsupported_warning(&fine).is_none());

        let empty = TestEnv::new(&[("HTTPS_PROXY", "")]);
        assert!(unsupported_warning(&empty).is_none());
    }
}
