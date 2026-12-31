//! Pure request/exclusion/upstream helpers from `hookip/proxy.py`.
//!
//! These are the string-shape, address and ownership helpers that run on
//! the proxy connection path. Everything stateful (sockets, threads, stats,
//! DNS, TLS) stays in Python. The Python wrappers call these exports when
//! the core DLL is present and keep the complete `_*_py` fallback.

use crate::{input_bytes, py_strip, write_out};
use std::net::{Ipv4Addr, Ipv6Addr};

const CHALLENGE_SUFFIXES: &[&str] = &[
    "hcaptcha.com",
    "recaptcha.net",
    "recaptcha.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "challenges.cloudflare.com",
    "turnstile.com",
];

const VERIFY_SUFFIXES: &[&str] = &[
    "roblox.com",
    "arkoselabs.com",
    "funcaptcha.com",
    "hcaptcha.com",
    "challenges.cloudflare.com",
    "turnstile.com",
    "recaptcha.net",
    "robloxlabs.com",
    "recaptcha.com",
    "rbxcdn.com",
    "rbx.com",
    "rbxstatic.com",
    "robloxusercontent.com",
    "vhscdn.to",
    "accounts.google.com",
];

const TEAMS_SUFFIXES: &[&str] = &[
    "teams.microsoft.com",
    "teams.cloud.microsoft",
    "teams.live.com",
    "teams.microsoft.us",
    "teams.cdn.office.net",
    "statics.teams.cdn.office.net",
    "login.microsoftonline.com",
    "login.microsoft.com",
    "login.windows.net",
    "login.live.com",
    "login.partner.microsoftonline.cn",
    "outlook.office365.com",
    "graph.microsoft.com",
];

const ALLOWED_SCHEME: &str = "abcdefghijklmnopqrstuvwxyz0123456789+.-";

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Strict dotted-quad parser matching Python's `ipaddress.IPv4Address`
/// text form (no leading zeros, exactly four decimal octets).
fn parse_ipv4_strict(s: &str) -> Option<Ipv4Addr> {
    let mut parts = s.split('.');
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for (idx, part) in parts.by_ref().enumerate() {
        if idx >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        octets[idx] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 || parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

/// IPv6 parser matching Python's `ipaddress.IPv6Address`: an optional
/// `%scope` suffix must be non-empty and contain no further `%`.
fn parse_ipv6_py(s: &str) -> Option<Ipv6Addr> {
    if let Some(pos) = s.find('%') {
        let addr = &s[..pos];
        let scope = &s[pos + 1..];
        if scope.is_empty() || scope.contains('%') {
            return None;
        }
        addr.parse::<Ipv6Addr>().ok()
    } else {
        s.parse::<Ipv6Addr>().ok()
    }
}

fn parse_ip(s: &str) -> Option<std::net::IpAddr> {
    if s.contains(':') {
        parse_ipv6_py(s).map(std::net::IpAddr::V6)
    } else {
        parse_ipv4_strict(s).map(std::net::IpAddr::V4)
    }
}

fn norm_domain_ascii(raw: &str) -> String {
    // Python: (s or "").strip().lower().rstrip(".")
    let mut s = py_strip(raw).to_ascii_lowercase();
    while s.ends_with('.') {
        s.pop();
    }
    let had_scheme = if let Some(idx) = s.find("://") {
        let scheme = &s[..idx];
        !scheme.is_empty() && scheme.bytes().all(|b| ALLOWED_SCHEME.contains(b as char))
    } else {
        false
    };
    if had_scheme {
        if let Some(idx) = s.find("://") {
            s = s[idx + 3..].to_string();
        }
    }
    if let Some(idx) = s.find('/') {
        s.truncate(idx);
    }
    if had_scheme {
        if let Some(idx) = s.find('?') {
            s.truncate(idx);
        }
    }
    if let Some(idx) = s.rfind('@') {
        s = s[idx + 1..].to_string();
    }
    s = s.trim_matches('.').to_string();
    if s.starts_with('[') && s.contains(']') {
        let rest = &s[1..];
        if let Some(end) = rest.find(']') {
            s = rest[..end].to_string();
        }
    } else if s.matches(':').count() == 1 {
        if let Some((head, tail)) = s.rsplit_once(':') {
            if is_ascii_digits(tail) {
                s = head.to_string();
            }
        }
    }
    s
}

/// Python `_shexp_match(pat, host)`: shExpMatch glob with only `*` and `?`
/// wildcards, every other character literal, DOTALL matching. Python's
/// `$` also matches just before a single trailing newline, preserved here.
fn shexp_match(pat: &str, host: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let h: Vec<char> = host.chars().collect();
    let pn = p.len();
    let hn = h.len();
    // dp[j] = whether p[i..] matches h[j..]
    let mut dp = vec![false; hn + 1];
    dp[hn] = true;
    // `$` also matches before a final '\n' (Python re semantics).
    if hn > 0 && h[hn - 1] == '\n' {
        dp[hn - 1] = true;
    }
    for i in (0..pn).rev() {
        let mut next = vec![false; hn + 1];
        match p[i] {
            '*' => {
                // '*' may consume zero chars or one more char.
                let mut acc = dp[hn];
                next[hn] = acc;
                for j in (0..hn).rev() {
                    acc = acc || dp[j];
                    next[j] = acc;
                }
            }
            '?' => {
                for j in 0..hn {
                    next[j] = dp[j + 1];
                }
            }
            ch => {
                for j in 0..hn {
                    if h[j] == ch {
                        next[j] = dp[j + 1];
                    }
                }
            }
        }
        dp = next;
    }
    dp[0]
}

fn is_loopback_host(raw: &str) -> bool {
    let mut h = py_strip(raw).to_ascii_lowercase();
    h = h.trim_matches(|c| c == '[' || c == ']').to_string();
    while h.ends_with('.') {
        h.pop();
    }
    if h.is_empty() || h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    match parse_ip(&h) {
        Some(std::net::IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Some(std::net::IpAddr::V6(v6)) => {
            // Python's IPv6Address.is_loopback/is_unspecified delegate to
            // the embedded IPv4 address for IPv4-mapped forms (::ffff:...).
            match v6.to_ipv4_mapped() {
                Some(v4) => v4.is_loopback() || v4.is_unspecified(),
                None => v6.is_loopback() || v6.is_unspecified(),
            }
        }
        None => false,
    }
}

fn upstream_target(raw: &str) -> Option<(String, u32)> {
    let mut a = py_strip(raw).to_string();
    if let Some(idx) = a.find("://") {
        a = a[idx + 3..].to_string();
    }
    if let Some(idx) = a.rfind('@') {
        a = a[idx + 1..].to_string();
    }
    a = a.trim_matches('/').to_string();
    let (host, port): (String, String);
    if a.starts_with('[') && a.contains(']') {
        let rest = &a[1..];
        let end = rest.find(']')?;
        let inside = &rest[..end];
        let after = &rest[end + 1..];
        host = inside.to_string();
        port = if let Some(stripped) = after.strip_prefix(':') {
            stripped.to_string()
        } else {
            String::new()
        };
    } else {
        // Python rpartition(":"): a string with no colon puts the whole
        // text in the PORT slot and leaves host empty (so a bare all-digit
        // string like "8080" yields ("", 8080), not ("8080", 8080)).
        let (h, p) = match a.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => ("", a.as_str()),
        };
        if p.is_empty() || !is_ascii_digits(p) || h.contains(':') {
            host = a.clone();
            port = String::new();
        } else {
            host = h.to_string();
            port = p.to_string();
        }
    }
    let pnum = if is_ascii_digits(&port) {
        match port.parse::<u64>() {
            Ok(n) if (1..=65535).contains(&n) => n as u32,
            _ => 8080,
        }
    } else {
        8080
    };
    let host = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if host.contains('\n') || host.contains('\r') {
        return None;
    }
    Some((host, pnum))
}

fn upstream_field_error(field: &str) -> String {
    let raw = py_strip(field);
    if raw.is_empty() {
        return String::new();
    }
    let mut a = raw.to_string();
    if let Some(pos) = a.find("://") {
        let scheme = a[..pos].to_string();
        a = a[pos + 3..].to_string();
        if scheme.to_ascii_lowercase() != "http" {
            return format!(
                "Upstream proxy must be an HTTP proxy (http://host:port); \
                 HookIP cannot chain through {}://.",
                scheme
            );
        }
    }
    if a.contains('@') {
        let (creds, rest) = a.rsplit_once('@').unwrap();
        if creds.is_empty() {
            return "Upstream proxy credentials are empty.".to_string();
        }
        a = rest.to_string();
    }
    a = py_strip(&a).trim_end_matches('/').to_string();
    if a.contains('/') || a.contains('?') || a.contains('#') {
        return "Upstream proxy must be host[:port] only (no path/query)."
            .to_string();
    }
    if a.chars().any(|c| (c as u32) < 0x21 || c.is_whitespace()) {
        return "Upstream proxy contains spaces or control characters."
            .to_string();
    }
    let host: String;
    let mut ps = String::new();
    if a.starts_with('[') {
        let rest = &a[1..];
        match rest.find(']') {
            None => return "Upstream IPv6 proxy is missing its closing ']'."
                .to_string(),
            Some(end) => {
                let h = &rest[..end];
                let after = &rest[end + 1..];
                if !after.is_empty() && !after.starts_with(':') {
                    return "Upstream proxy has trailing text after the IPv6 host."
                        .to_string();
                }
                if let Some(stripped) = after.strip_prefix(':') {
                    ps = stripped.to_string();
                    if !ps.is_empty() && !is_ascii_digits(&ps) {
                        return "Upstream proxy port must be a number."
                            .to_string();
                    }
                }
                host = h.to_string();
            }
        }
    } else if a.matches(':').count() > 1 {
        if parse_ipv6_py(&a).is_none() {
            return "Upstream proxy is not a valid IPv6 address.".to_string();
        }
        host = a.clone();
    } else if a.contains(':') {
        let (h, p) = a.rsplit_once(':').unwrap();
        if !p.is_empty() && !is_ascii_digits(p) {
            return "Upstream proxy port must be a number.".to_string();
        }
        host = h.to_string();
        ps = p.to_string();
    } else {
        host = a.clone();
    }
    if host.is_empty() {
        return "Upstream proxy host is empty.".to_string();
    }
    if !ps.is_empty() {
        match ps.parse::<u64>() {
            Ok(n) if (1..=65535).contains(&n) => {}
            _ => {
                return "Upstream proxy port must be between 1 and 65535."
                    .to_string();
            }
        }
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return "Upstream proxy host contains invalid characters.".to_string();
    }
    String::new()
}

fn masked_up(raw: &str) -> String {
    let a = py_strip(raw);
    if !a.contains('@') {
        return a.to_string();
    }
    let (head, tail) = a.rsplit_once('@').unwrap();
    let creds = if let Some(pos) = head.find("://") {
        &head[pos + 3..]
    } else {
        head
    };
    let user = creds.split(':').next().unwrap_or("");
    let prefix = if !creds.is_empty() {
        match head.rfind(creds) {
            Some(idx) => &head[..idx],
            None => head,
        }
    } else {
        head
    };
    format!(
        "{}{}@{}",
        prefix,
        if !creds.is_empty() {
            format!("{}:***", user)
        } else {
            String::new()
        },
        tail
    )
}

fn parse_hostport(raw: &str, default_port: i32) -> Option<(String, i32)> {
    let s = py_strip(raw);
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            let h = &s[1..end];
            let rest = &s[end + 1..];
            let ps = if let Some(stripped) = rest.strip_prefix(':') {
                stripped
            } else {
                ""
            };
            if !rest.is_empty() && !rest.starts_with(':') {
                return Some((h.to_string(), 0));
            }
            if rest.starts_with(':') {
                if !(is_ascii_digits(ps) && ps.parse::<i32>().map(|v| v > 0).unwrap_or(false)) {
                    if is_ascii_digits(ps) && ps.parse::<i32>().is_err() {
                        // Out of i32 range: let Python return the big int.
                        return None;
                    }
                    return Some((h.to_string(), 0));
                }
                let v = ps.parse::<i32>().ok()?;
                return Some((h.to_string(), v));
            }
            return Some((h.to_string(), default_port));
        }
    }
    if s.matches(':').count() == 1 {
        let (host, ps) = s.rsplit_once(':').unwrap();
        if ps.is_empty() || !is_ascii_digits(ps) {
            return Some((host.to_string(), 0));
        }
        let v = ps.parse::<i32>().ok()?;
        return Some((host.to_string(), v));
    }
    Some((s.to_string(), default_port))
}

fn split_absolute_target(raw: &str) -> Option<(String, String, String)> {
    let s = py_strip(raw);
    let idx = s.find("://")?;
    let scheme = &s[..idx];
    if scheme.is_empty() {
        return None;
    }
    let rest = &s[idx + 3..];
    let mut end = rest.len();
    for ch in ['/', '?', '#'] {
        if let Some(pos) = rest.find(ch) {
            if pos < end {
                end = pos;
            }
        }
    }
    let mut authority = &rest[..end];
    let tail = &rest[end..];
    if let Some(pos) = authority.rfind('@') {
        authority = &authority[pos + 1..];
    }
    if authority.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), authority.to_string(), tail.to_string()))
}

fn valid_authority_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    for c in host.chars() {
        let o = c as u32;
        if o < 0x21 || o == 0x7f || "/?#@\\[]".contains(c) {
            return false;
        }
    }
    true
}

fn host_flags(raw: &str) -> i32 {
    let mut h = raw.trim_matches(|c| c == '[' || c == ']').to_string();
    h = py_strip(&h).to_ascii_lowercase();
    while h.ends_with('.') {
        h.pop();
    }
    let hit = |list: &[&str]| {
        list.iter().any(|s| h == *s || h.ends_with(&format!(".{}", s)))
    };
    let mut flags = 0;
    if hit(CHALLENGE_SUFFIXES) {
        flags |= 1;
    }
    if hit(VERIFY_SUFFIXES) {
        flags |= 2;
    }
    if hit(TEAMS_SUFFIXES) {
        flags |= 4;
    }
    flags
}

// ---------------------------------------------------------------------------
// C ABI exports
// ---------------------------------------------------------------------------

/// # Safety
/// `host_in` must be readable for `len` bytes and `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_norm_domain(
    host_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let value = norm_domain_ascii(s);
    write_out(out, cap, value.as_bytes())
}

/// # Safety
/// `host_in` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_is_loopback(
    host_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    crate::bool_i32(is_loopback_host(s))
}

/// # Safety
/// `pattern_in` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_catchall(
    pattern_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(pattern_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let q = norm_domain_ascii(s);
    crate::bool_i32(!q.is_empty() && q.trim_matches('*').trim_matches('.').is_empty())
}

/// # Safety
/// `pat_in` and `host_in` must be readable for their stated lengths.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_shexp_match(
    pat_in: *const u8,
    plen: usize,
    host_in: *const u8,
    hlen: usize,
) -> i32 {
    let pb = match input_bytes(pat_in, plen) {
        Some(b) => b,
        None => return -1,
    };
    let hb = match input_bytes(host_in, hlen) {
        Some(b) => b,
        None => return -1,
    };
    let pat = match std::str::from_utf8(pb) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let host = match std::str::from_utf8(hb) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    crate::bool_i32(shexp_match(pat, host))
}

/// # Safety
/// `up_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_upstream_target(
    up_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(up_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let (host, port) = match upstream_target(s) {
        Some(v) => v,
        None => return -1,
    };
    let text = format!("{}\n{}", host, port);
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `field_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_upstream_field_error(
    field_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(field_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let text = upstream_field_error(s);
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `up_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_masked_up(
    up_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(up_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let text = masked_up(s);
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `host_in` readable for `hlen`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_host_header(
    host_in: *const u8,
    hlen: usize,
    port: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, hlen) {
        Some(b) => b,
        None => return -1,
    };
    let host = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let bracketed = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let text = if port == 80 {
        bracketed
    } else {
        format!("{}:{}", bracketed, port)
    };
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `host_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_link_local(
    host_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let h = s
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    crate::bool_i32(h.starts_with("169.254.") || h == "fd00:ec2::254")
}

/// # Safety
/// `ips_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_ipv6_only(
    ips_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(ips_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    if s.is_empty() {
        return 0;
    }
    let ok = s.split('\n').all(|ip| {
        let bare = ip.split('%').next().unwrap_or("");
        parse_ip(bare).map(|a| a.is_ipv6()).unwrap_or(false)
    });
    crate::bool_i32(ok)
}

/// # Safety
/// `s_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_parse_hostport(
    s_in: *const u8,
    len: usize,
    default_port: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(s_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let (host, port) = match parse_hostport(s, default_port) {
        Some(v) => v,
        None => return -1,
    };
    if host.contains('\n') || host.contains('\r') {
        return -1;
    }
    let text = format!("{}\n{}", host, port);
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `target_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_split_abs_target(
    target_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(target_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let text = match split_absolute_target(s) {
        Some((scheme, authority, tail)) => {
            if authority.contains('\n')
                || authority.contains('\r')
                || tail.contains('\n')
                || tail.contains('\r')
            {
                return -1;
            }
            format!("{}\n{}\n{}", scheme, authority, tail)
        }
        None => String::new(),
    };
    write_out(out, cap, text.as_bytes())
}

/// # Safety
/// `host_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_valid_authority_host(
    host_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    crate::bool_i32(valid_authority_host(s))
}

/// # Safety
/// `host_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_is_ip_literal(
    host_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    let h = py_strip(s).trim_matches(|c| c == '[' || c == ']');
    if h.is_empty() {
        return 0;
    }
    if parse_ip(h).is_some() || h.contains(':') {
        return 1;
    }
    0
}

/// # Safety
/// `host_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_proxy_host_flags(
    host_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(host_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() {
        return -1;
    }
    host_flags(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_domain_shapes() {
        assert_eq!(norm_domain_ascii("  Example.COM.  "), "example.com");
        assert_eq!(norm_domain_ascii("Host.COM:8443"), "host.com");
        assert_eq!(norm_domain_ascii("[::1]:8080"), "::1");
        assert_eq!(norm_domain_ascii("https://user@Example.com:443/p?x=1"), "example.com");
        assert_eq!(norm_domain_ascii("exam?le.com"), "exam?le.com");
        assert_eq!(norm_domain_ascii(".example.com"), "example.com");
        assert_eq!(norm_domain_ascii("*.Example.COM."), "*.example.com");
    }

    #[test]
    fn shexp_shapes() {
        assert!(shexp_match("example.com", "example.com"));
        assert!(shexp_match("*.example.com", "a.b.example.com"));
        assert!(!shexp_match("*.example.com", "example.com"));
        assert!(shexp_match("exam?le.com", "example.com"));
        assert!(!shexp_match("exam?le.com", "exampxxle.com"));
        assert!(shexp_match("staging[1-3].example.com", "staging[1-3].example.com"));
        assert!(!shexp_match("staging[1-3].example.com", "staging1.example.com"));
        // Python re `$` also matches before a final newline.
        assert!(shexp_match("a", "a\n"));
        assert!(shexp_match("a?", "a\n"));
        assert!(shexp_match("*", "x\ny"));
    }

    #[test]
    fn loopback_and_ip_literal_shapes() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST."));
        assert!(is_loopback_host("foo.localhost"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.1.2.3"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("0.0.0.0"));
        assert!(is_loopback_host("::"));
        assert!(!is_loopback_host("128.0.0.1"));
        assert!(!is_loopback_host("example.com"));
        assert!(parse_ip("010.1.1.1").is_none());
        assert!(parse_ip("7").is_none());
        assert!(parse_ip("1.2").is_none());
        assert!(parse_ip("1.2.3").is_none());
        assert!(parse_ip("127").is_none());
        assert!(!is_loopback_host("127"));
        assert!(!is_loopback_host("0.0"));
        assert!(!is_loopback_host("127.1"));
    }

    #[test]
    fn upstream_shapes() {
        assert_eq!(
            upstream_target("http://user:pass@p.corp:3128/"),
            Some(("p.corp".to_string(), 3128))
        );
        assert_eq!(
            upstream_target("[::1]:8080"),
            Some(("::1".to_string(), 8080))
        );
        assert_eq!(
            upstream_target("2001:db8::1"),
            Some(("2001:db8::1".to_string(), 8080))
        );
        assert_eq!(
            upstream_target("proxy.corp.local:99999"),
            Some(("proxy.corp.local".to_string(), 8080))
        );
        assert_eq!(
            upstream_target("proxy.corp.local:0"),
            Some(("proxy.corp.local".to_string(), 8080))
        );
        assert_eq!(
            upstream_target("proxy.corp.local:080"),
            Some(("proxy.corp.local".to_string(), 80))
        );
        assert_eq!(upstream_target("8080"), Some((String::new(), 8080)));
        assert_eq!(upstream_target("123"), Some((String::new(), 123)));
        assert_eq!(upstream_target("http://8080"),
                   Some((String::new(), 8080)));
        assert_eq!(upstream_target("user@123"), Some((String::new(), 123)));
        assert_eq!(upstream_target("05"), Some((String::new(), 5)));
    }

    #[test]
    fn upstream_error_messages() {
        assert_eq!(upstream_field_error(""), "");
        assert_eq!(upstream_field_error("http://proxy:8080"), "");
        assert_eq!(upstream_field_error("socks5://proxy:1080"),
                   "Upstream proxy must be an HTTP proxy (http://host:port); \
                    HookIP cannot chain through socks5://.");
        assert_eq!(upstream_field_error("http://proxy/path"),
                   "Upstream proxy must be host[:port] only (no path/query).");
        assert_eq!(upstream_field_error("http://[::1"),
                   "Upstream IPv6 proxy is missing its closing ']'.");
        assert_eq!(upstream_field_error("http://proxy:99999"),
                   "Upstream proxy port must be between 1 and 65535.");
        assert_eq!(upstream_field_error("http://bad host:80"),
                   "Upstream proxy contains spaces or control characters.");
        assert_eq!(upstream_field_error("@proxy:80"),
                   "Upstream proxy credentials are empty.");
        assert_eq!(upstream_field_error("http://[::1]:abc"),
                   "Upstream proxy port must be a number.");
        assert_eq!(upstream_field_error("http://bad!host"),
                   "Upstream proxy host contains invalid characters.");
        assert_eq!(upstream_field_error("http://127.0.0.999"), "");
    }

    #[test]
    fn masked_up_shapes() {
        assert_eq!(masked_up("user:pw@proxy.corp:8080"), "user:***@proxy.corp:8080");
        assert_eq!(masked_up("http://u:p@h:1"), "http://u:***@h:1");
        assert_eq!(masked_up("u:p@[::1]:8080"), "u:***@[::1]:8080");
        assert_eq!(masked_up("proxy.corp:8080"), "proxy.corp:8080");
        assert_eq!(masked_up(""), "");
        assert_eq!(masked_up("http://@h"), "http://@h");
    }

    #[test]
    fn hostport_and_absolute_shapes() {
        assert_eq!(
            parse_hostport("example.com:443", 443),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            parse_hostport("[::1]:443", 443),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(
            parse_hostport("2001:db8::1", 443),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert_eq!(
            parse_hostport("http://p:8080", 443),
            Some(("http://p:8080".to_string(), 443))
        );
        assert_eq!(
            parse_hostport("[::1]junk", 443),
            Some(("::1".to_string(), 0))
        );
        assert_eq!(
            parse_hostport("exam:abc", 443),
            Some(("exam".to_string(), 0))
        );
        assert_eq!(
            split_absolute_target("http://user@Host:80/a?b#c"),
            Some(("http".to_string(), "Host:80".to_string(), "/a?b#c".to_string()))
        );
        assert_eq!(split_absolute_target("example.com:443"), None);
        assert_eq!(split_absolute_target("http:///x"), None);
        assert!(valid_authority_host("example.com"));
        assert!(!valid_authority_host("exa mple"));
        assert!(!valid_authority_host("host/path"));
        assert!(valid_authority_host("::1"));
    }

    #[test]
    fn flags_and_link_local() {
        assert_eq!(host_flags("API.HCAPTCHA.COM."), 1 | 2);
        assert_eq!(host_flags("teams.microsoft.com"), 4);
        assert_eq!(host_flags("login.microsoftonline.com"), 4);
        assert_eq!(host_flags("example.com"), 0);
        assert!(host_flags("challenges.cloudflare.com") & (1 | 2) == (1 | 2));
    }
}
