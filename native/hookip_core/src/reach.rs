//! Port of the pure reachability classifier in `hookip/reach.py`.
//!
//! The Python module keeps the OS probes (interface link state, exception
//! introspection, socket/ssl class checks) and passes their normalized
//! results here. All branching, wording and loopback-token matching live in
//! this file so the verdict table has a single source of truth.

use crate::{bool_i32, input_bytes, py_isspace, truncate_chars, write_out};

pub const OFFLINE: &str = "offline";
pub const REFUSED: &str = "refused";
pub const BLOCKED_LOCAL: &str = "blocked_local";
pub const TIMEOUT: &str = "timeout";
pub const RESET: &str = "reset";
pub const TLS_SCAN: &str = "tls_scan";
pub const PORTAL: &str = "portal";
pub const DNS_BLOCK: &str = "dns_block";
pub const TLS_EGRESS: &str = "tls_egress";
pub const UNKNOWN: &str = "unknown";

/// Exception-class bits supplied by the Python bridge.
pub const FLAG_REFUSED: u32 = 1 << 0; // ConnectionRefusedError
pub const FLAG_RESET: u32 = 1 << 1; // ConnectionResetError/Aborted/BrokenPipe
pub const FLAG_SSL: u32 = 1 << 2; // ssl.SSLError / ssl.CertificateError
pub const FLAG_TIMEOUT: u32 = 1 << 3; // TimeoutError / socket.timeout

pub struct ReachInput<'a> {
    pub low: &'a str,
    pub stage: &'a str,
    pub body_head: &'a str,
    pub detail: &'a str,
    pub http_status: i32,
    pub winerr: i32,
    pub flags: u32,
    pub has_exc: bool,
    pub host_is_local: bool,
    pub local_ip_available: bool,
}

/// The exact loopback-token rule from reach.py:
/// a token must be a whole address/host, not a substring.
pub fn to_self(low: &str) -> bool {
    fn boundary(c: Option<char>, set: fn(char) -> bool) -> bool {
        match c {
            Some(ch) => !set(ch),
            None => true,
        }
    }
    fn ascii_alnum_dot_dash(c: char) -> bool {
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
    }
    fn digit_dot(c: char) -> bool {
        c.is_ascii_digit() || c == '.'
    }
    fn hex_colon(c: char) -> bool {
        c.is_ascii_digit() || ('a'..='f').contains(&c) || c == ':'
    }
    let needles: [(&str, fn(char) -> bool); 4] = [
        ("localhost", ascii_alnum_dot_dash),
        ("127.0.0.1", digit_dot),
        ("0.0.0.0", digit_dot),
        ("::1", hex_colon),
    ];
    for (needle, cls) in needles {
        let mut start = 0usize;
        while let Some(pos) = low[start..].find(needle) {
            let abs = start + pos;
            let before = low[..abs].chars().next_back();
            let after = low[abs + needle.len()..].chars().next();
            if boundary(before, cls) && boundary(after, cls) {
                return true;
            }
            start = abs + needle.len().max(1);
            if start >= low.len() {
                break;
            }
        }
    }
    false
}

/// Port of reach.py::_looks_html on already-decoded text.
pub fn looks_html(text: &str) -> bool {
    let head: String = text
        .trim_start_matches(py_isspace)
        .chars()
        .take(200)
        .collect();
    let h = head.to_lowercase();
    h.starts_with("<!doctype")
        || h.starts_with("<html")
        || h.contains("<html")
        || h.contains("<head")
        || h.contains("<body")
}

pub fn classify_parts(input: &ReachInput<'_>) -> (&'static str, String, &'static str) {
    let low = input.low;
    let stage = input.stage;
    let status = input.http_status;
    let wn = input.winerr;
    let flags = input.flags;

    // ---- NOTHING FAILED: there is no reach to explain -------------------
    if !input.has_exc && status == 0 && input.body_head.is_empty() {
        return (
            UNKNOWN,
            "HookIP has no network error to explain".to_string(),
            "nothing to fix - this is not a failure",
        );
    }

    // ---- an HTML page answered: a portal, whatever the exception says ---
    if looks_html(input.body_head) {
        return (
            PORTAL,
            "a login or filter page answered instead of the service".to_string(),
            "this network intercepts the request - sign in to the \
             network's portal in your browser, or use a phone hotspot",
        );
    }

    // ---- the server answered: not a reachability problem at all --------
    if status != 0 {
        if status == 401 || status == 403 {
            return (
                REFUSED,
                "the service answered but refused this app's key".to_string(),
                "nothing to do on your side - the app's key must be \
                 renewed by the maintainer",
            );
        }
        if status == 404 {
            return (
                UNKNOWN,
                "the service answered but has no place for this request".to_string(),
                "nothing to do on your side",
            );
        }
        if status == 407 || status == 511 {
            return (
                PORTAL,
                "a proxy in front of the service wants a login".to_string(),
                "a corporate proxy is asking for credentials - sign in \
                 to it in your browser, or turn HookIP's upstream proxy \
                 off while you do",
            );
        }
        if status == 429 {
            return (
                REFUSED,
                "the service is rate-limiting this PC right now".to_string(),
                "waiting is the fix - it retries automatically in a \
                 few minutes",
            );
        }
        if status >= 500 {
            return (
                UNKNOWN,
                format!("the service had a problem of its own (HTTP {status})"),
                "nothing to do on your side - retried automatically",
            );
        }
        return (
            UNKNOWN,
            format!("the service refused the request (HTTP {status})"),
            "retried automatically",
        );
    }

    // ---- our own process was denied the socket (a LOCAL firewall) ------
    if wn == 10013 || low.contains("access is denied") || low.contains("permission denied") {
        return (
            BLOCKED_LOCAL,
            "Windows refused the connection from HookIP itself, so a \
             local firewall or antivirus is blocking HookIP.exe"
                .to_string(),
            "allow HookIP.exe in that product's app rules (or set it to \
             'ask' instead of 'block'), then press Check for updates \
             again",
        );
    }

    // ---- nothing is listening / something said RST ---------------------
    if (flags & FLAG_REFUSED) != 0
        || wn == 10061
        || low.contains("actively refused")
        || low.contains("10061")
    {
        return (
            REFUSED,
            "the connection was actively refused".to_string(),
            "a proxy or firewall on this PC is refusing it - if HookIP \
             has an upstream proxy set, clear or fix it, then retry",
        );
    }
    if stage == "connect" && (input.host_is_local || to_self(low)) {
        return (
            REFUSED,
            "the local proxy HookIP talks to did not answer".to_string(),
            "press Stop and then Start in HookIP, or turn its \
             upstream proxy off - then retry",
        );
    }

    // ---- stream cut a second later (a filter, not a dead host) ---------
    if (flags & FLAG_RESET) != 0
        || wn == 10054
        || low.contains("reset by peer")
        || low.contains("connection reset")
        || low.contains("connection aborted")
        || low.contains("forcibly closed")
        || low.contains("unexpected eof")
        || low.contains("broken pipe")
        || low.contains("eof occurred")
    {
        return (
            RESET,
            "the connection was cut while HookIP was talking to it, \
             which is what a firewall or a network filter does"
                .to_string(),
            "this network is filtering that service - try a phone \
             hotspot to confirm, or ask your admin to allow it",
        );
    }

    // ---- an antivirus HTTPS scanner: the certificate is not real ------
    if (flags & FLAG_SSL) != 0
        || low.contains("certificate")
        || (low.contains("ssl") && low.contains("handshake"))
        || low.contains("sslerror")
    {
        return (
            TLS_SCAN,
            "the secure connection was intercepted: a security product \
             is scanning HTTPS, so its certificate is not the real one"
                .to_string(),
            "turn off your antivirus's 'HTTPS/web shield/SSL scanning', \
             or add HookIP to its exclusions - then retry",
        );
    }

    // ---- no name lookup: DNS filtering, or genuinely offline -----------
    if stage == "dns"
        || low.contains("getaddrinfo")
        || low.contains("name or service not known")
        || low.contains("nodename nor servname")
        || low.contains("11001")
        || low.contains("name resolution")
    {
        if input.local_ip_available {
            return (
                DNS_BLOCK,
                "the name could not be looked up even though this PC \
                 has a working connection, so DNS is being filtered"
                    .to_string(),
                "switch HookIP's Secure DNS on (Settings) - it resolves \
                 over HTTPS and usually gets past this - then retry",
            );
        }
        return (
            OFFLINE,
            "this PC has no working connection right now".to_string(),
            "connect to Wi-Fi or plug the cable back in - it retries \
             automatically",
        );
    }

    // ---- nothing answered in time --------------------------------------
    let timeout_evidence = (flags & FLAG_TIMEOUT) != 0
        || wn == 10060
        || low.contains("timed out")
        || low.contains("timeout");
    if timeout_evidence {
        if input.local_ip_available && stage == "connect" {
            return (
                TIMEOUT,
                "no answer came back in time although this PC has a \
                 working connection, which is what a firewall that \
                 silently drops traffic does"
                    .to_string(),
                "this network appears to block that service - try a \
                 phone hotspot to confirm",
            );
        }
        if input.local_ip_available {
            return (
                TIMEOUT,
                "the service accepted the connection but did not answer \
                 in time"
                    .to_string(),
                "usually temporary - it is retried automatically",
            );
        }
        return (
            OFFLINE,
            "this PC has no working connection right now".to_string(),
            "connect to Wi-Fi or plug the cable back in - it retries \
             automatically",
        );
    }

    // ---- route-level failures ------------------------------------------
    if matches!(wn, 10051 | 10065 | 111 | 113)
        || low.contains("network is unreachable")
        || low.contains("no route to host")
        || low.contains("network is down")
    {
        if input.local_ip_available {
            return (
                TIMEOUT,
                "this PC has an address but no route to that service, \
                 so the network is dropping it"
                    .to_string(),
                "this network appears to block that service - try a \
                 phone hotspot to confirm",
            );
        }
        return (
            OFFLINE,
            "this PC has no working connection right now".to_string(),
            "connect to Wi-Fi or plug the cable back in",
        );
    }

    // ---- HONEST: a failure it cannot explain must SAY SO ---------------
    let detail = if input.has_exc {
        input.detail
    } else {
        "no detail"
    };
    (
        UNKNOWN,
        format!(
            "an unexpected network error ({})",
            truncate_chars(detail, 120)
        ),
        "nothing on this PC to fix - this is retried automatically and \
         the detail is in the activity log",
    )
}

fn read_str<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    let bytes = unsafe { input_bytes(ptr, len) }?;
    std::str::from_utf8(bytes).ok()
}

/// Returns `kind\nsentence\naction` via the crate buffer protocol.
///
/// # Safety
/// Every input pointer must be readable for its stated length when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_reach_classify(
    low: *const u8,
    low_len: usize,
    stage: *const u8,
    stage_len: usize,
    body_head: *const u8,
    body_head_len: usize,
    detail: *const u8,
    detail_len: usize,
    http_status: i32,
    winerr: i32,
    flags: u32,
    has_exc: i32,
    host_is_local: i32,
    local_ip_available: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let low_s = match read_str(low, low_len) {
        Some(s) => s,
        None => return -1,
    };
    let stage_s = match read_str(stage, stage_len) {
        Some(s) => s,
        None => return -1,
    };
    let head_s = match read_str(body_head, body_head_len) {
        Some(s) => s,
        None => return -1,
    };
    let detail_s = match read_str(detail, detail_len) {
        Some(s) => s,
        None => return -1,
    };
    let input = ReachInput {
        low: low_s,
        stage: stage_s,
        body_head: head_s,
        detail: detail_s,
        http_status,
        winerr,
        flags,
        has_exc: has_exc != 0,
        host_is_local: host_is_local != 0,
        local_ip_available: local_ip_available != 0,
    };
    let (kind, sentence, action) = classify_parts(&input);
    let payload = format!("{kind}\n{sentence}\n{action}");
    write_out(out, cap, payload.as_bytes())
}

/// 1 when `text` looks like HTML, 0 otherwise, -1 on invalid UTF-8/pointer.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_reach_looks_html(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let s = match read_str(text, len) {
        Some(s) => s,
        None => return -1,
    };
    let value = if looks_html(s) { "1" } else { "0" };
    write_out(out, cap, value.as_bytes())
}

/// 1 when the lowered failure text concerns this machine, 0 otherwise.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_reach_to_self(
    text: *const u8,
    len: usize,
) -> i32 {
    let s = match read_str(text, len) {
        Some(s) => s,
        None => return -1,
    };
    bool_i32(to_self(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base<'a>(low: &'a str) -> ReachInput<'a> {
        ReachInput {
            low,
            stage: "connect",
            body_head: "",
            detail: "",
            http_status: 0,
            winerr: 0,
            flags: 0,
            has_exc: true,
            host_is_local: false,
            local_ip_available: false,
        }
    }

    #[test]
    fn loopback_tokens_are_whole_tokens_only() {
        assert!(to_self("http://localhost:8890/x"));
        assert!(to_self("127.0.0.1:8890"));
        assert!(to_self("[::1]:8890"));
        assert!(!to_self("timeout connecting 2001:db8::1"));
        assert!(!to_self("10.0.0.0"));
        assert!(!to_self("127.0.0.10"));
        assert!(!to_self("localhost.evil"));
    }

    #[test]
    fn looks_html_trims_and_bounds() {
        assert!(looks_html("  \n<!DOCTYPE html><html>"));
        assert!(looks_html("prefix <body> x"));
        assert!(!looks_html("{\"ok\":true}"));
        assert!(!looks_html(""));
        let mut long = String::from("x".repeat(220));
        long.push_str("<html>");
        assert!(!looks_html(&long));
    }

    #[test]
    fn classify_http_and_transport_verdicts() {
        let mut inp = base("");
        inp.has_exc = false;
        inp.body_head = "<html>login</html>";
        let (k, s, _) = classify_parts(&inp);
        assert_eq!(k, PORTAL);
        assert!(s.contains("login or filter page"));

        let mut inp = base("connection refused");
        inp.http_status = 404;
        let (k, _, _) = classify_parts(&inp);
        assert_eq!(k, UNKNOWN);

        let mut inp = base("timed out");
        inp.flags = FLAG_TIMEOUT;
        inp.local_ip_available = true;
        let (k, s, _) = classify_parts(&inp);
        assert_eq!(k, TIMEOUT);
        assert!(s.contains("firewall"));

        let mut inp = base("");
        inp.flags = FLAG_SSL;
        let (k, _, _) = classify_parts(&inp);
        assert_eq!(k, TLS_SCAN);

        let mut inp = base("actively refused");
        inp.flags = FLAG_REFUSED;
        let (k, _, _) = classify_parts(&inp);
        assert_eq!(k, REFUSED);
    }

    #[test]
    fn ffi_edges_do_not_panic() {
        unsafe {
            assert_eq!(
                hookip_core_reach_to_self(std::ptr::null(), 3),
                -1
            );
            let data = b"127.0.0.1";
            assert_eq!(hookip_core_reach_to_self(data.as_ptr(), data.len()), 1);
            let mut buf = [0u8; 8];
            let need = hookip_core_reach_looks_html(
                b"<html>".as_ptr(),
                6,
                buf.as_mut_ptr(),
                buf.len(),
            );
            assert_eq!(need, 1);
            assert_eq!(&buf[..1], b"1");
            let need = hookip_core_reach_classify(
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0,
                0,
                0,
                1,
                0,
                0,
                std::ptr::null_mut(),
                0,
            );
            assert!(need > 0);
        }
    }
}
