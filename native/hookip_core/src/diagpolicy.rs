//! Pure error-report upload policy and failure prose from
//! `hookip/diagupload.py` / `hookip/diagui.py`.
//!
//! Queueing, network I/O, scrubbing and UI stay in Python; these helpers
//! only classify rows and build the fixed English failure sentences.

use crate::{bool_i32, input_bytes, json_escape, py_strip, write_out};

const SELF_REPORT: &[&str] = &[
    "sending ",
    "still trying to send",
    "could not send",
    "could not start the upload",
    "nothing is waiting to send",
    "sent ",
    "error reports are",
    "error reports turned",
    "anonymous error reports",
    "deleted ",
    "waiting error report",
    "could not save the error-report choice",
    "could not change the send setting",
    "error reporting could not",
    "error report upload failed",
    "diag: stored",
];

const CLASSIFIED_KINDS: &[&str] = &[
    "offline",
    "refused",
    "blocked_local",
    "timeout",
    "reset",
    "tls_scan",
    "portal",
    "dns_block",
    "tls_egress",
    "app_blocked",
    "no_internet",
    "captive",
    "radio_off",
    "no_link",
    "no_rule",
    "firewall_off",
];

fn is_self_report(raw: &str) -> bool {
    let low = py_strip(raw).to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    SELF_REPORT.iter().any(|p| low.starts_with(p))
}

fn is_blocking(raw: &str) -> bool {
    let d = py_strip(raw).to_ascii_lowercase();
    if let Some(rest) = d.strip_prefix("http ") {
        // Python: int(d[5:8]) lands on 401/403/404 only when those three
        // ASCII digits are literally the first three characters.
        return rest.starts_with("401")
            || rest.starts_with("403")
            || rest.starts_with("404");
    }
    d.contains("permission denied") || d.contains("42p01") || d.contains("pgrst205")
}

fn clip_context(text: &str, limit: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        return text.to_string();
    }
    let mut cut = limit.min(chars.len());
    // Find safe tokens (`<host:[0-9a-f]{12}>` or `<redacted>`) in order.
    let mut i = 0usize;
    while i < chars.len() {
        let mut end = None;
        if chars[i] == '<' {
            if chars[i..].starts_with(&[
                '<', 'r', 'e', 'd', 'a', 'c', 't', 'e', 'd', '>',
            ]) {
                end = Some(i + 10);
            } else if chars[i..].starts_with(&[
                '<', 'h', 'o', 's', 't', ':',
            ]) {
                let hex_start = i + 6;
                if hex_start + 13 <= chars.len()
                    && chars[hex_start + 12] == '>'
                    && chars[hex_start..hex_start + 12]
                        .iter()
                        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(c))
                {
                    end = Some(hex_start + 13);
                }
            }
        }
        if let Some(e) = end {
            if i < cut && cut < e {
                cut = i;
                break;
            }
            i = e;
        } else {
            i += 1;
        }
    }
    chars[..cut].iter().collect()
}

fn strip_repeat_suffix(msg: &str) -> String {
    if let Some(pos) = msg.rfind(" (") {
        let tail = &msg[pos + 2..];
        if tail.ends_with(')') {
            let inner = &tail[..tail.len() - 1];
            if inner.len() > 1
                && inner.starts_with('x')
                && inner[1..].bytes().all(|b| b.is_ascii_digit())
            {
                return msg[..pos].to_string();
            }
        }
    }
    msg.to_string()
}

fn repeat_key_json(msg: &str, exc: &str, context: &str) -> String {
    let clean = strip_repeat_suffix(msg);
    let mut out = String::from("[");
    for (idx, part) in [clean.as_str(), exc, context].iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        json_escape(part, &mut out);
    }
    out.push(']');
    out
}

fn py_capitalize_ascii_plus_dash(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii() {
            if i == 0 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn failure_text(err: &str) -> String {
    let low = err.to_ascii_lowercase();
    if let Some((kind_raw, rest)) = err.split_once(':') {
        let k = py_strip(kind_raw).to_ascii_lowercase();
        if CLASSIFIED_KINDS.contains(&k.as_str()) {
            let (why_part, act_part) = match rest.split_once('—') {
                Some((w, a)) => (w, a),
                None => (rest, ""),
            };
            let why = py_strip(why_part).trim_end_matches('.').to_string();
            let act = py_strip(act_part).to_string();
            let mut msg = match k.as_str() {
                "blocked_local" => "Windows refused the connection from HookIP itself, so a firewall or antivirus is blocking HookIP.exe. ".to_string(),
                "app_blocked" => "Windows Firewall has an outbound BLOCK rule for HookIP itself, so nothing this app sends can leave this PC. ".to_string(),
                "captive" => "The network is behind a sign-in or filter page (connected, but no internet). ".to_string(),
                "radio_off" => "The Wi-Fi radio is switched off and nothing else is online. ".to_string(),
                "no_link" => "This PC has no network connection. ".to_string(),
                "no_internet" => "Windows reports no internet on this network. ".to_string(),
                "offline" => "This PC has no working connection right now. ".to_string(),
                "dns_block" => "The server's name could not be looked up even though this PC is online, so DNS is being filtered. ".to_string(),
                "timeout" | "reset" => "The connection to the reporting server was blocked or cut and nothing came back in time, which is what a firewall or a network filter does. ".to_string(),
                "tls_scan" => "A security product is scanning HTTPS, so the secure connection could not be trusted. ".to_string(),
                "portal" => "A login or filter page answered instead of the reporting server. ".to_string(),
                "refused" => format!(
                    "The reporting server refused the connection{}. ",
                    if why.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", why)
                    }
                ),
                _ => {
                    if why.is_empty() {
                        String::new()
                    } else {
                        format!("{}. ", py_capitalize_ascii_plus_dash(&why))
                    }
                }
            };
            msg.push_str("Reports stay on this PC and are retried automatically.");
            if !act.is_empty() {
                msg.push_str(&format!(" What helps: {}", act));
            }
            return msg;
        }
    }
    if low.contains("timeout") || low.contains("timed out") {
        return "Could not reach the reporting server in time. A firewall or filtered network is the usual cause. Reports stay on this PC and are retried automatically.".to_string();
    }
    if low.contains("getaddrinfo")
        || low.contains("name or service not known")
        || low.contains("nodename nor servname")
    {
        return "The reporting server's name could not be looked up. You are probably offline. Reports stay on this PC and are sent when the connection returns.".to_string();
    }
    if low.contains("no connection could be made")
        || low.contains("actively refused")
        || low.contains("errno 10061")
        || low.contains("winerror 10061")
    {
        return "HookIP could not reach the reporting server through the proxy this PC is using (it was off or not listening). The report is kept on this PC and retried directly. If it keeps happening, stop and restart HookIP.".to_string();
    }
    if low.contains("reset by peer")
        || low.contains("errno 10054")
        || low.contains("winerror 10054")
        || low.contains("errno 10060")
        || low.contains("winerror 10060")
        || low.contains("connection reset")
        || low.contains("connection aborted")
        || low.contains("connection was forcibly closed")
        || low.contains("unexpected eof")
    {
        return "The connection was cut after HookIP sent the report - a firewall or filter in the middle is the usual cause. The report is kept on this PC and retried automatically.".to_string();
    }
    if low.contains("network is unreachable")
        || low.contains("no route to host")
        || low.contains("network is down")
        || low.contains("errno 10051")
        || low.contains("winerror 10051")
        || low.contains("errno 10065")
        || low.contains("winerror 10065")
        || low.contains("errno 111")
        || low.contains("winerror 111")
        || low.contains("errno 113")
        || low.contains("winerror 113")
    {
        return "This PC has no working connection right now, so the report could not be sent. Reports stay on this PC and are sent automatically once the connection returns.".to_string();
    }
    if low.contains("test guard") {
        return "Not sent: this is a test process, where the network is disabled on purpose. Nothing was queued.".to_string();
    }
    if low.contains("certificate") || low.contains("ssl") {
        return "The secure connection to the reporting server was intercepted, so HookIP refused to send. Reports stay on this PC; turning off your firewall or antivirus HTTPS scanning fixes it.".to_string();
    }
    if low.contains("not json") || low.contains("intercepted") {
        return "A login or filter page answered instead of the reporting server, so nothing was sent. Reports stay on this PC and are retried automatically.".to_string();
    }
    if low.contains("unexpected json") || low.contains("json") {
        return "The reporting server sent back an error instead of accepting the reports. Reports stay on this PC and are retried automatically.".to_string();
    }
    if low.contains("401") || low.contains("403") || low.contains("permission denied") {
        return "The reporting server refused HookIP. Reports stay on this PC. Turn error reports off in Settings to stop retrying.".to_string();
    }
    if low.contains("http 404") || low.contains("42p01") || low.contains("pgrst205") {
        return "The reporting server has no place to store HookIP reports (the table is missing). Reports stay on this PC.".to_string();
    }
    // re.search(r"http (\d{3})\s*(.*)", low): find the first "http " followed
    // by at least three decimal digits, then whitespace and the tail.
    let mut found: Option<(String, String)> = None;
    let mut start = 0usize;
    while let Some(rel) = low[start..].find("http ") {
        let pos = start + rel;
        let after = pos + 5;
        let mut digit_end: Option<usize> = None;
        let mut count = 0usize;
        let mut all_digits = true;
        for (off, ch) in low[after..].char_indices() {
            if count == 3 {
                break;
            }
            if ch.is_ascii_digit() {
                count += 1;
                digit_end = Some(after + off + ch.len_utf8());
            } else {
                all_digits = false;
                break;
            }
        }
        if count == 3 && all_digits {
            let end = digit_end.unwrap();
            let digits = low[after..end].to_string();
            let mut idx = end;
            for (off, ch) in low[end..].char_indices() {
                if ch.is_whitespace() {
                    idx = end + off + ch.len_utf8();
                } else {
                    break;
                }
            }
            let tail = py_strip(&low[idx..]).to_string();
            found = Some((digits, tail));
            break;
        }
        start = pos + 5;
        if start >= low.len() {
            break;
        }
    }
    if let Some((code, tail)) = found {
        let mut tag = "";
        for cand in ["PGRST102", "PGRST205", "23502", "42501", "23514"] {
            if tail.contains(cand.to_ascii_lowercase().as_str()) {
                tag = cand;
                break;
            }
        }
        let why = match tag {
            "PGRST102" => "the server refused the batch because the queued rows disagree about which columns they carry",
            "42501" => "the server does not allow adding reports with this key",
            "23502" => "a required column was empty in the batch",
            _ if code.starts_with('5') => {
                return format!(
                    "The reporting server had a problem of its own (HTTP {}). Nothing on this PC is wrong - the reports stay here and are retried automatically.",
                    code
                );
            }
            _ => "the server rejected the request",
        };
        return format!(
            "The reporting server answered but refused the reports (HTTP {}: {}). Your connection is fine - nothing is lost, the reports stay on this PC and are retried automatically.",
            code, why
        );
    }
    let _ = err;
    "Could not send the reports. Reports stay on this PC and are retried automatically.".to_string()
}

// ---------------------------------------------------------------------------
// C ABI exports
// ---------------------------------------------------------------------------

/// # Safety
/// `msg_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_diag_is_self_report(
    msg_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(msg_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    bool_i32(is_self_report(s))
}

/// # Safety
/// `detail_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_diag_is_blocking(
    detail_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(detail_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !s.is_ascii() || s.contains('_') {
        return -1;
    }
    bool_i32(is_blocking(s))
}

/// # Safety
/// `text_in` readable for `tlen`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_diag_clip_context(
    text_in: *const u8,
    tlen: usize,
    limit: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if limit < 0 {
        return -1;
    }
    let bytes = match input_bytes(text_in, tlen) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let value = clip_context(s, limit as usize);
    write_out(out, cap, value.as_bytes())
}

/// # Safety
/// All input pointers readable for their lengths; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_diag_repeat_key(
    msg_in: *const u8,
    mlen: usize,
    exc_in: *const u8,
    elen: usize,
    ctx_in: *const u8,
    clen: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let mut parts: Vec<String> = Vec::new();
    for (ptr, len) in [
        (msg_in, mlen),
        (exc_in, elen),
        (ctx_in, clen),
    ] {
        let bytes = match input_bytes(ptr, len) {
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
        parts.push(s.to_string());
    }
    let value = repeat_key_json(&parts[0], &parts[1], &parts[2]);
    write_out(out, cap, value.as_bytes())
}

/// # Safety
/// `err_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_diag_failure_text(
    err_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(err_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let err = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    // ASCII fast path plus the em dash the classified-reason prose uses.
    if err
        .chars()
        .any(|c| !c.is_ascii() && c != '—')
        || err.contains('\n')
        || err.contains('\r')
    {
        return -1;
    }
    let value = failure_text(err);
    write_out(out, cap, value.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_report_and_blocking() {
        assert!(is_self_report("  Sending reports... "));
        assert!(is_self_report("error report upload failed: boom"));
        assert!(!is_self_report("example.com timeout"));
        assert!(!is_self_report(""));
        assert!(is_blocking("HTTP 401 unauthorized"));
        assert!(is_blocking("http 404"));
        assert!(is_blocking("http 403"));
        assert!(!is_blocking("http 407 proxy auth"));
        assert!(!is_blocking("http 400 bad"));
        assert!(!is_blocking("WinError 403 mysteriously"));
        assert!(is_blocking("permission denied for table"));
        assert!(is_blocking("code 42P01"));
        assert!(is_blocking("pgrst205"));
    }

    #[test]
    fn clip_shapes() {
        assert_eq!(clip_context("abc", 10), "abc");
        assert_eq!(clip_context("abcdef", 4), "abcd");
        let t = "prefix <host:0123456789ab> suffix";
        assert_eq!(clip_context(t, 15), "prefix ");
        assert_eq!(clip_context("abc<redacted>xyz", 6), "abc");
        assert_eq!(clip_context("abc<redacted>xyz", 8), "abc");
    }

    #[test]
    fn repeat_shapes() {
        assert_eq!(strip_repeat_suffix("boom"), "boom");
        assert_eq!(strip_repeat_suffix("boom (x2)"), "boom");
        assert_eq!(strip_repeat_suffix("boom (x22)"), "boom");
        assert_eq!(strip_repeat_suffix("boom (x)"), "boom (x)");
        assert_eq!(strip_repeat_suffix("boom (x2) (x3)"), "boom (x2)");
        assert_eq!(strip_repeat_suffix("boom (x2) tail"), "boom (x2) tail");
        assert_eq!(strip_repeat_suffix("boom (y2)"), "boom (y2)");
        assert_eq!(
            repeat_key_json("boom (x2)", "OSError", "ctx"),
            "[\"boom\",\"OSError\",\"ctx\"]"
        );
    }

    #[test]
    fn failure_wording() {
        assert!(failure_text("timeout while connecting")
            .contains("Could not reach the reporting server in time"));
        assert!(failure_text("WinError 10061 refused")
            .contains("could not reach the reporting server through the proxy"));
        assert!(failure_text("HTTP 404 not found")
            .contains("table is missing"));
        assert!(failure_text("offline: no internet — check cable")
            .starts_with("This PC has no working connection right now. Reports stay"));
        assert!(failure_text("offline: no internet — check cable")
            .ends_with("What helps: check cable"));
        assert!(failure_text("blocked_local: firewall — allow it")
            .starts_with("Windows refused the connection from HookIP itself"));
        assert!(failure_text("refused: connection refused — try later")
            .starts_with("The reporting server refused the connection (connection refused). "));
        assert!(failure_text("http 502 upstream bad")
            .contains("problem of its own (HTTP 502)"));
        assert!(failure_text("http 400 pgrst102 mismatch")
            .contains("PGRST102") == false);
        assert!(failure_text("http 400 pgrst102 mismatch")
            .contains("HTTP 400: the server refused the batch"));
        assert!(failure_text("HTTP 204").contains("HTTP 204: the server rejected"));
        assert!(failure_text("HTTP 20").contains("Could not send the reports"));
        assert!(failure_text("").contains("Could not send the reports"));
    }
}
