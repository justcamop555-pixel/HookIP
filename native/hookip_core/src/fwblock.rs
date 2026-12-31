//! Pure Windows Firewall rule helpers from `hookip/fwblock.py`.
//!
//! PowerShell probing, filesystem same-file checks and the verdict assembly
//! stay in Python; these are the rule-shape predicates and formatters used
//! by it, with the complete Python fallback kept beside every wrapper.

use crate::{input_bytes, py_strip, write_out};

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Python `int()` accepts the ASCII whitespace set (space, tab, LF, VT, FF,
/// CR) around digits but REJECTS U+001C..U+001F, unlike `str.strip()`.
fn int_strip(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// Parse a Python-int-like ASCII integer (optional sign, surrounding
/// whitespace). Returns None when the text is not an integer literal at all
/// (the callers have their own conservative fallback) and `Some(Err)` when
/// it is a valid literal that overflows i64 (the Python wrapper then runs).
fn parse_int_text(raw: &str) -> Option<Result<i64, ()>> {
    let t = int_strip(raw);
    if t.is_empty() {
        return None;
    }
    let (sign, body) = if let Some(rest) = t.strip_prefix('+') {
        ("", rest)
    } else if let Some(rest) = t.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", t)
    };
    if !is_ascii_digits(body) {
        return None;
    }
    let joined = format!("{}{}", sign, body);
    match joined.parse::<i64>() {
        Ok(v) => Some(Ok(v)),
        Err(_) => Some(Err(())),
    }
}

fn parse_proto(raw: &str) -> Result<i32, ()> {
    if raw.is_empty() {
        return Ok(256);
    }
    match parse_int_text(raw) {
        Some(Ok(v)) if v < i32::MIN as i64 || v > i32::MAX as i64 => Err(()),
        Some(Ok(v)) => Ok(v as i32),
        Some(Err(())) => Err(()),
        None => Ok(256),
    }
}

/// Does a Windows Firewall port field cover `port`?
/// `None` means a numeric token overflowed i64 -> caller falls back.
fn port_scope_has(raw: &str, port: i32) -> Option<bool> {
    let v = py_strip(raw);
    if v.is_empty() || v == "*" {
        return Some(true);
    }
    if v.contains('_') || !v.is_ascii() {
        return None;
    }
    for part in v.split(',') {
        let part = py_strip(part);
        if part.is_empty() {
            continue;
        }
        if part.contains('-') {
            let (lo, hi) = part.split_once('-').unwrap();
            // Python evaluates `int(lo) <= port <= int(hi)` left to right and
            // short-circuits when int(lo) > port, so an invalid/empty `hi`
            // only counts as unparseable-covering when the lower bound matched.
            let a = match parse_int_text(lo) {
                Some(Ok(v)) => v,
                Some(Err(())) => return None,
                None => return Some(true),
            };
            if a <= port as i64 {
                match parse_int_text(hi) {
                    Some(Ok(b)) => {
                        if port as i64 <= b {
                            return Some(true);
                        }
                    }
                    Some(Err(())) => return None,
                    None => return Some(true),
                }
            }
        } else {
            match parse_int_text(part) {
                Some(Ok(n)) => {
                    if n == port as i64 {
                        return Some(true);
                    }
                }
                Some(Err(())) => return None,
                None => return Some(true),
            }
        }
    }
    Some(false)
}

fn allow_covers(
    proto: i32,
    remote_ports: &str,
    local_ports: &str,
    remote_addr: &str,
    service_name: &str,
) -> Option<bool> {
    if proto != 256 && proto != 6 {
        return Some(false);
    }
    if !port_scope_has(remote_ports, 443)? {
        return Some(false);
    }
    let lp = py_strip(local_ports);
    if !lp.is_empty() && lp != "*" {
        return Some(false);
    }
    let ra = py_strip(remote_addr);
    if !matches!(ra, "" | "*" | "0.0.0.0/0" | "::/0") {
        return Some(false);
    }
    let svc = py_strip(service_name);
    if !svc.is_empty() && svc != "*" {
        return Some(false);
    }
    Some(true)
}

fn rule_scope(
    proto: i32,
    remote_ports: &str,
    local_ports: &str,
    remote_addr: &str,
    service_name: &str,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if proto != 256 {
        let name = match proto {
            1 => "ICMPv4",
            6 => "TCP",
            17 => "UDP",
            58 => "ICMPv6",
            other => return {
                let mut p = vec![format!("protocol {}", other)];
                for (key, label) in [
                    (remote_ports, "remote port"),
                    (local_ports, "local port"),
                    (remote_addr, "remote address"),
                ] {
                    let v = py_strip(key);
                    if !v.is_empty() && v != "*" {
                        p.push(format!("{} {}", label, v));
                    }
                }
                let svc = py_strip(service_name);
                if !svc.is_empty() && svc != "*" {
                    p.push(format!("service {}", svc));
                }
                p.join(", ")
            },
        };
        parts.push(name.to_string());
    }
    for (key, label) in [
        (remote_ports, "remote port"),
        (local_ports, "local port"),
        (remote_addr, "remote address"),
    ] {
        let v = py_strip(key);
        if !v.is_empty() && v != "*" {
            parts.push(format!("{} {}", label, v));
        }
    }
    let svc = py_strip(service_name);
    if !svc.is_empty() && svc != "*" {
        parts.push(format!("service {}", svc));
    }
    parts.join(", ")
}

fn out_block_on_active(entry: &str, active_mask: i32) -> Option<bool> {
    if entry.contains('_') || !entry.is_ascii() {
        return None;
    }
    let idx = match entry.rfind(" :: p=") {
        Some(i) => i,
        None => return Some(true),
    };
    let tail = py_strip(&entry[idx + 6..]);
    let rp = match parse_int_text(tail) {
        Some(Ok(v)) => v,
        Some(Err(())) => return None,
        None => return Some(true),
    };
    if active_mask == 0 || rp <= 0 {
        return Some(true);
    }
    Some((rp & active_mask as i64) != 0)
}

fn is_python_exe(path: &str) -> bool {
    let base = path
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base == "py.exe" || (base.starts_with("python") && base.ends_with(".exe"))
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

// ---------------------------------------------------------------------------
// C ABI exports
// ---------------------------------------------------------------------------

/// # Safety
/// `s_in` readable for `len` bytes; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_port_scope_has(
    s_in: *const u8,
    len: usize,
    port: i32,
) -> i32 {
    let bytes = match input_bytes(s_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let raw = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    match port_scope_has(raw, port) {
        Some(v) => crate::bool_i32(v),
        None => -1,
    }
}

/// # Safety
/// All input pointers readable for their stated lengths; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_rule_scope(
    proto_in: *const u8,
    plen: usize,
    rports_in: *const u8,
    rlen: usize,
    lports_in: *const u8,
    llen: usize,
    raddr_in: *const u8,
    alen: usize,
    svc_in: *const u8,
    slen: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let mut texts: Vec<String> = Vec::new();
    for (ptr, len) in [
        (proto_in, plen),
        (rports_in, rlen),
        (lports_in, llen),
        (raddr_in, alen),
        (svc_in, slen),
    ] {
        let bytes = match input_bytes(ptr, len) {
            Some(b) => b,
            None => return -1,
        };
        match std::str::from_utf8(bytes) {
            Ok(s) => texts.push(s.to_string()),
            Err(_) => return -1,
        }
    }
    let proto = match parse_proto(&texts[0]) {
        Ok(v) => v,
        Err(()) => return -1,
    };
    let value = rule_scope(proto, &texts[1], &texts[2], &texts[3], &texts[4]);
    write_out(out, cap, value.as_bytes())
}

/// # Safety
/// All input pointers readable for their stated lengths.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_allow_covers(
    proto_in: *const u8,
    plen: usize,
    rports_in: *const u8,
    rlen: usize,
    lports_in: *const u8,
    llen: usize,
    raddr_in: *const u8,
    alen: usize,
    svc_in: *const u8,
    slen: usize,
) -> i32 {
    let mut texts: Vec<String> = Vec::new();
    for (ptr, len) in [
        (proto_in, plen),
        (rports_in, rlen),
        (lports_in, llen),
        (raddr_in, alen),
        (svc_in, slen),
    ] {
        let bytes = match input_bytes(ptr, len) {
            Some(b) => b,
            None => return -1,
        };
        match std::str::from_utf8(bytes) {
            Ok(s) => texts.push(s.to_string()),
            Err(_) => return -1,
        }
    }
    let proto = match parse_proto(&texts[0]) {
        Ok(v) => v,
        Err(()) => return -1,
    };
    match allow_covers(proto, &texts[1], &texts[2], &texts[3], &texts[4]) {
        Some(v) => crate::bool_i32(v),
        None => -1,
    }
}

/// # Safety
/// `profiles_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_rule_profile_hit(
    profiles_in: *const u8,
    len: usize,
    active_mask: i32,
) -> i32 {
    let bytes = match input_bytes(profiles_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let raw = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if active_mask == 0 {
        return 1;
    }
    if raw.contains('_') || !raw.is_ascii() {
        return -1;
    }
    let rp = match parse_int_text(raw) {
        Some(Ok(v)) => v,
        Some(Err(())) => return -1,
        None => return 1,
    };
    if rp <= 0 {
        return 1;
    }
    crate::bool_i32((rp & active_mask as i64) != 0)
}

/// # Safety
/// `entry_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_out_block_on_active(
    entry_in: *const u8,
    len: usize,
    active_mask: i32,
) -> i32 {
    let bytes = match input_bytes(entry_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let entry = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    match out_block_on_active(entry, active_mask) {
        Some(v) => crate::bool_i32(v),
        None => -1,
    }
}

/// # Safety
/// `path_in` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_is_python_exe(
    path_in: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(path_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let path = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    if !path.is_ascii() {
        return -1;
    }
    crate::bool_i32(is_python_exe(path))
}

/// # Safety
/// `value_in` readable for `len`; `out` writable for `cap`.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_fw_ps_quote(
    value_in: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(value_in, len) {
        Some(b) => b,
        None => return -1,
    };
    let value = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let text = ps_quote(value);
    write_out(out, cap, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_scope_shapes() {
        assert_eq!(port_scope_has("", 443), Some(true));
        assert_eq!(port_scope_has("*", 443), Some(true));
        assert_eq!(port_scope_has("443", 443), Some(true));
        assert_eq!(port_scope_has("80,443", 443), Some(true));
        assert_eq!(port_scope_has("400-500", 443), Some(true));
        assert_eq!(port_scope_has("400-442", 443), Some(false));
        assert_eq!(port_scope_has("80-", 443), Some(true));
        assert_eq!(port_scope_has("abc", 443), Some(true));
        assert_eq!(port_scope_has(" 443 ", 443), Some(true));
        assert_eq!(port_scope_has("400 - 500", 443), Some(true));
        assert_eq!(port_scope_has("1_0", 443), None);
    }

    #[test]
    fn allow_and_scope_shapes() {
        assert_eq!(allow_covers(256, "", "", "", ""), Some(true));
        assert_eq!(allow_covers(6, "443", "", "", ""), Some(true));
        assert_eq!(allow_covers(17, "443", "", "", ""), Some(false));
        assert_eq!(allow_covers(6, "80", "", "", ""), Some(false));
        assert_eq!(allow_covers(6, "443", "1234", "", ""), Some(false));
        assert_eq!(allow_covers(6, "443", "", "1.2.3.4", ""), Some(false));
        assert_eq!(allow_covers(6, "443", "", "0.0.0.0/0", ""), Some(true));
        assert_eq!(rule_scope(256, "", "", "", ""), "");
        assert_eq!(
            rule_scope(6, "443", "", "", ""),
            "TCP, remote port 443"
        );
        assert_eq!(
            rule_scope(17, "*", "53", "", "svc"),
            "UDP, local port 53, service svc"
        );
        assert_eq!(rule_scope(99, "", "", "", ""), "protocol 99");
        // Python int() rejects U+001C..U+001F as whitespace.
        assert_eq!(parse_proto("6\u{1c}").unwrap(), 256);
        assert_eq!(parse_proto("\u{1c}17").unwrap(), 256);
        assert_eq!(parse_proto(" 6\t").unwrap(), 6);
    }

    #[test]
    fn profile_and_out_block_shapes() {
        assert_eq!(out_block_on_active("abc :: p=2", 2), Some(true));
        assert_eq!(out_block_on_active("abc :: p=1", 2), Some(false));
        assert_eq!(out_block_on_active("abc", 2), Some(true));
        assert_eq!(out_block_on_active("abc :: p=2", 0), Some(true));
        assert_eq!(out_block_on_active("abc :: p=bad", 2), Some(true));
    }

    #[test]
    fn python_and_quote_shapes() {
        assert!(is_python_exe(r"C:\Python315\python3.exe"));
        assert!(is_python_exe(r"C:\Windows\py.exe"));
        assert!(is_python_exe("pythonw.exe"));
        assert!(!is_python_exe(r"C:\HookIP\HookIP.exe"));
        assert!(!is_python_exe(r"C:\tools\mypython.exe"));
        assert_eq!(ps_quote("a'b"), "'a''b'");
        assert_eq!(ps_quote(""), "''");
    }
}
