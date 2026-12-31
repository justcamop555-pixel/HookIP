//! Port of `hookip/directlist.py`: built-in always-DIRECT hosts.

use crate::{input_bytes, write_out};

pub const ALWAYS_DIRECT_SUFFIXES: &[&str] = &[
    "deepai.org",
    "deepai-code-downloads.kmbaragona.workers.dev",
];

/// Python `str.isspace()` on one character. Unicode White_Space plus the
/// U+001C..U+001F separators that Python's table also treats as whitespace.
fn py_isspace(c: char) -> bool {
    c.is_whitespace() || matches!(c as u32, 0x1c..=0x1f)
}

/// Python `str.isdigit()` ranges, generated from Python 3.15's Unicode
/// tables. Rust's `char::is_numeric()` is broader (it accepts fractions and
/// Roman numerals, which Python's `.isdigit()` rejects), so port stripping
/// uses this exact table instead.
const PY_DIGIT_RANGES: &[(u32, u32)] = &[
    (48, 57), (178, 179), (185, 185), (1632, 1641), (1776, 1785),
    (1984, 1993), (2406, 2415), (2534, 2543), (2662, 2671), (2790, 2799),
    (2918, 2927), (3046, 3055), (3174, 3183), (3302, 3311), (3430, 3439),
    (3558, 3567), (3664, 3673), (3792, 3801), (3872, 3881), (4160, 4169),
    (4240, 4249), (4969, 4977), (6112, 6121), (6160, 6169), (6470, 6479),
    (6608, 6618), (6784, 6793), (6800, 6809), (6992, 7001), (7088, 7097),
    (7232, 7241), (7248, 7257), (8304, 8304), (8308, 8313), (8320, 8329),
    (9312, 9320), (9332, 9340), (9352, 9360), (9450, 9450), (9461, 9469),
    (9471, 9471), (10102, 10110), (10112, 10120), (10122, 10130),
    (42528, 42537), (43216, 43225), (43264, 43273), (43472, 43481),
    (43504, 43513), (43600, 43609), (44016, 44025), (65296, 65305),
    (66720, 66729), (68160, 68163), (68912, 68921), (68928, 68937),
    (69216, 69224), (69714, 69722), (69734, 69743), (69872, 69881),
    (69942, 69951), (70096, 70105), (70384, 70393), (70736, 70745),
    (70864, 70873), (71248, 71257), (71360, 71369), (71376, 71395),
    (71472, 71481), (71904, 71913), (72016, 72025), (72688, 72697),
    (72784, 72793), (73040, 73049), (73120, 73129), (73184, 73193),
    (73552, 73561), (90416, 90425), (92768, 92777), (92864, 92873),
    (93008, 93017), (93552, 93561), (118000, 118009), (120782, 120831),
    (123200, 123209), (123632, 123641), (124144, 124153),
    (124401, 124410), (125264, 125273), (127232, 127242),
    (130032, 130041),
];

fn py_isdigit(c: char) -> bool {
    let cp = c as u32;
    PY_DIGIT_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Comparable host: lowercase, trimmed, no scheme/path/userinfo, no trailing
/// dot, no `:port`, no IPv6 brackets. Mirrors Python `_host(host)`.
pub fn host(host: &str) -> String {
    let mut s = host.trim_matches(py_isspace).to_lowercase();
    if let Some(idx) = s.find("://") {
        s = s[idx + 3..].to_string();
    }
    if let Some(idx) = s.find('/') {
        s = s[..idx].to_string();
    }
    if let Some(idx) = s.rfind('@') {
        s = s[idx + 1..].to_string();
    }
    s = s.trim_end_matches('.').to_string();
    if s.starts_with('[') && s.contains(']') {
        let rest = &s[1..];
        if let Some(end) = rest.find(']') {
            s = rest[..end].to_string();
        }
    } else if s.matches(':').count() == 1 {
        if let Some((head, tail)) = s.rsplit_once(':') {
            if !tail.is_empty() && tail.chars().all(py_isdigit) {
                s = head.to_string();
            }
        }
    }
    s.trim_matches('.').to_string()
}

/// True when `host` is a built-in always-DIRECT host or subdomain.
pub fn matches(host_str: &str) -> bool {
    let h = host(host_str);
    if h.is_empty() {
        return false;
    }
    ALWAYS_DIRECT_SUFFIXES
        .iter()
        .any(|suffix| h == *suffix || h.ends_with(&format!(".{}", suffix)))
}

/// The suffixes in Settings/ProxyOverride pattern form.
pub fn patterns() -> Vec<String> {
    ALWAYS_DIRECT_SUFFIXES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// FindProxyForURL rules for the built-in direct hosts, matching the Python
/// list entries one for one.
pub fn pac_rules() -> Vec<String> {
    ALWAYS_DIRECT_SUFFIXES
        .iter()
        .map(|suffix| {
            format!(
                "(host == '{}' || shExpMatch(host, '*.{}'))",
                suffix, suffix
            )
        })
        .collect()
}

/// Newline-separated PAC rules without a trailing newline.
pub fn pac_rules_text() -> String {
    pac_rules().join("\n")
}

/// Host matching export: returns 1 for a built-in DIRECT host, 0 otherwise,
/// and -1 when the input pointer/length or UTF-8 is invalid (the bridge then
/// falls back to the Python implementation instead of turning a refusal into
/// a false "does not match").
///
/// # Safety
/// `host` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_direct_matches(host: *const u8, len: usize) -> i32 {
    let bytes = match input_bytes(host, len) {
        Some(b) => b,
        None => return -1,
    };
    match std::str::from_utf8(bytes) {
        Ok(s) => crate::bool_i32(matches(s)),
        Err(_) => -1,
    }
}

/// Normalized-host export. Writes UTF-8 bytes of `_host()` into `out`.
/// Returns bytes written, or the required size if `out` is null/too small,
/// or -1 for invalid UTF-8 / a null input pointer with non-zero length.
///
/// # Safety
/// `host` and `out` must be valid for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_direct_host(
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
    let normalized = host(s);
    write_out(out, cap, normalized.as_bytes())
}

/// PAC rules export: writes the newline-separated rule list (UTF-8, no trailing
/// newline). Returns bytes written, or required size when `out` is null/small.
///
/// # Safety
/// `out` must be valid for `cap` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_direct_pac_rules(out: *mut u8, cap: usize) -> i32 {
    let text = pac_rules_text();
    write_out(out, cap, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_normalization_matches_python_reference() {
        let cases = [
            ("", ""),
            ("DeepAI.org", "deepai.org"),
            ("https://user@API.DeepAI.org:443/path", "api.deepai.org"),
            ("deepai.org.", "deepai.org"),
            ("[::1]:443", "::1"),
            ("foo.deepai.org:8080", "foo.deepai.org"),
            ("evil-deepai.org", "evil-deepai.org"),
            ("deepai-code-downloads.kmbaragona.workers.dev",
             "deepai-code-downloads.kmbaragona.workers.dev"),
            ("x.deepai-code-downloads.kmbaragona.workers.dev",
             "x.deepai-code-downloads.kmbaragona.workers.dev"),
            ("a:b", "a:b"),
            ("deepai.org:abc", "deepai.org:abc"),
            ("  DEEPAI.ORG  ", "deepai.org"),
            ("sub.deepai.org:443.", "sub.deepai.org"),
            ("https://a@b@c.deepai.org:80/x", "c.deepai.org"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("deepai.org..", "deepai.org"),
            ("notdeepai.org", "notdeepai.org"),
            ("deepai.org:\u{0664}\u{0664}", "deepai.org"),
            ("deepai.org:\u{00b2}", "deepai.org"),
            ("deepai.org:\u{00bd}", "deepai.org:\u{00bd}"),
            ("deepai.org:\u{2167}", "deepai.org:\u{2177}"),
            ("\u{001c}DEEPAI.ORG\u{001d}", "deepai.org"),
        ];
        for (input, expected) in cases {
            assert_eq!(host(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn matches_matches_python_reference() {
        let true_cases = [
            "deepai.org",
            "DeepAI.org",
            "https://user@API.DeepAI.org:443/path",
            "deepai.org.",
            "foo.deepai.org:8080",
            "deepai-code-downloads.kmbaragona.workers.dev",
            "x.deepai-code-downloads.kmbaragona.workers.dev",
            "  DEEPAI.ORG  ",
            "sub.deepai.org:443.",
            "https://a@b@c.deepai.org:80/x",
            "deepai.org..",
        ];
        for h in true_cases {
            assert!(matches(h), "expected match for {h:?}");
        }
        let false_cases = [
            "",
            "[::1]:443",
            "evil-deepai.org",
            "a:b",
            "deepai.org:abc",
            "[2001:db8::1]:443",
            "notdeepai.org",
            "deepai.org.evil.example",
        ];
        for h in false_cases {
            assert!(!matches(h), "expected no match for {h:?}");
        }
    }

    #[test]
    fn pac_rules_text_matches_python_reference() {
        assert_eq!(
            pac_rules_text(),
            "(host == 'deepai.org' || shExpMatch(host, '*.deepai.org'))\n\
(host == 'deepai-code-downloads.kmbaragona.workers.dev' || shExpMatch(host, '*.deepai-code-downloads.kmbaragona.workers.dev'))"
        );
        assert_eq!(
            patterns(),
            vec![
                "deepai.org".to_string(),
                "deepai-code-downloads.kmbaragona.workers.dev".to_string()
            ]
        );
    }

    #[test]
    fn ffi_handles_null_small_buffers_and_invalid_utf8() {
        unsafe {
            // null + len 0 is the empty host (a valid non-match -> 0);
            // null with a non-zero length and invalid UTF-8 are refused -1.
            assert_eq!(hookip_core_direct_matches(std::ptr::null(), 0), 0);
            assert_eq!(hookip_core_direct_matches(std::ptr::null(), 3), -1);
            let bad = [0xffu8, 0xfe];
            assert_eq!(hookip_core_direct_matches(bad.as_ptr(), bad.len()), -1);
            let good = b"API.DeepAI.org";
            assert_eq!(hookip_core_direct_matches(good.as_ptr(), good.len()), 1);

            let host = b"API.DeepAI.org:443";
            assert_eq!(hookip_core_direct_host(std::ptr::null(), 0, std::ptr::null_mut(), 0), 0);
            assert_eq!(hookip_core_direct_host(bad.as_ptr(), bad.len(), std::ptr::null_mut(), 0), -1);
            assert_eq!(hookip_core_direct_host(std::ptr::null(), 4, std::ptr::null_mut(), 0), -1);

            let need = hookip_core_direct_host(host.as_ptr(), host.len(), std::ptr::null_mut(), 0);
            assert_eq!(need, "api.deepai.org".len() as i32);
            let mut small = [0u8; 3];
            assert_eq!(
                hookip_core_direct_host(host.as_ptr(), host.len(), small.as_mut_ptr(), small.len()),
                need
            );
            let mut buf = [0u8; 64];
            let n = hookip_core_direct_host(host.as_ptr(), host.len(), buf.as_mut_ptr(), buf.len());
            assert_eq!(n, need);
            assert_eq!(&buf[..n as usize], b"api.deepai.org");

            let pac_need = hookip_core_direct_pac_rules(std::ptr::null_mut(), 0);
            assert_eq!(pac_need, pac_rules_text().len() as i32);
            let mut pac = vec![0u8; pac_need as usize];
            let n = hookip_core_direct_pac_rules(pac.as_mut_ptr(), pac.len());
            assert_eq!(n, pac_need);
            assert_eq!(String::from_utf8(pac).unwrap(), pac_rules_text());
        }
    }
}
