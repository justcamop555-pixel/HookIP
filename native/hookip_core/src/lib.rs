//! Pure-logic Rust ports of HookIP's Python helper modules.
//!
//! Every C ABI export starts with `hookip_core_`. Buffer-taking exports use one
//! uniform protocol:
//!
//! * The returned `i32` is the number of UTF-8 bytes the result needs.
//! * If `out` is non-null and `cap` is at least that size, the bytes are copied
//!   to `out` (no NUL terminator is added) and the byte count is returned.
//! * If `out` is null or `cap` is too small, nothing is written and the
//!   required size is returned so the caller can resize and retry.
//! * `-1` means the call was refused (for example a null input pointer with a
//!   non-zero length, invalid UTF-8 where the input must be a host name, or a
//!   result larger than `i32::MAX`).
//!
//! No export panics on null pointers, malformed UTF-8 or small buffers.

pub mod asciiart;
pub mod diagpolicy;
pub mod directlist;
pub mod dnsmsg;
pub mod faq;
pub mod fwblock;
pub mod hotpath;
pub mod netblock;
pub mod netif_kind;
pub mod notify;
pub mod perf;
pub mod proxyrules;
pub mod reach;
pub mod tzinfo;
pub mod update;
pub mod uwp;

/// ABI version marker for the crate.
#[no_mangle]
pub extern "C" fn hookip_core_abi() -> u32 {
    1
}

/// Copies `bytes` into `out` using the crate-wide buffer protocol.
pub(crate) unsafe fn write_out(out: *mut u8, cap: usize, bytes: &[u8]) -> i32 {
    let need = bytes.len();
    if need > i32::MAX as usize {
        return -1;
    }
    if out.is_null() || cap < need {
        return need as i32;
    }
    if need > 0 {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, need);
    }
    need as i32
}

/// Borrows a caller buffer. A zero length is always valid, even with a null
/// pointer; a non-zero length with a null pointer is refused.
pub(crate) unsafe fn input_bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

/// Borrows a caller `i32` array. A zero count is valid with a null pointer.
pub(crate) unsafe fn input_i32s<'a>(ptr: *const i32, count: usize) -> Option<&'a [i32]> {
    if count == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, count))
}

/// Truncates a string to at most `max` Unicode scalar values (Python `[:max]`).
pub(crate) fn truncate_chars(s: &str, max: usize) -> &str {
    if max == 0 {
        return "";
    }
    match s.char_indices().nth(max) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Evaluates a Python float comparison result as an integer for FFI returns.
pub(crate) fn bool_i32(v: bool) -> i32 {
    if v {
        1
    } else {
        0
    }
}

/// Python `str.isspace()` on one character: Unicode White_Space plus the
/// U+001C..U+001F information separators Python also treats as whitespace.
pub(crate) fn py_isspace(c: char) -> bool {
    c.is_whitespace() || matches!(c as u32, 0x1c..=0x1f)
}

/// Python `str.strip()` (Unicode whitespace table, same as the reference).
pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// Python `str.rstrip()`.
pub(crate) fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(py_isspace)
}

/// Python `str.splitlines()`: all Unicode line boundaries, CRLF counted as
/// one break, and a trailing break does not produce an extra empty line.
pub(crate) fn py_splitlines(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if boundary {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Escape a string as a JSON string literal (for the JSON bridge payloads).
pub(crate) fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod abi_tests {
    #[test]
    fn abi_version_is_one() {
        assert_eq!(super::hookip_core_abi(), 1);
    }

    #[test]
    fn write_out_protocol_handles_null_and_small_buffers() {
        let data = b"hello";
        let mut small = [0u8; 2];
        unsafe {
            assert_eq!(super::write_out(std::ptr::null_mut(), 0, data), 5);
            assert_eq!(
                super::write_out(small.as_mut_ptr(), small.len(), data),
                5
            );
            assert_eq!(small, [0u8; 2]);
            let mut big = [0u8; 8];
            assert_eq!(super::write_out(big.as_mut_ptr(), big.len(), data), 5);
            assert_eq!(&big[..5], data.as_slice());
            assert_eq!(super::write_out(std::ptr::null_mut(), 0, b""), 0);
        }
    }
}
