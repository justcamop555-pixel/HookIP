//! Port of the pure helpers in `hookip/uwp.py`: exemption/package listing
//! parsers, OS-package classification, label selection and admin advice.

use crate::{input_bytes, json_escape, py_isspace, py_splitlines, py_strip, write_out};

const SID_PREFIX: &str = "s-1-15-2-";
const OS_PREFIXES: &[&str] = &[
    "microsoft.",
    "windows.",
    "microsoftcorporationii.",
    "microsoftwindows.",
];

fn trim_start(s: &str) -> &str {
    s.trim_start_matches(py_isspace)
}

fn has_name_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 5 && b[..5].eq_ignore_ascii_case(b"name:")
}

fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn parse_exemptions(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in py_splitlines(text) {
        let s = trim_start(&line);
        if !has_name_prefix(s) {
            continue;
        }
        // Safe slice boundary: has_name_prefix proved the first five bytes
        // are ASCII "name:" (case-insensitive).
        let name = py_strip(&s[5..]);
        let low = name.to_lowercase();
        if name.is_empty() || low.starts_with(SID_PREFIX) || seen.contains(&low) {
            continue;
        }
        seen.push(low);
        out.push(name.to_string());
    }
    out
}

pub fn parse_packages(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for line in py_splitlines(text) {
        let Some((name_raw, family_raw)) = line.split_once('|') else {
            continue;
        };
        let name = py_strip(name_raw);
        let family = py_strip(family_raw);
        if family.is_empty() {
            continue;
        }
        let low = family.to_lowercase();
        if seen.contains(&low) {
            continue;
        }
        seen.push(low);
        let label = if name.is_empty() { family } else { name };
        out.push((label.to_string(), family.to_string()));
    }
    out
}

pub fn is_os_package(name: &str, family: &str) -> bool {
    let head = family
        .split_once('_')
        .map(|(h, _)| h)
        .unwrap_or(family);
    let head_low = py_strip(head).to_lowercase();
    let nm_low = py_strip(name).to_lowercase();
    for cand in [head_low.as_str(), nm_low.as_str()] {
        if cand.is_empty() {
            continue;
        }
        if is_guid(cand) {
            return true;
        }
        if OS_PREFIXES.iter().any(|p| cand.starts_with(p)) {
            return true;
        }
    }
    false
}

pub fn describe(name: &str, family: &str) -> String {
    let nm = py_strip(name);
    let fam = py_strip(family);
    let base = fam.split_once('_').map(|(b, _)| b).unwrap_or(fam);
    let looks_guid = is_guid(nm);
    if nm.is_empty() || looks_guid || !nm.contains('.') {
        return if !base.is_empty() {
            base.to_string()
        } else {
            nm.to_string()
        };
    }
    nm.to_string()
}

pub fn advice(family: &str) -> String {
    let fam = py_strip(family);
    if fam.is_empty() {
        return String::new();
    }
    format!("CheckNetIsolation LoopbackExempt -a -n={}", fam)
}

fn parse_exemptions_json(text: &str) -> String {
    let names = parse_exemptions(text);
    let mut out = String::from("[");
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_escape(name, &mut out);
    }
    out.push(']');
    out
}

fn parse_packages_json(text: &str) -> String {
    let packages = parse_packages(text);
    let mut out = String::from("[");
    for (i, (name, family)) in packages.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        json_escape(name, &mut out);
        out.push(',');
        json_escape(family, &mut out);
        out.push(']');
    }
    out.push(']');
    out
}

unsafe fn utf8_input<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    let bytes = input_bytes(ptr, len)?;
    std::str::from_utf8(bytes).ok()
}

/// JSON array of exemption family names.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_uwp_parse_exemptions(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let s = match utf8_input(text, len) {
        Some(s) => s,
        None => return -1,
    };
    let payload = parse_exemptions_json(s);
    write_out(out, cap, payload.as_bytes())
}

/// JSON array of `[name, family]` package pairs.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_uwp_parse_packages(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let s = match utf8_input(text, len) {
        Some(s) => s,
        None => return -1,
    };
    let payload = parse_packages_json(s);
    write_out(out, cap, payload.as_bytes())
}

/// 1 when the package is part of Windows, 0 otherwise, -1 on invalid input.
///
/// # Safety
/// Both pointers must be readable for their lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_uwp_is_os_package(
    name: *const u8,
    name_len: usize,
    family: *const u8,
    family_len: usize,
) -> i32 {
    let Some(n) = utf8_input(name, name_len) else {
        return -1;
    };
    let Some(f) = utf8_input(family, family_len) else {
        return -1;
    };
    if is_os_package(n, f) {
        1
    } else {
        0
    }
}

/// Human-meaningful label for a package `(name, family)` pair.
///
/// # Safety
/// Both pointers must be readable for their lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_uwp_describe(
    name: *const u8,
    name_len: usize,
    family: *const u8,
    family_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let Some(n) = utf8_input(name, name_len) else {
        return -1;
    };
    let Some(f) = utf8_input(family, family_len) else {
        return -1;
    };
    let payload = describe(n, f);
    write_out(out, cap, payload.as_bytes())
}

/// Exact admin command advice for a package family name.
///
/// # Safety
/// `family` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_uwp_advice(
    family: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let Some(f) = utf8_input(family, len) else {
        return -1;
    };
    let payload = advice(f);
    write_out(out, cap, payload.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID: &str = "1527c705-839a-4832-9118-54d4Bd6a0c89";

    #[test]
    fn parses_exemptions_and_packages_like_python() {
        let list = "\r\nList\r\n\r\n[1]\r\n    Name: microsoft.windowsstore_8wekyb3d8bbwe\r\n\
                    \x20   SID: S-1-15-2-1\r\n\r\n[2]\r\n    name: Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\r\n\
                    \x20   Name: s-1-15-2-xyz\r\n    Name:\r\n";
        assert_eq!(
            parse_exemptions(list),
            vec![
                "microsoft.windowsstore_8wekyb3d8bbwe".to_string(),
                "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy".to_string()
            ]
        );
        assert!(parse_exemptions("List\r\nOK.\r\n").is_empty());
        let pkgs = parse_packages(
            "A|Fam_1\nA2|fam_1\n|OnlyFamily_2\nNoBar\n  |  \n",
        );
        assert_eq!(
            pkgs,
            vec![
                ("A".to_string(), "Fam_1".to_string()),
                ("OnlyFamily_2".to_string(), "OnlyFamily_2".to_string())
            ]
        );
    }

    #[test]
    fn classifies_describes_and_advises() {
        assert!(is_os_package(
            "Microsoft.WindowsStore",
            "Microsoft.WindowsStore_8wekyb3d8bbwe"
        ));
        assert!(is_os_package("", &format!("{}_cw5n1h2txyewy", GUID)));
        assert!(!is_os_package("MSTeams", "MSTeams_8wekyb3d8bbwe"));
        assert_eq!(
            describe("Microsoft.WindowsStore", "Microsoft.WindowsStore_8wekyb3d8bbwe"),
            "Microsoft.WindowsStore"
        );
        assert_eq!(describe("", "Microsoft.Store_x_y"), "Microsoft.Store");
        assert_eq!(describe(GUID, &format!("{}_cw5n1h2txyewy", GUID)), GUID);
        assert_eq!(
            advice("Microsoft.ZuneMusic_8wekyb3d8bbwe"),
            "CheckNetIsolation LoopbackExempt -a -n=Microsoft.ZuneMusic_8wekyb3d8bbwe"
        );
        assert_eq!(advice("   "), "");
    }

    #[test]
    fn ffi_edges_do_not_panic() {
        unsafe {
            assert_eq!(
                hookip_core_uwp_parse_exemptions(
                    std::ptr::null(),
                    4,
                    std::ptr::null_mut(),
                    0
                ),
                -1
            );
            assert_eq!(
                hookip_core_uwp_is_os_package(
                    std::ptr::null(),
                    1,
                    std::ptr::null(),
                    0
                ),
                -1
            );
            let data = b"Name: foo_bar\n";
            let need = hookip_core_uwp_parse_exemptions(
                data.as_ptr(),
                data.len(),
                std::ptr::null_mut(),
                0,
            );
            assert!(need > 0);
            let mut buf = [0u8; 64];
            let n = hookip_core_uwp_parse_exemptions(
                data.as_ptr(),
                data.len(),
                buf.as_mut_ptr(),
                buf.len(),
            );
            assert_eq!(n, need);
            assert_eq!(&buf[..n as usize], b"[\"foo_bar\"]");
        }
    }
}
