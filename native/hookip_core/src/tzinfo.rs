//! Port of the pure label/offset formatting in `hookip/tzinfo.py`.

use crate::{input_bytes, write_out};

const TZ_WINTER: &[(&str, &str)] = &[
    ("Eastern Standard Time", "EST"),
    ("Central Standard Time", "CST"),
    ("Mountain Standard Time", "MST"),
    ("Pacific Standard Time", "PST"),
    ("Alaskan Standard Time", "AKST"),
    ("Hawaiian Standard Time", "HST"),
    ("GMT Standard Time", "GMT"),
    ("W. Europe Standard Time", "CET"),
    ("Romance Standard Time", "CET"),
    ("Central Europe Standard Time", "CET"),
    ("E. Europe Standard Time", "EET"),
    ("FLE Standard Time", "EET"),
    ("Turkey Standard Time", "TRT"),
    ("Russian Standard Time", "MSK"),
    ("Arab Standard Time", "AST"),
    ("Arabian Standard Time", "GST"),
    ("India Standard Time", "IST"),
    ("China Standard Time", "CST"),
    ("Singapore Standard Time", "SGT"),
    ("Tokyo Standard Time", "JST"),
    ("Korea Standard Time", "KST"),
    ("AUS Eastern Standard Time", "AEST"),
    ("New Zealand Standard Time", "NZST"),
    ("UTC", "UTC"),
    ("Coordinated Universal Time", "UTC"),
];

const DST_LABEL: &[(&str, &str)] = &[
    ("EST", "EDT"),
    ("CST", "CDT"),
    ("MST", "MDT"),
    ("PST", "PDT"),
    ("AKST", "AKDT"),
    ("HST", "HST"),
    ("GMT", "BST"),
    ("CET", "CEST"),
    ("EET", "EEST"),
    ("AEST", "AEDT"),
    ("NZST", "NZDT"),
];

pub fn fmt_offset(minutes: i64) -> String {
    let sign = if minutes >= 0 { "+" } else { "-" };
    let m = (minutes as i128).abs();
    format!("UTC{}{:02}:{:02}", sign, m / 60, m % 60)
}

fn lookup_base(zone_name: &str) -> &'static str {
    for (zone, base) in TZ_WINTER {
        if *zone == zone_name {
            return base;
        }
    }
    ""
}

fn winter_base(zone_name: &str) -> &'static str {
    let direct = lookup_base(zone_name);
    if !direct.is_empty() {
        return direct;
    }
    // Windows exposes "Eastern Daylight Time" from time.tzname[1] in summer;
    // map its display name back to the standard key so DST still yields EDT.
    if zone_name.contains(" Daylight ") {
        let alt = zone_name.replace(" Daylight ", " Standard ");
        return lookup_base(&alt);
    }
    ""
}

fn dst_label(base: &str) -> &'static str {
    for (winter, summer) in DST_LABEL {
        if *winter == base {
            return summer;
        }
    }
    // Unknown bases pass through; the caller only passes known TZ_WINTER
    // values, so this mirrors the Python `.get(base, base)` fallback.
    ""
}

pub fn label(zone_name: &str, dst_active: bool, minutes: i64) -> String {
    let base = winter_base(zone_name);
    if !base.is_empty() {
        if dst_active {
            let mapped = dst_label(base);
            return if mapped.is_empty() {
                base.to_string()
            } else {
                mapped.to_string()
            };
        }
        return base.to_string();
    }
    // Offset zero is a real clock too (UTC itself), never an empty label.
    fmt_offset(minutes)
}

/// String export for `label(zone_name, dst, minutes)`.
///
/// # Safety
/// `zone` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_tzinfo_label(
    zone: *const u8,
    len: usize,
    dst: i32,
    minutes: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(zone, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let result = label(s, dst != 0, minutes as i64);
    write_out(out, cap, result.as_bytes())
}

/// String export for `_fmt_offset(minutes)`.
///
/// # Safety
/// `out` must be writable for `cap` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_tzinfo_fmt_offset(
    minutes: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let result = fmt_offset(minutes as i64);
    write_out(out, cap, result.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seasons_and_offsets_match_python_table() {
        assert_eq!(label("Eastern Standard Time", false, -300), "EST");
        assert_eq!(label("Eastern Standard Time", true, -240), "EDT");
        assert_eq!(label("GMT Standard Time", true, 60), "BST");
        assert_eq!(label("Hawaiian Standard Time", true, -600), "HST");
        assert_eq!(label("Unknown Zone", false, 330), "UTC+05:30");
        assert_eq!(label("Eastern Daylight Time", true, -240), "EDT");
        assert_eq!(label("UTC", true, -300), "UTC");
        assert_eq!(label("Coordinated Universal Time", false, -300), "UTC");
        assert_eq!(label("", false, 0), "UTC+00:00");
        assert_eq!(label("", false, -1), "UTC-00:01");
        assert_eq!(fmt_offset(0), "UTC+00:00");
        assert_eq!(fmt_offset(-300), "UTC-05:00");
        assert_eq!(fmt_offset(5 * 60 + 30), "UTC+05:30");
    }

    #[test]
    fn ffi_payload_and_edges() {
        unsafe {
            assert_eq!(
                hookip_core_tzinfo_label(
                    std::ptr::null(),
                    4,
                    0,
                    0,
                    std::ptr::null_mut(),
                    0
                ),
                -1
            );
            let z = b"India Standard Time";
            let need = hookip_core_tzinfo_label(
                z.as_ptr(),
                z.len(),
                1,
                330,
                std::ptr::null_mut(),
                0,
            );
            assert_eq!(need, 3);
            let mut buf = [0u8; 8];
            assert_eq!(
                hookip_core_tzinfo_label(
                    z.as_ptr(),
                    z.len(),
                    1,
                    330,
                    buf.as_mut_ptr(),
                    buf.len()
                ),
                3
            );
            assert_eq!(&buf[..3], b"IST");
            let mut obuf = [0u8; 16];
            let n = hookip_core_tzinfo_fmt_offset(-330, obuf.as_mut_ptr(), 16);
            assert_eq!(&obuf[..n as usize], b"UTC-05:30");
        }
    }
}
