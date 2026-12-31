//! Port of the pure parse/validation helpers in `hookip/dnsmsg.py`.
//!
//! The bridge refuses non-ASCII `qname` inputs so Python's IDNA codec remains
//! the single source of truth for Unicode names; DNS wire names themselves are
//! ASCII (decoded with replacement), so the Rust filter is exact for them.

use crate::{bool_i32, input_bytes, write_out};
use std::collections::HashSet;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;

#[derive(Clone)]
struct RawRecord {
    name: String,
    rtype: u16,
    ttl: u32,
    value: String,
}

fn be16(data: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([data[off], data[off + 1]])
}

fn be32(data: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ])
}

/// Python `bytes.decode("ascii", "replace")`: every byte >= 0x80 becomes
/// U+FFFD (one per byte).
fn decode_ascii_lossy(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b < 0x80 {
            out.push(b as char);
        } else {
            out.push('\u{FFFD}');
        }
    }
    out
}

/// Mirrors `_read_name(data, off, limit=None)`. `limit` bounds bytes
/// consumed before a compression pointer jumps; after the jump the whole
/// message is readable (same as the Python fallback).
fn read_name_limited(
    data: &[u8],
    mut off: usize,
    limit: Option<usize>,
) -> Result<(String, usize), &'static str> {
    let mut parts: Vec<String> = Vec::new();
    // Compression pointers live in a 14-bit offset space; a hash set keeps
    // the loop check O(1) even on a hostile chain of pointers.
    let mut seen: HashSet<usize> = HashSet::new();
    let mut end: Option<usize> = None;
    let mut bound = match limit {
        Some(l) => l.min(data.len()),
        None => data.len(),
    };
    loop {
        if off >= bound {
            return Err("truncated name");
        }
        let length = data[off] as usize;
        if length == 0 {
            if end.is_none() {
                end = Some(off + 1);
            }
            break;
        }
        if length & 0xC0 == 0xC0 {
            if off + 1 >= bound {
                return Err("truncated pointer");
            }
            let ptr = ((length & 0x3F) << 8) | data[off + 1] as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            if !seen.insert(ptr) {
                return Err("pointer loop");
            }
            off = ptr;
            bound = data.len();
        } else {
            let start = off + 1;
            let stop = match start.checked_add(length) {
                Some(s) if s <= bound => s,
                _ => return Err("truncated name"),
            };
            parts.push(decode_ascii_lossy(&data[start..stop]));
            off = stop;
        }
    }
    let name = parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(".");
    Ok((name, end.unwrap_or(0)))
}

/// Mirrors `_read_name(data, off)` with no RDATA limit.
fn read_name(data: &[u8], off: usize) -> Result<(String, usize), &'static str> {
    read_name_limited(data, off, None)
}

fn read_question(data: &[u8], off: usize) -> Result<(String, u16, u16, usize), &'static str> {
    let (name, next) = read_name(data, off)?;
    let end = match next.checked_add(4) {
        Some(e) if e <= data.len() => e,
        _ => return Err("truncated question"),
    };
    let qtype = be16(data, next);
    let qclass = be16(data, next + 2);
    Ok((name, qtype, qclass, end))
}

fn strip_trailing_dots(s: &str) -> &str {
    s.trim_end_matches('.')
}

fn norm_name(name: &str) -> String {
    strip_trailing_dots(name).to_lowercase()
}

fn response_matches(body: &[u8], query: &[u8], case_sensitive: bool) -> bool {
    if query.len() < 12 || body.len() < 12 {
        return false;
    }
    if body[..2] != query[..2] {
        return false;
    }
    let qflags = be16(query, 2);
    let rflags = be16(body, 2);
    if rflags & 0x8000 == 0 {
        return false;
    }
    if ((qflags >> 11) & 0x0F) != ((rflags >> 11) & 0x0F) {
        return false;
    }
    let qd_q = be16(query, 4);
    let qd_r = be16(body, 4);
    if qd_q != 1 || qd_r != 1 {
        return false;
    }
    let (qn, qt, qc, _) = match read_question(query, 12) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let (rn, rt, rc, _) = match read_question(body, 12) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let names_match = if case_sensitive {
        strip_trailing_dots(&qn) == strip_trailing_dots(&rn)
    } else {
        norm_name(&qn) == norm_name(&rn)
    };
    names_match && qt == rt && qc == rc
}

fn compact_v6(nums: &[u16; 8]) -> String {
    let mut best_i: isize = -1;
    let mut best_len: usize = 1;
    let mut i = 0usize;
    while i < 8 {
        if nums[i] == 0 {
            let mut j = i;
            while j < 8 && nums[j] == 0 {
                j += 1;
            }
            if j - i > best_len {
                best_i = i as isize;
                best_len = j - i;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    if best_i < 0 {
        return nums
            .iter()
            .map(|n| format!("{:x}", n))
            .collect::<Vec<_>>()
            .join(":");
    }
    let bi = best_i as usize;
    let head = nums[..bi]
        .iter()
        .map(|n| format!("{:x}", n))
        .collect::<Vec<_>>()
        .join(":");
    let tail = nums[bi + best_len..]
        .iter()
        .map(|n| format!("{:x}", n))
        .collect::<Vec<_>>()
        .join(":");
    format!("{}::{}", head, tail)
}

fn parse_response_core(
    data: &[u8],
    qname: Option<&str>,
) -> Result<(u8, Vec<RawRecord>), &'static str> {
    if data.len() < 12 {
        return Err("short DNS message");
    }
    let qd = be16(data, 4) as usize;
    let an = be16(data, 6) as usize;
    let rcode = data[3] & 0x0F;
    let mut off = 12usize;
    for _ in 0..qd {
        let (_name, next) = read_name(data, off)?;
        let end = match next.checked_add(4) {
            Some(e) if e <= data.len() => e,
            _ => return Err("truncated question"),
        };
        off = end;
    }
    let expect: Option<String> = match qname {
        Some(q) if !q.is_empty() => Some(norm_name(q)),
        _ => None,
    };

    let mut raw: Vec<RawRecord> = Vec::new();
    for _ in 0..an {
        let (name, next) = read_name(data, off)?;
        let header_end = match next.checked_add(10) {
            Some(e) if e <= data.len() => e,
            _ => return Err("truncated record header"),
        };
        let rtype = be16(data, next);
        let ttl = be32(data, next + 4);
        let rdlen = be16(data, next + 8) as usize;
        let rstart = header_end;
        let rend = match rstart.checked_add(rdlen) {
            Some(e) if e <= data.len() => e,
            _ => return Err("truncated record data"),
        };
        off = rend;
        if rtype == TYPE_A && rdlen == 4 {
            let value = format!(
                "{}.{}.{}.{}",
                data[rstart],
                data[rstart + 1],
                data[rstart + 2],
                data[rstart + 3]
            );
            raw.push(RawRecord {
                name,
                rtype,
                ttl,
                value,
            });
        } else if rtype == TYPE_AAAA && rdlen == 16 {
            let mut groups = [0u16; 8];
            for (i, g) in groups.iter_mut().enumerate() {
                *g = u16::from_be_bytes([
                    data[rstart + i * 2],
                    data[rstart + i * 2 + 1],
                ]);
            }
            raw.push(RawRecord {
                name,
                rtype,
                ttl,
                value: compact_v6(&groups),
            });
        } else if rtype == TYPE_CNAME {
            let (cname, name_end) = read_name_limited(data, rstart, Some(rend))?;
            if name_end != rend {
                return Err("malformed record data");
            }
            raw.push(RawRecord {
                name,
                rtype,
                ttl,
                value: cname,
            });
        } else if rtype == TYPE_PTR && rdlen != 0 {
            let (ptr, name_end) = read_name_limited(data, rstart, Some(rend))?;
            if name_end != rend {
                return Err("malformed record data");
            }
            raw.push(RawRecord {
                name,
                rtype,
                ttl,
                value: ptr,
            });
        }
    }

    let expect = match expect {
        Some(e) => e,
        None => return Ok((rcode, raw)),
    };
    let mut aliases: Vec<String> = Vec::new();
    let mut cur = expect.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for rec in &raw {
            if rec.rtype == TYPE_CNAME && norm_name(&rec.name) == cur {
                let tgt = norm_name(&rec.value);
                if tgt != cur && !aliases.contains(&tgt) {
                    aliases.push(tgt.clone());
                    cur = tgt;
                    changed = true;
                }
            }
        }
    }
    let answers = raw
        .into_iter()
        .filter(|rec| {
            let nn = norm_name(&rec.name);
            nn == expect || aliases.contains(&nn)
        })
        .collect();
    Ok((rcode, answers))
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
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

fn parse_response_json(data: &[u8], qname: Option<&str>) -> String {
    match parse_response_core(data, qname) {
        Err(msg) => {
            let mut out = String::from("{\"ok\":false,\"error\":");
            json_escape(msg, &mut out);
            out.push('}');
            out
        }
        Ok((rcode, answers)) => {
            let mut out = format!("{{\"ok\":true,\"rcode\":{},\"answers\":[", rcode);
            for (i, rec) in answers.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('[');
                json_escape(&rec.name, &mut out);
                out.push_str(&format!(",{},{},", rec.rtype, rec.ttl));
                json_escape(&rec.value, &mut out);
                out.push(']');
            }
            out.push_str("]}");
            out
        }
    }
}

/// 1 when the TC bit is set, 0 otherwise, -1 on an invalid pointer.
///
/// # Safety
/// `data` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_dnsmsg_is_truncated(
    data: *const u8,
    len: usize,
) -> i32 {
    let bytes = match input_bytes(data, len) {
        Some(b) => b,
        None => return -1,
    };
    bool_i32(bytes.len() >= 3 && (bytes[2] & 0x02) != 0)
}

/// 1 when the response echoes the query, 0 otherwise, -1 on invalid pointer.
///
/// # Safety
/// Both pointers must be readable for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_dnsmsg_response_matches(
    body: *const u8,
    body_len: usize,
    query: *const u8,
    query_len: usize,
    case_sensitive: i32,
) -> i32 {
    let b = match input_bytes(body, body_len) {
        Some(v) => v,
        None => return -1,
    };
    let q = match input_bytes(query, query_len) {
        Some(v) => v,
        None => return -1,
    };
    bool_i32(response_matches(b, q, case_sensitive != 0))
}

/// JSON result string: `{"ok":true,"rcode":N,"answers":[[name,type,ttl,value]]}`
/// or `{"ok":false,"error":"..."}`. Returns -1 for an invalid pointer or a
/// non-ASCII qname (the Python bridge then uses its IDNA fallback).
///
/// # Safety
/// Pointers must be readable for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_dnsmsg_parse_response(
    data: *const u8,
    data_len: usize,
    qname: *const u8,
    qname_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(data, data_len) {
        Some(v) => v,
        None => return -1,
    };
    let qname_str: Option<&str> = if qname_len == 0 {
        None
    } else {
        let qb = match input_bytes(qname, qname_len) {
            Some(v) => v,
            None => return -1,
        };
        if qb.iter().any(|&b| b >= 0x80) {
            return -1;
        }
        match std::str::from_utf8(qb) {
            Ok(s) => Some(s),
            Err(_) => return -1,
        }
    };
    let payload = parse_response_json(bytes, qname_str);
    write_out(out, cap, payload.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qname(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for part in name.trim_end_matches('.').split('.') {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        out.push(0);
        out
    }

    fn query(name: &str) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        out.extend(qname(name));
        out.extend([0, 1, 0, 1]);
        out
    }

    #[test]
    fn read_name_follows_pointer_and_detects_loop() {
        let data = b"\x03www\x07example\x03com\x00";
        let (name, end) = read_name(data, 0).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(end, data.len());

        // pointer at offset 4 to offset 0 -> "example.com"
        let mut pointed = data.to_vec();
        pointed.extend([0xC0, 0x00]);
        let (name2, end2) = read_name(&pointed, data.len()).unwrap();
        assert_eq!(name2, "www.example.com");
        assert_eq!(end2, data.len() + 2);

        // self-referential pointer loop
        assert_eq!(read_name(&[0xC0, 0x00], 0).unwrap_err(), "pointer loop");
        assert_eq!(read_name(&[0x05, b'a'], 0).unwrap_err(), "truncated name");
    }

    #[test]
    fn compact_v6_matches_rfc5952_cases() {
        assert_eq!(compact_v6(&[0, 0, 0, 0, 0, 0, 0, 1]), "::1");
        assert_eq!(compact_v6(&[0, 0, 0, 0, 0, 0, 0, 0]), "::");
        assert_eq!(
            compact_v6(&[0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            "2001:db8::1"
        );
        assert_eq!(
            compact_v6(&[0x2001, 0xdb8, 1, 2, 3, 4, 5, 6]),
            "2001:db8:1:2:3:4:5:6"
        );
        assert_eq!(
            compact_v6(&[0x2001, 0xdb8, 0, 1, 0, 0, 0, 1]),
            "2001:db8:0:1::1"
        );
    }

    #[test]
    fn response_matching_and_parsing_are_order_independent() {
        let q = query("example.com");
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0; // ancount low byte set below
        resp[7] = 3;
        // A first, then its CNAME alias later (legal reordered section)
        resp.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        resp.extend([0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 12]);
        resp.extend(qname("alias.test"));
        resp.extend(qname("alias.test"));
        resp.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9]);
        assert!(response_matches(&resp, &q, false));
        let (rcode, answers) = parse_response_core(&resp, Some("example.com")).unwrap();
        assert_eq!(rcode, 0);
        assert_eq!(answers.len(), 3);
        assert_eq!(answers[0].value, "1.2.3.4");
        assert_eq!(answers[1].value, "alias.test");
        assert_eq!(answers[2].value, "9.9.9.9");
        let json = parse_response_json(&resp, Some("example.com"));
        assert!(json.starts_with("{\"ok\":true,\"rcode\":0"));
    }

    #[test]
    fn ffi_edges_do_not_panic() {
        unsafe {
            assert_eq!(hookip_core_dnsmsg_is_truncated(std::ptr::null(), 0), 0);
            assert_eq!(hookip_core_dnsmsg_is_truncated(std::ptr::null(), 3), -1);
            assert_eq!(
                hookip_core_dnsmsg_response_matches(
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    0
                ),
                0
            );
            let out = parse_response_json(b"", None);
            assert!(out.contains("\"ok\":false"));
            let mut small = [0u8; 4];
            let need = parse_response_json(b"", None).len() as i32;
            assert_eq!(
                hookip_core_dnsmsg_parse_response(
                    b"".as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    small.as_mut_ptr(),
                    small.len()
                ),
                need
            );
        }
    }
}
