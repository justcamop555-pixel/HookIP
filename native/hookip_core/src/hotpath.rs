//! Port of the pure functions in `hookip/hotpath.py`.

use crate::{input_bytes, input_i32s};

pub const MAX_PLAN_PARTS: usize = 512;

/// The pure-Python replay of a plan: byte slices, validated. Mirrors
/// `slices_of()`; `zip` semantics stop at the shorter array.
pub fn slices_of<'a>(
    data: &'a [u8],
    offsets: &[i64],
    lengths: &[i64],
) -> Result<Vec<&'a [u8]>, &'static str> {
    let mut out = Vec::new();
    let mut pos: i64 = 0;
    for (&off, &ln) in offsets.iter().zip(lengths.iter()) {
        if ln <= 0 || off != pos || off.checked_add(ln).map_or(true, |end| end > data.len() as i64) {
            return Err("plan is not lossless");
        }
        let start = off as usize;
        let end = (off + ln) as usize;
        out.push(&data[start..end]);
        pos = off + ln;
    }
    if pos != data.len() as i64 {
        return Err("plan is not lossless");
    }
    Ok(out)
}

/// Concatenates byte pieces.
pub fn joined(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// The `smart` strategy in pure Rust: pre-SNI whole, the hostname in 1..n
/// byte pieces, then the rest of the record whole.
///
/// Mirrors `hotpath.smart_plan(data, sni, chunk_size, rng)` exactly, including
/// its `(start, end)` interval tuples (despite the Python docstring saying
/// "(offset, length)"). `rng` receives `(lo, hi)` inclusive bounds and returns
/// an integer; `None` uses size 1 deterministically. A callback result below 1
/// is clamped to 1 to guarantee termination (Python would loop forever on 0).
pub fn smart_plan(
    data_len: usize,
    sni: (i64, i64),
    chunk_size: i64,
    rng: Option<extern "C" fn(u32, u32) -> u32>,
) -> Vec<(i64, i64)> {
    let (start, end) = sni;
    let n = chunk_size.clamp(1, 255);
    let mut span: Vec<(i64, i64)> = Vec::new();
    if start > 0 {
        span.push((0, start));
    }
    let mut i = start;
    while i < end {
        let raw = match rng {
            Some(f) => f(1, n as u32) as i64,
            None => 1,
        };
        let mut size = if raw < 1 { 1 } else { raw };
        if i + size > end {
            size = end - i;
        }
        // NEVER the whole hostname, even when n >= its length
        if i == start && size == end - start && size >= 2 {
            let raw2 = match rng {
                Some(f) => f(1, (end - start - 1) as u32) as i64,
                None => 1,
            };
            size = if raw2 < 1 { 1 } else { raw2 };
        }
        span.push((i, i + size));
        i += size;
    }
    if end < data_len as i64 {
        span.push((end, data_len as i64));
    }
    span
}

fn max_piece_iter<I: IntoIterator<Item = i64>>(lengths: I, start: i64, end: i64) -> i64 {
    let host = end - start;
    if host <= 0 {
        return 0;
    }
    let mut worst: i64 = 0;
    let mut pos: i128 = 0;
    let s = start as i128;
    let e = end as i128;
    let host_i = host as i128;
    for ln in lengths {
        let b = pos + ln as i128;
        if b > s {
            // No `pos >= e` early break: with malformed negative lengths a
            // later piece can move pos backwards and still overlap [s, e);
            // dropping the break keeps parity with the Python reference.
            let lo = if pos > s { pos } else { s };
            let hi = if b < e { b } else { e };
            let overlap = hi - lo;
            if overlap > worst as i128 {
                worst = overlap.min(i64::MAX as i128) as i64;
                if overlap >= host_i {
                    return worst;
                }
            }
        }
        pos = b;
    }
    worst
}

/// The longest single piece that lies INSIDE the hostname range.
pub fn max_piece_in_hostname(lengths: &[i64], start: i64, end: i64) -> i64 {
    max_piece_iter(lengths.iter().copied(), start, end)
}

/// True when ONE piece carries the WHOLE hostname. A hostname shorter than
/// two bytes cannot be split and is not a violation.
pub fn pieces_carry_hostname(lengths: &[i64], start: i64, end: i64) -> bool {
    if end - start < 2 {
        return false;
    }
    max_piece_in_hostname(lengths, start, end) >= end - start
}

/// True when the pieces are exactly the record, in order, no gaps.
pub fn replay_is_exact(data: &[u8], parts: &[&[u8]]) -> bool {
    joined(parts) == data
}

/// Longest piece overlapping `[start, end)`. Returns -1 for invalid arguments
/// (null `lengths` with non-zero count).
///
/// # Safety
/// `lengths` must be readable for `count` elements when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_max_piece_hostname(
    lengths: *const i32,
    count: usize,
    start: i32,
    end: i32,
) -> i32 {
    let slice = match input_i32s(lengths, count) {
        Some(s) => s,
        None => return -1,
    };
    let worst = max_piece_iter(slice.iter().map(|&x| x as i64), start as i64, end as i64);
    if worst > i32::MAX as i64 {
        i32::MAX
    } else {
        worst as i32
    }
}

/// 1 when one piece carries the whole hostname, else 0.
///
/// # Safety
/// `lengths` must be readable for `count` elements when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_pieces_carry_hostname(
    lengths: *const i32,
    count: usize,
    start: i32,
    end: i32,
) -> i32 {
    let slice = match input_i32s(lengths, count) {
        Some(s) => s,
        None => return 0,
    };
    let host = end as i64 - start as i64;
    if host < 2 {
        return 0;
    }
    let worst = max_piece_iter(slice.iter().map(|&x| x as i64), start as i64, end as i64);
    crate::bool_i32(worst >= host)
}

/// 1 iff `(offsets[i], lengths[i])` is a lossless, disjoint, ordered plan that
/// exactly covers `data`; 0 otherwise (including invalid pointers).
///
/// # Safety
/// Pointers must be valid for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_slices_check(
    data: *const u8,
    len: usize,
    offsets: *const i32,
    lengths: *const i32,
    count: usize,
) -> i32 {
    let data_slice = match input_bytes(data, len) {
        Some(d) => d,
        None => return 0,
    };
    let offsets_slice = match input_i32s(offsets, count) {
        Some(s) => s,
        None => return 0,
    };
    let lengths_slice = match input_i32s(lengths, count) {
        Some(s) => s,
        None => return 0,
    };
    let total = data_slice.len() as i64;
    let mut pos: i64 = 0;
    for i in 0..count {
        let off = offsets_slice[i] as i64;
        let ln = lengths_slice[i] as i64;
        let end = match off.checked_add(ln) {
            Some(e) => e,
            None => return 0,
        };
        if ln <= 0 || off != pos || end > total {
            return 0;
        }
        pos = end;
    }
    crate::bool_i32(pos == total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RNG_STEP: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn rng_seq(lo: u32, hi: u32) -> u32 {
        let idx = RNG_STEP.fetch_add(1, Ordering::SeqCst);
        let span = (hi - lo + 1) as usize;
        (lo as usize + (idx % span)) as u32
    }

    extern "C" fn rng_lo(lo: u32, _hi: u32) -> u32 {
        lo
    }

    extern "C" fn rng_hi(_lo: u32, hi: u32) -> u32 {
        hi
    }

    #[test]
    fn slices_of_matches_python() {
        assert_eq!(
            slices_of(b"abcdef", &[0, 2, 5], &[2, 3, 1]).unwrap(),
            vec![&b"ab"[..], &b"cde"[..], &b"f"[..]]
        );
        assert!(slices_of(b"abcdef", &[0, 2, 4], &[2, 3, 1]).is_err());
        assert!(slices_of(b"abcdef", &[0, 2, 5], &[2, 0, 1]).is_err());
        assert!(slices_of(b"abcdef", &[1, 2, 5], &[1, 3, 1]).is_err());
        assert!(slices_of(b"abcdef", &[], &[]).is_err());
        assert!(slices_of(b"abcdef", &[0], &[5]).is_err());
        assert!(slices_of(b"abcdef", &[0], &[6]).is_ok());
        assert!(slices_of(b"", &[], &[]).unwrap().is_empty());
    }

    #[test]
    fn joined_and_replay() {
        assert_eq!(joined(&[b"ab", b"cd"]), b"abcd");
        assert!(replay_is_exact(b"abcd", &[b"ab", b"cd"]));
        assert!(!replay_is_exact(b"abcd", &[b"ac", b"bd"]));
    }

    #[test]
    fn max_piece_and_carry_match_python() {
        assert_eq!(max_piece_in_hostname(&[5, 5, 5], 5, 12), 5);
        assert_eq!(max_piece_in_hostname(&[12], 5, 12), 7);
        assert_eq!(max_piece_in_hostname(&[2, 3, 7], 5, 12), 7);
        assert_eq!(max_piece_in_hostname(&[], 5, 12), 0);
        assert_eq!(max_piece_in_hostname(&[10], 0, 0), 0);

        assert!(!pieces_carry_hostname(&[5, 5, 5], 5, 12));
        assert!(pieces_carry_hostname(&[12], 5, 12));
        assert!(!pieces_carry_hostname(&[2], 0, 1));
        assert!(pieces_carry_hostname(&[2], 0, 2));
        assert!(!pieces_carry_hostname(&[3, 3], 2, 5));
    }

    #[test]
    fn smart_plan_matches_python_reference() {
        RNG_STEP.store(0, Ordering::SeqCst);
        assert_eq!(
            smart_plan(20, (5, 12), 4, Some(rng_seq)),
            vec![(0, 5), (5, 6), (6, 8), (8, 11), (11, 12), (12, 20)]
        );
        assert_eq!(RNG_STEP.load(Ordering::SeqCst), 4);

        RNG_STEP.store(0, Ordering::SeqCst);
        assert_eq!(
            smart_plan(20, (0, 10), 100, Some(rng_seq)),
            vec![(0, 1), (1, 3), (3, 6), (6, 10), (10, 20)]
        );
        assert_eq!(RNG_STEP.load(Ordering::SeqCst), 4);

        RNG_STEP.store(0, Ordering::SeqCst);
        assert_eq!(
            smart_plan(20, (5, 6), 2, Some(rng_seq)),
            vec![(0, 5), (5, 6), (6, 20)]
        );
        assert_eq!(RNG_STEP.load(Ordering::SeqCst), 1);

        RNG_STEP.store(0, Ordering::SeqCst);
        assert_eq!(
            smart_plan(10, (0, 10), 4, Some(rng_seq)),
            vec![(0, 1), (1, 3), (3, 6), (6, 10)]
        );

        // When the only hostname piece would be the whole hostname, the plan
        // asks the callback for a smaller size (hi already < host length).
        assert_eq!(
            smart_plan(20, (5, 12), 100, Some(rng_lo)),
            vec![(0, 5), (5, 6), (6, 7), (7, 8), (8, 9), (9, 10), (10, 11), (11, 12), (12, 20)]
        );
        assert_eq!(
            smart_plan(20, (5, 12), 4, Some(rng_hi)),
            vec![(0, 5), (5, 9), (9, 12), (12, 20)]
        );
        assert_eq!(
            smart_plan(20, (5, 12), 4, None),
            vec![(0, 5), (5, 6), (6, 7), (7, 8), (8, 9), (9, 10), (10, 11), (11, 12), (12, 20)]
        );
    }

    #[test]
    fn ffi_edge_cases_do_not_panic() {
        unsafe {
            assert_eq!(hookip_core_max_piece_hostname(std::ptr::null(), 0, 5, 12), 0);
            assert_eq!(hookip_core_max_piece_hostname(std::ptr::null(), 3, 5, 12), -1);
            assert_eq!(
                hookip_core_max_piece_hostname([5, 5, 5].as_ptr(), 3, 5, 12),
                5
            );
            assert_eq!(hookip_core_pieces_carry_hostname(std::ptr::null(), 0, 5, 12), 0);
            assert_eq!(hookip_core_pieces_carry_hostname(std::ptr::null(), 2, 5, 12), 0);
            assert_eq!(
                hookip_core_pieces_carry_hostname([12].as_ptr(), 1, 5, 12),
                1
            );
            let data = *b"abcdef";
            assert_eq!(
                hookip_core_slices_check(
                    data.as_ptr(),
                    data.len(),
                    [0, 2, 5].as_ptr(),
                    [2, 3, 1].as_ptr(),
                    3
                ),
                1
            );
            assert_eq!(
                hookip_core_slices_check(
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    std::ptr::null(),
                    0
                ),
                1
            );
            assert_eq!(
                hookip_core_slices_check(data.as_ptr(), 6, std::ptr::null(), std::ptr::null(), 1),
                0
            );
            assert_eq!(
                hookip_core_slices_check(
                    data.as_ptr(),
                    6,
                    [0].as_ptr(),
                    [-1].as_ptr(),
                    1
                ),
                0
            );
            assert_eq!(
                hookip_core_slices_check(
                    data.as_ptr(),
                    6,
                    [i32::MAX].as_ptr(),
                    [i32::MAX].as_ptr(),
                    1
                ),
                0
            );
        }
    }
}
