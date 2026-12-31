//! Port of `hookip/asciiart.py`: the ASCII-art loading animation.

use crate::{input_bytes, write_out};

pub const WIDTH: usize = 64;
pub const HEIGHT: usize = 14;
pub const HOST: &str = "api.school.example.edu";
pub const FRAMES: usize = 24;
pub const DETAIL_ROOM: usize = WIDTH - 13;
pub const READY_DETAIL: &str = "proxy up  -  exclusions honoured  -  Stop restores it";

/// `(upper bound of the progress fraction, stage text)`; the last edge is
/// `DETAIL_ROOM + 1.0` (= 52.0), matching Python.
pub const STAGE_DETAIL: &[(f64, &str)] = &[
    (0.22, "handshake  -  hello read"),
    (0.40, "splitter  -  name in pieces"),
    (0.55, "log  -  attached  -  encrypted"),
    (0.70, "listener  -  loopback bound"),
    (0.80, "dns  -  DoH probed  -  primed"),
    (52.0, "system  -  Windows -> HookIP"),
];

pub const STAGE_SHARE: &[f64] = &[0.10, 0.22, 0.34, 0.62, 0.84, 1.0];

/// Python `round()` for a finite non-negative float: round half to even.
fn round_ties_even(x: f64) -> f64 {
    if !x.is_finite() {
        return 0.0;
    }
    let floor = x.floor();
    let diff = x - floor;
    if diff < 0.5 {
        floor
    } else if diff > 0.5 {
        floor + 1.0
    } else if (floor as i64) % 2 == 0 {
        floor
    } else {
        floor + 1.0
    }
}

/// `[#######>..........]` - the `>` head is the loading cursor.
pub fn bar(frac: f64, width: usize) -> String {
    let frac = if frac < 0.0 {
        0.0
    } else if frac > 1.0 {
        1.0
    } else if frac.is_nan() {
        0.0
    } else {
        frac
    };
    let n = round_ties_even(frac * width as f64) as i64;
    if n <= 0 {
        return format!("[{}]", ".".repeat(width));
    }
    if n >= width as i64 {
        return format!("[{}]", "#".repeat(width));
    }
    let n = n as usize;
    format!(
        "[{}>{}]",
        "#".repeat(n - 1),
        ".".repeat(width - n)
    )
}

/// How many cuts frame `step` shows. Mirrors `_cuts_step(step, host)`;
/// `host_len` is the number of Unicode scalar values in the host.
pub fn cuts_step(step: i32, host_len: usize) -> i32 {
    let n = host_len as i64 - 1;
    let s = step.max(0) as i64;
    if s >= FRAMES as i64 - 1 {
        return n as i32;
    }
    n.min(s) as i32
}

/// The first `k` cut positions (between characters), in a fixed order.
/// Note: like Python, the slot universe is always based on the default
/// `HOST` length, not on a caller-supplied host.
pub fn cut_points(k: i32) -> Vec<usize> {
    let host_len = HOST.chars().count();
    let mut slots: Vec<usize> = (1..host_len).collect();
    let mut x: u32 = 0x9E37_79B9;
    for i in (1..slots.len()).rev() {
        x ^= x.wrapping_shl(13);
        x ^= x >> 17;
        x ^= x.wrapping_shl(5);
        let j = (x % (i as u32 + 1)) as usize;
        slots.swap(i, j);
    }
    let take = if k <= 0 {
        0
    } else {
        (k as usize).min(slots.len())
    };
    let mut out = slots[..take].to_vec();
    out.sort_unstable();
    out
}

/// The hostname cut at the first `k` positions. `pieces(k).join("")` is
/// always the host (including Python's empty-piece behavior for hosts shorter
/// than the default cut table).
pub fn pieces(k: i32, host: &str) -> Vec<String> {
    let chars: Vec<char> = host.chars().collect();
    let mut cuts = vec![0usize];
    cuts.extend(cut_points(k));
    cuts.push(chars.len());
    let mut out = Vec::new();
    for pair in cuts.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if b > a {
            if a >= chars.len() {
                out.push(String::new());
            } else {
                let end = b.min(chars.len());
                out.push(chars[a..end].iter().collect());
            }
        }
    }
    out
}

/// What the start is doing, in plain words.
pub fn caption(frac: f64) -> &'static str {
    if frac < 0.22 {
        "reading the ClientHello"
    } else if frac < 0.55 {
        "splitting the server name"
    } else if frac < 0.80 {
        "opening the tunnel"
    } else if frac < 1.0 {
        "wiring the system proxy"
    } else {
        "ready - fragmented handshakes on"
    }
}

fn py_isspace(c: char) -> bool {
    c.is_whitespace() || matches!(c as u32, 0x1c..=0x1f)
}

/// Python `" ".join(text.split())` (its whitespace set includes U+001C..1F).
fn normalize_note(text: &str) -> String {
    let mut out = String::new();
    let mut in_word = false;
    for c in text.chars() {
        if py_isspace(c) {
            in_word = false;
        } else {
            if !in_word && !out.is_empty() {
                out.push(' ');
            }
            out.push(c);
            in_word = true;
        }
    }
    out
}

/// WHAT the caption is doing, with the exact step. Mirrors Python `detail()`.
pub fn detail(frac: f64, extra: Option<&str>) -> String {
    let mut stage = STAGE_DETAIL[0].1;
    for (edge, text) in STAGE_DETAIL {
        if frac < *edge {
            stage = text;
            break;
        }
    }
    let note: String = normalize_note(extra.unwrap_or(""));    if note.is_empty() {
        return crate::truncate_chars(stage, DETAIL_ROOM).to_string();
    }
    let joiner = "  |  ";
    let room = DETAIL_ROOM - joiner.chars().count();
    let note_len = note.chars().count();
    let stage_len = stage.chars().count();
    if note_len + stage_len <= room {
        return format!("{}{}{}", stage, joiner, note);
    }
    if note_len <= DETAIL_ROOM {
        return crate::truncate_chars(&note, DETAIL_ROOM).to_string();
    }
    let keep = room.saturating_sub(note_len.min(room / 2));
    let stage_part = crate::truncate_chars(stage, keep).trim_end();
    let combined = format!("{}{}{}", stage_part, joiner, note);
    crate::truncate_chars(&combined, DETAIL_ROOM).to_string()
}

/// Map the linear frame fraction onto the weighted progress bar.
pub fn stage_frac(frac: f64) -> f64 {
    let frac = if frac < 0.0 {
        0.0
    } else if frac > 1.0 {
        1.0
    } else if frac.is_nan() {
        0.0
    } else {
        frac
    };
    let seg = frac * (STAGE_SHARE.len() - 1) as f64;
    let k = ((seg as usize).min(STAGE_SHARE.len() - 2)) as usize;
    let lo = STAGE_SHARE[k];
    let hi = STAGE_SHARE[k + 1];
    lo + (hi - lo) * (seg - k as f64)
}

/// Replace line-breaking / control characters with spaces (same char count)
/// so a hostile host name cannot add lines or break the fixed frame shape.
fn display_host(host: &str) -> String {
    host.chars()
        .map(|c| {
            let cp = c as u32;
            if cp < 0x20
                || (0x7f..=0x9f).contains(&cp)
                || c == '\u{2028}'
                || c == '\u{2029}'
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// One frame of the animation, ASCII only, exactly WIDTH x HEIGHT lines,
/// joined with `\n` (no trailing newline).
pub fn render(step: i32, host: &str, extra: Option<&str>) -> String {
    let safe_host = display_host(host);
    let host = safe_host.as_str();
    let frac = (step as f64 / (FRAMES as f64 - 1.0)).clamp(0.0, 1.0);
    let spin = "|/-\\"
        .chars()
        .nth(step.rem_euclid(4) as usize)
        .unwrap_or('|');
    let cuts = cuts_step(step, host.chars().count());
    let p = pieces(cuts, host);
    let mut shown = if p.len() <= 3 {
        p.iter()
            .map(|piece| format!("\"{}\"", piece))
            .collect::<Vec<_>>()
            .join(" + ")
    } else {
        let p0 = p.first().map(String::as_str).unwrap_or("");
        let p1 = p.get(1).map(String::as_str).unwrap_or("");
        format!("\"{}\" + \"{}\" + ... ({} pieces)", p0, p1, p.len())
    };
    if frac >= 0.8 {
        shown.push_str("  no name");
    }
    shown = crate::truncate_chars(&shown, WIDTH - 11).to_string();
    let hello = if frac >= 0.5 {
        "16 03 01 | 02 00 | 01 00 | fc 03 03     (split)"
    } else {
        "16 03 01 02 00 01 00 01 fc 03 03"
    };
    let sf = stage_frac(frac);
    let pct = round_ties_even(sf * 100.0) as i64;
    let lines: Vec<String> = vec![
        format!("  {}  HookIP  /  SNI fragmentation", spin),
        format!("  {}  {:3}%", bar(sf, 22), pct),
        String::new(),
        "       .-----------.      .-----------.      .-----------.".to_string(),
        "       |  browser  | ---> |  HookIP   | ---> |  the DPI  |".to_string(),
        "       |  hello    |      |  split    |      |  filter   |".to_string(),
        "       '-----------'      '-----------'      '-----------'".to_string(),
        String::new(),
        format!("  hello   {}", hello),
        format!(
            "  name    {}",
            crate::truncate_chars(&p.join("|"), WIDTH - 10)
        ),
        format!("  filter  {}", shown),
        String::new(),
        format!("  > {}", caption(frac)),
        format!(
            "    {}",
            if frac < 1.0 {
                detail(frac, extra)
            } else {
                READY_DETAIL.to_string()
            }
        ),
    ];
    let mut out: Vec<String> = lines
        .iter()
        .map(|line| {
            let clipped = crate::truncate_chars(line, WIDTH);
            let len = clipped.chars().count();
            if len < WIDTH {
                format!("{}{}", clipped, " ".repeat(WIDTH - len))
            } else {
                clipped.to_string()
            }
        })
        .collect();
    while out.len() < HEIGHT {
        out.push(" ".repeat(WIDTH));
    }
    out.truncate(HEIGHT);
    out.join("\n")
}

/// Newline-separated UTF-8 pieces (no trailing newline). Pieces never contain
/// a newline for normal host names; a host containing one is emitted as-is.
///
/// # Safety
/// `host` and `out` must be valid for their stated lengths when non-null.
/// A null `host` pointer selects the default `HOST`; a non-null empty slice is
/// the empty host string.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_ascii_pieces(
    k: i32,
    host: *const u8,
    host_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let host_str = if host.is_null() && host_len == 0 {
        HOST.to_string()
    } else {
        let bytes = match input_bytes(host, host_len) {
            Some(b) => b,
            None => return -1,
        };
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };
    let text = pieces(k, &host_str).join("\n");
    write_out(out, cap, text.as_bytes())
}

/// Caption export. `frac_bits` is the IEEE-754 bit pattern of an `f64`
/// (use `f64::to_bits()` / C `memcpy` of a double).
///
/// # Safety
/// `out` must be valid for `cap` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_ascii_caption(
    frac_bits: u64,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let frac = f64::from_bits(frac_bits);
    let text = caption(frac);
    write_out(out, cap, text.as_bytes())
}

/// Detail export. `frac_bits` is the IEEE-754 bit pattern of an `f64`.
/// A null `extra` pointer is treated as no note (and with a non-zero length is
/// refused as -1). Invalid UTF-8 in `extra` is tolerated via lossy decoding.
///
/// # Safety
/// `extra` and `out` must be valid for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_ascii_detail(
    frac_bits: u64,
    extra: *const u8,
    extra_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let extra_bytes = match input_bytes(extra, extra_len) {
        Some(b) => b,
        None => return -1,
    };
    let extra_str = String::from_utf8_lossy(extra_bytes);
    let frac = f64::from_bits(frac_bits);
    let text = detail(frac, Some(extra_str.as_ref()));
    write_out(out, cap, text.as_bytes())
}

/// Render export: returns one complete frame (UTF-8, `\n`-joined lines, no
/// trailing newline). A null `host` pointer selects the default `HOST`; a null
/// `extra` pointer means no note. Invalid UTF-8 is refused as -1 for `host`
/// and decoded lossily for `extra`.
///
/// # Safety
/// Pointers must be valid for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_ascii_render(
    step: i32,
    host: *const u8,
    host_len: usize,
    extra: *const u8,
    extra_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let host_str = if host.is_null() && host_len == 0 {
        HOST.to_string()
    } else {
        let bytes = match input_bytes(host, host_len) {
            Some(b) => b,
            None => return -1,
        };
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => return -1,
        }
    };
    let extra_bytes = match input_bytes(extra, extra_len) {
        Some(b) => b,
        None => return -1,
    };
    let extra_lossy = String::from_utf8_lossy(extra_bytes);
    let extra_opt = if extra_bytes.is_empty() {
        None
    } else {
        Some(extra_lossy.as_ref())
    };
    let text = render(step, &host_str, extra_opt);
    write_out(out, cap, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_python() {
        assert_eq!(WIDTH, 64);
        assert_eq!(HEIGHT, 14);
        assert_eq!(FRAMES, 24);
        assert_eq!(HOST, "api.school.example.edu");
        assert_eq!(DETAIL_ROOM, 51);
        assert_eq!(STAGE_DETAIL.len(), 6);
        assert_eq!(STAGE_DETAIL[5].0, 52.0);
    }

    #[test]
    fn cut_points_and_pieces_match_python() {
        assert_eq!(cut_points(0), Vec::<usize>::new());
        assert_eq!(cut_points(1), vec![1]);
        assert_eq!(cut_points(5), vec![1, 6, 9, 13, 17]);
        assert_eq!(cut_points(10), vec![1, 2, 6, 7, 9, 11, 13, 17, 20, 21]);
        assert_eq!(cut_points(21), (1..=21).collect::<Vec<_>>());
        assert_eq!(cut_points(22), (1..=21).collect::<Vec<_>>());
        assert_eq!(cut_points(-3), Vec::<usize>::new());

        assert_eq!(pieces(0, HOST), vec!["api.school.example.edu"]);
        assert_eq!(pieces(1, HOST), vec!["a", "pi.school.example.edu"]);
        assert_eq!(
            pieces(5, HOST),
            vec!["a", "pi.sc", "hoo", "l.ex", "ampl", "e.edu"]
        );
        assert_eq!(
            pieces(10, HOST),
            vec!["a", "p", "i.sc", "h", "oo", "l.", "ex", "ampl", "e.e", "d", "u"]
        );
        assert_eq!(pieces(21, HOST).len(), 22);
        for k in [0, 1, 5, 10, 21, 22, 50, -3] {
            assert_eq!(pieces(k, HOST).concat(), HOST, "k={k}");
        }
    }

    #[test]
    fn short_host_pieces_match_python_including_empty_pieces() {
        assert_eq!(pieces(0, "ab"), vec!["ab"]);
        assert_eq!(pieces(1, "ab"), vec!["a", "b"]);
        assert_eq!(pieces(5, "ab"), vec!["a", "b", "", "", ""]);
        assert_eq!(pieces(10, "ab").len(), 10);
        assert_eq!(pieces(10, "ab").concat(), "ab");
    }

    #[test]
    fn bar_and_stage_frac_match_python() {
        assert_eq!(bar(0.0, 22), "[......................]");
        assert_eq!(bar(0.01, 22), "[......................]");
        assert_eq!(bar(0.125, 22), "[##>...................]");
        assert_eq!(bar(0.5, 22), "[##########>...........]");
        assert_eq!(bar(0.625, 22), "[#############>........]");
        assert_eq!(bar(0.875, 22), "[##################>...]");
        assert_eq!(bar(1.0, 22), "[######################]");
        assert_eq!(bar(1.5, 22), "[######################]");

        let cases = [
            (0.0, 0.1),
            (0.01, 0.106),
            (0.02, 0.112),
            (0.125, 0.175),
            (0.5, 0.48),
            (0.625, 0.6475),
            (0.875, 0.9),
            (1.0, 1.0),
            (1.5, 1.0),
        ];
        for (input, expected) in cases {
            assert!(
                (stage_frac(input) - expected).abs() < 1e-12,
                "stage_frac({input}) = {}",
                stage_frac(input)
            );
        }
        assert_eq!(stage_frac(0.01), 0.10600000000000001);
    }

    #[test]
    fn caption_boundaries_match_python() {
        assert_eq!(caption(0.0), "reading the ClientHello");
        assert_eq!(caption(0.21999999999999997), "reading the ClientHello");
        assert_eq!(caption(0.22), "splitting the server name");
        assert_eq!(caption(0.55), "opening the tunnel");
        assert_eq!(caption(0.8), "wiring the system proxy");
        assert_eq!(caption(1.0), "ready - fragmented handshakes on");
        assert_eq!(caption(f64::NAN), "ready - fragmented handshakes on");
    }

    #[test]
    fn detail_room_and_truncation_match_python() {
        assert_eq!(detail(0.0, None), "handshake  -  hello read");
        assert_eq!(
            detail(0.0, Some("  hello   world  ")),
            "handshake  -  hello read  |  hello world"
        );
        assert_eq!(
            detail(0.0, Some("hello\u{001c}world")),
            "handshake  -  hello read  |  hello world"
        );
        let long = "x".repeat(60);
        assert_eq!(
            detail(0.0, Some(&long)),
            "handshake  -  hello rea  |  xxxxxxxxxxxxxxxxxxxxxxx"
        );
        let mid = format!("note {}", "y".repeat(30));
        assert_eq!(
            detail(0.0, Some(&mid)),
            "note yyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"
        );
        let forty = "z".repeat(40);
        assert_eq!(detail(0.0, Some(&forty)), forty);

        assert_eq!(detail(0.22, None), "splitter  -  name in pieces");
        assert_eq!(detail(0.40, None), "log  -  attached  -  encrypted");
        assert_eq!(detail(0.55, None), "listener  -  loopback bound");
        assert_eq!(detail(0.70, None), "dns  -  DoH probed  -  primed");
        assert_eq!(detail(0.80, None), "system  -  Windows -> HookIP");
        assert_eq!(detail(1.0, None), "system  -  Windows -> HookIP");
        assert_eq!(
            detail(0.70, Some(&long)),
            "dns  -  DoH probed  -  |  xxxxxxxxxxxxxxxxxxxxxxxxx"
        );
    }

    #[test]
    fn render_has_exact_shape_and_content() {
        for step in -1..=30 {
            let frame = render(step, HOST, None);
            let lines: Vec<&str> = frame.split('\n').collect();
            assert_eq!(lines.len(), HEIGHT, "step={step}");
            for line in &lines {
                assert_eq!(line.chars().count(), WIDTH, "step={step}");
            }
        }
        let f0 = render(0, HOST, None);
        assert_eq!(
            f0.lines().next().unwrap(),
            "  |  HookIP  /  SNI fragmentation                               "
        );
        let f5 = render(5, HOST, None);
        assert!(f5.contains("\n  [####>.................]   23%"));
        assert!(f5.contains("  filter  \"a\" + \"pi.sc\" + ... (6 pieces)"));
        let f11 = render(11, HOST, None);
        assert!(f11.contains("\n  > splitting the server name"));
        assert!(f11.contains("    log  -  attached  -  encrypted"));
        let f12 = render(12, HOST, None);
        assert!(f12.contains("(split)"));
        let f23 = render(23, HOST, None);
        assert!(f23.contains("  > ready - fragmented handshakes on"));
        assert!(f23.contains("    proxy up  -  exclusions honoured  -  Stop restores it"));
        assert!(f23.contains("  filter  \"a\" + \"p\" + ... (22 pieces)  no name"));
        let f3 = render(3, HOST, Some("note text here"));
        assert!(f3.contains("    handshake  -  hello read  |  note text here"));
    }

    #[test]
    fn ffi_handles_null_small_and_invalid_inputs() {
        unsafe {
            let need = hookip_core_ascii_pieces(5, std::ptr::null(), 0, std::ptr::null_mut(), 0);
            assert_eq!(need, 27);
            let mut buf = vec![0u8; need as usize];
            assert_eq!(
                hookip_core_ascii_pieces(5, std::ptr::null(), 0, buf.as_mut_ptr(), buf.len()),
                need
            );
            assert_eq!(String::from_utf8(buf).unwrap(), pieces(5, HOST).join("\n"));
            let mut small = [0u8; 2];
            assert_eq!(
                hookip_core_ascii_pieces(5, std::ptr::null(), 0, small.as_mut_ptr(), small.len()),
                need
            );

            let bad = [0xffu8, 0xfe];
            assert_eq!(
                hookip_core_ascii_pieces(5, bad.as_ptr(), bad.len(), std::ptr::null_mut(), 0),
                -1
            );
            assert_eq!(
                hookip_core_ascii_render(5, bad.as_ptr(), bad.len(), std::ptr::null(), 0, std::ptr::null_mut(), 0),
                -1
            );

            let cap = (0.5f64).to_bits();
            let need = hookip_core_ascii_caption(cap, std::ptr::null_mut(), 0);
            assert_eq!(need, "splitting the server name".len() as i32);
            let mut cbuf = [0u8; 32];
            assert_eq!(
                hookip_core_ascii_caption(cap, cbuf.as_mut_ptr(), cbuf.len()),
                need
            );
            assert_eq!(&cbuf[..need as usize], b"splitting the server name");

            let extra = b"  hi   there ";
            let need = hookip_core_ascii_detail(
                (0.1f64).to_bits(),
                extra.as_ptr(),
                extra.len(),
                std::ptr::null_mut(),
                0,
            );
            let mut dbuf = vec![0u8; need as usize];
            hookip_core_ascii_detail(
                (0.1f64).to_bits(),
                extra.as_ptr(),
                extra.len(),
                dbuf.as_mut_ptr(),
                dbuf.len(),
            );
            assert_eq!(
                String::from_utf8(dbuf).unwrap(),
                "handshake  -  hello read  |  hi there"
            );

            let need = hookip_core_ascii_render(5, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null_mut(), 0);
            let expected = render(5, HOST, None);
            assert_eq!(need, expected.len() as i32);
            let mut rbuf = vec![0u8; need as usize];
            assert_eq!(
                hookip_core_ascii_render(5, std::ptr::null(), 0, std::ptr::null(), 0, rbuf.as_mut_ptr(), rbuf.len()),
                need
            );
            assert_eq!(String::from_utf8(rbuf).unwrap(), expected);
        }
    }
}
