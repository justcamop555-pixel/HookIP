//! Port of the pure parser in `hookip/faq.py`.

use crate::{input_bytes, json_escape, py_rstrip, py_splitlines, py_strip, write_out};

fn is_rule(line: &str) -> bool {
    let s = py_strip(line);
    s.chars().count() >= 8 && s.chars().all(|c| c == '=')
}

pub fn parse(text: &str) -> Vec<(String, Vec<String>)> {
    let mut entries: Vec<(String, Vec<String>)> = Vec::new();
    let mut pending = String::new();
    let mut answer_open = false;
    for raw in py_splitlines(text) {
        let line = py_rstrip(&raw);
        let stripped = py_strip(line);
        if stripped.is_empty() || is_rule(line) {
            pending.clear();
            answer_open = false;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if !entries.is_empty() && pending.is_empty() && answer_open {
                if let Some(last) = entries.last_mut() {
                    last.1.push(stripped.to_string());
                }
            }
            continue;
        }
        if pending.is_empty() {
            pending.push_str(stripped);
        } else {
            pending.push(' ');
            pending.push_str(stripped);
        }
        answer_open = false;
        if pending.ends_with('?') {
            let q = std::mem::take(&mut pending);
            entries.push((q, Vec::new()));
            answer_open = true;
        }
    }
    entries.into_iter().filter(|(_, a)| !a.is_empty()).collect()
}

fn parse_json(text: &str) -> String {
    let entries = parse(text);
    let mut out = String::from("[");
    for (i, (q, answers)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('[');
        json_escape(q, &mut out);
        out.push_str(",[");
        for (j, a) in answers.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            json_escape(a, &mut out);
        }
        out.push_str("]]");
    }
    out.push(']');
    out
}

/// JSON array of `[question, [answer lines]]` entries. -1 on invalid UTF-8
/// pointer input.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_faq_parse(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match input_bytes(text, len) {
        Some(b) => b,
        None => return -1,
    };
    let s = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let payload = parse_json(s);
    write_out(out, cap, payload.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wrapped_questions_and_drops_banners() {
        let text = "==========\nA TITLE\n\nWHY DOES X\nHAPPEN?\n  answer\n\n\
                    NEXT?\n\tbullet\n\nNO ANSWER?\n";
        let got = parse(text);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "WHY DOES X HAPPEN?");
        assert_eq!(got[0].1, vec!["answer"]);
        assert_eq!(got[1].0, "NEXT?");
        assert_eq!(got[1].1, vec!["bullet"]);
    }

    #[test]
    fn handles_empty_rules_and_exotic_line_breaks() {
        assert!(parse("").is_empty());
        assert!(parse("  \n\n===\n").is_empty());
        let got = parse("Q?\u{1c}  A\u{2028}  B\u{85}");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "Q?");
        assert_eq!(got[0].1, vec!["A", "B"]);
        let got2 = parse("TITLE\r\n\r\nQ?\r\n  ans\r\n");
        assert_eq!(got2, vec![("Q?".to_string(), vec!["ans".to_string()])]);
        // A blank line closes the answer: an indented stray after it is not
        // glued onto the previous answer.
        assert_eq!(
            parse("Q?\n  a\n\n  b\n"),
            vec![("Q?".to_string(), vec!["a".to_string()])]
        );
    }

    #[test]
    fn json_output_and_ffi_edges() {
        let json = parse_json("Q?\n  say \"hi\"\\\n");
        assert_eq!(json, "[[\"Q?\",[\"say \\\"hi\\\"\\\\\"]]]");
        unsafe {
            assert_eq!(
                hookip_core_faq_parse(std::ptr::null(), 3, std::ptr::null_mut(), 0),
                -1
            );
            let data = b"Q?\n  A\n";
            let need = hookip_core_faq_parse(
                data.as_ptr(),
                data.len(),
                std::ptr::null_mut(),
                0,
            );
            assert!(need > 0);
        }
    }
}
