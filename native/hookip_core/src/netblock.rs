//! Port of the pure `netsh wlan show interfaces` parser in
//! `hookip/netblock.py` (`_read_wlan`'s parsing half).

use crate::{input_bytes, json_escape, py_splitlines, py_strip, write_out};

pub struct WlanInfo {
    pub state: String,
    pub radio: String,
}

/// `None` means the text had no `State` key (no wlan adapter output).
pub fn parse_wlan(text: &str) -> Option<WlanInfo> {
    if !text.to_lowercase().contains("state") {
        return None;
    }
    let mut state = String::new();
    let mut radio_parts: Vec<String> = Vec::new();
    let mut in_radio = false;
    for line in py_splitlines(text) {
        let stripped = py_strip(&line);
        if stripped.is_empty() {
            in_radio = false;
            continue;
        }
        if let Some(idx) = line.find(':') {
            let key = &line[..idx];
            let val = &line[idx + 1..];
            let key_s = py_strip(key);
            if !key_s.is_empty() {
                let k = key_s.to_lowercase();
                in_radio = k == "radio status";
                if k == "state" {
                    state = py_strip(val).to_lowercase();
                } else if in_radio {
                    radio_parts.push(py_strip(val).to_lowercase());
                }
                continue;
            }
        }
        if in_radio {
            radio_parts.push(stripped.to_lowercase());
        } else {
            in_radio = false;
        }
    }
    let radio = radio_parts
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    Some(WlanInfo { state, radio })
}

fn parse_json(text: &str) -> String {
    match parse_wlan(text) {
        None => "{\"present\":false}".to_string(),
        Some(info) => {
            let mut out = String::from("{\"present\":true,\"state\":");
            json_escape(&info.state, &mut out);
            out.push_str(",\"radio\":");
            json_escape(&info.radio, &mut out);
            out.push('}');
            out
        }
    }
}

/// JSON result: `{"present":false}` or
/// `{"present":true,"state":"...","radio":"..."}`. -1 on invalid pointer or
/// invalid UTF-8.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_netblock_parse_wlan(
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
    fn parses_wrapped_radio_status_and_state() {
        let text = "    Name                   : Wi-Fi\n\
                    \x20   State                  : disconnected\n\
                    \x20   Radio status           : Hardware On\n\
                    \x20                            Software Off\n\
                    \x20   Hosted network status  : Not available\n";
        let got = parse_wlan(text).unwrap();
        assert_eq!(got.state, "disconnected");
        assert_eq!(got.radio, "hardware on software off");
    }

    #[test]
    fn blank_line_ends_radio_continuation_and_missing_state_is_none() {
        let text = "State : connected\nRadio status : Hardware On\n\nNot a key\n";
        let got = parse_wlan(text).unwrap();
        assert_eq!(got.state, "connected");
        assert_eq!(got.radio, "hardware on");
        assert!(parse_wlan("no adapter here").is_none());
        let lower = parse_wlan("state : connected").unwrap();
        assert_eq!(lower.state, "connected");
    }

    #[test]
    fn ffi_edges_do_not_panic() {
        unsafe {
            assert_eq!(
                hookip_core_netblock_parse_wlan(
                    std::ptr::null(),
                    4,
                    std::ptr::null_mut(),
                    0
                ),
                -1
            );
            let data = b"State : connected\n";
            let need = hookip_core_netblock_parse_wlan(
                data.as_ptr(),
                data.len(),
                std::ptr::null_mut(),
                0
            );
            assert!(need > 0);
            let mut buf = [0u8; 160];
            let n = hookip_core_netblock_parse_wlan(
                data.as_ptr(),
                data.len(),
                buf.as_mut_ptr(),
                buf.len(),
            );
            assert_eq!(n, need);
            let payload = std::str::from_utf8(&buf[..n as usize]).unwrap();
            assert_eq!(
                payload,
                "{\"present\":true,\"state\":\"connected\",\"radio\":\"\"}"
            );
        }
    }
}
