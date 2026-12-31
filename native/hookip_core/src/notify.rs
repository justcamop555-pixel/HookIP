//! Port of the pure toast-notification helpers in `hookip/notify.py`:
//! XML escaping, suppression-reason text and the recorded PowerShell
//! payload. The Python module still owns registry writes and spawning.

use crate::{input_bytes, write_out};

/// Strip XML 1.0-invalid code points, then XML-escape exactly as notify.py.
pub fn esc(s: &str) -> String {
    let mut cleaned = String::with_capacity(s.len());
    for c in s.chars() {
        let o = c as u32;
        let ok = c == '\t'
            || c == '\n'
            || c == '\r'
            || (0x20..=0xD7FF).contains(&o)
            || (0xE000..=0xFFFD).contains(&o)
            || o >= 0x10000;
        if ok {
            cleaned.push(c);
        }
    }
    let mut out = String::with_capacity(cleaned.len());
    for c in cleaned.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn state_reason(state: i32) -> &'static str {
    if state == 6 {
        return "Focus Assist / quiet hours are on in Windows — notifications \
                are hidden until they turn off";
    }
    if (1..=4).contains(&state) {
        return "Windows is suppressing notifications right now \
                (full-screen app, presentation mode or locked screen)";
    }
    ""
}

/// Build the exact PowerShell toast script. `expiration` is the already
/// formatted minute value (empty when no expiry is requested).
pub fn toast_script(
    title: &str,
    message: &str,
    expiration: &str,
    aumid: &str,
    silent: bool,
) -> String {
    let expiration_line = if expiration.is_empty() {
        String::new()
    } else {
        format!(
            "$toast.ExpirationTime = [System.DateTimeOffset]::Now.\
             AddMinutes({expiration})\n"
        )
    };
    let audio = if silent {
        "<audio silent=\"true\"/>"
    } else {
        "<audio src=\"ms-winsoundevent:Notification.Default\"/>"
    };
    format!(
        "\n$ErrorActionPreference = 'Stop'\n\
         try {{\n\
         [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\n\
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null\n\
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument\n\
         $xml.LoadXml('<toast activationType=\"protocol\" launch=\"hookip:show\" scenario=\"default\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual>{}</toast>')\n\
         $toast = New-Object Windows.UI.Notifications.ToastNotification $xml\n\
         {}\
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{}').Show($toast)\n\
         exit 0\n\
         }} catch {{\n\
         exit 1\n\
         }}\n",
        esc(title),
        esc(message),
        audio,
        expiration_line,
        aumid
    )
}

fn read_str<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    let bytes = unsafe { input_bytes(ptr, len) }?;
    std::str::from_utf8(bytes).ok()
}

/// Escaped XML text via the crate buffer protocol; -1 on invalid input.
///
/// # Safety
/// `text` must be readable for `len` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_notify_esc(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let s = match read_str(text, len) {
        Some(s) => s,
        None => return -1,
    };
    write_out(out, cap, esc(s).as_bytes())
}

/// Human reason for a `QUERY_USER_NOTIFICATION_STATE` value via the
/// crate buffer protocol.
#[no_mangle]
pub extern "C" fn hookip_core_notify_state_reason(
    state: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let reason = state_reason(state);
    unsafe { write_out(out, cap, reason.as_bytes()) }
}

/// Toast script via the crate buffer protocol; -1 on invalid UTF-8.
///
/// # Safety
/// Every input pointer must be readable for its stated length when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_notify_script(
    title: *const u8,
    title_len: usize,
    message: *const u8,
    message_len: usize,
    expiration: *const u8,
    expiration_len: usize,
    aumid: *const u8,
    aumid_len: usize,
    silent: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let title_s = match read_str(title, title_len) {
        Some(s) => s,
        None => return -1,
    };
    let message_s = match read_str(message, message_len) {
        Some(s) => s,
        None => return -1,
    };
    let exp_s = match read_str(expiration, expiration_len) {
        Some(s) => s,
        None => return -1,
    };
    let aumid_s = match read_str(aumid, aumid_len) {
        Some(s) => s,
        None => return -1,
    };
    let script = toast_script(title_s, message_s, exp_s, aumid_s, silent != 0);
    write_out(out, cap, script.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_matches_notify_contract() {
        assert_eq!(
            esc("a&b<c>d'e\u{0}\u{1}\t\n\r"),
            "a&amp;b&lt;c&gt;d&apos;e\t\n\r"
        );
        assert_eq!(esc("ok\u{FFFE}x"), "okx");
    }

    #[test]
    fn state_reasons_match_wording() {
        assert!(state_reason(6).contains("Focus Assist"));
        assert!(state_reason(2).contains("suppressing"));
        assert!(state_reason(4).contains("suppressing"));
        assert_eq!(state_reason(5), "");
        assert_eq!(state_reason(0), "");
    }

    #[test]
    fn script_contains_xml_and_transport_shape() {
        let ps = toast_script("T", "M", "5.0", "HookIP.Desktop", true);
        assert!(ps.starts_with("\n$ErrorActionPreference = 'Stop'\n"));
        assert!(ps.contains("<text>T</text><text>M</text>"));
        assert!(ps.contains("<audio silent=\"true\"/>"));
        assert!(ps.contains("AddMinutes(5.0)\n"));
        assert!(ps.contains("CreateToastNotifier('HookIP.Desktop').Show($toast)"));
        assert!(ps.contains("} catch {\nexit 1\n}\n"));
        let plain = toast_script("T", "M", "", "A", false);
        assert!(!plain.contains("ExpirationTime"));
        assert!(plain.contains("ms-winsoundevent:Notification.Default"));
    }

    #[test]
    fn ffi_edges_do_not_panic() {
        unsafe {
            assert_eq!(
                hookip_core_notify_esc(std::ptr::null(), 2, std::ptr::null_mut(), 0),
                -1
            );
            let mut small = [0u8; 3];
            let data = b"a&b";
            let need = hookip_core_notify_esc(
                data.as_ptr(),
                data.len(),
                small.as_mut_ptr(),
                small.len(),
            );
            assert_eq!(need, 7);
            assert_eq!(state_reason(6).len() as i32,
                       hookip_core_notify_state_reason(6, std::ptr::null_mut(), 0));
        }
    }
}
