//! Port of `hookip/netif.py` `_kind(iftype, name)`.

pub const IF_TYPE_ETHERNET_CSMACD: i32 = 6;
pub const IF_TYPE_IEEE80211: i32 = 71;
pub const IF_TYPE_TUNNEL: i32 = 131;
pub const IF_TYPE_PPP: i32 = 23;
pub const IF_TYPE_LOOPBACK: i32 = 24;

pub const VIRTUAL_MARKERS: &[&str] = &[
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "loopback",
    "tap-",
    "tun",
    "wireguard",
    "wintun",
    "warp",
    "tailscale",
    "zerotier",
    "openvpn",
    "vpn",
];

/// Classify an adapter into "Loopback" / "VPN" / "Wi-Fi" / "Ethernet" /
/// "Other", exactly in the Python precedence order.
pub fn kind(iftype: i32, name: &str) -> &'static str {
    let low = name.to_lowercase();
    if iftype == IF_TYPE_LOOPBACK {
        return "Loopback";
    }
    if VIRTUAL_MARKERS.iter().any(|m| low.contains(m)) {
        return "VPN";
    }
    if iftype == IF_TYPE_IEEE80211 {
        return "Wi-Fi";
    }
    if iftype == IF_TYPE_TUNNEL || iftype == IF_TYPE_PPP {
        return "VPN";
    }
    if iftype == IF_TYPE_ETHERNET_CSMACD {
        return "Ethernet";
    }
    "Other"
}

/// Netif kind export. Writes the UTF-8 kind string and returns its byte count,
/// or the required size when `out` is null/too small, or -1 for a null `name`
/// pointer with non-zero length. Invalid UTF-8 in `name` is tolerated via
/// lossy decoding.
///
/// # Safety
/// `name` and `out` must be valid for their stated lengths when non-null.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_netif_kind(
    iftype: i32,
    name: *const u8,
    name_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let bytes = match crate::input_bytes(name, name_len) {
        Some(b) => b,
        None => return -1,
    };
    let name_str = String::from_utf8_lossy(bytes);
    let k = kind(iftype, name_str.as_ref());
    crate::write_out(out, cap, k.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_matches_python_reference() {
        let cases: &[(i32, &str, &str)] = &[
            (6, "Ethernet", "Ethernet"),
            (71, "Wi-Fi", "Wi-Fi"),
            (131, "x", "VPN"),
            (23, "x", "VPN"),
            (24, "Wi-Fi", "Loopback"),
            (6, "vEthernet (Default Switch)", "VPN"),
            (71, "Hyper-V Virtual", "VPN"),
            (6, "TAP-Windows", "VPN"),
            (6, "Tunnel", "VPN"),
            (6, "WireGuard Tunnel", "VPN"),
            (6, "My VPN", "VPN"),
            (1, "loopback", "VPN"),
            (6, "", "Ethernet"),
            (1, "", "Other"),
            (1, "tailscale0", "VPN"),
            (71, "Intel(R) Wi-Fi 6 AX201 160MHz", "Wi-Fi"),
            (6, "Realtek PCIe GbE Family Controller", "Ethernet"),
        ];
        for &(iftype, name, expected) in cases {
            assert_eq!(kind(iftype, name), expected, "iftype={iftype} name={name:?}");
        }
    }

    #[test]
    fn ffi_handles_null_invalid_and_small_buffers() {
        unsafe {
            let need = hookip_core_netif_kind(71, std::ptr::null(), 0, std::ptr::null_mut(), 0);
            assert_eq!(need, 5);
            let mut buf = [0u8; 2];
            assert_eq!(
                hookip_core_netif_kind(71, std::ptr::null(), 0, buf.as_mut_ptr(), buf.len()),
                5
            );
            let mut big = [0u8; 16];
            let n = hookip_core_netif_kind(71, std::ptr::null(), 0, big.as_mut_ptr(), big.len());
            assert_eq!(&big[..n as usize], b"Wi-Fi");

            let name = b"vEthernet (Default Switch)";
            let n = hookip_core_netif_kind(6, name.as_ptr(), name.len(), big.as_mut_ptr(), big.len());
            assert_eq!(&big[..n as usize], b"VPN");

            let bad = [0xffu8, 0xfe];
            let n = hookip_core_netif_kind(6, bad.as_ptr(), bad.len(), big.as_mut_ptr(), big.len());
            assert_eq!(&big[..n as usize], b"Ethernet");

            assert_eq!(
                hookip_core_netif_kind(6, std::ptr::null(), 3, std::ptr::null_mut(), 0),
                -1
            );
        }
    }
}
