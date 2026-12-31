"""The pure-logic Rust core (HookIPCore.dll) and its Python fallbacks.

Covers directlist, asciiart, hotpath, netif, dnsmsg, faq, tzinfo, netblock,
uwp and the update checker: the Rust path must be byte-for-byte equal to the
Python reference, must actually serve the public wrappers when loaded, and
must fall back cleanly when the helper is absent, disabled or raises. Also
guards the build contract and the export lists.
"""
import os
import random
import re
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import (asciiart, diagui, diagupload, directlist, dnsmsg,  # noqa: E402
                    faq, fwblock, hotpath, netblock, netif, notify, perf,
                    proxy, reach, rustcore, tzinfo, uwp)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def _core_stale_paths():
    src = os.path.join(ROOT, "native", "hookip_core", "src")
    files = [os.path.join(src, n) for n in sorted(os.listdir(src))
             if n.endswith(".rs")] if os.path.isdir(src) else []
    files += [
        os.path.join(ROOT, "native", "hookip_core", "Cargo.toml"),
        os.path.join(ROOT, "native", "hookip_core", "Cargo.lock"),
        os.path.join(ROOT, "packaging", "build_core.bat"),
    ]
    return [p for p in files if os.path.isfile(p)]


def _core_is_stale():
    out = os.path.join(ROOT, "native", "build", "HookIPCore.dll")
    srcs = _core_stale_paths()
    if not os.path.isfile(out) or not srcs:
        return True
    try:
        out_m = os.path.getmtime(out)
        # xcopy /D treats an equal timestamp as up to date, so equality is
        # NOT stale here (otherwise the suite asks for a rebuild that the
        # build script correctly skips, then still calls it stale).
        return max(os.path.getmtime(p) for p in srcs) > out_m
    except OSError:
        return True


def _cargo_exe():
    """Cargo executable with the same fallback the build script uses."""
    found = shutil.which("cargo")
    if found:
        return found
    bases = [os.environ.get("CARGO_HOME", ""),
             os.path.join(os.path.expanduser("~"), ".cargo")]
    exe = "cargo.exe" if os.name == "nt" else "cargo"
    for base in bases:
        if base:
            cand = os.path.join(base, "bin", exe)
            if os.path.isfile(cand):
                return cand
    return "cargo"


def _build_contract():
    with open(os.path.join(ROOT, "packaging", "build_core.bat"),
              encoding="utf-8", errors="replace") as fh:
        bat = fh.read()
    with open(os.path.join(ROOT, "packaging", "build_exe.bat"),
              encoding="utf-8", errors="replace") as fh:
        exe = fh.read()
    check("rust core build: incremental skip is supported",
          "already up to date" in bat and "force" in bat, "")
    check("rust core build: Rust tests run during the build",
          "cargo test --offline" in bat, "")
    check("rust core build: cargo uses an explicit target dir offline",
          '--target-dir "%RUSTDIR%\\target"' in bat
          and 'set "CARGO_TARGET_DIR="' in bat
          and 'set "CARGO_BUILD_TARGET="' in bat
          and "cargo build --release --offline" in bat, "")
    check("rust core build: stale DLL is deleted before compiling",
          'del /q "%DLL%"' in bat
          and 'if exist "%DLL%" (' in bat, "")
    check("rust core build: a locked stale DLL aborts the build",
          "cannot remove the stale" in bat, "")
    with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8",
              errors="replace") as fh:
        ignore = fh.read()
    check("rust core build: target tree and stray root DLL are gitignored",
          "native/hookip_core/target/" in ignore
          and "/HookIPCore.dll" in ignore, "")
    check("rust core build: the DLL is copied under the shipping name",
          'copy /y "%RUSTDIR%\\target\\release\\hookip_core.dll" "%DLL%"'
          in bat, "")
    check("rust core build: editing the script triggers a rebuild",
          'call :newer_than_out "%~f0"' in bat, "")
    check("rust core build: build_exe calls the core build and checks its "
          "exports",
          "call packaging\\build_core.bat" in exe
          and 'call :core_manifest_check "native\\build\\HookIPCore.dll"'
          in exe
          and "--add-binary \"native\\build\\HookIPCore.dll;assets\"" in exe,
          "")


def _rebuild_if_stale():
    if not _core_is_stale():
        return "", True
    try:
        proc = subprocess.run(
            ["cmd", "/c", os.path.join(ROOT, "packaging", "build_core.bat")],
            capture_output=True, text=True, timeout=300, cwd=ROOT)
        out = (proc.stdout or "")[-400:] + (proc.stderr or "")[-200:]
        return out, proc.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:   # noqa: BLE001
        return f"{type(exc).__name__}: {exc}", False


def _export_contract():
    expected = {
        "hookip_core_abi",
        "hookip_core_direct_matches",
        "hookip_core_direct_host",
        "hookip_core_direct_pac_rules",
        "hookip_core_ascii_pieces",
        "hookip_core_ascii_caption",
        "hookip_core_ascii_detail",
        "hookip_core_ascii_render",
        "hookip_core_max_piece_hostname",
        "hookip_core_pieces_carry_hostname",
        "hookip_core_slices_check",
        "hookip_core_netif_kind",
        "hookip_core_dnsmsg_is_truncated",
        "hookip_core_dnsmsg_response_matches",
        "hookip_core_dnsmsg_parse_response",
        "hookip_core_faq_parse",
        "hookip_core_tzinfo_label",
        "hookip_core_tzinfo_fmt_offset",
        "hookip_core_netblock_parse_wlan",
        "hookip_core_uwp_parse_exemptions",
        "hookip_core_uwp_parse_packages",
        "hookip_core_uwp_is_os_package",
        "hookip_core_uwp_describe",
        "hookip_core_uwp_advice",
        "hookip_core_update_ver_tuple",
        "hookip_core_update_rule",
        "hookip_core_update_release",
        "hookip_core_update_check",
        "hookip_core_reach_classify",
        "hookip_core_reach_looks_html",
        "hookip_core_reach_to_self",
        "hookip_core_notify_esc",
        "hookip_core_notify_state_reason",
        "hookip_core_notify_script",
        "hookip_core_perf_plan",
        "hookip_core_proxy_norm_domain",
        "hookip_core_proxy_is_loopback",
        "hookip_core_proxy_catchall",
        "hookip_core_proxy_shexp_match",
        "hookip_core_proxy_upstream_target",
        "hookip_core_proxy_upstream_field_error",
        "hookip_core_proxy_masked_up",
        "hookip_core_proxy_host_header",
        "hookip_core_proxy_link_local",
        "hookip_core_proxy_ipv6_only",
        "hookip_core_proxy_parse_hostport",
        "hookip_core_proxy_split_abs_target",
        "hookip_core_proxy_valid_authority_host",
        "hookip_core_proxy_is_ip_literal",
        "hookip_core_proxy_host_flags",
        "hookip_core_fw_port_scope_has",
        "hookip_core_fw_rule_scope",
        "hookip_core_fw_allow_covers",
        "hookip_core_fw_rule_profile_hit",
        "hookip_core_fw_out_block_on_active",
        "hookip_core_fw_is_python_exe",
        "hookip_core_fw_ps_quote",
        "hookip_core_diag_is_self_report",
        "hookip_core_diag_is_blocking",
        "hookip_core_diag_clip_context",
        "hookip_core_diag_repeat_key",
        "hookip_core_diag_failure_text",
    }
    with open(os.path.join(ROOT, "hookip", "rustcore.py"),
              encoding="utf-8", errors="replace") as fh:
        bridge = fh.read()
    bridged = set(re.findall(r"dll\.(hookip_core_\w+)", bridge))
    check("rust core: the bridge configures every export",
          bridged == expected,
          f"missing={sorted(expected - bridged)} extra={sorted(bridged - expected)}")

    src_dir = os.path.join(ROOT, "native", "hookip_core", "src")
    rust = set()
    for name in sorted(os.listdir(src_dir)):
        if not name.endswith(".rs"):
            continue
        with open(os.path.join(src_dir, name), encoding="utf-8",
                  errors="replace") as fh:
            txt = fh.read()
        for m in re.finditer(
                r"#\[no_mangle\][\s\S]{0,120}?pub\s+(?:unsafe\s+)?extern\s+"
                r"\"C\"\s+fn\s+(hookip_core_\w+)", txt):
            rust.add(m.group(1))
    check("rust core: Rust exports exactly the bridge's list",
          rust == expected,
          f"missing={sorted(expected - rust)} extra={sorted(rust - expected)}")

    with open(os.path.join(ROOT, "packaging", "build_exe.bat"),
              encoding="utf-8", errors="replace") as fh:
        exe = fh.read()
    label = re.search(r"(?m)^:core_manifest_check\s*$", exe)
    end_label = re.search(r"(?m)^:find_dumpbin_dir_local\s*$", exe)
    block = (exe[label.start():end_label.start()]
             if label and end_label and end_label.start() > label.start()
             else "")
    loop = re.search(r"for %%c in \((.*?)\) do \(", block, re.S)
    listed = (set(re.findall(r"hookip_core_[a-z0-9_]+", loop.group(1)))
              if loop else set())
    check("rust core: build_exe checks every core export",
          listed == expected,
          f"missing={sorted(expected - listed)} extra={sorted(listed - expected)}")


def _directlist_parity():
    hosts = [
        "",
        "deepai.org",
        "DeepAI.org",
        "api.deepai.org",
        "https://user@API.DeepAI.org:443/path",
        "deepai.org.",
        "deepai.org..",
        "  DEEPAI.ORG  ",
        "foo.deepai.org:8080",
        "sub.deepai.org:443.",
        "deepai.org:abc",
        "deepai.org:\u0664\u0664",
        "deepai.org:\u00b2",
        "deepai.org:\u00bd",
        "deepai.org:\u2167",
        "\u001cDEEPAI.ORG\u001d",
        "evil-deepai.org",
        "notdeepai.org",
        "deepai.org.evil.example",
        "deepai-code-downloads.kmbaragona.workers.dev",
        "x.deepai-code-downloads.kmbaragona.workers.dev",
        "https://a@b@c.deepai.org:80/x",
        "[::1]:443",
        "[2001:db8::1]:443",
        "a:b",
        None,
        0,
        ["deepai.org"],
    ]
    bad_host = []
    for h in hosts:
        py_h = directlist._host_py(h)
        norm = str(h or "")
        try:
            rx_h = rustcore.direct_host(norm)
        except Exception as exc:      # noqa: BLE001
            rx_h = f"EXC {exc}"
        if rx_h != py_h or directlist._host(h) != py_h:
            bad_host.append((h, py_h, rx_h, directlist._host(h)))
    check("rust core: directlist._host matches Python on every shape",
          not bad_host, str(bad_host[:3]))

    bad_match = []
    for h in hosts:
        py_m = directlist._matches_py(h)
        norm = str(h or "")
        rx_m = rustcore.direct_matches(norm)
        if rx_m != py_m or directlist.matches(h) != py_m:
            bad_match.append((h, py_m, rx_m, directlist.matches(h)))
    check("rust core: directlist.matches matches Python on every shape",
          not bad_match, str(bad_match[:3]))
    check("rust core: pac rules and patterns match Python",
          directlist.pac_rules() == directlist._pac_rules_py()
          and directlist.patterns() == list(
              directlist.ALWAYS_DIRECT_SUFFIXES), "")

    # PROVE the public wrapper really used Rust, not the fallback.
    saved_host, saved_match = directlist._host_py, directlist._matches_py
    saved_pac = directlist._pac_rules_py
    expected_pac = list(saved_pac())

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        directlist._host_py = _boom
        directlist._matches_py = _boom
        directlist._pac_rules_py = _boom
        used = (directlist._host("https://API.DeepAI.org:443/x")
                == "api.deepai.org"
                and directlist.matches("API.DeepAI.org") is True
                and directlist.matches("notdeepai.org") is False
                and directlist.pac_rules() == expected_pac)
    finally:
        (directlist._host_py, directlist._matches_py,
         directlist._pac_rules_py) = saved_host, saved_match, saved_pac
    check("rust core: directlist public calls (incl. pac_rules) are served "
          "by Rust", used, "")


def _ascii_parity():
    hosts = [asciiart.HOST, "a", "ab", "api.school.example.edu",
             "\u00fc\u00f1\u00ee.\u00e7\u00f8de.example", "x" * 80,
             "", "x\ny", "x\ry", "x\u2028y", "a\tb"]
    bad_p = []
    for host in hosts:
        for k in (-3, 0, 1, 5, 10, 21, 22, 40, 70000):
            py = asciiart._pieces_py(k, host)
            if asciiart.pieces(k, host) != py:
                bad_p.append(("wrapper", k, host))
            rx = rustcore.ascii_pieces(k, host)
            if host in ("", "x\ny", "x\ry"):
                if rx is not None:
                    bad_p.append(("unsafe-delimiter", k, host, rx))
            elif rx != py:
                bad_p.append(("rust", k, host, py, rx))
    check("rust core: asciiart.pieces matches Python and guards delimiters",
          not bad_p, str(bad_p[:3]))

    fracs = [-1.0, 0.0, 0.21999999999999997, 0.22, 0.4, 0.55, 0.8,
             0.999999, 1.0, 1.5, float("nan"), float("inf"),
             float("-inf")]
    bad_cap = [(f, asciiart._caption_py(f), rustcore.ascii_caption(f))
               for f in fracs
               if asciiart.caption(f) != asciiart._caption_py(f)
               or rustcore.ascii_caption(f) != asciiart._caption_py(f)]
    check("rust core: asciiart.caption matches Python including NaN/Inf",
          not bad_cap, str(bad_cap[:3]))

    extras = [None, "", "  hello   world  ", "x" * 60,
              "note " + "y" * 30, "z" * 40, "a\u001cb", 0, 5, ["a"]]
    bad_det = []
    for frac in fracs:
        for extra in extras:
            py = asciiart._detail_py(frac, extra)
            got = asciiart.detail(frac, extra)
            rx = rustcore.ascii_detail(frac, str(extra or ""))
            if got != py or rx != py:
                bad_det.append((frac, extra, py, got, rx))
    check("rust core: asciiart.detail matches Python", not bad_det,
          str(bad_det[:2]))

    steps = [-2, -1, 0, 1, 5, 11, 12, 23, 24, 30, 100000]
    r_extras = [None, "", "note text here", 0, 5, ["a"]]
    bad_r = []
    for step in steps:
        for host in hosts:
            for extra in r_extras:
                py = asciiart._render_py(step, host, extra)
                got = asciiart.render(step, host, extra)
                rx = rustcore.ascii_render(step, host, str(extra or ""))
                if got != py or rx != py:
                    bad_r.append((step, host, extra))
                lines = got.split("\n")
                if (len(lines) != asciiart.HEIGHT
                        or any(len(ln) != asciiart.WIDTH for ln in lines)):
                    bad_r.append(("shape", step, host, len(lines)))
                    break
    check("rust core: asciiart.render matches Python across frames/hosts",
          not bad_r, str(bad_r[:3]))

    # Non-integer step and odd host types fall back to Python unchanged.
    check("rust core: asciiart non-integer step still uses Python semantics",
          asciiart.render(1.5) == asciiart._render_py(1.5), "")
    # Only real numbers take the Rust float path: a numeric string must
    # raise the same TypeError the pure-Python comparison raises.
    bad_str = []
    for fn_py, fn_pub, args in (
            (asciiart._caption_py, asciiart.caption, ("0.5",)),
            (asciiart._detail_py, asciiart.detail, ("0.0", "x"))):
        try:
            fn_py(*args)
            py_kind = "ok"
        except Exception as exc:      # noqa: BLE001
            py_kind = type(exc).__name__
        try:
            fn_pub(*args)
            pub_kind = "ok"
        except Exception as exc:      # noqa: BLE001
            pub_kind = type(exc).__name__
        if py_kind != pub_kind:
            bad_str.append((args, py_kind, pub_kind))
    check("rust core: asciiart half-float coercion stays a Python TypeError",
          not bad_str, str(bad_str))

    saved = (asciiart._pieces_py, asciiart._caption_py,
             asciiart._detail_py, asciiart._render_py)

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        asciiart._pieces_py = _boom
        asciiart._caption_py = _boom
        asciiart._detail_py = _boom
        asciiart._render_py = _boom
        used = (asciiart.pieces(5) == ["a", "pi.sc", "hoo", "l.ex", "ampl",
                                       "e.edu"]
                and asciiart.caption(0.5) == "splitting the server name"
                and asciiart.detail(0.0, "hi").startswith("handshake")
                and asciiart.render(5).count("\n") == asciiart.HEIGHT - 1)
    finally:
        (asciiart._pieces_py, asciiart._caption_py,
         asciiart._detail_py, asciiart._render_py) = saved
    check("rust core: asciiart public calls are served by Rust", used, "")


def _hotpath_parity():
    rnd = random.Random(0xC0DE)
    bad_max = []
    bad_carry = []
    for _ in range(120):
        n = rnd.randrange(0, 12)
        lens = [rnd.randint(-4, 25) for _ in range(n)]
        start = rnd.randint(-10, 120)
        end = start + rnd.randint(-5, 60)
        py_max = hotpath._max_piece_py(lens, start, end)
        rx_max = rustcore.max_piece_hostname(lens, start, end)
        if hotpath.max_piece_in_hostname(lens, start, end) != py_max \
                or rx_max != py_max:
            bad_max.append((lens, start, end, py_max, rx_max))
        py_carry = hotpath._pieces_carry_py(lens, start, end)
        rx_carry = rustcore.pieces_carry_hostname(lens, start, end)
        if hotpath.pieces_carry_hostname(lens, start, end) != py_carry \
                or rx_carry != py_carry:
            bad_carry.append((lens, start, end, py_carry, rx_carry))
    check("rust core: hotpath.max_piece_in_hostname matches Python",
          not bad_max, str(bad_max[:2]))
    check("rust core: hotpath.pieces_carry_hostname matches Python",
          not bad_carry, str(bad_carry[:2]))

    data = b"abcdefghij"
    plans = [
        ([0, 3], [3, 7]),
        ([0, 10], [10]),
        ([0, 0], [3, 7]),
        ([], []),
        ([0, 5], [4, 5]),
        ([0, 6], [2, 4]),
        ([0, 8], [3, 3]),
        ([0, 9], [2, 3]),
        ([0], [0]),
        ([0], [-1]),
        ([1], [9]),
        ([0], [11]),
        ([0, 2, 5], [2, 3]),          # zip stops at the shorter array
        ([0, 2], [2]),
        ([1 << 40], [10]),
    ]
    bad_sl = []
    for offs, lens in plans:
        try:
            py = hotpath._slices_of_py(data, offs, lens)
            py_err = None
        except Exception as exc:      # noqa: BLE001
            py, py_err = None, type(exc).__name__
        try:
            got = hotpath.slices_of(data, offs, lens)
            got_err = None
        except Exception as exc:      # noqa: BLE001
            got, got_err = None, type(exc).__name__
        if (py, py_err) != (got, got_err):
            bad_sl.append((offs, lens, py, py_err, got, got_err))
    check("rust core: hotpath.slices_of matches Python on valid/bad plans",
          not bad_sl, str(bad_sl[:2]))
    check("rust core: slices_of accepts empty data only with an empty plan",
          hotpath.slices_of(b"", [], []) == [], "")

    # Malformed lengths keep the historical Python fallback semantics:
    # int() coercion, and a negative size can move pos backwards.
    weird_lengths = [
        ([2.5], 0, 3, 2),
        (["3"], 0, 3, 3),
        ([1, 1, 1, 1, 1, 5, 2, -11, 9], 0, 10, 9),
    ]
    bad_weird = []
    for lens, start, end, want in weird_lengths:
        py_v = hotpath._max_piece_py(lens, start, end)
        pub_v = hotpath.max_piece_in_hostname(lens, start, end)
        if py_v != want or pub_v != want:
            bad_weird.append((lens, start, end, want, py_v, pub_v))
    check("rust core: hotpath malformed-length fallback semantics preserved",
          not bad_weird, str(bad_weird))

    # Bytearray data and non-int offsets must fall back without changing type
    # or error semantics. Equality alone cannot prove the type (bytearray ==
    # bytes is True in Python), so assert the slice types explicitly.
    ba = bytearray(b"abcdefghij")
    ba_slices = hotpath.slices_of(ba, [0, 3], [3, 7])
    check("rust core: slices_of preserves bytearray slices",
          isinstance(ba_slices, list) and len(ba_slices) == 2
          and all(isinstance(p, bytearray) for p in ba_slices)
          and ba_slices == [ba[:3], ba[3:]], "")
    bad_types = []
    from typing import Any
    for offs_raw, lens_raw in (([0.5], [10]), ([0], [9.5]), ([True], [10]),
                               (["0"], [10])):
        offs: Any = offs_raw
        lens: Any = lens_raw
        try:
            py = hotpath._slices_of_py(data, offs, lens)
            py_err = None
        except Exception as exc:      # noqa: BLE001
            py, py_err = None, type(exc).__name__
        try:
            got = hotpath.slices_of(data, offs, lens)
            got_err = None
        except Exception as exc:      # noqa: BLE001
            got, got_err = None, type(exc).__name__
        if (py, py_err) != (got, got_err):
            bad_types.append((offs_raw, lens_raw, py, py_err, got, got_err))
    check("rust core: slices_of odd input types keep Python semantics",
          not bad_types, str(bad_types[:2]))

    saved = (hotpath._max_piece_py, hotpath._pieces_carry_py,
             hotpath._slices_of_py)

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        hotpath._max_piece_py = _boom
        hotpath._pieces_carry_py = _boom
        hotpath._slices_of_py = _boom
        used = (hotpath.max_piece_in_hostname([2, 6, 2], 2, 8) == 6
                and hotpath.pieces_carry_hostname([2, 6], 2, 8) is True
                and hotpath.slices_of(data, [0, 3], [3, 7])
                == [b"abc", b"defghij"])
    finally:
        (hotpath._max_piece_py, hotpath._pieces_carry_py,
         hotpath._slices_of_py) = saved
    check("rust core: hotpath public calls are served by Rust", used, "")


def _netif_parity():
    names = ["", "Ethernet", "Wi-Fi", "vEthernet (Default Switch)",
             "Hyper-V Virtual", "TAP-Windows", "Tunnel",
             "WireGuard Tunnel", "My VPN", "loopback", "tailscale0",
             "Intel(R) Wi-Fi 6 AX201 160MHz",
             "Realtek PCIe GbE Family Controller",
             "\u0130stanbul VPN", "vp\u0307n", None]
    bad = []
    for iftype in (0, 1, 6, 23, 24, 71, 131, -1, 999, "6", None):
        for name in names:
            py = netif._kind_py(iftype, name)
            if netif._kind(iftype, name) != py:
                bad.append((iftype, name, py, netif._kind(iftype, name)))
            if isinstance(iftype, int) and (name is None
                                            or isinstance(name, str)):
                rx = rustcore.netif_kind(iftype, name or "")
                if rx != py:
                    bad.append(("rust", iftype, name, py, rx))
    check("rust core: netif._kind matches Python", not bad, str(bad[:3]))

    saved = netif._kind_py

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        netif._kind_py = _boom
        used = (netif._kind(71, "Wi-Fi") == "Wi-Fi"
                and netif._kind(6, "vEthernet (Default Switch)") == "VPN"
                and netif._kind(24, "Wi-Fi") == "Loopback")
    finally:
        netif._kind_py = saved
    check("rust core: netif public calls are served by Rust", used, "")


def _dns_enc_name(name):
    out = bytearray()
    for part in name.rstrip(".").split("."):
        b = (part.encode("idna") if any(ord(c) > 127 for c in part)
             else part.encode("ascii"))
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _dns_query(name, flags=0x0100, qtype=1, qclass=1, txid=0x1234):
    return (struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
            + _dns_enc_name(name) + struct.pack(">HH", qtype, qclass))


def _dns_resp(qname, records, flags=0x8180, txid=0x1234, qd=1):
    out = bytearray(struct.pack(">HHHHHH", txid, flags, qd, len(records),
                                0, 0))
    out += _dns_enc_name(qname) + struct.pack(">HH", 1, 1)
    for owner, rtype, ttl, rdata in records:
        out += _dns_enc_name(owner)
        out += struct.pack(">HHIH", rtype, 1, ttl, len(rdata))
        out += rdata
    return bytes(out)


def _dns_matching(query, name="example.com", qtype=1, qclass=1,
                  flags=0x8180, qd=1):
    head = bytearray(query[:12])
    head[2:4] = struct.pack(">H", flags)
    head[4:6] = struct.pack(">H", qd)
    return (bytes(head) + _dns_enc_name(name)
            + struct.pack(">HH", qtype, qclass))


def _parse_outcome(fn, data, qname):
    try:
        return ("ok", fn(data, qname))
    except Exception as exc:      # noqa: BLE001
        return ("err", type(exc).__name__, str(exc))


def _dnsmsg_parity():
    q = _dns_query("example.com")
    q_mixed = _dns_query("ExAmPlE.CoM")
    records = [
        ("evil.test", 1, 30, bytes([9, 9, 9, 9])),
        ("example.com", 1, 60, bytes([1, 2, 3, 4])),
        ("example.com", 5, 60, _dns_enc_name("alias.test")),
        ("alias.test", 28, 90,
         bytes.fromhex("20010db8000000000000000000000001")),
        ("alias.test", 5, 90, _dns_enc_name("final.test")),
        ("final.test", 1, 120, bytes([5, 6, 7, 8])),
        ("example.com", 12, 45, _dns_enc_name("ptr.test")),
        ("example.com", 16, 10, b"\x03abc"),
    ]
    resp = _dns_resp("example.com", records)
    resp_aaaa = _dns_resp("v6.test", [
        ("v6.test", 28, 10,
         bytes.fromhex("20010db8000000000001000000000001")),
        ("v6.test", 28, 11,
         bytes.fromhex("00000000000000000000000000000000")),
        ("v6.test", 28, 12,
         bytes.fromhex("20010db8000100020003000400050006")),
    ])
    bad = []
    for label, data in (("main", resp), ("v6", resp_aaaa),
                        ("lower", q), ("mixed", q_mixed)):
        for qname in (None, "", "example.com", "EXAMPLE.COM.",
                      "alias.test", "unknown.test", "bücher.de"):
            py = _parse_outcome(dnsmsg._parse_response_py, data, qname)
            got = _parse_outcome(dnsmsg.parse_response, data, qname)
            if py != got:
                bad.append((label, qname, py, got))
    check("rust core: dnsmsg.parse_response matches Python (CNAME/AAAA/PTR/"
          "IDN fallback)", not bad, str(bad[:2]))

    # CNAME order independence, unrelated-record filtering, and IPv6
    # compression must be identical.
    py_answers = dnsmsg._parse_response_py(resp, "example.com")
    rx = rustcore.dnsmsg_parse_response(resp, "example.com")
    check("rust core: dnsmsg parse keeps the CNAME chain in record order",
          rx is not None and rx[0] == "ok" and rx[1] == 0
          and rx[2] == py_answers[1]
          and [a[3] for a in rx[2]]
          == ["1.2.3.4", "alias.test", "2001:db8::1", "final.test",
              "5.6.7.8", "ptr.test"],
          f"py={py_answers} rx={rx}")

    # Malformed messages raise the same ValueError text via Rust and Python.
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
    question = _dns_enc_name("example.com") + struct.pack(">HH", 1, 1)
    ans_off = 12 + len(question)
    cname_head = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
                  + question + b"\xc0\x0c")
    cname_overrun = cname_head + struct.pack(">HHIH", 5, 1, 60, 2) + b"\x03a"
    cname_overrun += b"\x00\x00\x00"
    malformed = [
        ("empty", b""),
        ("short header", b"\x00" * 11),
        ("missing question", header),
        ("truncated question", header + _dns_enc_name("example.com")
         + b"\x00\x01"),
        ("truncated name", header + b"\x05abc"),
        ("pointer loop", header + b"\xc0\x0c\x00\x01\x00\x01"),
        ("truncated record header", struct.pack(
            ">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question
         + b"\xc0\x0c\x00\x01\x00\x01\x00"),
        ("truncated record data", struct.pack(
            ">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question
         + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x01\x02"),
        ("pointer loop in record", struct.pack(
            ">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question
         + bytes([0xC0, ans_off])
         + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([1, 2, 3, 4])),
        ("CNAME empty RDATA", cname_head
         + struct.pack(">HHIH", 5, 1, 60, 0)),
        ("CNAME runs past rdlength", cname_overrun),
        ("CNAME trailing RDATA bytes", cname_head
         + struct.pack(">HHIH", 5, 1, 60, 4) + b"\x00xx"),
        ("PTR trailing RDATA bytes", cname_head
         + struct.pack(">HHIH", 12, 1, 60, 3) + b"\xc0\x0c\x00"),
    ]
    bad_err = []
    for label, data in malformed:
        py = _parse_outcome(dnsmsg._parse_response_py, data, "example.com")
        got = _parse_outcome(dnsmsg.parse_response, data, "example.com")
        if py != got or py[0] != "err" or py[1] != "ValueError":
            bad_err.append((label, py, got))
    check("rust core: dnsmsg malformed input raises identical ValueError",
          not bad_err, str(bad_err[:2]))

    # CNAME cycle: must terminate and yield the same filtered records.
    cyc = _dns_resp("a.test", [
        ("a.test", 5, 60, _dns_enc_name("b.test")),
        ("b.test", 5, 60, _dns_enc_name("a.test")),
        ("a.test", 1, 60, bytes([7, 7, 7, 7])),
    ])
    cyc_py = _parse_outcome(dnsmsg._parse_response_py, cyc, "a.test")
    cyc_pub = _parse_outcome(dnsmsg.parse_response, cyc, "a.test")
    check("rust core: dnsmsg CNAME cycle terminates with parity",
          cyc_py == cyc_pub and cyc_py[0] == "ok",
          str((cyc_py, cyc_pub))[:160])

    # Valid compressed CNAME/PTR RDATA (pointers inside the RDATA, with the
    # exact rdlength end) must be accepted by BOTH parsers.
    _qfull = _dns_enc_name("example.com") + struct.pack(">HH", 1, 1)
    _hdr_comp = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    _comp_cname = (_hdr_comp + _qfull
                   + b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2)
                   + b"\xc0\x0c"
                   + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
                   + bytes([9, 8, 7, 6]))
    _hdr_ptr = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    _comp_ptr = (_hdr_ptr + _qfull
                 + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, 2)
                 + b"\xc0\x0c")
    _a1_off = 12 + len(_qfull)
    _enc_alias = _dns_enc_name("alias.test")
    _alias_off = _a1_off + 12
    _ans1 = (b"\xc0\x0c"
             + struct.pack(">HHIH", 5, 1, 60, len(_enc_alias)) + _enc_alias)
    _ans2 = (bytes([0xC0, _alias_off])
             + struct.pack(">HHIH", 5, 1, 60, 2)
             + bytes([0xC0, _alias_off]))
    _ans3 = (bytes([0xC0, _alias_off])
             + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([9, 9, 9, 9]))
    _comp_alias = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
                   + _qfull + _ans1 + _ans2 + _ans3)
    _comp_bad = []
    for _label, _data in (("cname-ptr", _comp_cname),
                          ("ptr-ptr", _comp_ptr),
                          ("alias-chain", _comp_alias)):
        for _qn in (None, "example.com", "alias.test"):
            _py_c = _parse_outcome(dnsmsg._parse_response_py, _data, _qn)
            _pub_c = _parse_outcome(dnsmsg.parse_response, _data, _qn)
            if _py_c != _pub_c or _py_c[0] != "ok":
                _comp_bad.append((_label, _qn, _py_c, _pub_c))
    _comp_alias_py = dnsmsg._parse_response_py(_comp_alias, "example.com")
    _comp_alias_rx = rustcore.dnsmsg_parse_response(_comp_alias, "example.com")
    if _comp_alias_rx is None or _comp_alias_rx[0] != "ok" \
            or _comp_alias_rx[2] != _comp_alias_py[1]:
        _comp_bad.append(("rust-compressed", _comp_alias_rx,
                          _comp_alias_py))
    check("rust core: valid compressed CNAME/PTR RDATA has parity",
          not _comp_bad, str(_comp_bad[:2]))
    _rc_c, _ans_c = dnsmsg._parse_response_py(_comp_cname, "example.com")
    _rc_p, _ans_p = dnsmsg._parse_response_py(_comp_ptr, "example.com")
    _rc_a, _ans_a = _comp_alias_py
    _vals_c = [(t, v) for (_n, t, _ttl, v) in _ans_c]
    _vals_p = [(t, v) for (_n, t, _ttl, v) in _ans_p]
    _vals_a = [(t, v) for (_n, t, _ttl, v) in _ans_a]
    check("rust core: compressed CNAME/PTR RDATA decode to the real names",
          _rc_c == 0 and (5, "example.com") in _vals_c
          and (1, "9.8.7.6") in _vals_c
          and _rc_p == 0 and (12, "example.com") in _vals_p
          and _rc_a == 0 and _vals_a.count((5, "alias.test")) == 2
          and (1, "9.9.9.9") in _vals_a,
          f"{_vals_c} / {_vals_p} / {_vals_a}")

    # Label length bytes 64..191 are not compression pointers; both parsers
    # must treat them as label lengths with the same result/error.
    bad_labels = []
    for n in (64, 127, 128, 191):
        wire = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
                + bytes([n]) + b"a" * n + b"\x00\x00\x01\x00\x01")
        py = _parse_outcome(dnsmsg._parse_response_py, wire, None)
        got = _parse_outcome(dnsmsg.parse_response, wire, None)
        if py != got:
            bad_labels.append((n, py, got))
    check("rust core: dnsmsg long label bytes match Python",
          not bad_labels, str(bad_labels[:2]))

    # Non-ASCII wire label decodes with replacement identically.
    bad_wire = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0)
                + b"\x06b\xfccher\x00\x00\x01\x00\x01")
    w_py = _parse_outcome(dnsmsg._parse_response_py, bad_wire, None)
    w_pub = _parse_outcome(dnsmsg.parse_response, bad_wire, None)
    w_rx = rustcore.dnsmsg_parse_response(bad_wire, None)
    check("rust core: dnsmsg non-ASCII wire name decodes identically",
          w_py == w_pub and w_rx is not None and w_rx[0] == "ok",
          str((w_py, w_pub, w_rx))[:160])

    # bytes-like inputs (bytearray / memoryview) work in Rust and in the
    # Python fallback; non-bytes inputs raise the same TypeError.
    bad_like = []

    def _call_outcome(fn, *args):
        try:
            return ("ok", fn(*args))
        except Exception as exc:      # noqa: BLE001
            return ("err", type(exc).__name__, str(exc))

    for obj in (bytearray(resp), memoryview(resp)):
        for fn_py, fn_pub, extra in (
                (dnsmsg._parse_response_py, dnsmsg.parse_response,
                 ("example.com",)),
                (dnsmsg._is_truncated_py, dnsmsg.is_truncated, ()),
                (dnsmsg._response_matches_query_py,
                 dnsmsg.response_matches_query, (q,))):
            py = _call_outcome(fn_py, obj, *extra)
            got = _call_outcome(fn_pub, obj, *extra)
            if py != got:
                bad_like.append((type(obj).__name__, fn_pub.__name__,
                                 py, got))
    for bad_obj in (123, [1, 2, 3], None):
        py = _call_outcome(dnsmsg._parse_response_py, bad_obj, "example.com")
        got = _call_outcome(dnsmsg.parse_response, bad_obj, "example.com")
        if py != got:
            bad_like.append((repr(bad_obj), "parse_response", py, got))
    check("rust core: dnsmsg bytes-like and invalid input parity",
          not bad_like, str(bad_like[:2]))

    # response_matches_query: flags/question/txid/opcode/case checks.
    tampered = [
        ("ok", _dns_matching(q)),
        ("wrong flags", _dns_matching(q, flags=0x0180)),
        ("wrong name", _dns_matching(q, name="evil.example")),
        ("wrong qtype", _dns_matching(q, qtype=28)),
        ("wrong qclass", _dns_matching(q, qclass=3)),
        ("zero qd", _dns_matching(q, qd=0)),
        ("mixed echo", _dns_matching(q, name="ExAmPlE.CoM")),
        ("truncated", b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
         b"\x02ex"),
        ("pointer loop", b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
         b"\xc0\x0c\x00\x01\x00\x01"),
    ]
    bad_match = []
    for query in (q, q_mixed):
        for label, body in tampered:
            for cs in (False, True):
                py = dnsmsg._response_matches_query_py(body, query, cs)
                got = dnsmsg.response_matches_query(body, query, cs)
                rx = rustcore.dnsmsg_response_matches(body, query, cs)
                if not (py == got == rx):
                    bad_match.append((label, cs, py, got, rx))
    # wrong txid (first two bytes differ)
    wrong_txid = b"\x12\x35" + _dns_matching(q)[2:]
    for cs in (False, True):
        if dnsmsg.response_matches_query(wrong_txid, q, cs) is not False:
            bad_match.append(("wrong txid", cs))
    check("rust core: dnsmsg.response_matches_query matches Python",
          not bad_match, str(bad_match[:3]))

    truncs = [b"", b"\x00", b"\x00\x00", b"\x12\x34\x00", b"\x12\x34\x02",
              b"\x12\x34\x80", b"\x12\x34\x7f", resp, resp[:2] + b"\x02"
              + resp[3:]]
    bad_tc = []
    for data in truncs:
        py = dnsmsg._is_truncated_py(data)
        got = dnsmsg.is_truncated(data)
        rx = rustcore.dnsmsg_is_truncated(data)
        if not (py == got == rx):
            bad_tc.append((data[:4], py, got, rx))
    check("rust core: dnsmsg.is_truncated matches Python", not bad_tc,
          str(bad_tc[:2]))

    # PROVE the public dnsmsg wrappers really call Rust.
    saved = (dnsmsg._parse_response_py, dnsmsg._response_matches_query_py,
             dnsmsg._is_truncated_py)

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        dnsmsg._parse_response_py = _boom
        dnsmsg._response_matches_query_py = _boom
        dnsmsg._is_truncated_py = _boom
        used = (dnsmsg.is_truncated(resp[:2] + b"\x02" + resp[3:]) is True
                and dnsmsg.response_matches_query(
                    _dns_matching(q), q) is True
                and dnsmsg.parse_response(resp, "example.com")
                == py_answers
                and dnsmsg.parse_response(_comp_alias, "example.com")
                == _comp_alias_py)
        # Malformed-input errors must come from Rust too, not silently fall
        # back to the Python parser (which would make parity vacuous).
        try:
            dnsmsg.parse_response(cname_overrun, "example.com")
            malformed_rust = False
        except ValueError as exc:
            malformed_rust = str(exc) == "truncated name"
        except Exception:      # noqa: BLE001
            malformed_rust = False
        used = used and malformed_rust
    finally:
        (dnsmsg._parse_response_py, dnsmsg._response_matches_query_py,
         dnsmsg._is_truncated_py) = saved
    check("rust core: dnsmsg public calls are served by Rust", used, "")
    check("rust core: dnsmsg non-ASCII qname uses the Python IDNA fallback",
          rustcore.dnsmsg_parse_response(resp, "bücher.de") is None
          and dnsmsg.parse_response(resp, "bücher.de")
          == dnsmsg._parse_response_py(resp, "bücher.de"), "")


def _candidates_contract():
    saved = (getattr(sys, "frozen", None), sys.executable,
             getattr(sys, "_MEIPASS", None))
    had_frozen = hasattr(sys, "frozen")
    had_meipass = hasattr(sys, "_MEIPASS")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "HookIP.exe")
        meipass = os.path.join(td, "_MEI12345")
        try:
            setattr(sys, "frozen", True)
            sys.executable = exe
            setattr(sys, "_MEIPASS", meipass)
            got = rustcore._candidates()
        finally:
            if had_frozen:
                setattr(sys, "frozen", saved[0])
            elif hasattr(sys, "frozen"):
                delattr(sys, "frozen")
            sys.executable = saved[1]
            if had_meipass:
                setattr(sys, "_MEIPASS", saved[2])
            elif hasattr(sys, "_MEIPASS"):
                delattr(sys, "_MEIPASS")
    exe_dir = os.path.dirname(os.path.abspath(exe))
    head = [os.path.join(exe_dir, "HookIPCore.dll"),
            os.path.join(exe_dir, "assets", "HookIPCore.dll"),
            os.path.join(meipass, "assets", "HookIPCore.dll"),
            os.path.join(meipass, "HookIPCore.dll")]
    check("rust core loader: frozen candidate order is exe -> _MEIPASS -> repo",
          got[:4] == head and any(
              os.path.join(ROOT, "native", "build", "HookIPCore.dll") == p
              for p in got), str(got[:6]))


def _loader_contract():
    import tempfile
    import threading
    import time
    saved_candidates = rustcore._candidates
    saved_cdll = rustcore.ctypes.CDLL
    temp = tempfile.TemporaryDirectory()
    try:
        p_bad = os.path.join(temp.name, "bad.dll")
        p_good = os.path.join(temp.name, "good.dll")
        for p in (p_bad, p_good):
            with open(p, "wb") as fh:
                fh.write(b"placeholder")

        class _Fn:
            def __init__(self, value=0):
                self.value = value
                self.argtypes = None
                self.restype = None

            def __call__(self, *_a):
                return self.value

        class _Dll:
            def __init__(self, abi):
                self.hookip_core_abi = _Fn(abi)

            def __getattr__(self, _name):
                return _Fn(0)

        rustcore._reset()
        rustcore._candidates = lambda: [os.path.join(temp.name, "missing.dll")]
        missing_ok = (rustcore.available() is False
                      and "not found" in rustcore.load_error()
                      and rustcore.impl() == "none")
        check("rust core loader: a missing DLL falls back with a clear error",
              missing_ok, rustcore.load_error())

        rustcore._reset()
        built = []

        def fake_cdll(path):
            if path.endswith("bad.dll"):
                built.append("bad")
                return _Dll(99)      # wrong ABI -> try the next candidate
            built.append("good")
            return _Dll(1)

        rustcore._candidates = lambda: [p_bad, p_good]
        rustcore.ctypes.CDLL = fake_cdll
        loaded = rustcore.available()
        check("rust core loader: a bad earlier candidate does not block a "
              "later valid DLL",
              loaded is True and rustcore.path() == p_good
              and built == ["bad", "good"], f"{built} {rustcore.load_error()}")

        rustcore._reset()
        built.clear()
        rustcore._candidates = lambda: [p_good]
        reloaded = rustcore.available()
        check("rust core loader: _reset() reloads the helper cleanly",
              reloaded is True and rustcore.path() == p_good
              and built == ["good"], str(built))

        # Concurrent first use: one thread loads, the other must wait for
        # the completed result instead of observing a half-loaded state.
        rustcore._reset()
        built.clear()
        started = threading.Event()
        release = threading.Event()

        def slow_cdll(path):
            built.append(path)
            if len(built) == 1:
                started.set()
                release.wait(5)
            return _Dll(1)

        rustcore.ctypes.CDLL = slow_cdll
        results = []

        def worker():
            results.append(rustcore.available())

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        started.wait(5)
        t2.start()
        time.sleep(0.02)
        release.set()
        t1.join(5)
        t2.join(5)
        check("rust core loader: concurrent first use never sees a "
              "half-loaded helper",
              results == [True, True] and len(built) == 1,
              f"results={results} built={len(built)}")
    finally:
        rustcore.ctypes.CDLL = saved_cdll
        rustcore._candidates = saved_candidates
        rustcore._reset()
        temp.cleanup()


def _misc_parity():
    faq_texts = [
        "",
        "  \n\n===\n",
        "WHY DOES X\nHAPPEN?\n  answer\n",
        "A TITLE\n\nWHY X?\n  a\n",
        "WHY X?\n  a\n\nA STRAY LINE\n",
        "WHY X?\n  a\n\n  b\n",
        "WHY X?\n\nWHY Y?\n  b\n",
        "Q?\u001c  A\u2028  B\u0085",
        "TITLE\r\n\r\nQ?\r\n\tans\r\n",
        "Q?\n  say \"hi\"\\\n",
    ]
    bad_faq = []
    for text in faq_texts:
        py = faq._parse_py(text)
        got = faq.parse(text)
        rx = rustcore.faq_parse(text)
        if not (py == got == rx):
            bad_faq.append((text[:30], py, got, rx))
    check("rust core: faq.parse matches Python on edge shapes",
          not bad_faq, str(bad_faq[:2]))
    saved_parse = faq._parse_py
    try:
        faq._parse_py = lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("Python fallback called while Rust was loaded"))
        used_faq = faq.parse("WHY X?\n  a\n") == [("WHY X?", ["a"])]
    finally:
        faq._parse_py = saved_parse
    check("rust core: faq.parse public call is served by Rust", used_faq, "")

    def want_label(zone, dst, minutes):
        name = zone
        if name not in tzinfo._TZ_WINTER and " Daylight " in name:
            alt = name.replace(" Daylight ", " Standard ")
            if alt in tzinfo._TZ_WINTER:
                name = alt
        base = tzinfo._TZ_WINTER.get(name, ("", ""))[0]
        if base:
            return tzinfo._DST_LABEL.get(base, base) if dst else base
        return tzinfo._fmt_offset(minutes)

    bad_tz = []
    zones = list(tzinfo._TZ_WINTER) + ["", "Nowhere Standard Time",
                                       "Eastern Standard Time ",
                                       "Eastern Daylight Time",
                                       "W. Europe Daylight Time"]
    for zone in zones:
        for dst in (False, True):
            for minutes in (-330, -300, -1, 0, 60, 330, 345):
                want = want_label(zone, dst, minutes)
                rx = rustcore.tzinfo_label(zone, dst, minutes)
                if rx != want:
                    bad_tz.append((zone, dst, minutes, want, rx))
    for now in (None, 0, 1700000000, 1720000000):
        for zone in ("Eastern Standard Time", "Nowhere Standard Time", ""):
            py_l = tzinfo._label_py(zone, now)
            got_l = tzinfo.label(zone, now)
            if py_l != got_l:
                bad_tz.append(("label", zone, now, py_l, got_l))
        py_o = tzinfo._fmt_offset(tzinfo._offset_minutes(now))
        got_o = tzinfo.offset_label(now)
        if py_o != got_o:
            bad_tz.append(("offset", now, py_o, got_o))
    check("rust core: tzinfo label/offset match Python", not bad_tz,
          str(bad_tz[:2]))

    saved_label, saved_fmt = tzinfo._label_py, tzinfo._fmt_offset
    want_l = tzinfo.label("Eastern Standard Time", 1700000000)
    want_o = tzinfo.offset_label(1700000000)
    try:
        tzinfo._label_py = lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("Python fallback called while Rust was loaded"))
        tzinfo._fmt_offset = lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("Python fallback called while Rust was loaded"))
        used_tz = (tzinfo.label("Eastern Standard Time", 1700000000) == want_l
                   and tzinfo.offset_label(1700000000) == want_o)
    finally:
        tzinfo._label_py, tzinfo._fmt_offset = saved_label, saved_fmt
    check("rust core: tzinfo public calls are served by Rust", used_tz, "")

    wlan = ("    Name                   : Wi-Fi\n"
            "    State                  : disconnected\n"
            "    Radio status           : Hardware On\n"
            "                             Software Off\n"
            "    Hosted network status  : Not available\n")
    wlan_empty = "no adapter here\n"
    py_w = netblock._parse_wlan_py(wlan)
    bad_nb = []
    if rustcore.netblock_parse_wlan(wlan) != py_w:
        bad_nb.append(("rust", rustcore.netblock_parse_wlan(wlan), py_w))
    saved_run, saved_parse_w = netblock._run, netblock._parse_wlan_py
    try:
        netblock._run = lambda *_a, **_k: wlan
        netblock._parse_wlan_py = lambda *_a, **_k: (_ for _ in ()).throw(
            AssertionError("Python fallback called while Rust was loaded"))
        if netblock._read_wlan(1) != py_w:
            bad_nb.append(("served", netblock._read_wlan(1), py_w))
    finally:
        netblock._run, netblock._parse_wlan_py = saved_run, saved_parse_w
    check("rust core: netblock WLAN parse matches Python and is Rust-served",
          not bad_nb, str(bad_nb[:2]))
    saved_run_empty = netblock._run
    try:
        netblock._run = lambda *_a, **_k: wlan_empty
        empty_none = netblock._read_wlan(1) is None
    finally:
        netblock._run = saved_run_empty
    check("rust core: netblock missing-State text stays None",
          rustcore.netblock_parse_wlan(wlan_empty) is None and empty_none, "")
    # A Rust None means "not applicable"; the public helper may then run the
    # Python fallback and must still return None.
    saved_run_m, saved_parse_m = netblock._run, netblock._parse_wlan_py
    try:
        netblock._run = lambda *_a, **_k: wlan_empty
        _missing_public = netblock._read_wlan(1)
        _missing_compat = netblock._parse_wlan_py(wlan_empty)
    finally:
        netblock._run, netblock._parse_wlan_py = saved_run_m, saved_parse_m
    check("rust core: netblock missing-State public result stays None",
          _missing_public is None and _missing_compat is None, "")
    wlan_lower = "    state : connected\n    radio status : Hardware On\n"
    check("rust core: netblock lowercase state key matches Python",
          rustcore.netblock_parse_wlan(wlan_lower)
          == netblock._parse_wlan_py(wlan_lower)
          and netblock._parse_wlan_py(wlan_lower)
          == {"state": "connected", "radio": "hardware on"}, "")
    # A raising bridge call falls back for netblock too.
    saved_fn = rustcore.netblock_parse_wlan
    try:
        rustcore.netblock_parse_wlan = lambda *_a, **_k: (_ for _ in ()).throw(
            RuntimeError("broken core"))
        netblock._run = lambda *_a, **_k: wlan
        fb_ok = netblock._read_wlan(1) == py_w
    finally:
        rustcore.netblock_parse_wlan = saved_fn
        netblock._run = saved_run
    check("rust core: netblock WLAN parse falls back on helper error",
          fb_ok, "")

    # ---- UWP pure helpers: parity and Rust-served proof ----------------
    _uwp_list = (
        "\r\nList Loopback Exempted AppContainers \r\n\r\n"
        "[1] ----\r\n    Name: microsoft.windowsstore_8wekyb3d8bbwe\r\n"
        "    SID:  S-1-15-2-1\r\n\r\n"
        "[2] ----\r\n    Name: s-1-15-2-xyz\r\n"
        "    Name:   \r\n"
        "    NAME: Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\r\n"
        "    Name: Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\r\n")
    _uwp_pkgs = ("A|Fam_1\nA2|fam_1\n|OnlyFamily_2\nNoBar\n"
                 "  Pkg.Name | Microsoft.WindowsStore_8wekyb3d8bbwe  \n")
    _uwp_guid = "1527c705-839a-4832-9118-54d4Bd6a0c89"
    _uwp_bad = []
    if rustcore.uwp_parse_exemptions(_uwp_list) != uwp._parse_exemptions_py(_uwp_list):
        _uwp_bad.append("exemptions")
    if uwp.parse_exemptions(_uwp_list) != uwp._parse_exemptions_py(_uwp_list):
        _uwp_bad.append("exemptions-public")
    if rustcore.uwp_parse_packages(_uwp_pkgs) != uwp._parse_packages_py(_uwp_pkgs):
        _uwp_bad.append("packages")
    if uwp.parse_packages(_uwp_pkgs) != uwp._parse_packages_py(_uwp_pkgs):
        _uwp_bad.append("packages-public")
    for _n, _f in (("Microsoft.WindowsStore", "Microsoft.WindowsStore_8wekyb3d8bbwe"),
                   ("", _uwp_guid + "_cw5n1h2txyewy"),
                   ("MSTeams", "MSTeams_8wekyb3d8bbwe"),
                   ("", ""),
                   ("NotepadPlusPlus", "NotepadPlusPlus_8wekyb3d8bbwe")):
        _want = uwp._is_os_package_py(_n, _f)
        if not (rustcore.uwp_is_os_package(_n, _f) == _want
                == uwp.is_os_package(_n, _f)):
            _uwp_bad.append(("os", _n, _f))
        _wd = uwp._describe_py(_n, _f)
        if not (rustcore.uwp_describe(_n, _f) == _wd
                == uwp._describe(_n, _f)):
            _uwp_bad.append(("describe", _n, _f))
    for _fam in ("", "   ", "Microsoft.ZuneMusic_8wekyb3d8bbwe",
                 "  Fam_Name  "):
        _wa = uwp._advice_py(_fam)
        if not (rustcore.uwp_advice(_fam) == _wa == uwp.advice(_fam)):
            _uwp_bad.append(("advice", _fam))
    check("rust core: uwp helpers match Python on edge shapes",
          not _uwp_bad, str(_uwp_bad[:2]))
    _saved_uwp = (uwp._parse_exemptions_py, uwp._parse_packages_py,
                  uwp._is_os_package_py, uwp._describe_py, uwp._advice_py)

    def _boom_uwp(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        (uwp._parse_exemptions_py, uwp._parse_packages_py,
         uwp._is_os_package_py, uwp._describe_py, uwp._advice_py) = (
            _boom_uwp, _boom_uwp, _boom_uwp, _boom_uwp, _boom_uwp)
        _used_uwp = (
            uwp.parse_exemptions(_uwp_list)
            == ["microsoft.windowsstore_8wekyb3d8bbwe",
                "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy"]
            and uwp.parse_packages(_uwp_pkgs)
            == [("A", "Fam_1"), ("OnlyFamily_2", "OnlyFamily_2"),
                ("Pkg.Name", "Microsoft.WindowsStore_8wekyb3d8bbwe")]
            and uwp.is_os_package("MSTeams", "MSTeams_8wekyb3d8bbwe") is False
            and uwp._describe("", "Microsoft.Store_x_y") == "Microsoft.Store"
            and uwp.advice("Fam_Name")
            == "CheckNetIsolation LoopbackExempt -a -n=Fam_Name")
    finally:
        (uwp._parse_exemptions_py, uwp._parse_packages_py,
         uwp._is_os_package_py, uwp._describe_py, uwp._advice_py) = _saved_uwp
    check("rust core: uwp public calls are served by Rust", _used_uwp, "")
    _saved_uwp_fn = rustcore.uwp_advice
    try:
        rustcore.uwp_advice = lambda *_a, **_k: (_ for _ in ()).throw(
            RuntimeError("broken core"))
        _fb_uwp = uwp.advice("Fam_Name") == "CheckNetIsolation LoopbackExempt -a -n=Fam_Name"
    finally:
        rustcore.uwp_advice = _saved_uwp_fn
    check("rust core: uwp helper error falls back to Python", _fb_uwp, "")


def _reach_notify_perf_parity():
    import socket
    import ssl

    # ---- reach classifier: exhaustive verdict-table parity --------------
    reach_cases = [
        (None, {}),
        (ValueError("weird"), {}),
        (ValueError("weird"), {"stage": "send"}),
        (PermissionError(10013, "Access is denied"), {"stage": "connect"}),
        (OSError(10061, "actively refused"), {"stage": "connect"}),
        (ConnectionResetError(10054, "reset by peer"), {}),
        (BrokenPipeError("broken pipe"), {}),
        (ssl.SSLCertVerificationError("certificate verify failed"), {}),
        (ValueError("not JSON"),
         {"body_head": "<!DOCTYPE html><html><body>login</body></html>"}),
        (TimeoutError("timed out"), {"stage": "connect"}),
        (TimeoutError("timed out"), {"stage": "send"}),
        (TimeoutError("timed out"),
         {"stage": "connect", "host_is_local": True}),
        (socket.gaierror(11001, "getaddrinfo"), {"stage": "dns"}),
        (OSError(10051, "Network is unreachable"), {"stage": "connect"}),
        (OSError(10060, "operation timed out"), {"stage": "connect"}),
        (None, {"http_status": 401}),
        (None, {"http_status": 404}),
        (None, {"http_status": 407}),
        (None, {"http_status": 418}),
        (None, {"http_status": 429}),
        (None, {"http_status": 503}),
        (None, {"http_status": 511}),
        (None, {"http_status": 404, "body_head": "  <html>sign in"}),
        (None, {"stage": "read"}),
        (None, {"stage": "send", "target": "http://localhost:8890"}),
    ]
    saved_link = reach.local_ip_available
    saved_helpers = (reach._to_self, reach._looks_html)
    bad_reach = []
    try:
        # Make _classify_py genuinely pure Python so this check compares the
        # Rust verdict table against Python helpers, not Rust against itself.
        reach._to_self = reach._to_self_py
        reach._looks_html = reach._looks_html_py
        for link in (False, True):
            reach.local_ip_available = lambda v=link: v
            for exc, kw in reach_cases:
                py = reach._classify_py(exc, **kw)
                public = reach.classify(exc, **kw)
                if py != public:
                    bad_reach.append((link, type(exc).__name__, kw, py, public))
    finally:
        reach.local_ip_available = saved_link
        reach._to_self, reach._looks_html = saved_helpers
    check("rust core: reach.classify matches Python across the verdict table",
          not bad_reach, str(bad_reach[:2]))

    # Lazy link probe: early verdicts must not touch the OS adapter table;
    # a link-dependent verdict probes it once (same behavior as Python).
    link_calls = []
    timed_out = ""
    saved_link = reach.local_ip_available
    try:
        def _probe():
            link_calls.append(1)
            return True

        reach.local_ip_available = _probe
        early_ok = (
            reach.classify(None, http_status=404)[0] == reach.UNKNOWN
            and reach.classify(None, body_head="<html>")[0] == reach.PORTAL
            and reach.classify(PermissionError(10013, "Access is denied"))[0]
            == reach.BLOCKED_LOCAL
            and link_calls == []
        )
        timed_out = reach.classify(TimeoutError("timed out"),
                                   stage="connect")[0]
        linked_ok = timed_out == reach.TIMEOUT and len(link_calls) == 1
    finally:
        reach.local_ip_available = saved_link
    check("rust core: reach.classify probes link state only when needed",
          early_ok and linked_ok,
          f"early={early_ok} link_calls={len(link_calls)} kind={timed_out}")

    heads = ["", None, "  <!doctype html>", b"<html><body>x", b"\xff<html>",
             "prefix <head> x", "x" * 250 + "<html>"]
    bad_reach2 = []
    for head in heads:
        if reach._looks_html_py(head) != reach._looks_html(head):
            bad_reach2.append(("html", head, reach._looks_html_py(head),
                               reach._looks_html(head)))
    for low in ("http://localhost:8890/x", "127.0.0.1:80", "[::1]:1",
                "127.0.0.10", "10.0.0.0", "timeout 2001:db8::1",
                "LOCALHOST", "xlocalhost", "localhost.evil"):
        if reach._to_self_py(low) != reach._to_self(low):
            bad_reach2.append(("self", low, reach._to_self_py(low),
                               reach._to_self(low)))
    check("rust core: reach loopback/HTML helper parity",
          not bad_reach2, str(bad_reach2[:2]))

    saved_py = (reach._classify_py, reach._to_self_py, reach._looks_html_py)
    try:
        def _boom(*_a, **_k):
            raise AssertionError("Python fallback called while Rust was loaded")
        reach._classify_py = _boom
        reach._to_self_py = _boom
        reach._looks_html_py = _boom
        served = (reach.classify(ValueError("weird"))[0] == reach.UNKNOWN
                  and reach._to_self("127.0.0.1") is True
                  and reach._looks_html("<html>") is True)
    finally:
        (reach._classify_py, reach._to_self_py,
         reach._looks_html_py) = saved_py
    check("rust core: reach public calls are served by Rust", served, "")

    # ---- notify helpers -------------------------------------------------
    esc_samples = ["a&b<c>d'e\x00\x01\t\n\r", "ok" + chr(0xD800) + "x",
                   "<>&'\"", "x\uFFFEy", "", "plain"]
    bad_notify = []
    for text in esc_samples:
        py = notify._esc_py(text)
        got = notify._esc(text)
        rust = rustcore.notify_esc(text)
        if not (py == got == rust):
            bad_notify.append(("esc", text, py, got, rust))
    for state in list(range(0, 9)) + [6.0, "6", None]:
        py = notify._state_block_reason_py(state)
        if py != notify._state_block_reason(state):
            bad_notify.append(("state", state, py,
                               notify._state_block_reason(state)))
    for exp in (None, 5, 5.5, "7"):
        for silent in (False, True):
            py = notify._toast_script_py("T&", "M<" + chr(0xD800) + "x",
                                         exp, silent)
            got = notify._toast_script("T&", "M<" + chr(0xD800) + "x",
                                       exp, silent)
            if py != got:
                bad_notify.append(("script", exp, silent, len(py), len(got)))
    check("rust core: notify helpers match Python byte-for-byte",
          not bad_notify, str(bad_notify[:2]))

    saved_n = (notify._esc_py, notify._state_block_reason_py,
               notify._toast_script_py)
    try:
        def _boomn(*_a, **_k):
            raise AssertionError("Python fallback called while Rust was loaded")
        notify._esc_py = _boomn
        notify._state_block_reason_py = _boomn
        notify._toast_script_py = _boomn
        nserved = (notify._esc("<&>") == "&lt;&amp;&gt;"
                   and "Focus Assist" in notify._state_block_reason(6)
                   and "CreateToastNotifier('HookIP.Desktop')" in
                   notify._toast_script("T", "M", None, False))
    finally:
        (notify._esc_py, notify._state_block_reason_py,
         notify._toast_script_py) = saved_n
    check("rust core: notify public calls are served by Rust", nserved, "")

    # ---- perf tier/budget planner --------------------------------------
    perf_cases = [
        (2, 8.0, 0), (4, 3.0, 0), (1, 16.0, 0), (8, 16.0, 0),
        (16, 0.0, 0), (8, 8.0, 0), (4, 8.0, 0), (6, 12.0, 0),
        (8, 11.9, 0), (8, 7.9, 0), (4, 3.9, 0), (4, 8.0, 2),
        (8, 16.0, 4), (12, 16.0, 6), (2, 8.0, 1), (24, 64.0, 12),
        (4, 5.0, 0), (4, 4.0, 0), (16, 100.0, 16), (8, 1e300, 0),
    ]
    saved_p = (perf._cpu_count, perf._ram_gb, perf._physical_cores)
    bad_perf = []
    try:
        for cores, ram, physical in perf_cases:
            perf._cpu_count = lambda c=cores: c
            perf._ram_gb = lambda r=ram: r
            perf._physical_cores = lambda p=physical: p
            try:
                prof = perf.Profile()
                py_plan = prof._plan_python()
                got_plan = rustcore.perf_plan(cores, ram, physical)
                if got_plan != py_plan:
                    bad_perf.append(("plan", cores, ram, physical,
                                     py_plan, got_plan))
                if prof.tier != py_plan["tier"]:
                    bad_perf.append(("tier", cores, ram, physical,
                                     prof.tier, py_plan["tier"]))
                for key in perf.Profile._PLAN_FIELDS:
                    if getattr(prof, key) != py_plan[key]:
                        bad_perf.append(("field", key, cores, ram, physical,
                                         getattr(prof, key), py_plan[key]))
            finally:
                pass
    finally:
        perf._cpu_count, perf._ram_gb, perf._physical_cores = saved_p
    check("rust core: perf plan matches Python across hardware cases",
          not bad_perf, str(bad_perf[:2]))
    check("rust core: perf plan rejects non-finite RAM and non-int cores",
          rustcore.perf_plan(8, float("nan"), 0) is None
          and rustcore.perf_plan(8, float("inf"), 0) is None
          and rustcore.perf_plan(8.0, 16.0, 0) is None  # pyright: ignore[reportArgumentType]
          and rustcore.perf_plan(8, "16", 0) is None, "")  # pyright: ignore[reportArgumentType]

    saved_plan = perf.Profile._plan_python
    saved_p = (perf._cpu_count, perf._ram_gb, perf._physical_cores)
    try:
        perf._cpu_count = lambda: 8
        perf._ram_gb = lambda: 16.0
        perf._physical_cores = lambda: 8

        def _boomplan(*_a, **_k):
            raise AssertionError("Python fallback called while Rust was loaded")

        perf.Profile._plan_python = _boomplan
        prof = perf.Profile()
        pserved = prof.tier == "high" and prof.max_connections == 448
    finally:
        perf.Profile._plan_python = saved_plan
        perf._cpu_count, perf._ram_gb, perf._physical_cores = saved_p
    check("rust core: perf.Profile uses Rust when available", pserved, "")


def _fallback_contract():
    q = _dns_query("example.com")
    resp = _dns_resp("example.com", [
        ("example.com", 1, 60, bytes([1, 2, 3, 4]))])
    tc = resp[:2] + b"\x02" + resp[3:]
    saved_avail = rustcore.available
    try:
        rustcore.available = lambda: False
        ok = (
            directlist._host("API.DeepAI.org:443") == "api.deepai.org"
            and directlist.matches("deepai.org") is True
            and directlist.pac_rules() == directlist._pac_rules_py()
            and asciiart.pieces(5) == asciiart._pieces_py(5)
            and asciiart.render(5) == asciiart._render_py(5)
            and hotpath.pieces_carry_hostname([12], 5, 12) is True
            and hotpath.slices_of(b"abc", [0, 1], [1, 2])
            == [b"a", b"bc"]
            and netif._kind(6, "vEthernet") == "VPN"
            and dnsmsg.is_truncated(tc) is True
            and dnsmsg.response_matches_query(resp, q) is True
            and dnsmsg.parse_response(resp, "example.com")
            == dnsmsg._parse_response_py(resp, "example.com")
            and faq.parse("Q?\n  a\n") == faq._parse_py("Q?\n  a\n")
            and tzinfo.label("Eastern Standard Time", 0)
            == tzinfo._label_py("Eastern Standard Time", 0)
            and tzinfo.offset_label(0)
            == tzinfo._fmt_offset(tzinfo._offset_minutes(0))
            and uwp.parse_exemptions("Name: foo\n")
            == uwp._parse_exemptions_py("Name: foo\n")
            and uwp.parse_packages("A|Fam\n")
            == uwp._parse_packages_py("A|Fam\n")
            and uwp.is_os_package("MSTeams", "MSTeams_x")
            == uwp._is_os_package_py("MSTeams", "MSTeams_x")
            and uwp._describe("", "Microsoft.Store_x_y")
            == uwp._describe_py("", "Microsoft.Store_x_y")
            and uwp.advice("Fam_Name")
            == uwp._advice_py("Fam_Name")
            and reach.classify(ValueError("weird"))
            == reach._classify_py(ValueError("weird"))
            and reach._to_self("http://localhost:8890")
            == reach._to_self_py("http://localhost:8890")
            and reach._looks_html("  <html>") == reach._looks_html_py("  <html>")
            and notify._esc("a&b") == notify._esc_py("a&b")
            and notify._state_block_reason(6)
            == notify._state_block_reason_py(6)
            and notify._toast_script("T", "M", 5, False)
            == notify._toast_script_py("T", "M", 5, False)
            and perf.Profile().tier
            == perf.Profile()._plan_python()["tier"]
            and proxy._is_loopback_host("localhost") is True
            and proxy._upstream_target("h:8080") == ("h", 8080)
            and fwblock._port_scope_has("443", 443) is True
            and diagupload._clip_context("abc", 2) == "ab"
            and diagupload._is_blocking("http 403") is True
            and diagui.failure_text({"last_error": "timeout"})
            == diagui._failure_text_py({"last_error": "timeout"})
        )
        wlan = "    State : connected\n    Radio status : Hardware On\n"
        saved_run = netblock._run
        try:
            netblock._run = lambda *_a, **_k: wlan
            ok = ok and (netblock._read_wlan(1)
                         == netblock._parse_wlan_py(wlan))
        finally:
            netblock._run = saved_run
    finally:
        rustcore.available = saved_avail
    check("rust core: every wrapper falls back to Python when unavailable",
          ok, "")

    # A raising bridge call must also fall back, never break the caller.
    bridge_names = (
        "direct_host", "direct_matches", "direct_pac_rules",
        "ascii_pieces", "ascii_caption", "ascii_detail", "ascii_render",
        "max_piece_hostname", "pieces_carry_hostname", "slices_check",
        "netif_kind", "dnsmsg_is_truncated", "dnsmsg_response_matches",
        "dnsmsg_parse_response", "faq_parse", "tzinfo_label",
        "tzinfo_fmt_offset", "netblock_parse_wlan",
        "uwp_parse_exemptions", "uwp_parse_packages",
        "uwp_is_os_package", "uwp_describe", "uwp_advice",
        "update_ver_tuple", "update_rule", "update_release", "update_check",
        "reach_classify", "reach_looks_html", "reach_to_self",
        "notify_esc", "notify_state_reason", "notify_script", "perf_plan",
        "proxy_norm_domain", "proxy_is_loopback", "proxy_catchall",
        "proxy_shexp_match", "proxy_upstream_target",
        "proxy_upstream_field_error", "proxy_masked_up", "proxy_host_header",
        "proxy_link_local", "proxy_ipv6_only", "proxy_parse_hostport",
        "proxy_split_abs_target", "proxy_valid_authority_host",
        "proxy_is_ip_literal", "proxy_host_flags",
        "fw_port_scope_has", "fw_rule_scope", "fw_allow_covers",
        "fw_rule_profile_hit", "fw_out_block_on_active",
        "fw_is_python_exe", "fw_ps_quote",
        "diag_is_self_report", "diag_is_blocking", "diag_clip_context",
        "diag_repeat_key", "diag_failure_text",
    )
    saved = {name: getattr(rustcore, name) for name in bridge_names}
    saved_run = netblock._run
    try:
        for name in bridge_names:
            setattr(rustcore, name,
                    lambda *_a, **_k: (_ for _ in ()).throw(
                        RuntimeError("broken core")))
        wlan = "    State : connected\n    Radio status : Hardware On\n"
        netblock._run = lambda *_a, **_k: wlan
        _fb_prof = perf.Profile()
        _fb_plan = _fb_prof._plan_python()
        ok = (
            directlist._host("API.DeepAI.org:443") == "api.deepai.org"
            and directlist.matches("deepai.org") is True
            and directlist.pac_rules() == directlist._pac_rules_py()
            and asciiart.pieces(5) == asciiart._pieces_py(5)
            and asciiart.caption(0.5) == asciiart._caption_py(0.5)
            and asciiart.detail(0.0, "x") == asciiart._detail_py(0.0, "x")
            and asciiart.render(5) == asciiart._render_py(5)
            and hotpath.max_piece_in_hostname([2, 6, 2], 2, 8) == 6
            and hotpath.pieces_carry_hostname([12], 5, 12) is True
            and hotpath.slices_of(b"abc", [0, 1], [1, 2])
            == [b"a", b"bc"]
            and netif._kind(71, "Wi-Fi") == "Wi-Fi"
            and dnsmsg.is_truncated(tc) is True
            and dnsmsg.response_matches_query(resp, q) is True
            and dnsmsg.parse_response(resp, "example.com")
            == dnsmsg._parse_response_py(resp, "example.com")
            and faq.parse("Q?\n  a\n") == faq._parse_py("Q?\n  a\n")
            and tzinfo.label("Eastern Standard Time", 0)
            == tzinfo._label_py("Eastern Standard Time", 0)
            and tzinfo.offset_label(0)
            == tzinfo._fmt_offset(tzinfo._offset_minutes(0))
            and netblock._read_wlan(1)
            == netblock._parse_wlan_py(wlan)
            and uwp.parse_exemptions("Name: foo\n")
            == uwp._parse_exemptions_py("Name: foo\n")
            and uwp.parse_packages("A|Fam\n")
            == uwp._parse_packages_py("A|Fam\n")
            and uwp.is_os_package("MSTeams", "MSTeams_x")
            == uwp._is_os_package_py("MSTeams", "MSTeams_x")
            and uwp._describe("", "Microsoft.Store_x_y")
            == uwp._describe_py("", "Microsoft.Store_x_y")
            and uwp.advice("Fam_Name") == uwp._advice_py("Fam_Name")
            and reach.classify(ValueError("weird"))
            == reach._classify_py(ValueError("weird"))
            and reach._to_self("http://localhost:8890")
            == reach._to_self_py("http://localhost:8890")
            and reach._looks_html("  <html>") == reach._looks_html_py("  <html>")
            and notify._esc("a&b") == notify._esc_py("a&b")
            and notify._state_block_reason(6)
            == notify._state_block_reason_py(6)
            and notify._toast_script("T", "M", 5, False)
            == notify._toast_script_py("T", "M", 5, False)
            and _fb_prof.tier == _fb_plan["tier"]
            and all(getattr(_fb_prof, _k) == _fb_plan[_k]
                    for _k in perf.Profile._PLAN_FIELDS)
            and proxy._is_loopback_host("localhost") is True
            and proxy._upstream_target("h:8080") == ("h", 8080)
            and fwblock._port_scope_has("443", 443) is True
            and diagupload._clip_context("abc", 2) == "ab"
            and diagupload._is_blocking("http 403") is True
            and diagui.failure_text({"last_error": "timeout"})
            == diagui._failure_text_py({"last_error": "timeout"})
        )
    finally:
        for name, fn in saved.items():
            setattr(rustcore, name, fn)
        netblock._run = saved_run
    check("rust core: a raising helper returns to Python silently", ok, "")

    env = dict(os.environ)
    env["HOOKIP_CORE"] = "0"
    code = (
        "import sys; sys.path.insert(0, %r);"
        "from hookip import asciiart, directlist, notify, perf, reach, rustcore;"
        "print(rustcore.available());"
        "print(rustcore.load_error());"
        "print(directlist.matches('API.DeepAI.org'));"
        "print(asciiart.render(5).count('\\n'));"
        "print(reach.classify(TimeoutError('timed out'), stage='connect')[0]"
        " in ('timeout', 'offline'));"
        "print(notify._esc('a&b'));"
        "p = perf.Profile(); print(p.tier == p._plan_python()['tier'])"
        % ROOT
    )
    try:
        proc = subprocess.run([sys.executable, "-c", code], env=env,
                              capture_output=True, text=True, timeout=60,
                              cwd=ROOT)
        lines = (proc.stdout or "").strip().splitlines()
        ok = (proc.returncode == 0 and len(lines) >= 7
              and lines[0] == "False" and "disabled by HOOKIP_CORE" in lines[1]
              and lines[2] == "True" and lines[3] == "13"
              and lines[4] == "True" and lines[5] == "a&amp;b"
              and lines[6] == "True")
    except Exception as exc:      # noqa: BLE001
        lines, ok = [str(exc)], False
    check("rust core: HOOKIP_CORE=0 disables the helper cleanly", ok,
          str(lines))


def main():
    _build_contract()
    out, built = _rebuild_if_stale()
    if not built or _core_is_stale():
        check("rust core: native/build/HookIPCore.dll is current", False, out)
        passed = sum(1 for _n, ok in RESULTS if ok)
        print(f"Summary: {passed}/{len(RESULTS)} passed")
        return 1
    check("rust core: native/build/HookIPCore.dll is current", True, "")
    loaded_dll = rustcore._load()
    check("rust core: built DLL loads with ABI 1",
          rustcore.available() and rustcore.impl() == "rust"
          and rustcore.path().endswith("HookIPCore.dll")
          and loaded_dll is not None
          and int(loaded_dll.hookip_core_abi()) == 1,
          f"{rustcore.path()} {rustcore.load_error()}")
    _export_contract()
    _directlist_parity()
    _ascii_parity()
    _hotpath_parity()
    _netif_parity()
    _dnsmsg_parity()
    _misc_parity()
    _reach_notify_perf_parity()
    _candidates_contract()
    _loader_contract()
    _fallback_contract()

    # The crate's own unit tests are part of the battery too (the build script
    # only runs them when rebuilding).
    try:
        crate = os.path.join(ROOT, "native", "hookip_core")
        proc = subprocess.run(
            [_cargo_exe(), "test", "--offline", "--target-dir",
             os.path.join(crate, "target")],
            capture_output=True, text=True, timeout=180, cwd=crate)
        ok = proc.returncode == 0 and "test result: ok" in (proc.stdout or "")
        detail = (proc.stdout or "")[-250:] + (proc.stderr or "")[-150:]
    except Exception as exc:      # noqa: BLE001
        ok, detail = False, str(exc)
    check("rust core: cargo unit tests pass offline", ok, detail)

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
