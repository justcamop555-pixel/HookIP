"""Run every HookIP test suite and print one combined summary.

  python tests/run_all.py            # all suites, full output
  python tests/run_all.py -q         # only the per-suite summary lines
  python tests/run_all.py test_doh   # substring filter, e.g. one suite

Exit code 0 only when EVERY suite passes.
"""
import json
import os
import subprocess
import sys
import time

# NO BYTECODE, FROM THE FIRST IMPORT ON.
#
# THIS MUST BE ABOVE EVERY `from hookip import ...` BELOW. The harness
# itself imports hookip (winproxy, dataguard, vpn) while it is still
# building the per-suite environment - so setting the flag only in that
# environment left the HARNESS's own imports writing .pyc files, and the
# first suite then imported stale bytecode anyway (measured: a sweep at
# line ~520 still found __pycache__ recreated).
#
# WHY IT MATTERS: Python validates a .pyc on (mtime, size) alone, so a
# source re-write inside the same second at the same length leaves the
# PREVIOUS bytecode valid. That is not hypothetical here - it produced
#     TypeError: _hold_due() takes 2 positional arguments but 3 were given
# in four suites at once (a call from the new source reaching a function
# object from the old bytecode). Rules 5 clears the caches around a
# RELEASE; nothing enforced it during a run, so a suite could flip red for
# a defect that did not exist.
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"


def _real_proxy_snapshot():
    """The machine's ACTUAL proxy settings, taken before any suite runs.

    Global canary: if ANY suite leaks a write into the user's real
    Internet Settings (this genuinely happened once — an unpatched
    restore_from_file test set ProxyServer to a fixture value and took
    the user's internet down), run_all detects it, RESTORES the original
    values and fails the run."""
    if os.name != "nt":
        return None
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as k:
        vals = {}
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                     "AutoConfigURL"):
            try:
                v, _t = winreg.QueryValueEx(k, name)
            except FileNotFoundError:
                v = None
            vals[name] = v
    # the WPAD auto-detect state — the AUTHORITATIVE value lives in
    # WinINET's connection flags (the blob gets reverted by WinINET's own
    # flush), so both are snapshotted when hookip is importable
    conn_path = key_path + r"\Connections"
    wpad = None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path) as k:
            blob, _t = winreg.QueryValueEx(k, "DefaultConnectionSettings")
            if isinstance(blob, (bytes, bytearray)) and len(blob) > 8:
                wpad = bool(blob[8] & 0x08)
    except OSError:
        pass
    flags = None
    try:
        from hookip import winproxy as _wpx
        flags = _wpx._conn_flags()
    except Exception:
        pass
    return (key_path, vals, (conn_path, wpad, flags))


def _restore_real_proxy(snap):
    import winreg
    # snap is (key_path, vals, (conn_path, wpad, flags)) — unpack by index
    # (the WPAD state is restored by _restore_wpad_flag, not here)
    key_path, vals = snap[0], snap[1]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0,
                            winreg.KEY_SET_VALUE) as k:
            for name, v in vals.items():
                if v is None:
                    try:
                        winreg.DeleteValue(k, name)
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(
                        k, name, 0,
                        winreg.REG_DWORD if name == "ProxyEnable"
                        else winreg.REG_SZ, v)
    except OSError:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# BACKSTOP (rule 6, "isolate tests from the user"): the injected
# sitecustomize below redirects TWO user environments to private Temp
# folders at interpreter start, before any suite code runs:
#
# 1. the data guard's split key (HKCU\Software\HookIP + keystore3.bin).
#    Measured: test_app_logic.py::hlog encrypts / decrypts lines directly,
#    which on a fresh key -- or a session whose key was dropped -- CREATED
#    and rotated HKCU\Software\HookIP's DataKey.
# 2. the app data folder (%LOCALAPPDATA%\HookIP). Measured: five suites
#    built a REAL App(root) with no sandbox, so Config.load() read the
#    user's real settings.json under the ISOLATED key - the blob would not
#    decrypt, the file was QUARANTINED to settings.json.bad.<ts> and the
#    next save replaced it with defaults; test_dacls.py hardened the real
#    folder. hookip.config.APP_DIR / SETTINGS_PATH are redirected instead.
#
# The generated file (tests/_keyiso/sitecustomize.py, gitignored) is
# rewritten from this literal on every run, so it can never drift.
_KEY_ISOLATION = '''"""Injected into every test process by tests/run_all.py.

Two backstops run at interpreter start, before any suite code:

1. THE DATA GUARD'S SPLIT KEY must never touch the user's REAL
   HKCU\\\\Software\\\\HookIP or keystore3.bin. The moment hookip.dataguard
   is imported the key is redirected to a private Temp folder - so a
   suite that uses encrypt_line / decrypt_line WITHOUT its own sandbox
   cannot create or rotate the user's key.

2. THE APP DATA FOLDER (%LOCALAPPDATA%\\\\HookIP) must never be read,
   written, quarantined or hardened by a test. Measured: five suites
   built a REAL App(root) with no sandbox, so Config.load() read the
   user's real settings.json under the ISOLATED key (backstop 1) - the
   blob failed to decrypt, the file was QUARANTINED to
   settings.json.bad.<ts> and the next save replaced it with defaults;
   test_dacls.py called dataguard.harden_dir(APP_DIR) on the real
   folder. The moment hookip.config is imported, APP_DIR and
   SETTINGS_PATH are redirected to a private Temp folder, so every
   suite - including one that never sandboxes itself - reads, writes,
   quarantines and hardens ONLY that folder.

NOTHING HEAVY IS IMPORTED, NOT EVEN AT PATCH TIME. tests/test_perf.py
asserts that a fresh interpreter importing hookip.app has NOT loaded
tempfile or shutil, and hookip.app imports hookip.dataguard - so the
patch below runs there. The private Temp dirs are therefore built with
os alone (no tempfile, no shutil) and removed by hand at exit.
"""
import os as os_u

_hookip_key_dir = {"dir": ""}
_hookip_data_dir = {"dir": ""}
# re-entrancy guard: importing a module from its own "import" audit hook
# fires the event again (measured: an unguarded self-import recursed to
# RecursionError). One flag per target module keeps the nested import
# straight through to the real load, then the patch lands on it.
_hookip_patching = {"names": set()}


def hookip_key_isolation(reg_path, keystore_path, keydir=None):
    """Return the private (registry path, keystore) for a REAL one.

    A path already pointing somewhere else (a suite's own sandbox) is kept
    as is."""
    reg = reg_path
    # compare on the BACKSLASH form only: the nesting inside this literal
    # is easy to get wrong, and a miss would silently keep the real key
    if reg.replace("/", "\\\\").lower() == "software\\\\hookip":
        reg = "Software\\\\HookIPTest\\\\SuiteBackstop"
    store = keystore_path
    if keydir and (store is None
                   or "hookip" in store.lower()
                   and "hookip_suite_keys_" not in store):
        store = os_u.path.join(keydir, "keystore3.bin")
    return reg, store


def hookip_data_isolation(app_dir, settings_path, localappdata, datadir=None):
    """Return the private (APP_DIR, SETTINGS_PATH) for the REAL app folder.

    Only the user's own %LOCALAPPDATA%\\\\HookIP is redirected; a path that
    already points somewhere else (a suite's own sandbox, a portable
    folder) is kept as is."""
    if not datadir or not app_dir:
        return app_dir, settings_path
    real = os_u.path.join(localappdata, "HookIP") if localappdata else ""
    app = app_dir
    if not real or os_u.path.normcase(os_u.path.abspath(app_dir)) == \\
            os_u.path.normcase(os_u.path.abspath(real)):
        app = datadir
    path = settings_path
    if not settings_path or os_u.path.normcase(os_u.path.dirname(
            os_u.path.abspath(settings_path))) == \\
            os_u.path.normcase(os_u.path.abspath(app_dir)):
        path = os_u.path.join(app, "settings.json")
    return app, path


def _rmtree(path):
    """rm -r with os only (shutil is on the import diet)."""
    try:
        for root, dirs, files in os_u.walk(path, topdown=False):
            for name in files:
                try:
                    os_u.remove(os_u.path.join(root, name))
                except OSError:
                    pass
            for name in dirs:
                try:
                    os_u.rmdir(os_u.path.join(root, name))
                except OSError:
                    pass
        os_u.rmdir(path)
    except OSError:
        pass


def _private_dir(store, prefix):
    """A private Temp dir for this process, made on first use."""
    if not store["dir"]:
        base = os_u.environ.get("TEMP") or os_u.environ.get("TMP") or ""
        if not base or not os_u.path.isdir(base):
            raise SystemExit("unexpected Temp dir: %r" % (base,))
        d = os_u.path.join(base, "%s%d_%s"
                           % (prefix, os_u.getpid(), os_u.urandom(4).hex()))
        os_u.makedirs(d, exist_ok=False)
        try:
            import atexit as atexit_u
            atexit_u.register(_rmtree, d)
        except Exception:      # noqa: BLE001 - cleanup is best effort
            pass
        store["dir"] = d
    return store["dir"]


def _key_dir():
    """The private Temp dir for the data-guard key, made on first use.

    A battery run passes HOOKIP_TEST_KEY_DIR so every suite and every
    child process it spawns shares ONE keystore beside the same registry
    key. With a per-process dir the parent's registry half survived while
    the child had no keystore: a mismatched split pair (and, after the
    safe no-rotation loader fix, a degraded legacy session)."""
    shared = os_u.environ.get("HOOKIP_TEST_KEY_DIR", "")
    if shared and os_u.path.isdir(shared):
        return shared
    return _private_dir(_hookip_key_dir, "hookip_suite_keys_")


def _data_dir():
    """The private Temp app-data dir, made on first use."""
    return _private_dir(_hookip_data_dir, "hookip_suite_data_")


def _patch():
    try:
        from hookip import dataguard as dg
        dg._KEY_REGISTRY_PATH, dg._KEYSTORE_PATH = hookip_key_isolation(
            dg._KEY_REGISTRY_PATH, dg._KEYSTORE_PATH, _key_dir())
    except Exception:          # noqa: BLE001 - a backstop must never raise
        pass


def _patch_config():
    try:
        from hookip import config as cf
        cf.APP_DIR, cf.SETTINGS_PATH = hookip_data_isolation(
            cf.APP_DIR, cf.SETTINGS_PATH,
            os_u.environ.get("LOCALAPPDATA", ""), _data_dir())
    except Exception:          # noqa: BLE001 - a backstop must never raise
        pass


def _hook(event, args):
    if event != "import":
        return
    name = args[0]
    if name not in ("hookip.config", "hookip.dataguard"):
        return
    if name in _hookip_patching["names"]:
        return
    _hookip_patching["names"].add(name)
    try:
        if name == "hookip.config":
            _patch_config()
        else:
            _patch()
    finally:
        _hookip_patching["names"].discard(name)


_installed = globals().get("_hookip_key_hook_installed")
if not _installed:
    import sys as sys_u
    sys_u.addaudithook(_hook)          # fires right BEFORE the module body
    globals()["_hookip_key_hook_installed"] = True

if __name__ == "__main__":             # self-check mode: print, exit
    import sys as _sys_chk
    _root = os_u.path.dirname(os_u.path.dirname(os_u.path.dirname(
        os_u.path.abspath(__file__))))
    if _root not in _sys_chk.path:
        _sys_chk.path.insert(0, _root)
    import hookip.config as cf         # noqa: E402
    import hookip.dataguard as dg      # noqa: E402
    print(repr((cf.APP_DIR, cf.SETTINGS_PATH)))
    print(repr((dg._KEY_REGISTRY_PATH, dg._KEYSTORE_PATH)))
'''

SUITES = [
    "test_harness.py",     # the runner itself — a broken runner hides
                           # every other failure, so it goes first
    "test_run_record.py",  # the battery's run record + the app-data
                           # isolation backstop (%LOCALAPPDATA%\HookIP
                           # must never be read or written by a suite)
    "test_types.py",       # pyright over hookip/ + tests/ — the same
                           # findings VS Code's Pylance shows, surfaced
                           # in the battery instead of via screenshots
    "test_perf.py",        # fast logic first, real-process suites last
    "test_idle_redraw.py",  # the idle-cost fixes: the top-domains hint no
                            # longer forces a window relayout from its own
                            # <Configure> (13.69 ms -> 0.05 ms per resize
                            # frame), and the periodic display/netif probes
                            # build their ctypes structures once instead of
                            # per poll (that churn grew the object count
                            # ~800/min in a window doing nothing)
    "test_hotpath.py",     # the shared C++/Python plan contract (pure)
    "test_resize_fit.py",  # resize detection on a REAL window: every size
                           # is reached and settled once, a second gesture
                           # settles too, no gesture flag survives, and the
                           # display watcher applies a changed signature
                           # while re-arming exactly one timer (the
                           # "sometimes not detect when resize" report)
    "test_dnsmsg.py",
    "test_tlsfrag.py",
    "test_fuzz.py",        # deterministic fuzz over untrusted parsers (pure)
    "test_native.py",      # C++ parser bridge + C++ test exe parity
    "test_native_parity.py",  # Rust unit tests + DIRECT C++ vs Rust parity
                              # over every export (the combined check)
    "test_native_fallback.py",  # the helper/Python COMBINATION: every
                                # decline path stays lossless and reported
    "test_native_shader.py",  # C++-only frame shader: the PRE-REDRAW shade
                               # table and the per-frame REDRAW shade, and
                               # their byte parity with the Python fallback
    "test_native_helpers.py",  # helper identity (Rust vs C++) and the two
                               # handlers (native, Python): names, capability
                               # list, routing agreement
    "test_native_spark.py",  # the throughput graph's native PRE-REDRAW +
                             # REDRAW: frame parity with the Python fallback,
                             # refusals, and the _draw_spark wiring
    "test_native_resize.py",  # the smooth-resize preview: Win32 subclass +
                             # Direct2D pre-redraw + DirectWrite size badge,
                             # the ABI, the refusal contract and the app wiring
    "test_rust_core.py",   # Rust core ports (directlist/asciiart/hotpath/
                           # netif): Rust/Python parity, active wrapper use,
                           # clean fallback, exports and build contract
    "test_rust_stage3.py",  # stage-3 Rust helpers (proxy/firewall/diag
                            # policy): parity, served proof, fallback and
                            # the optional 27-export group contract
    "test_release_guards.py",  # live update checker (no fabricated assets,
                               # tag/version guard) + fail-closed PE download
                               # guards for FileVersion and architecture
    "test_update_native.py",  # Rust update engine: version/rule/release
                              # parity, native worker dispatch, WinInet error
                              # mapping, generation guard, Python fallbacks
    "test_dataguard.py",
    "test_dacls.py",       # the ACE reader vs the real ACL struct, and
                           # that a repair really makes files openable
    "test_config.py",
    "test_logutil.py",
    "test_diagbundle.py", # local redacted INFO+ report bundles (pure logic)
    "test_diagscrub.py",  # the privacy boundary: what may leave the machine
    "test_diagupload.py", # the opt-in uploader: consent, queue bounds, no unscrubbed wire
    "test_diagctl.py",    # the app-side consent bridge + persistence of the choice
    "test_excl_warn_once.py", # a config warning fires once, not at every launch
    "test_diag_autosend.py",  # auto-send modes + the blocked-sender toast
    "test_diag_preview.py",   # the consent preview equals the real payload
    "test_diag_card_layout.py", # ...and the card shows it without clipping
    "test_diag_card_toggle.py", # the example hides/shows and is never blank
    "test_diag_feedback.py",  # a blocked upload SAYS so, and retries
    "test_diag_notify_fail.py", # a failed upload announces itself, once
    "test_diag_store.py",       # a 2xx is not proof; failures are logged
    "test_diag_row_layout.py",  # the status row must fit the window
    "test_diag_details.py",   # ...and the Details column is never hidden
    "test_display_units.py",  # a scaled laptop never clips the window
    "test_no_live_upload.py",  # the battery must never POST to prod
    "test_secrets.py",       # rule 14: no credential in the repo
    "test_diag_offline_toast.py",  # a failed send SAYS so - on the
    #                             press the user asked for
    "test_diag_stuck.py",     # no silent On, no repeat flood, no lost consent
    "test_tzinfo.py",          # readable AM/PM report time, no place names
    "test_encoding.py",        # no mojibake reaches the log or the wire
    "test_english.py",         # rule 0: no non-English letter in shipped
    #                            text (a Greek sigma used as a glyph and a
    #                            double-encoded FAQ middle dot both shipped)
    "test_sleep_truth.py",     # a machine that is ON but idle keeps its
    #                            proxy: no idle timeout and no late timer
    #                            may stop it (games disconnected on return)
    "test_winproxy.py",
    "test_app_logic.py",
    "test_aero_theme.py",  # Aero palette contrast, generated logos/button
                           # faces and real Tk skinning
    "test_faq.py",         # FAQ.txt reader + the FAQ tab (search, missing file)
    "test_notify.py",      # deterministic toast checker (no real PowerShell)
    "test_tooltip_geometry.py",  # a tip stays inside the DESKTOP,
    #                            not Tk's virtual one
    "test_portable_ui.py",  # portable data folder + the hints that name it,
    #                       # fast load, and every tab at laptop/desktop
    #                       # widths (no control may overflow)
    "test_wheel_pages.py",  # the wheel over a form moves the page
    #                        (inputs included), never the control
    "test_gesture_lag.py",  # drag/resize lag: no hidden repaints, no
    #                         self-armed pressure, uploads visible
    "test_ui_stress.py",   # rapid tab switching / failed lazy builds
    "test_layout_fit.py",  # tab layout fit + show-time completeness
    #                         (native column fit, no late pop-in)
    "test_update.py",
    "test_vpn.py",
    "test_doh.py",
    "test_proxy.py",       # real sockets (~25 s)
    "test_running_truth.py",  # running-proxy truth audit: synchronous
                              # CONNECT ack, target parsing, restricted PAC/
                              # bypass/NO_PROXY parity, machine-policy pill,
                              # network-change detection source, zero-length
                              # SNI, DoH CONNECT status parsing
    "test_portfree.py",    # the ONE port probe: agreements, reserved
                           # ranges, deterministic "Find free", the
                           # identity probe's latency bound (real sockets)
    "test_watchdog.py",    # real child processes (~14 s)
    "test_end_task_restore.py",  # 'End task' always gives the internet
                                 # back (startup + watchdog + tray paths)
    "test_restore_internet.py",  # Restore internet false positives: a
                                 # disarmed HookIP leftover restores the
                                 # backup, undecodable backup goes DIRECT,
                                 # the direct probe never cries captive portal
    "test_log_live.py",     # the Activity log really fills while RUNNING
    "test_reachability.py",  # read-but-never-written bugs: the overlay's
                             # stage line, the pinned-name queue, api_report
    "test_report_path.py",  # the reporting server can actually accept us
                            # (the 42501 that killed every bug report)
    "test_engagement.py",   # the registry entry is defended from the moment
                            # it points at HookIP (not only once running)
    "test_field_reports.py",  # the three v1.3.1 field reports: the hint over
                              # the headings, reporting after a link change,
                              # and a sleep that silenced the proxy
    "test_reach_reasons.py",  # NO MORE SILENT FALLBACKS: every reason GitHub
                              # or Supabase cannot be reached is DETECTED and
                              # EXPLAINED (offline vs firewall vs DNS filter
                              # vs antivirus TLS scan vs captive portal)
    "test_firewall_block.py",  # a firewall / network that blocks HookIP ITSELF
                               # is detected (Windows Firewall rule, sign-in
                               # page, airplane mode) - and never falsely
    "test_tray_app_coexist.py",  # the app and its tray icon agree: one menu
                                 # state source, one shutdown, no dead clicks
    "test_wheel_layout.py",   # the wheel field report: a pane with NO handler
                              # (exclusions, report windows), a dashboard that
                              # clipped at the DEFAULT size, and a compact rule
                              # that ignored DPI-scaled logical height
    "test_uwp.py",         # Store/UWP loopback isolation probe (real
                           # CheckNetIsolation query, read-only)
    "test_upload_shape.py",   # "could not send, always": PostgREST PGRST102
                              # on a mixed-shape batch, the poll that blamed
                              # the server after an HTTP answer, and the row
                              # text that named no cause
    "test_wheel_engine.py",   # "mouse wheel needs improving on every page":
                              # Tk 9's renumbered wheel buttons, the canvas
                              # step that stuck, the deaf dashboard hint and
                              # one notch stepping a page twice
    "test_touchpad_scroll.py",  # "scrollbar up/down and left/right is not
                                # work for laptop than PC": Tk 9's
                                # <TouchpadScroll> event, the class-binding
                                # takeover, Treeview rows, bar single-step
    "test_always_online.py",  # "it all needs always online": the offline false
                              # positive, a transient 4xx muting the session,
                              # the proxy-free retry, the status-bar link and
                              # the dead-port restore
    "test_antitamper.py",  # OS key watch + listener identity (real
                           # registry events / real listener, last)
    "test_launcher.py",   # --native-check survives a console-less exe
                          # (broken/closed stdout used to surface as the
                          # "Unhandled exception in script" dialog)
]


def _restore_wpad_flag(conn_path, want_on):
    """Restore the WPAD auto-detect state: the AUTHORITATIVE value lives
    in WinINET's connection flags (the registry blob alone gets reverted
    by WinINET's next flush), so the flags are set through the WinINET
    API when hookip is importable, with the blob as the fallback."""
    try:
        sys.path.insert(0, ROOT)
        from hookip import winproxy as _wpx
        flags = _wpx._conn_flags()
        if flags is not None:
            target = (flags | 0x08) if want_on else (flags & ~0x08)
            _wpx._set_conn_flags(target)
            return
    except Exception:
        pass
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path) as k:
            blob, _t = winreg.QueryValueEx(k, "DefaultConnectionSettings")
        patched = bytearray(blob)
        if want_on:
            patched[8] |= 0x08
        else:
            patched[8] &= ~0x08 & 0xFF
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path,
                            0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "DefaultConnectionSettings",
                              0, winreg.REG_BINARY, bytes(patched))
    except OSError:
        pass


def _nums(summary):
    """Parse 'Summary: a/b ...' (module-level so the harness suite can
    test the parsing the TOTAL depends on)."""
    body = summary.split("Summary:", 1)[-1].strip()
    got = body.split("/")[0].strip()
    want = body.split("/")[1].split()[0].strip() if "/" in body else "0"
    try:
        return int(got), int(want)
    except ValueError:
        return 0, 0


def _ps_native_stderr_lines(lines):
    """Which lines are PowerShell's wrapper around a NATIVE stderr write?

    A test that redirects its own output into the pipeline gets Tk's
    native stderr ("invalid command name ...") merged in, and Windows
    PowerShell then decorates it with four lines of its own:

        python : Traceback ...            <- the program name again
        At line:1 char:181 + ...           <- the command text echo
        + CategoryInfo : NotSpecified ...  <- the classified error
        + FullyQualifiedErrorId : ...

    They are the SHELL talking about the merge, not a result: counting
    them as PASS/FAIL lines made a green suite fail the battery.
    """
    body = list(lines or ())
    drop = set()
    for i, ln in enumerate(body):
        s = ln.strip()
        if not s.startswith("+ "):
            continue
        if ("CategoryInfo" in s or "FullyQualifiedErrorId" in s):
            drop.add(i)
            # the two lines before it: "python : ..." and "At line:..."
            for k in (1, 2):
                if i - k >= 0 and body[i - k].strip():
                    drop.add(i - k)
    return drop


def _summary_integrity(output, summary, counted=None):
    """(ok, note): does the PRINTED result match the printed summary?

    THE GAP THIS CLOSES: the runner trusted "Summary: a/b" as long as the
    exit code was 0 and a == b. A suite that prints "FAIL ..." lines and
    then summarizes "5/5 passed" therefore passed the battery.

    `counted` is the summary's own denominator (the runner passes it in).
    A suite may ALSO state its count ("Checks: N", fine when output and
    stderr are redirected into one stream); when it does, that number
    must match the summary or the mismatch is reported. Otherwise the
    PASS/FAIL line count is compared, with PowerShell's wrapper lines
    (which mimic them) removed.

    Returns (True, "") when they agree, when there is nothing to compare
    (a suite with no checks), or (False, note) on a mismatch.
    """
    lines = str(output or "").splitlines()
    drop = _ps_native_stderr_lines(lines)
    counted_lines = [ln for i, ln in enumerate(lines) if i not in drop]
    # LEADING SPACE IS STILL A RESULT LINE: test_english.py and
    # test_sleep_truth.py print "  PASS ..." (indented), so the old
    # startswith("PASS ") saw ZERO lines for them - their summary was never
    # compared against anything and an indented FAIL line would have been
    # invisible to this guard.
    n_pass = sum(1 for ln in counted_lines if ln.lstrip().startswith("PASS "))
    n_fail = sum(1 for ln in counted_lines if ln.lstrip().startswith("FAIL "))
    passed, wanted = _nums(summary)
    stated = None
    for ln in lines:
        if ln.startswith("Checks: "):
            try:
                stated = int(ln.split(":", 1)[1].strip())
            except ValueError:
                stated = None
            break
    if counted is None:
        counted = wanted
    if stated is not None:
        if stated != counted:
            return False, (f"the suite printed {stated} checks but the "
                           f"summary says {passed}/{wanted} - suite bug")
        # THE STATED COUNT IS NOT A LICENCE TO SKIP THE FAIL-LINE CHECK.
        # Returning True here meant the four suites that print "Checks: N"
        # (test_app_logic, test_field_reports, test_uwp, test_wheel_layout)
        # could print FAIL lines and then summarize "N/N passed" and still
        # pass the battery - the exact hole this function exists to close.
        if n_fail:
            return False, (f"the suite printed {n_fail} FAIL line(s) but "
                           f"summarized {passed}/{wanted} - suite bug")
        if passed and not n_pass:
            # A stated count is not a licence to print NO result lines: a
            # suite that summarizes "N/N passed" with zero PASS lines
            # proved nothing on this run.
            return False, (f"the suite summarized {passed}/{wanted} but "
                           f"printed no PASS line - suite bug")
        if passed and n_pass != passed:
            return False, (f"the suite printed {n_pass} PASS line(s) but "
                           f"summarized {passed}/{wanted} - suite bug")
        return True, ""
    if passed and not n_pass and not n_fail:
        return False, (f"the suite summarized {passed}/{wanted} but printed "
                       f"no PASS line - suite bug")
    if not (n_pass or n_fail):
        return True, ""
    if n_pass == passed and n_fail == (counted - passed):
        return True, ""
    return False, (f"summary says {passed}/{wanted} but the output printed "
                   f"{n_pass} PASS / {n_fail} FAIL - suite bug")


def _any_hookip_running():
    """True when a real HookIP process is alive. A LIVE USER SESSION
    writes the real Internet Settings continuously (guards, drift
    repair) — the per-suite canary then races the app's own writes at
    every suite boundary and 'detects' a leak that is actually the
    user's session doing its job. Callers use this to downgrade that
    case to a restored + warned (environmental), never a suite failure."""
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq HookIP.exe"],
            capture_output=True, text=True, timeout=10,
            creationflags=0x08000000)
        for line in (out.stdout or "").splitlines():
            if line.lower().startswith("hookip.exe"):
                return True
    except Exception: # noqa: BLE001 — best effort
        pass
    return False


# The Internet Settings key has a SECOND writer that is not HookIP and not a
# test: a VPN SERVICE rewrites it asynchronously. Measured on this machine
# with NO suite running: ProxyServer went 127.0.0.1:49910 -> None and
# ProxyEnable 0 -> 1 within 12 s, purely warp-svc reacting to proxy churn.
# The canary below only forgave a live HookIP.exe, so a fully green battery
# (5131/5131 checks) was still stamped "FAILURES PRESENT" whenever that
# service happened to write between two suites.
#
# Reuse the VPN registry the APP ships instead of a second list of process
# names: hookip/vpn.py is the one place that knows what a VPN looks like on
# Windows. NOTE the caveat recorded there: a VPN SERVICE runs whenever the
# product is INSTALLED, so its presence never proves anyone is connected -
# which is exactly the evidence needed to say "something else owns this key
# right now", not to accuse a suite.
def _external_proxy_writer():
    """The running external process that can rewrite the real Internet
    Settings, or None. Only a SERVICE/daemon counts: HookIP's own suites
    never spawn one, so its presence explains the write without excusing a
    test."""
    try:
        sys.path.insert(0, ROOT)
        from hookip import vpn as vpnmod
        images = set()
        for row in getattr(vpnmod, "_VPNS", ()):
            for img in row.get("images", ()) or ():
                images.add(str(img).lower())
    except Exception:      # noqa: BLE001 - the canary must never break the run
        return None
    if not images:
        return None
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, timeout=15,
                             creationflags=0x08000000)
    except Exception:      # noqa: BLE001 — best effort
        return None
    for line in (out.stdout or "").splitlines():
        name = line.split(",")[0].strip().strip('"').lower()
        if name and name in images:
            return name
    return None


# ---- THE RUN RECORD ---------------------------------------------------------
# Every battery run writes ONE JSON record of what happened - per suite:
# PASS/FAIL, checks passed/total, seconds, skipped count, the summary line,
# and (when it failed) its name; plus the totals, the exit verdict, the
# version and whether a live HookIP session was running. Records live in
# tests/_runs/ (gitignored, so the repo stays clean and the user's app
# folder is never written by the harness) so the coverage of a session
# survives the console scrollback, and a bare `summary` can be compared
# across runs without trusting it.
#
# HOOKIP_TEST_RUN_DIR overrides the folder; "" disables the record (used
# by tests/test_run_record.py and any sandboxed run).
RUN_DIR_NAME = "_runs"
_RUN_DIR_OVERRIDE = "HOOKIP_TEST_RUN_DIR"


def _run_dir():
    """Where the run records go: tests/_runs under the repo (or the
    override).

    A record is only written for a REAL battery invocation - the runner
    executed as a program (`__name__ == "__main__"`). A suite that calls
    main() with mocked suites (tests/test_harness.py) must not drop a
    record into the user's folder unless it opts in with the override."""
    override = os.environ.get(_RUN_DIR_OVERRIDE)
    if override is not None:
        return override or None
    if __name__ != "__main__":
        return None
    return os.path.join(HERE, RUN_DIR_NAME)


def _write_run_record(path, record):
    """Write the JSON record atomically; best effort, never raises."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + f".{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _record_path(when):
    """A unique record name for this run (local time)."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(when))
    return os.path.join(_run_dir() or "", f"run-{stamp}-{os.getpid()}.json")


def _version_stamp():
    """The release version for the record, read without importing hookip."""
    try:
        with open(os.path.join(ROOT, "hookip", "__init__.py"),
                  encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("__version__"):
                    return line.split("=", 1)[1].strip().strip('"\'')
    except OSError:
        pass
    return ""


def _build_record(results, started, finished, ok, skipped, live_hookip,
                  fail_detail=None):
    """The dict written as one run record (see the block comment above)."""
    suites = []
    for suite, summary, dt, s_ok, s_skip in results:
        passed, total = _nums(summary)
        suites.append({
            "suite": suite,
            "ok": bool(s_ok),
            "passed": passed,
            "total": total,
            "seconds": round(float(dt), 1),
            "skipped": int(s_skip),
            "summary": summary,
        })
    return {
        "schema": 1,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S",
                                 time.localtime(started)),
        "finished": time.strftime("%Y-%m-%dT%H:%M:%S",
                                  time.localtime(finished)),
        "seconds": round(finished - started, 1),
        "ok": bool(ok),
        "version": _version_stamp(),
        "live_hookip": bool(live_hookip),
        "checks_passed": sum(s["passed"] for s in suites),
        "checks_total": sum(s["total"] for s in suites),
        "skipped": int(skipped),
        "suite_count": len(suites),
        "failed": [s["suite"] for s in suites if not s["ok"]],
        "failures": dict(fail_detail or {}),
        "suites": suites,
    }


def main(argv=None):
    # a bare string must be ONE token, not char-iterable ('h' in
    # 'no_such_suite' matched test_harness.py and spawned infinite
    # recursion when the harness suite called main with a string)
    args = list(sys.argv[1:]) if argv is None else (
        [argv] if isinstance(argv, str) else list(argv))
    quiet = "-q" in args
    args = [a for a in args if a != "-q"]
    picked = [s for s in SUITES if any(a in s for a in args)]
    if args and not picked:
        print(f"no suite matches {args} — known suites: {', '.join(SUITES)}")
        return 2
    if not picked:
        picked = SUITES

    started = time.time()
    snap = _real_proxy_snapshot()
    results = []
    fail_detail = {}
    global _LIVE_HOOKIP
    _LIVE_HOOKIP = _any_hookip_running()
    if _LIVE_HOOKIP:
        print("NOTE: a live HookIP session is running — registry "
              "changes during the battery are treated as the "
              "session's own activity, not suite leaks.")
    # ONE shared keystore dir for this battery run (inherited by every suite
    # and child process), plus a fresh HKCU test key so a previous run's
    # registry half can never be paired with a new run's missing keystore.
    key_dir = ""
    try:
        _base = os.environ.get("TEMP") or os.environ.get("TMP") or ""
        if _base and os.path.isdir(_base):
            key_dir = os.path.join(
                _base, "hookip_run_keys_%d_%s" % (os.getpid(),
                                                  os.urandom(4).hex()))
            os.makedirs(key_dir, exist_ok=False)
    except OSError:
        key_dir = ""
    try:
        if os.name == "nt":
            import winreg as _wr_run
            for _ in range(3):
                try:
                    _wr_run.DeleteKey(
                        _wr_run.HKEY_CURRENT_USER,
                        r"Software\HookIPTest\SuiteBackstop")
                except OSError:
                    break
    except Exception:      # noqa: BLE001 - isolation is best effort
        pass
    failed = False
    for suite in picked:
        path = os.path.join(HERE, suite)
        t0 = time.time()
        try:
            # THE BATTERY MUST NOT TOUCH THE NETWORK. tests/_netblock ships
            # a sitecustomize that refuses every non-loopback connection in
            # the child process. Measured need: test_diagupload.py restored
            # urlopen to a STUB, so later suites posted real rows to the
            # PRODUCTION diagnostics table (3 inserts from test_diag_stuck
            # alone). A per-file restore was already broken once; this is
            # the backstop that does not depend on any suite behaving.
            _env = dict(os.environ)
            # THE BATTERY MUST NOT WRITE THE MACHINE'S PROXY (rule 6).
            # Measured: test_reachability drives a REAL App.start_proxy()
            # (and the always-online / anti-tamper suites their own Start
            # paths), which ran winproxy.apply_* against the user's live
            # Internet Settings; only the canary noticed. The app turns
            # apply/restore into a dry run while this is set.
            _env["HOOKIP_TEST_SUITE"] = "1"
            if key_dir:
                _env["HOOKIP_TEST_KEY_DIR"] = key_dir
            # NO BYTECODE, ALWAYS. A suite imports hookip/ while something
            # else may still be writing it; Python's .pyc key is
            # (mtime, size), so a re-write inside the same second at the
            # same length leaves the PREVIOUS source valid and the process
            # runs it. That is not hypothetical: it produced
            #     TypeError: _hold_due() takes 2 positional arguments but
            #                3 were given
            # in four suites at once - a call from the new source reaching
            # a function object from the old bytecode. Rules 5 clears the
            # caches around a RELEASE; nothing enforced it during a run, so
            # a green-to-red flip could be a stale .pyc rather than a
            # defect. PYTHONDONTWRITEBYTECODE stops new ones and the sweep
            # below drops the ones already on disk.
            _env["PYTHONDONTWRITEBYTECODE"] = "1"
            try:
                import shutil as _shutil
                for _pkg in ("hookip", os.path.join("tests", "_netblock"),
                             os.path.join("tests", "_keyiso")):
                    _c = os.path.join(ROOT, _pkg, "__pycache__")
                    if os.path.isdir(_c):
                        _shutil.rmtree(_c, ignore_errors=True)
            except Exception:      # noqa: BLE001 - a sweep never fails a run
                pass
            _netblock = os.path.join(HERE, "_netblock")
            # ONE sitecustomize IS IMPORTED PER PROCESS, so the key backstop
            # cannot be a second folder on PYTHONPATH: _netblock is first and
            # Python would silently ignore _keyiso (measured: the real
            # HKCU\Software\HookIP key stayed in use). _netblock/sitecustomize
            # .py execs the file written below, so both backstops are on.
            _keyiso = os.path.join(HERE, "_keyiso")
            _iso_file = os.path.join(_keyiso, "sitecustomize.py")
            try:
                _same = (os.path.isfile(_iso_file)
                         and open(_iso_file, encoding="utf-8").read()
                         == _KEY_ISOLATION)
                if not _same:
                    os.makedirs(_keyiso, exist_ok=True)
                    with open(_iso_file, "w", encoding="utf-8") as _fh:
                        _fh.write(_KEY_ISOLATION)
            except OSError:
                pass            # a read-only checkout: no backstop, still run
            _paths = os.pathsep.join((_netblock, _keyiso))
            _env["PYTHONPATH"] = (_paths + os.pathsep + _env["PYTHONPATH"]
                                  if _env.get("PYTHONPATH") else _paths)
            proc = subprocess.run(
                [sys.executable, path], capture_output=True, text=True,
                cwd=ROOT, timeout=600, env=_env)
            dt = time.time() - t0
            tail = (proc.stdout or "").strip().splitlines()
            found = next((ln for ln in reversed(tail) if "Summary:" in ln),
                         None)
            summary = found or "Summary: 0/0 (no summary — suite bug?)"
            ok = proc.returncode == 0
            if ok:
                # FALSE-POSITIVE GUARD: the exit code alone is not proof —
                # a suite whose sys.exit(1) was lost (or which never prints
                # a summary) would previously be reported PASS while its
                # own output said 0/3. Exit 0 requires a summary whose
                # passed/total agree.
                passed, wanted = _nums(summary)
                if found is None or passed != wanted:
                    ok = False
                    summary += " [exit 0 but summary inconsistent — suite bug]"
                else:
                    # COUNT THE NUMBER OF CHECKS, not PASS/FAIL LINES
                    # (workflow rule 6). Merged native stderr can mimic a
                    # "PASS ..." line ("python : invalid ..."), and
                    # PowerShell decorates it with four more lines. The
                    # summary's own denominator is authoritative; a suite
                    # that also states its count ("Checks: N") must agree
                    # with it, which keeps a wrong summary catchable.
                    _int_ok, _int_note = _summary_integrity(
                        proc.stdout, summary, counted=passed)
                    if not _int_ok:
                        ok = False
                        summary += " [" + _int_note + "]"
                    elif passed == 0:
                        # 0/0 is either a legitimate SKIP (test_types
                        # without node) or a suite whose runner block never
                        # called its test functions — the latter is the
                        # classic silent false positive. Skips SAY 'SKIP'.
                        if "SKIP" not in (proc.stdout or ""):
                            ok = False
                            summary += " [0/0 without a SKIP label — " \
                                       "suite ran nothing]"
        except subprocess.TimeoutExpired:
            # a hung suite used to crash the WHOLE runner here (the
            # TimeoutExpired was uncaught) — every later suite was never
            # run and the canary never restored the machine state
            dt = time.time() - t0
            proc = None
            summary = "Summary: 0/0 (TIMEOUT after 600 s — hung suite)"
            ok = False
        except OSError as exc:             # interpreter could not start
            dt = time.time() - t0
            proc = None
            summary = f"Summary: 0/0 (could not run: {exc})"
            ok = False
        # SKIP VISIBILITY: a suite's own 'skipped when …' checks count as
        # PASSES in its Summary — the green total can silently include
        # checks that never ran. Count the suite's own SKIP labels (its
        # check() prints them) so the TOTAL can say how many never ran.
        skip_lines = sum(1 for ln in ((proc.stdout or "") if proc
                                      else "").splitlines()
                         if ln.startswith("SKIP"))
        results.append((suite, summary, dt, ok, skip_lines))
        if not ok:
            _fl = [ln for ln in ((proc.stdout or "") if proc else "").splitlines()
                   if ln.startswith("FAIL ")][:20]
            if not _fl and proc is not None:
                # A native-linked suite (test_native.py) prints its FAILs
                # from C++ on stderr: record them too, or the run record's
                # `failures` entry is an empty list and the reader learns
                # only WHICH suite broke, never which check.
                _fl = [ln for ln in (proc.stderr or "").splitlines()
                       if "FAIL" in ln][:20]
            fail_detail[suite] = _fl
        # READ THE STATE BEFORE RESTORING IT, or the canary below could
        # never see a leak: it compares its own re-read against the
        # snapshot, and an unconditional restore runs BEFORE that read.
        now = _real_proxy_snapshot() if snap is not None else None
        # UNCONDITIONAL RESTORE AFTER EVERY SUITE. The canary below only
        # RESTORES when it READS a difference, and a suite killed at its own
        # timeout, or one whose own `finally` did not run, leaves the
        # machine pointing at a live loopback port: whoever runs the battery
        # then has no internet, and the next suite's first live-HookIP gate
        # fires on a proxy that suite volume never asked for. Measured: the
        # "end task" suite left ProxyEnable 0 -> 1 behind and the battery
        # reported 5297/5298 with no name. Writing back an IDENTICAL
        # snapshot costs one registry write per suite (~0.2 ms) and settles
        # the machine whatever happened.
        if snap is not None:
            _restore_real_proxy(snap)
        # per-suite canary: name the suite that leaked instead of only
        # failing at the end — the WPAD flag is checked here too (a leak
        # there is silent and would flip the user's 'Automatically detect
        # settings' state)
        if snap is not None:
            # None = the snapshot itself failed this time (registry read
            # raced) — verify-elsewhere, never crash the runner here
            if now is not None and now[1] != snap[1]:
                _restore_real_proxy(snap)
                _writer = None if _LIVE_HOOKIP else _external_proxy_writer()
                if _LIVE_HOOKIP:
                    print(f"!!! {suite}: the real Internet Settings "
                          "changed during the run — a LIVE HookIP session "
                          "is running and writes them as part of its job. "
                          "Original values restored; treated as external "
                          "activity, NOT a suite leak.")
                elif _writer:
                    # restored above; reported as environmental. Kept as an
                    # explicit note (not silent) so a REAL leak is never
                    # hidden by an unrelated VPN service being installed.
                    print(f"!!! {suite}: the real Internet Settings changed "
                          f"during the run — {_writer} is running and "
                          "rewrites that key on its own (measured with no "
                          "suite running). Original values restored; "
                          "treated as external activity, NOT a suite leak.")
                else:
                    failed = True
                    print(f"!!! {suite} LEAKED into the user's real "
                          "Internet Settings — original values restored, "
                          "run FAILED.")
            elif snap[2][1] is not None or snap[2][2] is not None:
                # `now` is read above, BEFORE the restore; it is None only
                # when that read itself failed, which pyright cannot infer
                # from the hoisted variable
                wpad_now = (now[2][1] if now is not None else None)
                flags_now = (now[2][2] if now is not None else None)
                blob_drift = (wpad_now is not None
                              and wpad_now != snap[2][1])
                flags_drift = (flags_now is not None and snap[2][2] is not None
                               and (flags_now & 0x08) != (snap[2][2] & 0x08))
                if blob_drift or flags_drift:
                    _restore_wpad_flag(snap[2][0], snap[2][1])
                    # NOT a hard failure: external services (e.g. warp-svc)
                    # rewrite this flag asynchronously AFTER a suite exits,
                    # so the attribution is unreliable — restore + warn
                    print(f"note: the WPAD 'Automatically detect settings' "
                          f"flag changed during/after {suite} — restored. "
                          "(Can also be an external service reacting to "
                          "proxy churn, not a suite leak.)")
        if not quiet:
            print(f"--- {suite} ({dt:.1f}s) {'PASS' if ok else 'FAIL'} ---")
            if not ok:
                # the synthetic summary names WHY nothing ran (timeout /
                # interpreter failure) — show it before the tail output
                print(f"    {summary}")
                out = (proc.stdout or "") + (proc.stderr or "") \
                    if proc is not None else "(suite did not run)"
                if out.strip():
                    print("\n".join(out.strip().splitlines()[-40:]))
        else:
            print(f"{suite:<20} {'PASS' if ok else 'FAIL':<4} {summary.split(':')[-1].strip():<12} {dt:.1f}s")
            if not ok:
                # quiet mode must not swallow WHY it failed: the failing
                # checks' own lines are the fastest path to the problem
                if proc is not None:
                    fails = [ln for ln in (proc.stdout or "").splitlines()
                             if ln.startswith("FAIL ")]
                    for ln in fails[:15]:
                        print("    " + ln)
                    if proc.stderr and len(fails) == 0:
                        # a native-linked suite prints its failures on
                        # stderr (test_native.py's C++ exe): show them, not
                        # just the last line, so a -q run names the check.
                        _sf = [ln for ln in proc.stderr.splitlines()
                               if "FAIL" in ln][:15]
                        for ln in _sf:
                            print("    " + ln.strip())
                        if not _sf:
                            print("    stderr: "
                                  + (proc.stderr.strip().splitlines()[-1]))
        failed = failed or not ok

    totals = [_nums(s) for _, s, _, _, _ in results]
    total_pass = sum(a for a, _ in totals)
    total_all = sum(b for _, b in totals)

    # global canary AFTER every suite: the real proxy settings must be
    # identical to the baseline — any leak restores the user's values and
    # fails the whole run
    if snap is not None:
        key_path, before, conn_state = snap
        conn_path, wpad_before = conn_state[0], conn_state[1]
        flags_before = conn_state[2] if len(conn_state) > 2 else None
        after = _real_proxy_snapshot()      # None = snapshot failed —
        # verify-skip, never crash the runner's final canary
        if after is not None and after[1] != before:
            _restore_real_proxy(snap)
            failed = True
            print()
            print("!!! a test LEAKED into the user's real Internet Settings "
                  f"({key_path}) — original values restored, run FAILED. "
                  "Find the unpatched write in the suites above.")
        elif wpad_before is not None or flags_before is not None:
            import winreg
            wpad_now = None
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path) as k:
                    blob, _t = winreg.QueryValueEx(k, "DefaultConnectionSettings")
                    if isinstance(blob, (bytes, bytearray)) and len(blob) > 8:
                        wpad_now = bool(blob[8] & 0x08)
            except OSError:
                pass
            flags_now = None
            try:
                from hookip import winproxy as _wpx
                flags_now = _wpx._conn_flags()
            except Exception:
                pass
            blob_drift = (wpad_now is not None and wpad_now != wpad_before)
            flags_drift = (flags_now is not None and flags_before is not None
                           and (flags_now & 0x08) != (flags_before & 0x08))
            if blob_drift or flags_drift:
                # restore the flag bit in the blob (read-modify-write)
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path) as k:
                        blob, _t = winreg.QueryValueEx(k, "DefaultConnectionSettings")
                    patched = bytearray(blob)
                    if wpad_before:
                        patched[8] |= 0x08
                    else:
                        patched[8] &= ~0x08 & 0xFF
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, conn_path,
                                        0, winreg.KEY_SET_VALUE) as k:
                        winreg.SetValueEx(k, "DefaultConnectionSettings",
                                          0, winreg.REG_BINARY, bytes(patched))
                    failed = True
                    print()
                    print("!!! a test LEAKED into the user's WPAD "
                          "'Automatically detect settings' flag — original "
                          "state restored, run FAILED. Find the unpatched "
                          "write in the suites above.")
                except OSError:
                    pass
    # Drop the run's shared key store and its throwaway HKCU test key so the
    # next battery run starts from a proven clean pair.
    if key_dir:
        try:
            import shutil as _shutil_keys
            _shutil_keys.rmtree(key_dir, ignore_errors=True)
        except Exception:      # noqa: BLE001
            pass
    try:
        if os.name == "nt":
            import winreg as _wr_end
            _wr_end.DeleteKey(_wr_end.HKEY_CURRENT_USER,
                              r"Software\HookIPTest\SuiteBackstop")
    except Exception:      # noqa: BLE001
        pass
    total_skipped = sum(r[4] for r in results)
    # THE RUN RECORD: one JSON file per run under the app data folder, so
    # the per-suite verdicts, counts and times survive the scrollback.
    # Best effort: a read-only folder never fails the battery.
    record = _build_record(results, started, time.time(),
                           not failed and bool(results), total_skipped,
                           _LIVE_HOOKIP, fail_detail)
    record_note = ""
    try:
        if _run_dir():
            rec_path = _record_path(started)
            if rec_path and _write_run_record(rec_path, record):
                record_note = f"\nrecord: {rec_path}"
    except Exception:      # noqa: BLE001 — a record never fails a run
        record_note = ""
    print()
    print(f"TOTAL: {total_pass}/{total_all} checks in {len(results)} suites — "
          f"{'ALL GREEN' if not failed and results else 'FAILURES PRESENT'}"
          + (f" ({total_skipped} SKIPPED — counted as passes but did not "
             f"run on this machine)" if total_skipped else ""))
    if record_note:
        print(record_note.strip())
    return 0 if (not failed and results) else 1


if __name__ == "__main__":
    sys.exit(main())
