"""Tests for hookip.watchdog + winproxy.Watchdog (parent side).
Registry-touching paths are mocked; the parent/child spawn cycle uses a
FAKE backup that the real watchdog never gets to apply (we stop it via
the event before anything else). Run: python tests/test_watchdog.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import watchdog as wd  # noqa: E402
from hookip import winproxy  # noqa: E402
from hookip.winproxy import _k32  # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)



def _wait_until(pred, timeout=4.0, step=0.05):
    """Poll until pred() is true (or deadline) — replaces fixed sleeps that
    assumed the slowest possible spawn: fast when fast, safe when slow."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(step)
    return pred()

# a live third-party proxy that is NOT a dead HookIP pointer
_LIVE_FOREIGN = {"ProxyEnable": 1, "ProxyServer": "proxy.corp.local:8080"}


def fake_restore_fail(path=winproxy.BACKUP_PATH):
    return False


# ---- 1. restore falls back to the in-memory copy -----------------------
def test_do_restore_memory_fallback():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    # no file on disk at all — restore_from_file returns False, the memory
    # copy is rewritten and the retry succeeds
    calls = []
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: calls.append(p) or os.path.isfile(p)):
        ok = wd._do_restore(path, '{"ProxyEnable": 0}')
    check("memory fallback: backup rewritten then restored",
          ok and os.path.isfile(path) and len(calls) == 2,
          f"ok={ok} calls={len(calls)}")
    with open(path, encoding="utf-8") as fh:
        check("memory fallback: file content from memory",
              fh.read() == '{"ProxyEnable": 0}')
    # no memory copy and no file: never succeeds, does not spin
    calls.clear()
    with mock.patch.object(wd, "restore_from_file", fake_restore_fail):
        ok = wd._do_restore(path, None)
    check("no memory, no file: gives up after retries", ok is False)


# ---- 2. restore failure notifies honestly + RunOnce last resort --------
def test_restore_and_notify_failure():
    # ISOLATION: the direct-connection rescue reads the REAL registry, so a
    # leftover 127.0.0.1 entry on this machine turned the "restore failed"
    # case into a successful rescue (and a different toast). Pin the live
    # setting to something that is NOT a dead HookIP pointer.
    runonce = []
    toasts = []
    _patches = [
        mock.patch.object(wd, "restore_from_file", fake_restore_fail),
        mock.patch.object(wd, "set_runonce", lambda: runonce.append(1)),
        mock.patch("hookip.winproxy.read_current", lambda: _LIVE_FOREIGN),
        mock.patch("hookip.winproxy.remove_proxy", lambda: None),
        mock.patch.object(wd.notify, "notify",
                          lambda *a, **k: toasts.append(a[0])),
    ]
    for _p in _patches:
        _p.start()
    try:
        wd._restore_and_notify(tempfile.mkdtemp(), '{"ProxyEnable": 0}')
    finally:
        for _p in reversed(_patches):
            _p.stop()
    check("restore failure registers RunOnce fallback", len(runonce) == 1)
    check("restore failure tells the user (action needed)",
          len(toasts) == 1 and "action needed" in toasts[0].lower(), str(toasts))

    # success path: restore + reassuring toast, no RunOnce
    runonce.clear(); toasts.clear()
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "b.json"), "w") as fh:
        fh.write('{"ProxyEnable": 0}')
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: os.path.isfile(p)), \
         mock.patch.object(wd, "set_runonce", lambda: runonce.append(1)), \
         mock.patch.object(wd.notify, "notify",
                           lambda *a, **k: toasts.append(a[0])):
        ok = wd._restore_and_notify(os.path.join(d, "b.json"), None)
    check("restore success: no RunOnce, restored=True",
          ok is True and not runonce and "restored" in toasts[0].lower())

    # a crashing notifier must not break the restore bookkeeping
    def boom(*a, **k):
        raise RuntimeError("no tray")
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: os.path.isfile(p)), \
         mock.patch.object(wd.notify, "notify", boom):
        ok = wd._restore_and_notify(os.path.join(d, "b.json"), None)
    check("notifier crash does not kill the restore", ok is True)

    # the crash-path env cleanup carries the BACKUP's port: a record-less
    # session (env.json write failed) left the dead-port HTTP_PROXY
    # behind when the watchdog cleared record-only
    env_calls = []
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: os.path.isfile(p)), \
         mock.patch.object(wd.notify, "notify", lambda *a, **k: None), \
         mock.patch.object(winproxy, "backup_meta",
                           lambda: (8931, "tok")), \
         mock.patch.object(winproxy, "clear_user_env_proxy",
                           lambda port=None, excluded=None:
                           env_calls.append(port) or (True, "x")):
        wd._restore_and_notify(os.path.join(d, "b.json"), None)
    check("watchdog env cleanup passes the backup's port",
          env_calls == [8931], str(env_calls))
    # backup unreadable -> the record-only fallback still runs
    env_calls.clear()
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: os.path.isfile(p)), \
         mock.patch.object(wd.notify, "notify", lambda *a, **k: None), \
         mock.patch.object(winproxy, "backup_meta",
                           lambda: (None, "")), \
         mock.patch.object(winproxy, "clear_user_env_proxy",
                           lambda port=None, excluded=None:
                           env_calls.append(port) or (True, "x")):
        wd._restore_and_notify(os.path.join(d, "b.json"), None)
    check("watchdog env cleanup falls back to record-only",
          env_calls == [None], str(env_calls))


# ---- 3. self-check: deleted backup file is rebuilt from memory ---------
def test_self_check_rebuilds_backup():
    # drive the wait loop with a parent that is ALIVE and an event that
    # never fires: after the self-check tick the deleted file must be back
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    payload = '{"ProxyEnable": 0, "ProxyServer": null}'
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(payload)

    live = _k32.CreateEventW(None, True, False, None)   # never-signaled handle
    class FakeEvent:
        event_name = "HookIP_Stop_test_selfcheck"
    restored = []
    with mock.patch.object(wd, "_k32", _k32), \
         mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
         mock.patch.object(wd._k32, "OpenEventW",
                           lambda access, inh, name: None), \
         mock.patch.object(wd, "_restore_and_notify",
                           lambda p, m, pid=0, reason=None, mem_vals=None:
                           restored.append(1) or True), \
         mock.patch.object(wd, "SELF_CHECK_MS", 100):
        result = {}
        def run_main():
            result["rc"] = wd.main(path, str(os.getpid()), FakeEvent.event_name)
        th = threading.Thread(target=run_main, daemon=True)
        th.start()
        _wait_until(lambda: os.path.isfile(path), timeout=3)
        check("self-check: backup rebuilt after deletion",
              os.path.isfile(path) and open(path, encoding="utf-8").read() == payload)
        # now kill the parent handle -> the loop must restore + exit 0
        _k32.SetEvent(live)                # signals the "parent" handle
        th.join(5)
    _k32.CloseHandle(live)
    check("signaled parent -> restore and exit", not th.is_alive() and restored)
    # the old check was vacuous ('True') — capture the real return value
    check("watchdog main returns 0", result.get("rc") == 0, str(result))


# ---- 4. full parent/child cycle (real processes, event stop) -----------
def test_parent_child_cycle():
    # The child would apply the backup file on restore — so make the
    # restore a no-op by pointing the backup at content the child will
    # never apply: we stop it with the event BEFORE any restore happens.
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    wdp = winproxy.Watchdog()
    real_popen = subprocess.Popen
    spawned = []
    def guarded_popen(args, **kw):
        # replace the backup path with our temp file for the child
        a = list(args)
        for i, x in enumerate(a):
            if str(x) == winproxy.BACKUP_PATH:
                a[i] = path
        p = real_popen(a, **kw)
        spawned.append(p)
        return p
    with mock.patch.object(winproxy.subprocess, "Popen", guarded_popen):
        wdp.start(9099)
    _wait_until(lambda: wdp.alive(), timeout=5)
    check("watchdog child spawned and alive", wdp.alive(), str(spawned))
    wdp.stop()
    _wait_until(lambda: not wdp.alive(), timeout=5)
    check("watchdog child exits on stop event", not wdp.alive())
    # no leaked event handles: a second cycle must start a fresh child
    with mock.patch.object(winproxy.subprocess, "Popen", guarded_popen):
        wdp.start(9099)
    _wait_until(lambda: wdp.alive(), timeout=5)
    check("second start: fresh child alive", wdp.alive())
    wdp.stop()
    _wait_until(lambda: not wdp.alive(), timeout=5)
    check("second stop: child gone", not wdp.alive())
    for p in spawned:
        try:
            p.terminate()
        except OSError:
            pass


# ---- 5. parent dies -> child restores (mocked registry write) ----------
def test_parent_death_restore():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    # dummy process that we kill while the watchdog watches it
    dummy = subprocess.Popen([sys.executable, "-c",
                              "import time; time.sleep(60)"],
                             creationflags=0x08000000)
    # the child's restore is stubbed INSIDE the child process — this test
    # verifies the death-detection and exit flow, never the registry
    ev = "HookIP_Stop_test_death"
    child = subprocess.Popen(
        [sys.executable, "-c",
         "import sys; from hookip import watchdog as wd; "
         "wd.restore_from_file = lambda p: True; "
         "wd.notify.notify = lambda *a, **k: None; "
         "wd.set_runonce = lambda: None; "
        # synthetic death: the live-registry guard is production logic,
        # stubbed here so the test proves detection/marker, not cleanup
        "wd._registry_still_needs_restore = "
        "lambda *a, **k: True; "
         "sys.exit(wd.main(sys.argv[1], sys.argv[2], sys.argv[3]))",
         path, str(dummy.pid), ev],
        creationflags=0x08000000)
    _wait_until(lambda: child.poll() is None, timeout=5)
    time.sleep(0.6)                    # settle: child reached its wait loop
    check("child watching a live dummy stays up", child.poll() is None)
    t0 = time.time()
    dummy.terminate()
    try:
        child.wait(15)
    except subprocess.TimeoutExpired:
        child.terminate()
    dt = time.time() - t0
    check("child exits after the watched parent dies",
          child.poll() is not None)
    check("child reacts instantly (no 1 s poll)", dt < 2.0, f"{dt:.2f}s")
    if os.path.exists(path):
        os.remove(path)
    # the child writes its crash marker (last_crash.txt) next to the
    # backup during restore — wait for that moment, then remove both
    marker = os.path.join(d, "last_crash.txt")
    for _ in range(100):
        if os.path.exists(marker):
            break
        time.sleep(0.05)
    check("child logged its crash marker", os.path.exists(marker))
    if os.path.exists(marker):
        os.remove(marker)
    os.rmdir(d)


# ---- 6. heartbeat: app wedged (no beats) -> 'unresponsive' restore -----
def test_heartbeat_wedge_detection():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    live = _k32.CreateEventW(None, True, False, None)     # parent: never signals
    stop = _k32.CreateEventW(None, True, False, None)     # stop: never signals
    beat = _k32.CreateEventW(None, False, False, None)    # beat: nobody beats
    restored = []
    with mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
         mock.patch.object(wd._k32, "OpenEventW",
                           lambda access, inh, name: stop if "Stop" in name else beat), \
         mock.patch.object(wd, "HEARTBEAT_TIMEOUT_MS", 300), \
         mock.patch.object(wd, "HEARTBEAT_GRACE_MS", 200), \
         mock.patch.object(wd, "_restore_and_notify",
                           lambda p, m, pid=0, reason=None, mem_vals=None:
                           restored.append(reason) or True):
        th = threading.Thread(
            target=wd.main, args=(path, str(os.getpid()), "HookIP_Stop_x",
                                  "HookIP_Beat_x"), daemon=True)
        th.start()
        th.join(10)
    _k32.CloseHandle(live); _k32.CloseHandle(stop); _k32.CloseHandle(beat)
    check("wedged app (no beats) -> restore with 'unresponsive' reason",
          not th.is_alive() and restored == ["unresponsive"], str(restored))


def test_window_freeze_fast_restore():
    """A frozen window thread (process alive, beat thread naive) used to
    take ~40 s to detect. The child probes the window with WM_NULL; a
    window that stops answering several short probes restores promptly."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    live = _k32.CreateEventW(None, True, False, None)
    stop = _k32.CreateEventW(None, True, False, None)
    beat = _k32.CreateEventW(None, False, False, None)
    restored = []
    t0 = time.monotonic()
    with mock.patch.object(wd, "_find_parent_window", lambda pid: 1234), \
         mock.patch.object(wd, "_window_responds", lambda h, *a: False), \
         mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
         mock.patch.object(wd._k32, "OpenEventW",
                           lambda access, inh, name: stop if "Stop" in name else beat), \
         mock.patch.object(wd, "HEARTBEAT_TIMEOUT_MS", 60000), \
         mock.patch.object(wd, "HEARTBEAT_GRACE_MS", 60000), \
         mock.patch.object(wd, "WINDOW_CHECK_MS", 50), \
         mock.patch.object(wd, "WINDOW_HUNG_LIMIT", 2), \
         mock.patch.object(wd, "_restore_and_notify",
                           lambda p, m, pid=0, reason=None, mem_vals=None:
                           restored.append(reason) or True):
        th = threading.Thread(
            target=wd.main, args=(path, str(os.getpid()), "HookIP_Stop_x",
                                  "HookIP_Beat_x"), daemon=True)
        th.start()
        th.join(10)
        dt = time.monotonic() - t0
    _k32.CloseHandle(live); _k32.CloseHandle(stop); _k32.CloseHandle(beat)
    check("window freeze: restore with 'unresponsive' reason",
          not th.is_alive() and restored == ["unresponsive"], str(restored))
    check("window freeze: detected in well under a heartbeat timeout",
          dt < 2.5, f"{dt:.2f}s")

    # a responsive window keeps the watchdog watching even without a beat
    live = _k32.CreateEventW(None, True, False, None)
    stop = _k32.CreateEventW(None, True, False, None)
    beat = _k32.CreateEventW(None, False, False, None)
    restored = []
    with mock.patch.object(wd, "_find_parent_window", lambda pid: 1234), \
         mock.patch.object(wd, "_window_responds", lambda h, *a: True), \
         mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
         mock.patch.object(wd._k32, "OpenEventW",
                           lambda access, inh, name: stop if "Stop" in name else beat), \
         mock.patch.object(wd, "HEARTBEAT_TIMEOUT_MS", 150), \
         mock.patch.object(wd, "HEARTBEAT_GRACE_MS", 100), \
         mock.patch.object(wd, "WINDOW_CHECK_MS", 40), \
         mock.patch.object(wd, "_restore_and_notify",
                           lambda p, m, pid=0, reason=None, mem_vals=None:
                           restored.append(reason) or True):
        th = threading.Thread(
            target=wd.main, args=(path, str(os.getpid()), "HookIP_Stop_x",
                                  "HookIP_Beat_x"), daemon=True)
        th.start()
        time.sleep(0.5)
        check("responsive window: no restore past the heartbeat timeout",
              th.is_alive() and restored == [], str(restored))
        _k32.SetEvent(stop)
        th.join(5)
    _k32.CloseHandle(live); _k32.CloseHandle(stop); _k32.CloseHandle(beat)
    check("responsive window: exits cleanly on stop event", not th.is_alive())


# ---- 7. heartbeat: beats keep the watchdog watching --------------------
def test_heartbeat_alive_keeps_watching():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    live = _k32.CreateEventW(None, True, False, None)
    stop = _k32.CreateEventW(None, True, False, None)
    beat = _k32.CreateEventW(None, False, False, None)
    restored = []

    def beater():
        while not stopflag.is_set():
            _k32.SetEvent(beat)
            time.sleep(0.05)
    stopflag = threading.Event()
    threading.Thread(target=beater, daemon=True).start()
    with mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
         mock.patch.object(wd._k32, "OpenEventW",
                           lambda access, inh, name: stop if "Stop" in name else beat), \
         mock.patch.object(wd, "HEARTBEAT_TIMEOUT_MS", 400), \
         mock.patch.object(wd, "HEARTBEAT_GRACE_MS", 200), \
         mock.patch.object(wd, "_restore_and_notify",
                           lambda p, m, pid=0, reason=None, mem_vals=None:
                           restored.append(reason) or True):
        th = threading.Thread(
            target=wd.main, args=(path, str(os.getpid()), "HookIP_Stop_x",
                                  "HookIP_Beat_x"), daemon=True)
        th.start()
        time.sleep(0.6)    # spans several 400 ms beat timeouts
        stopflag.set()
        _k32.SetEvent(stop)                  # now the clean-stop signal
        th.join(10)
    _k32.CloseHandle(live); _k32.CloseHandle(stop); _k32.CloseHandle(beat)
    check("steady beats: no wedge restore", restored == [], str(restored))
    check("steady beats: watchdog exits on stop event", not th.is_alive())


# ---- 8. twin dedupe: signalled done-event stands the twin down ---------
def test_restore_dedupe():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    pid = os.getpid()
    done_name = f"HookIP_Restored_{pid}"
    h_done = _k32.CreateEventW(None, True, False, done_name)
    _k32.SetEvent(h_done)                    # twin already restored
    calls = []
    toasts = []
    try:
        with mock.patch.object(wd, "restore_from_file",
                               lambda p: calls.append(p) or True), \
             mock.patch.object(wd.notify, "notify",
                               lambda *a, **k: toasts.append(a[0])):
            ok = wd._restore_and_notify(path, None, parent_pid=pid)
    finally:
        _k32.CloseHandle(h_done)
        try:
            _k32.ResetEvent(h_done)
        except OSError:
            pass
    check("twin stand-down: no double restore, no double toast",
          ok is True and not calls and not toasts, f"calls={calls} toasts={toasts}")


# ---- 9. two watchdog children spawn together --------------------------
def test_twin_children():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    wdp = winproxy.Watchdog()
    real_popen = subprocess.Popen
    spawned = []
    def guarded_popen(args, **kw):
        a = list(args)
        for i, x in enumerate(a):
            if str(x) == winproxy.BACKUP_PATH:
                a[i] = path
        p = real_popen(a, **kw)
        spawned.append(p)
        return p
    with mock.patch.object(winproxy.subprocess, "Popen", guarded_popen):
        wdp.start(9098)
    _wait_until(lambda: wdp.watchers() == 2, timeout=5)
    check("twin watchdogs: two children alive", wdp.watchers() == 2,
          f"watchers={wdp.watchers()} spawned={len(spawned)}")
    check("beat event created", wdp._beat is not None)
    wdp.stop()
    _wait_until(lambda: wdp.watchers() == 0, timeout=5)
    check("twin watchdogs: both exit on stop", wdp.watchers() == 0)
    for p in spawned:
        try:
            p.terminate()
        except OSError:
            pass


test_do_restore_memory_fallback()
# ---- 8. mem_vals: decrypt at STARTUP, restore without the key later -----
d = tempfile.mkdtemp()
try:
    # (a) encrypted backup parses at startup (decrypt works NOW); later
    #     restore_from_file keeps failing, but _write(mem_vals) succeeds
    from hookip import dataguard as _dg2
    real_vals = {"ProxyEnable": 0, "ProxyServer": None,
                 "ProxyOverride": None, "AutoConfigURL": None}
    enc_text = _dg2.encrypt_bytes(json.dumps(real_vals).encode("utf-8"))
    check("_parse_backup: encrypted backup -> dict (at startup)",
          wd._parse_backup(enc_text) == real_vals)
    check("_parse_backup: '_hookip' key stripped",
          wd._parse_backup(json.dumps(
              {**real_vals, "_hookip": {"port": 1, "token": "t"}}))
          == real_vals)
    check("_parse_backup: legacy plaintext parses",
          wd._parse_backup('{"ProxyEnable": 0}') == {"ProxyEnable": 0})
    check("_parse_backup: corrupt/foreign text -> None",
          wd._parse_backup("HKCFG1:zzz") is None and
          wd._parse_backup("{not json") is None)

    writes = []
    with mock.patch.object(wd, "restore_from_file", lambda p: False), \
         mock.patch.object(wd, "_write_proxy",
                           lambda v: writes.append(dict(v)) or True):
        ok = wd._do_restore(os.path.join(d, "no.json"), None, mem_vals=real_vals)
    check("restore succeeds from mem_vals when the file path keeps failing",
          ok is True and writes == [real_vals], str((ok, writes)))

    # (b) mem_vals write raising OSError: falls through, RunOnce registered.
    # THE REGISTRY MUST BE PINNED FOR THIS CHECK. It asserts the "nothing
    # could be restored" verdict, but _restore_and_notify also rescues a
    # LIVE dead-loopback entry - and on a machine where the real proxy
    # happens to point at one (an earlier suite's leftover, a VPN/AV client
    # such as WARP rewriting the setting mid-run) the rescue SUCCEEDS, so
    # ok is legitimately True and RunOnce is never needed. That made this
    # check depend on whatever the registry looked like at that moment.
    # Pin both reads so the fall-through path alone is under test.
    _nop = {"ProxyEnable": 0, "ProxyServer": None,
            "ProxyOverride": None, "AutoConfigURL": None}
    runonce = []
    with mock.patch.object(wd, "restore_from_file", lambda p: False), \
         mock.patch.object(wd, "_write_proxy",
                           lambda v: (_ for _ in ()).throw(OSError("key gone"))), \
         mock.patch.object(wd, "set_runonce", lambda: runonce.append(1)), \
         mock.patch.object(wd.notify, "notify", lambda *a, **k: None):
        import hookip.winproxy as _wp
        with mock.patch.object(_wp, "read_current", lambda: dict(_nop)), \
                mock.patch.object(_wp, "is_dead_hookip_entry",
                                  lambda v: False), \
                mock.patch.object(_wp, "looks_like_ours", lambda v: False):
            ok = wd._restore_and_notify(d, enc_text, parent_pid=0,
                                        mem_vals=real_vals)
    check("all paths failing still returns False + RunOnce",
          ok is False and len(runonce) == 1, str((ok, runonce)))
finally:
    shutil.rmtree(d, ignore_errors=True)

# ---- 9. crash markers: 'unresponsive' writes NO last_crash.txt ----------
d = tempfile.mkdtemp()
try:
    logs_dir = os.path.join(d, "logs")
    os.makedirs(logs_dir)
    hlog = os.path.join(logs_dir, "hookip_20250101_000000.hlog")
    open(hlog, "w", encoding="utf-8").write("")
    # _log_marker takes the BACKUP FILE path (app dir = its dirname)
    fake_backup = os.path.join(d, "proxy_backup.json")
    wd._log_marker(fake_backup, "unresponsive")
    check("unresponsive: NO last_crash.txt (app may still be alive)",
          not os.path.isfile(os.path.join(d, "last_crash.txt")))
    wd._log_marker(fake_backup, "crash")
    check("crash: last_crash.txt written (encrypted)",
          os.path.isfile(os.path.join(d, "last_crash.txt")) and
          open(os.path.join(d, "last_crash.txt"), encoding="utf-8")
          .read().startswith("HKCFG1:"))
    wd._log_marker(fake_backup, None)
    check("plain stop: last_crash.txt written too",
          os.path.isfile(os.path.join(d, "last_crash.txt")))
    check(".hlog WARN line appended in all cases",
          len(open(hlog, encoding="utf-8").read().splitlines()) == 3)
finally:
    shutil.rmtree(d, ignore_errors=True)


test_restore_and_notify_failure()
test_self_check_rebuilds_backup()
test_parent_child_cycle()
test_parent_death_restore()
test_heartbeat_wedge_detection()
test_window_freeze_fast_restore()
test_heartbeat_alive_keeps_watching()


# ---- 6b. sleep/resume: a suspended wait must not fire the restore ------
def test_sleep_resume_no_restore():
    """THE reported bug: close the laptop while HookIP runs, open it later
    — the watchdog's wait timeouts were consumed by the SUSPENSION (wall
    clock kept advancing on modern standby), so on wake the 25 s
    heartbeat wait AND the 15 s grace 'elapsed' instantly and the
    watchdog restored the proxy under the LIVE app: internet 'went away
    by itself' and HookIP never noticed. A wait that consumed more wall
    time than it was granted means both processes were frozen together —
    re-arm, never fire."""
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    live = _k32.CreateEventW(None, True, False, None)     # parent: never signals
    stop = _k32.CreateEventW(None, True, False, None)     # stop: never signals
    beat = _k32.CreateEventW(None, False, False, None)    # beat: nobody beats
    restored = []

    class SuspendedClock:
        """Every monotonic() read jumps 6 s — each wait 'consumes' far
        more wall time than its timeout granted, exactly like resume
        after standby."""

        def __init__(self):
            self.t = 1000.0

        def monotonic(self):
            self.t += 6.0
            return self.t

        def sleep(self, _s):
            pass

    fake_time = SuspendedClock()

    def stop_later():
        time.sleep(1.2)                 # several re-armed waits' worth
        _k32.SetEvent(stop)

    stopper = threading.Thread(target=stop_later, daemon=True)
    stopper.start()
    with mock.patch.object(wd._k32, "OpenProcess",
                           lambda access, inh, pid: live), \
            mock.patch.object(wd._k32, "OpenEventW",
                              lambda access, inh, name:
                              stop if "Stop" in name else beat), \
            mock.patch.object(wd, "HEARTBEAT_TIMEOUT_MS", 300), \
            mock.patch.object(wd, "HEARTBEAT_GRACE_MS", 200), \
            mock.patch.object(wd, "time", fake_time), \
            mock.patch.object(wd, "_restore_and_notify",
                              lambda p, m, pid=0, reason=None, mem_vals=None:
                              restored.append(reason) or True):
        th = threading.Thread(
            target=wd.main, args=(path, str(os.getpid()), "HookIP_Stop_x",
                                  "HookIP_Beat_x"), daemon=True)
        th.start()
        th.join(15)
    stopflag_set = True
    _k32.CloseHandle(live); _k32.CloseHandle(stop); _k32.CloseHandle(beat)
    check("sleep/resume: suspended waits NEVER restore under a live app",
          not th.is_alive() and restored == [], str(restored))


# ---- 10. retry pacing: every failed attempt pauses, not just the ones ----
# ---- without a rewritable backup --------------------------------------
def test_do_restore_paces_retries():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    calls = []
    with mock.patch.object(wd, "restore_from_file",
                           lambda p: calls.append(p) or False):
        t0 = time.time()
        ok = wd._do_restore(path, '{"ProxyEnable": 0}')   # rewritable memory
        elapsed = time.time() - t0
    # THE BUDGET MUST OUTLAST A LATE BACKUP, not count to three. The old
    # 3-attempt / 1.5 s budget missed any backup that became readable
    # after 1.5 s — the exact window an End task creates while the app is
    # still writing it. Asserting "exactly 3 attempts" locked that in.
    check("rewritable backup: retries continue for at least 8 s",
          len(calls) >= 4, f"{len(calls)} attempts")
    check("every failed attempt is paced (transient locks are outlasted)",
          elapsed >= 8.0, f"elapsed={elapsed:.2f}s")


# ---- 11. twin stand-down cleans up the mutex/handles it acquired -------
def test_twin_standdown_cleans_handles():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "backup.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write('{"ProxyEnable": 0}')
    pid = os.getpid()
    done_name = f"HookIP_Restored_{pid}"
    released, closed = [], []
    real_release = _k32.ReleaseMutex
    real_close = _k32.CloseHandle

    def counting_release(h):
        released.append(h)
        return real_release(h)

    def counting_close(h):
        closed.append(h)
        return real_close(h)

    def _seen_done(attrs, manual, initial, name):
        h = _k32.CreateEventW(attrs, manual, initial, name)
        # the twin's marker is already set: the watcher's own named-event
        # create comes back signalled, as a real twin would leave it
        if name == done_name and h:
            _k32.SetEvent(h)
        return h

    set_calls = []
    orig_set = _k32.SetEvent

    def counting_set(h):
        set_calls.append(h)
        return orig_set(h)

    with mock.patch.object(wd, "_k32",
                           types.SimpleNamespace(
                               CreateMutexW=_k32.CreateMutexW,
                               CreateEventW=_seen_done,
                               WaitForSingleObject=_k32.WaitForSingleObject,
                               ReleaseMutex=counting_release,
                               SetEvent=counting_set,
                               CloseHandle=counting_close)), \
            mock.patch.object(wd, "_registry_still_needs_restore",
                              lambda *a, **k: True), \
            mock.patch.object(wd, "restore_from_file",
                              lambda p: (_ for _ in ()).throw(AssertionError(
                                  "must NOT restore when standing down"))), \
            mock.patch.object(wd.notify, "notify", lambda *a, **k: None):
        ok = wd._restore_and_notify(path, None, parent_pid=pid)
    check("stand-down does not set the twin marker for itself",
          len(set_calls) == 1, str(set_calls))
    check("stand-down returns True without restoring", ok is True, str(ok))
    check("stand-down releases the restore mutex",
          len(released) == 1, str(released))
    check("stand-down closes BOTH handles (done + mutex)",
          len(closed) >= 2, str(closed))

test_sleep_resume_no_restore()
test_restore_dedupe()
test_twin_children()
test_do_restore_paces_retries()
test_twin_standdown_cleans_handles()

print()

# ---- late watchdog / manual fix must not clobber a good proxy ----------
def test_restore_guard_skips_already_fixed_registry():
    """A child spawned just after a clean Stop (backup deleted) used to
    restore the in-memory original over a perfectly good direct/manual
    config. A crash restore must also never clobber the user's own fix."""
    import json as _json
    mem = _json.dumps({"_hookip": {"port": 8931, "token": "old"},
                       "ProxyEnable": 1,
                       "ProxyServer": "proxy.corp.local:8080",
                       "ProxyOverride": None, "AutoConfigURL": None})
    with mock.patch.object(winproxy, "read_current",
                           lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                    "ProxyOverride": None,
                                    "AutoConfigURL": None}), \
         mock.patch.object(winproxy, "backup_meta", lambda: (None, "")):
        need = wd._registry_still_needs_restore(
            os.path.join(tempfile.mkdtemp(), "missing.json"), mem)
    check("late child after clean Stop: no restore", need is False)
    with mock.patch.object(winproxy, "read_current",
                           lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                    "ProxyOverride": None,
                                    "AutoConfigURL":
                                    "http://127.0.0.1:8931/hookip-old.pac"}), \
         mock.patch.object(winproxy, "backup_meta", lambda: (None, "")):
        need2 = wd._registry_still_needs_restore("ignored", mem)
    check("watchdog restores when the registry is still HookIP",
          need2 is True)
    with mock.patch.object(winproxy, "read_current",
                           lambda: {"ProxyEnable": 1,
                                    "ProxyServer": "127.0.0.1:8931",
                                    "ProxyOverride": None,
                                    "AutoConfigURL": None}), \
         mock.patch.object(winproxy, "backup_meta", lambda: (None, "")):
        need3 = wd._registry_still_needs_restore(
            os.path.join(tempfile.mkdtemp(), "missing.json"), "not-json")
    check("missing backup + loopback proxy still restores defensively",
          need3 is True)

    # integration: the guard runs before _do_restore
    calls = []
    d = tempfile.mkdtemp()
    with mock.patch.object(winproxy, "read_current",
                           lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                    "ProxyOverride": None,
                                    "AutoConfigURL": None}), \
         mock.patch.object(winproxy, "backup_meta", lambda: (None, "")), \
         mock.patch.object(wd, "_do_restore",
                           lambda *a, **k: calls.append(1) or True):
        ok = wd._restore_and_notify(os.path.join(d, "missing.json"), mem,
                                    parent_pid=os.getpid())
    check("guard prevents a late child from restoring",
          ok is False and not calls, f"ok={ok} calls={calls}")


test_restore_guard_skips_already_fixed_registry()


def test_forced_stop_channel():
    """The watchdog used to restore the internet and EXIT, leaving the app
    alive with running=True. When a wedged UI thread thawed, its drift
    guard re-applied HookIP over the restored settings and the user got a
    restore/reapply flap every ~40 s. The forced-stop event is the fix."""
    name = winproxy.forced_stop_event_name(os.getpid())
    check("forced stop: the event name is per-session",
          name == f"HookIP_ForcedStop_{os.getpid()}", name)
    h = winproxy.create_forced_stop_event(os.getpid())
    try:
        check("forced stop: the app can create the event", h is not None, "")
        check("forced stop: it starts unsignalled",
              winproxy.wait_forced_stop(h, 0) is False, "")
        check("forced stop: the watchdog can signal it",
              winproxy.signal_forced_stop(os.getpid()) is True, "")
        check("forced stop: the app observes the signal",
              winproxy.wait_forced_stop(h, 50) is True, "")
    finally:
        if h:
            try:
                _k32.CloseHandle(h)
            except OSError:
                pass
    check("forced stop: no event -> the wait is a quiet False",
          winproxy.wait_forced_stop(None, 0) is False
          and winproxy.signal_forced_stop(99999999) is False, "")

    src = __import__("inspect").getsource(wd.main)
    check("forced stop: the unresponsive path signals before restoring",
          src.index("signal_forced_stop") < src.index("reason=\"unresponsive\""),
          "")
    check("forced stop: a clean stop during the grace is not a freeze",
          src.count("WaitForSingleObject(h_parent, 0)") >= 2, "")


test_forced_stop_channel()


print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
