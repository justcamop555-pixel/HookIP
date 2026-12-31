"""Deterministic notification tests — no real PowerShell, no real toasts.

The toast transport is fire-and-forget, but its DEDUPE, live-process cap,
XML escaping and failure bookkeeping are pure and must stay bounded:
a flapping network used to spawn one PowerShell process per event, and a
failed spawn used to burn the cooldown for a toast nobody saw.

Run: python tests/test_notify.py
"""
import base64
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import notify as nm


RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name +
          (" " + str(extra) if (extra and not cond) else ""), flush=True)


def _reset():
    global _live_pending
    with nm._cooldown_lock:
        nm._last_fired.clear()
    with nm._live_ps_lock:
        nm._live_ps.clear()
        nm._live_pending = 0
    with nm._cooldown_lock:
        nm._inflight.clear()
    nm._LAST_SPAWN_ERROR[0] = ""
    nm._TOAST_FAIL_WARNED[0] = False


class _Proc:
    def __init__(self, alive=True):
        self.alive = alive

    def poll(self):
        return None if self.alive else 1


class _FakePopen:
    def __init__(self, alive=True):
        self.calls = []
        self.proc = None
        self.alive = alive

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        self.proc = _Proc(self.alive)
        return self.proc


# ---- XML escaping: hostile text must not break the toast document ------
esc = nm._esc("a&b<c>d'e\x00\x01\t\n\r")
check("notify: XML specials escaped",
      esc == "a&amp;b&lt;c&gt;d&apos;e\t\n\r", repr(esc))
check("notify: C0 controls stripped, tabs/newlines kept",
      "\x00" not in esc and "\x01" not in esc and "\t" in esc
      and "\n" in esc and "\r" in esc, repr(esc))
# a lone surrogate (surrogateescape from a path/exception string) is not
# representable in XML 1.0: LoadXml threw and the toast vanished silently
_sur = "ok" + chr(0xD800) + "x"
_escs = nm._esc(_sur)
check("notify: XML-invalid lone surrogate stripped",
      chr(0xD800) not in _escs and _escs == "okx", repr(_escs))


# ---- dedupe: one identical toast per cooldown, force bypasses it -------
_reset()
fake = _FakePopen(alive=False)
real_popen = nm.subprocess.Popen
nm.subprocess.Popen = fake
try:
    a = nm.notify("T", "M", cooldown_s=30)
    b = nm.notify("T", "M", cooldown_s=30)
    c = nm.notify("T", "M", cooldown_s=30, force=True)
    d = nm.notify("T", "different", cooldown_s=30)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: first toast fires", a is True and b is False and d is True,
      str((a, b, d)))
check("notify: force bypasses the cooldown", c is True, str(c))
check("notify: identical toast spawned once (dedupe)",
      len(fake.calls) == 3, str(len(fake.calls)))


# ---- failed spawn must NOT burn the cooldown ------------------------------
_reset()
class _Boom:
    def __call__(self, argv, **kw):
        raise OSError("no powershell")
boom = _Boom()
nm.subprocess.Popen = boom
try:
    failed = nm.notify("Fail", "x", cooldown_s=30)
    _fail_err = nm._LAST_SPAWN_ERROR[0]
finally:
    nm.subprocess.Popen = real_popen
fake2 = _FakePopen()
nm.subprocess.Popen = fake2
try:
    retry = nm.notify("Fail", "x", cooldown_s=30)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: a failed spawn returns False", failed is False, str(failed))
check("notify: a failed spawn records the real error for diagnostics",
      "no powershell" in _fail_err, _fail_err)
check("notify: a failed spawn does not consume the cooldown",
      retry is True and len(fake2.calls) == 1, str(retry))


# ---- live-process cap: no unbounded PowerShell storm --------------------
_reset()
fake3 = _FakePopen()
nm.subprocess.Popen = fake3
try:
    n1 = nm.notify("Cap1", "one", cooldown_s=0)
    n2 = nm.notify("Cap2", "two", cooldown_s=0)
    n3 = nm.notify("Cap3", "three", cooldown_s=0)
    before_reap = len(fake3.calls)
    # mark the oldest finished; the next call may reap and fire again
    with nm._live_ps_lock:
        nm._live_ps[0].alive = False
    n4 = nm.notify("Cap4", "four", cooldown_s=0)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: two live toasts allowed", n1 and n2, str((n1, n2)))
check("notify: a third live toast is dropped, not stacked",
      n3 is False and before_reap == 2, str((n3, before_reap)))
check("notify: a dead child is reaped and a new toast fires",
      n4 is True and len(fake3.calls) == 3, str((n4, len(fake3.calls))))


# ---- concurrent notify: the cap is RESERVED before Popen (race fix) ----
_reset()
spawned = []
spawn_lock = threading.Lock()

class _SlowPopen:
    def __call__(self, argv, **kw):
        time.sleep(0.08)          # widen the check-then-spawn window
        with spawn_lock:
            spawned.append(argv)
        return _Proc(True)

slow = _SlowPopen()
nm.subprocess.Popen = slow
barrier = threading.Barrier(5)

def _racer(i):
    barrier.wait()
    nm.notify("Race%d" % i, "msg%d" % i, cooldown_s=0)

threads = [threading.Thread(target=_racer, args=(i,)) for i in range(5)]
try:
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: concurrent callers cannot exceed the live-process cap",
      len(spawned) <= nm._MAX_LIVE_PS, str(len(spawned)))
check("notify: reservations are released after every spawn",
      nm._live_pending == 0, str(nm._live_pending))


# ---- concurrent identical toast: in-flight dedupe closes the window ----
_reset()
spawned.clear()
nm.subprocess.Popen = slow
barrier2 = threading.Barrier(3)

def _same_racer():
    barrier2.wait()
    nm.notify("Same", "identical", cooldown_s=30)

threads2 = [threading.Thread(target=_same_racer) for _ in range(3)]
try:
    for t in threads2:
        t.start()
    for t in threads2:
        t.join(5)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: concurrent identical toasts spawn exactly once",
      len(spawned) == 1, str(len(spawned)))
check("notify: in-flight dedupe reservations are released",
      nm._inflight == set(), str(nm._inflight))


# ---- reservation must be held THROUGH the dedupe stamp ----------------
# Deterministic interleaving: the fake live list's append() (which runs
# between Popen returning and the stamp being recorded) fires a second
# notify() for the same title/message. The old code had already dropped
# the in-flight key there, so the duplicate passed and spawned twice.
_reset()
_stamp_calls = []

class _AppendHook(list):
    fired = False
    def append(self, item):
        super().append(item)
        if not _AppendHook.fired:
            _AppendHook.fired = True
            nm.notify("StampRace", "same", cooldown_s=30)

_hook_list = _AppendHook()
nm._live_ps = _hook_list
_hook_popen = _FakePopen(alive=True)
nm.subprocess.Popen = _hook_popen
try:
    nm.notify("StampRace", "same", cooldown_s=30)
finally:
    nm.subprocess.Popen = real_popen
    nm._live_ps = []
    _reset()
check("notify: duplicate arriving at the stamp point is suppressed",
      len(_hook_popen.calls) == 1, str(len(_hook_popen.calls)))
check("notify: exactly one live child after the stamp race",
      len(_hook_list) == 1, str(len(_hook_list)))


# ---- cap refusal must RELEASE the in-flight dedupe reservation --------
# The reservation is taken before the live-slot check. When the cap was
# full the return left the key behind forever, so the SAME toast was
# suppressed even after a slot freed up.
_reset()
_cap_fake = _FakePopen(alive=True)
nm.subprocess.Popen = _cap_fake
try:
    nm.notify("Fill1", "one", cooldown_s=0)
    nm.notify("Fill2", "two", cooldown_s=0)
    _cap_refused = nm.notify("CapLeak", "same", cooldown_s=30)
    with nm._live_ps_lock:
        nm._live_ps[0].alive = False
    _cap_retry = nm.notify("CapLeak", "same", cooldown_s=30)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
check("notify: cap refusal returns False", _cap_refused is False,
      str(_cap_refused))
check("notify: cap refusal does not poison the in-flight dedupe key",
      _cap_retry is True, str(_cap_retry))
check("notify: cap refusal leaves no in-flight residue",
      nm._inflight == set(), str(nm._inflight))


# ---- transport flags and payload shape ---------------------------------
_reset()
fake4 = _FakePopen()
nm.subprocess.Popen = fake4
try:
    nm.notify("Silent", "info", cooldown_s=0, silent=True,
              expiration_min=5, force=True)
    nm.notify("Loud", "info", cooldown_s=0, force=True)
finally:
    nm.subprocess.Popen = real_popen
    _reset()
argv, kw = fake4.calls[0]
ps = base64.b64decode(argv[-1]).decode("utf-16-le")
check("notify: uses -EncodedCommand (no temp .ps1)",
      "-EncodedCommand" in argv and "-ExecutionPolicy" not in argv, str(argv))
check("notify: PowerShell is resolved to the inbox executable",
      argv[0].lower().endswith("powershell.exe")
      and ("WindowsPowerShell" in argv[0]
           or os.path.basename(argv[0]).lower() == "powershell.exe"),
      str(argv[0]))
check("notify: toast script stops and exits non-zero on failure",
      "$ErrorActionPreference = 'Stop'" in ps
      and "catch {" in ps and "exit 1" in ps, ps[:240])
check("notify: silent toast carries silent audio",
      '<audio silent="true"/>' in ps, ps[:200])
check("notify: expiration is applied", "AddMinutes(5.0)" in ps, ps[:400])
check("notify: normal toast keeps the default sound",
      "ms-winsoundevent:Notification.Default"
      in base64.b64decode(fake4.calls[1][0][-1]).decode("utf-16-le"), "")


# ---- finished toast children are forgotten eagerly ----------------
# The old code kept every finished Popen in _live_ps until the NEXT toast
# ran a sweep: a quiet session leaked one process handle per toast.
nreal_popen = nm.subprocess.Popen
nm.reset_cooldown()
nm._live_ps.clear()


class _FinishingPopen:
    def __init__(self, argv, **kw):
        self.polls = 0

    def poll(self):
        self.polls += 1
        return 0 if self.polls else None


nm.subprocess.Popen = _FinishingPopen
try:
    _ok_reap = nm.notify("reap A", "x")
    _deadline = time.monotonic() + 3.0
    while nm._live_ps and time.monotonic() < _deadline:
        time.sleep(0.05)
    check("reaper: a finished toast child is forgotten eagerly",
          _ok_reap is True and nm._live_ps == [], str(len(nm._live_ps)))
finally:
    nm.subprocess.Popen = nreal_popen
    nm._live_ps.clear()
    nm.reset_cooldown()

check("reaper: reap_live is bounded and never raises",
      nm.reap_live(timeout_s=0.1) >= 0, "")


# ---- the toast APP IDENTITY (the "some PCs never show a toast" report) ----
# Windows addresses a toast by an AppUserModelID and only displays it when
# the id is KNOWN to the shell. A Show() against an id that was never
# registered returns happily and the toast is discarded, so an app that
# trusted it showed nothing on a fresh profile and said nothing about it.
# These are the invariants that keep the transport honest - they never
# register a real AUMID or spawn PowerShell, except where marked.
import inspect as _ins
_src_notify = _ins.getsource(nm)

# the id may only appear ONCE in notify.py: as the AUMID constant. A
# second literal is how the two spellings drifted apart in the first place.
check("toast identity: the notifier names the SAME id app.run sets",
      _src_notify.count('"HookIP.Desktop"') == 1
      and "'HookIP.Desktop'" not in _src_notify
      and nm.AUMID == "HookIP.Desktop",
      f"literals={_src_notify.count('HookIP.Desktop')} aumid={nm.AUMID}")
_app_src = open(os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "hookip", "app.py"), encoding="utf-8").read()
check("toast identity: app.run takes the id from notify.AUMID (no literal)",
      "_ct.windll.shell32.SetCurrentProcessExplicitAppUserModelID(_AUMID)"
      in _app_src, "")
# CODE, not prose: the explanatory comment above the call names both
# spellings on purpose, so only non-comment lines are inspected.
_run_code = [ln for ln in _app_src.split("def run(")[-1].splitlines()
             if not ln.lstrip().startswith("#")]
check("toast identity: no hand-written id survives in app.run",
      not [ln for ln in _run_code
           if "HookIP.desktop" in ln or "HookIP.Desktop" in ln],
      str([ln.strip() for ln in _run_code if "HookIP.D" in ln])[:80])
check("toast identity: the PowerShell body interpolates AUMID",
      "CreateToastNotifier('{AUMID}')" in _src_notify, "")

# notify() must register the id BEFORE it asks Windows to show anything:
# "spawn a child and hope" is exactly the pattern that failed silently.
_body = _ins.getsource(nm.notify)
check("toast identity: notify() registers the AUMID first",
      _body.index("_ensure_aumid()") < _body.index("subprocess.Popen"), "")
check("toast identity: the registration is memoized (one write per process)",
      "_AUMID_DONE" in _ins.getsource(nm._ensure_aumid), "")

# register_aumid writes ONLY per-user keys (rule 7: zero admin) and is
# idempotent. Patched winreg: no real registry key is touched here.
_written = {}


class _FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"
    REG_SZ = 1
    REG_DWORD = 4

    @staticmethod
    def CreateKey(root, path):
        _written.setdefault(path, {})
        _written[path].setdefault("_root", root)
        return _FakeKey()

    @staticmethod
    def SetValueEx(k, name, _r, _t, value):
        return None


_real_winreg = sys.modules.get("winreg")
sys.modules["winreg"] = _FakeWinreg          # type: ignore[assignment]
try:
    _r1 = nm.register_aumid("C:/nonexistent/HookIP.exe")
    _r2 = nm.register_aumid("C:/nonexistent/HookIP.exe")
finally:
    if _real_winreg is not None:
        sys.modules["winreg"] = _real_winreg
    else:
        sys.modules.pop("winreg", None)
check("aumid: register_aumid is idempotent and never raises",
      _r1 is True and _r2 is True, f"{_r1} {_r2}")
check("aumid: the key lives under HKCU (zero admin, rule 7)",
      all(v.get("_root") == "HKCU" for v in _written.values()) and _written,
      str(list(_written)))

# notifications_allowed() must be able to say NO, or the honesty wrapper
# is decoration. Drive it through a fake winreg that reports the three
# real switch-off paths.
class _MutedWinreg(_FakeWinreg):
    @staticmethod
    def OpenKey(root, path):
        class _K:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        if "PushNotifications" in path:
            class _K2(_K):
                pass
            return _K2()
        raise OSError("absent")

    @staticmethod
    def QueryValueEx(k, name):
        return (0, nm.AUMID and 4)


sys.modules["winreg"] = _MutedWinreg           # type: ignore[assignment]
try:
    _glob = nm.notifications_allowed()
finally:
    if _real_winreg is not None:
        sys.modules["winreg"] = _real_winreg
    else:
        sys.modules.pop("winreg", None)
check("aumid: a switched-off global toast setting is REPORTED",
      _glob[0] is False and "Windows Settings" in _glob[1], str(_glob))
check("aumid: Focus Assist / quiet hours is reported as the reason",
      "Focus Assist" in nm._state_block_reason(6)
      and nm._state_block_reason(5) == "", nm._state_block_reason(6))
check("aumid: full-screen / presentation suppression is reported",
      "suppressing" in nm._state_block_reason(2)
      and "suppressing" in nm._state_block_reason(4), "")
check("aumid: notify_checked returns the reason, not just a bool",
      "notifications_allowed()" in _ins.getsource(nm.notify_checked)
      and "return ok" in _ins.getsource(nm.notify_checked), "")
_ep_calls = []
_saved_ep = nm.ensure_protocol
_saved_done = nm._PROTOCOL_DONE[0]
nm._PROTOCOL_DONE[0] = False
nm.ensure_protocol = lambda *a, **k: _ep_calls.append(1) or True
try:
    nm._ensure_protocol_once()
    nm._ensure_protocol_once()
finally:
    nm.ensure_protocol = _saved_ep
    nm._PROTOCOL_DONE[0] = _saved_done
check("toast click: protocol registration is ensured once per process",
      _ep_calls == [1], str(_ep_calls))

print()
print("Summary: %d/%d passed" % (sum(1 for _, c in RESULTS if c),
                                 len(RESULTS)))
sys.exit(0 if all(c for _, c in RESULTS) else 1)
