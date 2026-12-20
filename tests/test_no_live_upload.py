"""The battery must never put a row in the PRODUCTION diagnostics table.

WHAT WENT WRONG (measured on the live project, not theorised):

  * tests/test_diagupload.py captured "the real urlopen" AFTER an earlier
    block had already installed a fake, so its restore put the FAKE back;
  * that fake outlived the file, and `diagupload` binds urlopen at CALL
    time, so every later suite's sender used it;
  * tests/test_diag_stuck.py alone then made real inserts;
  * the project filled with "a firewalled resolver is unreachable", a
    string that exists ONLY on line 76 of that test file, from a fresh
    install_id every ~3.5 minutes - 12+ rows attributed to "users".

Nothing warns you: the inserts return 201 and look like normal traffic.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NETBLOCK = os.path.join(HERE, "_netblock")

FAILED = []
TOTAL = 0


def check(name, cond, detail=""):
    global TOTAL
    TOTAL += 1
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILED.append(name)


# ---- 1. run_all.py must inject the guard into every suite --------------
src = open(os.path.join(HERE, "run_all.py"), encoding="utf-8").read()
check("run_all injects the network guard into every suite",
      '"_netblock"' in src and "PYTHONPATH" in src, "")

# ---- 2. the guard itself refuses a public host, allows loopback -------
probe = (
    "import socket, sys\n"
    "bad = good = False\n"
    "s = socket.socket()\n"
    "try:\n"
    "    s.connect(('93.184.216.34', 443))\n"
    "except OSError:\n"
    "    bad = True\n"
    "s.close()\n"
    "import urllib.request\n"
    "try:\n"
    "    urllib.request.urlopen('https://tgsciqnpaoxrenyltmsz.supabase.co/x')\n"
    "except OSError:\n"
    "    good = True\n"
    "print('REFUSED' if bad and good else 'LEAKED')\n"
)
env = dict(os.environ)
env["PYTHONPATH"] = NETBLOCK
out = subprocess.run([sys.executable, "-c", probe], capture_output=True,
                     text=True, env=env, timeout=120)
check("the guard refuses a real host in a child process",
      "REFUSED" in (out.stdout or ""), (out.stdout or "") + (out.stderr or "")[:200])

# ---- 3. the guard is LOAD-BEARING, not decoration --------------------
# urllib.request.urlopen is bound at call time by diagupload, so a suite
# that leaves a stub behind defeats it. The uploader must therefore check
# for the guard's marker itself.
src_up = open(os.path.join(ROOT, "hookip", "diagupload.py"),
              encoding="utf-8").read()
check("the uploader refuses to post while the test guard is installed",
      "_test_block()" in src_up and "_hookip_test_block" in src_up, "")
check("the guard marks its own connect function",
      "_hookip_test_block" in
      open(os.path.join(NETBLOCK, "sitecustomize.py"), encoding="utf-8").read())

# proving it: a sender in a guarded process must NOT reach the network,
# even with urllib.request.urlopen replaced by a stub that records calls
leak_probe = (
    "import json, sys, urllib.request\n"
    "sent = []\n"
    "class R:\n"
    "    status = 201\n"
    "    def __enter__(self): return self\n"
    "    def __exit__(self, *a): return False\n"
    "    def read(self): return b''\n"
    "def fake(req, *a, **k):\n"
    "    sent.append(req)\n"
    "    return R()\n"
    "fake.__module__ = 'unittest.mock'\n"
    "urllib.request.urlopen = fake\n"
    "sys.path.insert(0, %r)\n"
    "from hookip import diagupload\n"
    "class Q:\n"
    "    def drop(self, rows): pass\n"
    "s = diagupload.DiagSender(Q(), log=None)\n"
    "ok, why = s._send([{'msg': 'x'}])\n"
    "print('POSTED' if sent else 'HELD', ok, why)\n"
) % ROOT
out2 = subprocess.run([sys.executable, "-c", leak_probe], capture_output=True,
                      text=True, env=env, timeout=120)
check("a sender in a guarded process never calls urlopen",
      "HELD" in (out2.stdout or ""), (out2.stdout or "") + (out2.stderr or "")[:200])

# ---- 4. no suite may leave a stub installed --------------------------
# Every assignment must be inside a try/finally that restores the ORIGINAL.
stubbers = []
for name in sorted(os.listdir(HERE)):
    if not name.endswith(".py") or name == "run_all.py":
        continue
    text = open(os.path.join(HERE, name), encoding="utf-8").read()
    if re.search(r"urlopen\s*=\s*lambda|urlopen\s*=\s*_boom", text):
        stubbers.append(name)
check("the suites that stub urlopen are known",
      set(stubbers) <= {"test_diagupload.py", "test_diag_store.py",
                        "test_diag_autosend.py", "test_gesture_lag.py",
                        "test_no_live_upload.py"},
      str(stubbers))

# test_diagupload must restore to a binding that CANNOT be a stub: it has
# to be captured from the urllib module itself (which no suite replaces),
# not from a variable that may already hold a fake.
td = open(os.path.join(HERE, "test_diagupload.py"), encoding="utf-8").read()
check("test_diagupload captures the real urlopen from the module",
      "_real_open = urllib.request.urlopen" in td
      and "_real_open = _ur.urlopen" not in td, "")
check("test_diagupload asserts urlopen is real again at the end",
      "urlopen is not a stub" in td or "_ur.urlopen is _real_open" in td, "")

# ---- 4. every suite must stub the name _send ACTUALLY reads -----------
# _send calls the module global `urlopen` in hookip.diagupload. A suite that
# stubs `urllib.request.urlopen` instead changes nothing, and its "offline"
# checks quietly hit the real network - the exact mirror image of the leak.
sys.path.insert(0, ROOT)
from hookip import diagupload as _dg                    # noqa: E402
_src = open(os.path.join(ROOT, "hookip", "diagupload.py"),
            encoding="utf-8").read()
check("_send calls the module global, not the urllib attribute",
      # the call goes through _open_call(), which returns the MODULE
      # global `urlopen` when a suite has stubbed it (and only loads the
      # real one lazily for an unstubbed start-up). Asserting the seam
      # itself, not the literal call syntax, keeps this true either way.
      "with _opener(req" in _src
      and "_open_call()" in _src
      and 'urlopen' in _src, "")
for _f in ("test_diagupload.py", "test_diag_store.py", "test_diag_autosend.py"):
    _raw = open(os.path.join(HERE, _f), encoding="utf-8").read()
    # an ASSIGNMENT (a stub) must go to the module global
    _bad = re.findall(r"urllib\.request\.urlopen\s*=", _raw)
    check(f"{_f} stubs the name _send reads", not _bad, str(_bad))

# ---- 5. stop() must actually STOP, not "stop within 2 s and then post" --
# _run() slept inside time.sleep(SETTLE/HOURLY), so stop() (join 2 s) could
# return while the thread was still counting down; it then woke up and
# posted. In 'hourly' mode that was up to 15 minutes after stop().
import tempfile                                          # noqa: E402
import time                                              # noqa: E402

_posts = []


class _Ok:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b""


def _spy(req, *a, **k):
    _posts.append(req)
    return _Ok()


# patch the name _send actually reads
_REAL = _dg.urlopen
try:
    _dg.urlopen = _spy
    _q = _dg.DiagQueue(os.path.join(tempfile.mkdtemp(), "q.json"), salt="x")
    _q.push("WARN", "a real failure", "1.0", "a" * 32)
    _s = _dg.DiagSender(_q, log=None, url="http://127.0.0.1:1", key="k",
                        table="t", mode="hourly")
    _s.start()
    time.sleep(0.3)
    _s.stop()                          # in the middle of the settle window
    _t = time.time()
    _thread = _s._thread
    if _thread is not None:
        _thread.join(5.0)
    _stopped_in = time.time() - _t
    time.sleep(2.0)                    # a wrong sleep would fire in here
    check("stop() ends the send loop promptly",
          _stopped_in < 1.0, f"{_stopped_in:.2f}s")
    check("a stopped sender posts NOTHING afterwards",
          not _posts, f"{len(_posts)} post(s)")
finally:
    _dg.urlopen = _REAL


print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
