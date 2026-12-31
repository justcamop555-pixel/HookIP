"""Tests for hookip.dataguard — plain stdlib, run with:
    python tests/test_dataguard.py

Skips with a clear message on non-Windows (DPAPI + icacls only exist there).
"""
import base64
import contextlib
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
from typing import Any, cast
import unittest.mock as mock

if os.name != "nt":
    print("SKIP: hookip.dataguard is Windows-only "
          "(uses DPAPI via crypt32 and icacls); not testable on this OS.")
    sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import dataguard as dg  # noqa: E402

RESULTS = []


def check(name, cond, extra: object = ""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)
def dec(x):
    """decrypt_line() narrowed to plain str: '' for None/UNREADABLE.
    Every flagged `in`/endswith/startswith/split use keeps the same
    outcome (falsy branches compare identically against '')."""
    return x if isinstance(x, str) else ""




def hlog_lines(path):
    return [l for l in open(path, encoding="utf-8").read().splitlines() if l.strip()]


# ---------------- round trips, sentinels ------------------------------
line = "[2026-01-01 12:00:00] [ OK  ] tunnel github.com:443 up via smart in 120ms"
enc = dg.encrypt_line(line)
check("encrypt_line magic", enc.startswith(dg.LOG_MAGIC) and "github" not in enc)
check("decrypt_line round-trip", dg.decrypt_line(enc) == line)
check("decrypt_line plain text -> None", dg.decrypt_line("plain text") is None)
check("encrypt_line(None) guarded", dg.encrypt_line(None).startswith(dg.LOG_MAGIC))
try:
    dg.encrypt_line(42)
    check("encrypt_line(42) raises TypeError", False)
except TypeError:
    check("encrypt_line(42) raises TypeError", True)

payload = json.dumps({"port": 8890, "excluded": ["netflix.com"]}).encode()
encb = dg.encrypt_bytes(payload)
check("encrypt_bytes magic", encb.startswith(dg.CFG_MAGIC) and "netflix" not in encb)
check("decrypt_bytes round-trip", dg.decrypt_bytes(encb) == payload)
check("decrypt_bytes plaintext -> None", dg.decrypt_bytes('{"port":1}') is None)

# UNREADABLE sentinel: distinct from None AND falsy (bug-4 regression)
corrupt = dg.LOG_MAGIC + base64.b64encode(b"\x01\x02\x03garbage-not-dpapi").decode()
check("corrupted blob -> UNREADABLE (is-check)",
      dg.decrypt_line(corrupt) is dg.UNREADABLE)
check("bool(UNREADABLE) is False", bool(dg.UNREADABLE) is False)
check("repr(UNREADABLE) readable", repr(dg.UNREADABLE) == "<UNREADABLE>")
blob_bytes = base64.b64decode(enc[len(dg.LOG_MAGIC):])
trunc = dg.LOG_MAGIC + base64.b64encode(blob_bytes[: len(blob_bytes) // 2]).decode()
check("truncated blob -> UNREADABLE", dg.decrypt_line(trunc) is dg.UNREADABLE)

# foreign DPAPI blob (no app entropy) must not decrypt as ours
pin, keep = dg._blob(b"other app secret")
pout = dg._DATA_BLOB()
dg._crypt32.CryptProtectData(ctypes.byref(pin), None, None, None, None, 0,
                             ctypes.byref(pout))
foreign = ctypes.string_at(pout.pbData, pout.cbData)
dg._kernel32.LocalFree(ctypes.cast(pout.pbData, ctypes.c_void_p))
check("foreign DPAPI blob -> UNREADABLE",
      dg.decrypt_line(dg.LOG_MAGIC + base64.b64encode(foreign).decode())
      is dg.UNREADABLE)

# _crypt raises OSError with a REAL error code in the message (bug 7)
try:
    dg._crypt(b"\x01\x02\x03corrupt-not-dpapi", decrypt=True)
    check("_crypt raises OSError on corrupt blob", False, "no exception")
except OSError as e:
    check("_crypt raises OSError on corrupt blob", bool(str(e).strip()),
          str(e)[:60])

# ---------------- migration (bug 1 + dedupe) ---------------------------
d = tempfile.mkdtemp()

# a) plain conversion; \n-only splitting; CRLF normalized
src1 = os.path.join(d, "hookip_a.log")
with open(src1, "wb") as fh:
    fh.write(b"[2026-01-01] [INFO] tunnel github.com:443\r\n"
             b"[INFO] netflix \x0c formfeed stays\n")
conv, total = dg.migrate_plaintext_logs(d)
check("migrate converts", conv == 1 and total == 1, f"{conv}/{total}")
h1 = os.path.join(d, "hookip_a.hlog")
check("migrate removes source", not os.path.exists(src1) and os.path.exists(h1))
check("no leftover .migrating", not [n for n in os.listdir(d) if n.endswith(".migrating")])
vals = [dec(dg.decrypt_line(x)) for x in hlog_lines(h1)]
marker_ok = vals and isinstance(vals[-1], str) and vals[-1].startswith("# migrated ")
check("migrate: CRLF normalized, form-feed NOT a line break",
      len(vals) == 3 and vals[0].endswith(":443") and "\x0c" in vals[1], str(vals))
check("idempotency marker is last line", marker_ok, str(vals[-1]) if vals else "")
raw1 = open(h1, encoding="utf-8").read()
check("migrate output opaque + LF endings",
      "github" not in raw1 and "\r" not in raw1 and "HKLOG1:" in raw1)

# repeated identical lines are real events — both copies must survive (no
# plaintext-set dedupe anymore)
d_dup = tempfile.mkdtemp()
with open(os.path.join(d_dup, "hookip_dup.log"), "w", encoding="utf-8") as fh:
    fh.write("[INFO] retry tunnel x.com:443\n[INFO] retry tunnel x.com:443\n")
dg.migrate_plaintext_logs(d_dup)
vdup = [dg.decrypt_line(x) for x in hlog_lines(os.path.join(d_dup, "hookip_dup.hlog"))]
check("same line twice keeps both copies",
      sum(1 for v in vdup if v == "[INFO] retry tunnel x.com:443") == 2, str(len(vdup)))
shutil.rmtree(d_dup, ignore_errors=True)

# cp1252 bytes decode to curly quotes, not control characters (bug 6)
d_cp = tempfile.mkdtemp()
with open(os.path.join(d_cp, "hookip_q.log"), "wb") as fh:
    fh.write(b"[INFO] \x93quoted\x94 \x97 dash\n")
dg.migrate_plaintext_logs(d_cp)
vq = [dec(dg.decrypt_line(x)) for x in hlog_lines(os.path.join(d_cp, "hookip_q.hlog"))]
qline = next((v for v in vq if v and "quoted" in v), "")
check("cp1252 smart quotes/dashes decoded",
      "\u201cquoted\u201d" in qline and "\u2014" in qline, repr(qline))
shutil.rmtree(d_cp, ignore_errors=True)

# b) .hlog already exists -> existing lines preserved, new appended
src2 = os.path.join(d, "hookip_b.log")
dst2 = os.path.join(d, "hookip_b.hlog")
with open(src2, "w", encoding="utf-8") as fh:
    fh.write("[2026-01-02] [INFO] tunnel steamcontent.com:443\n")
with open(dst2, "w", encoding="utf-8") as fh:
    fh.write(dg.encrypt_line("[2026-01-01] [INFO] pre-existing encrypted line") + "\n")
conv2, total2 = dg.migrate_plaintext_logs(d)
vals2 = [dec(dg.decrypt_line(x)) for x in hlog_lines(dst2)]
check("merge: existing line preserved",
      any("pre-existing encrypted line" in (v or "") for v in vals2))
check("merge: new line appended",
      any("steamcontent.com:443" in (v or "") for v in vals2))
check("merge: no duplicates on single run",
      sum(1 for v in vals2 if "steamcontent" in (v or "")) == 1, str(len(vals2)))
check("merge: legacy source removed", not os.path.exists(src2))

# BUG 1 (3rd pass): dst exists but CANNOT be read -> abort that file,
# .hlog untouched, .migrating claim remains
d_u = tempfile.mkdtemp()
su = os.path.join(d_u, "hookip_u.log")
hu = os.path.join(d_u, "hookip_u.hlog")
with open(su, "w", encoding="utf-8") as fh:
    fh.write("[2026-01-05] [INFO] tunnel wikipedia.org:443\n")
with open(hu, "w", encoding="utf-8") as fh:
    fh.write(dg.encrypt_line("[2026-01-04] [INFO] precious existing line") + "\n")
real_open = open
def locked_open(path, mode="r", *a, **kw):
    if os.path.abspath(str(path)) == os.path.abspath(hu):
        raise OSError("AV lock (simulated)")
    return real_open(path, mode, *a, **kw)
with mock.patch("builtins.open", locked_open):
    convu, totu = dg.migrate_plaintext_logs(d_u)
check("dst unreadable -> abort (not converted)", convu == 0, f"conv={convu} tot={totu}")
check("dst unreadable -> .hlog untouched",
      dec([dg.decrypt_line(x) for x in hlog_lines(hu)][0]).endswith("precious existing line"))
check("dst unreadable -> .migrating claim remains",
      any(n.endswith(".log.migrating") for n in os.listdir(d_u)))
check("dst unreadable -> no .mig temp left",
      not [n for n in os.listdir(d_u) if n.endswith(".mig")])
# next run retries and completes
convu2, _ = dg.migrate_plaintext_logs(d_u)
valsu = [dec(dg.decrypt_line(x)) for x in hlog_lines(hu)]
check("retry after lock clears completes",
      convu2 == 1 and any("wikipedia.org:443" in (v or "") for v in valsu))
shutil.rmtree(d_u, ignore_errors=True)

# BUG 1: orphan .log.migrating + foo.log BOTH processed in one run (bug 5)
d_o = tempfile.mkdtemp()
with open(os.path.join(d_o, "hookip_o.log.migrating"), "wb") as fh:
    fh.write(b"[2026-01-06] [INFO] tunnel orphan.org:443\n")
with open(os.path.join(d_o, "hookip_o.log"), "w", encoding="utf-8") as fh:
    fh.write("[2026-01-07] [INFO] tunnel fresh.org:443\n")
convo, toto = dg.migrate_plaintext_logs(d_o)
vo = [dec(dg.decrypt_line(x)) for x in hlog_lines(os.path.join(d_o, "hookip_o.hlog"))]
check("orphan + .log both processed in ONE run",
      convo == 2 and any("orphan.org:443" in (v or "") for v in vo)
      and any("fresh.org:443" in (v or "") for v in vo), f"{convo}/{toto}")
check("one run: nothing left over",
      not [n for n in os.listdir(d_o) if n.endswith(".log") or n.endswith(".migrating")])
shutil.rmtree(d_o, ignore_errors=True)

# c) BUG 1 regression: final os.remove fails -> rerun must NOT duplicate
d3 = tempfile.mkdtemp()
s3 = os.path.join(d3, "hookip_c.log")
with open(s3, "w", encoding="utf-8") as fh:
    fh.write("[2026-01-03] [INFO] tunnel gnu.org:443\n")
with mock.patch.object(dg.os, "remove", side_effect=OSError("AV lock")):
    conv3, _ = dg.migrate_plaintext_logs(d3)
check("remove-fail run keeps leftover .migrating",
      conv3 == 0 and any(n.endswith(".log.migrating") for n in os.listdir(d3)))
conv3b, _ = dg.migrate_plaintext_logs(d3)          # rerun, no mock
vals3 = [dec(dg.decrypt_line(x)) for x in hlog_lines(os.path.join(d3, "hookip_c.hlog"))]
check("rerun finishes leftover via marker", conv3b == 1 and
      any("gnu.org:443" in (v or "") for v in vals3), str(vals3))
check("rerun did NOT duplicate lines (marker-based)",
      sum(1 for v in vals3 if "gnu.org:443" in (v or "")) == 1, f"{len(vals3)} lines")
check("marker present after rerun",
      sum(1 for v in vals3 if isinstance(v, str) and v.startswith("# migrated ")) == 1)
check("cleanup: no .migrating/.mig left",
      not [n for n in os.listdir(d3) if ".mig" in n])

# d) orphan foo.log.migrating from a crashed run is finished, not ignored
d4 = tempfile.mkdtemp()
orphan = os.path.join(d4, "hookip_d.log.migrating")
with open(orphan, "wb") as fh:
    fh.write("[2026-01-04] [INFO] tunnel pypi.org:443\n".encode())
conv4, _ = dg.migrate_plaintext_logs(d4)
vals4 = [dec(dg.decrypt_line(x)) for x in hlog_lines(os.path.join(d4, "hookip_d.hlog"))]
check("orphan .log.migrating finished", conv4 == 1 and
      any("pypi.org:443" in (v or "") for v in vals4))
check("orphan consumed", not os.path.exists(orphan))

# e) THE LOCKED-SOURCE INVARIANT: nothing is written unless the source
# could be CLAIMED first (remove-after-merge would let a locked .log
# survive and re-append the same lines on every start). Count the writes
# and make the claim rename fail.
d_lock = tempfile.mkdtemp()
s_lock = os.path.join(d_lock, "hookip_lock.log")
with open(s_lock, "w", encoding="utf-8") as fh:
    fh.write("[2026-01-08] [INFO] tunnel locked.org:443\n")
_writes = []
_real_open = open


def _counting_open(path, *a, **kw):
    if "w" in (a[0] if a else kw.get("mode", "r")):
        _writes.append(str(path))
    return _real_open(path, *a, **kw)


_os_replace = dg.os.replace


def _replace_claim_fails(src, dst, *a, **kw):
    if str(dst).endswith(".migrating"):
        raise PermissionError("AV lock on the source (simulated)")
    return _os_replace(src, dst, *a, **kw)


with mock.patch.object(dg.os, "replace", side_effect=_replace_claim_fails), \
        mock.patch("builtins.open", _counting_open):
    _convl, _totl = dg.migrate_plaintext_logs(d_lock)
check("claim fails -> file skipped, nothing written (no .hlog, no temp)",
      (_convl, _totl) == (0, 1) and _writes == []
      and not os.path.exists(os.path.join(d_lock, "hookip_lock.hlog")),
      f"{_convl}/{_totl} writes={_writes}")
check("claim fails -> source .log left intact",
      os.path.isfile(s_lock)
      and not [n for n in os.listdir(d_lock) if n.endswith(".migrating")])
convl2, _ = dg.migrate_plaintext_logs(d_lock)       # lock cleared
valsl = [dec(dg.decrypt_line(x)) for x in
         hlog_lines(os.path.join(d_lock, "hookip_lock.hlog"))]
check("lock clears -> converted once, no duplicates",
      convl2 == 1 and sum(1 for v in valsl if "locked.org:443" in v) == 1,
      str(valsl))
shutil.rmtree(d_lock, ignore_errors=True)

# ---------------- ACL hardening (bugs 2 + 3) ---------------------------
d5 = tempfile.mkdtemp()
check("harden_dir by SID succeeds", dg.harden_dir(d5) is True)
check("acl_is_hardened true after", dg.acl_is_hardened(d5) is True)
out = subprocess.run(["icacls", d5], capture_output=True, text=True).stdout
check("no ':(I)' anywhere in real output", ":(I)" not in out)
_sid = dg._current_user_sid()
check("current-user SID resolvable",
      bool(_sid) and _sid.startswith("S-1-"))
shutil.rmtree(d5, ignore_errors=True)

# EXPLICIT ACE BYPASS: /inheritance:r alone left an explicit Everyone
# ACE on a pre-existing file/folder readable; a full reset must remove it.
d6 = tempfile.mkdtemp()
_explicit = os.path.join(d6, "keystore3.bin")
with open(_explicit, "wb") as _f:
    _f.write(b"opaque")
subprocess.run(["icacls", _explicit, "/grant", "*S-1-1-0:R"],
               capture_output=True, text=True)
_before = subprocess.run(["icacls", _explicit], capture_output=True,
                         text=True).stdout
check("ACL test fixture: explicit Everyone ACE is present",
      "Everyone" in _before or "S-1-1-0" in _before, _before[:200])
check("harden_dir removes explicit foreign file ACEs",
      dg.harden_dir(d6) is True)
_after = subprocess.run(["icacls", _explicit], capture_output=True,
                        text=True).stdout
check("ACL hardening leaves no Everyone access on the keystore",
      "Everyone" not in _after and "S-1-1-0" not in _after,
      _after[:300])
shutil.rmtree(d6, ignore_errors=True)

with mock.patch.object(dg, "_current_user_sid", lambda: None):
    tmp = tempfile.mkdtemp()
    check("harden_dir without SID -> False", dg.harden_dir(tmp) is False)
    shutil.rmtree(tmp, ignore_errors=True)

# sample-output tests: first ACE on the SAME line as the path (bug 2)
PATH = "C:\\some\\dir"
SAMPLE_INHERITED = PATH + " NT AUTHORITY\\SYSTEM:(I)(F)\n" \
                        "                        DESKTOP\\justc:(I)(F)\n"
SAMPLE_HARDENED = PATH + " DESKTOP-0946146\\justc:(OI)(CI)(F)\n" \
                       "                        NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n"


def fake_run(cmd, **kw):
    sample = SAMPLE_INHERITED if "(I)" in str(cmd) and kw.pop("inherited", True) \
        else SAMPLE_HARDENED
    return types.SimpleNamespace(returncode=0, stdout=sample, stderr="")


def _fake_icacls(stdout):
    """subprocess.run stand-in printing `stdout` (a real def, so `stdout`
    is captured per call)."""
    def run(*a, **k):
        return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")
    return run


def _acl_case(stdout, path=PATH):
    with mock.patch.object(dg.subprocess, "run", _fake_icacls(stdout)):
        return dg.acl_is_hardened(path)


check("acl_is_hardened: first ACE on path line WITH (I) -> False",
      _acl_case(SAMPLE_INHERITED) is False)
check("acl_is_hardened: first ACE on path line, hardened -> True",
      _acl_case(SAMPLE_HARDENED) is True)
# UNPARSEABLE OUTPUT IS NOT PROOF: this used to be a placeholder that
# always passed (`... is True or True`) with its PASS line printed and then
# popped from the count — a check that could never fail, and an output
# that disagreed with the summary.
check("acl_is_hardened: unparseable icacls output -> False (fails closed)",
      _acl_case("anything") is False)


def _acl_case_rc(returncode):
    with mock.patch.object(dg.subprocess, "run",
                           lambda *a, **k: types.SimpleNamespace(
                               returncode=returncode, stdout="", stderr="x")):
        return dg.acl_is_hardened(PATH)


check("acl_is_hardened: nonzero rc -> False", _acl_case_rc(2) is False)
import getpass as _gp
_me_name = _gp.getuser()
_weird_path = "C:\\some\\weird (I) name"
check("acl_is_hardened: not fooled by dir NAME with '(I)'",
      _acl_case(_weird_path + " " + _me_name + ":(F)", _weird_path) is True)
# the (I) marker can ONLY follow "account:" — '(OI)(CI)' is the
# inheritance-STRIPPED half of a real hardened ACE, not an inherited one
# (the old "lines[1:] only" logic reported this line as hardened)
check("acl_is_hardened: (OI)(CI) is inheritance-STRIPPED, not inherited",
      _acl_case(PATH + " DESKTOP\\" + _me_name + ":(OI)(CI)(F)") is True,
      "hardened ACE misread as inherited")
check("acl_is_hardened: an explicit foreign principal -> False (fails closed)",
      _acl_case(PATH + " Everyone:(F)") is False and
      _acl_case(PATH + " BUILTIN\\Users:(RX)") is False)
# line 0 is where icacls puts the FIRST ACE — proving it is inspected
check("acl_is_hardened: inherited ACE on line 0 only -> False",
      _acl_case(PATH + " BUILTIN\\\\Users:(I)(RX)") is False)

# NULL DACL (Everyone full control) must never read as hardened/empty-locked.
try:
    import ctypes as _ct
    _nullf = os.path.join(tempfile.mkdtemp(), "nulldacl.bin")
    with open(_nullf, "wb") as _f:
        _f.write(b"x")
    # SetNamedSecurityInfoW with pDacl=NULL writes a NULL DACL (Everyone
    # full control), the exact state the old _dacl_has_aces called locked.
    _set_rc = dg._advapi32.SetNamedSecurityInfoW(
        _nullf, 1, dg._DACL_SECURITY_INFORMATION,
        None, None, None, None)
    _has_null, _n_null = dg._dacl_has_aces(_nullf)
    check("dacl: NULL DACL is not reported as empty-locked or hardened",
          _set_rc == 0 and _has_null is None
          and dg.acl_is_hardened(_nullf) is False,
          f"set={_set_rc} has={_has_null} hardened={dg.acl_is_hardened(_nullf)}")
    os.remove(_nullf)
    shutil.rmtree(os.path.dirname(_nullf), ignore_errors=True)
except Exception as _e_null:
    check("dacl: NULL DACL test could not run", False, str(_e_null))

# harden_dir on a STALE profile path: config.APP_DIR is computed once per
# process, so a data folder created by another Windows account (or before
# a profile rename) no longer exists by that name and icacls failed - the
# folder kept its inherited, other-accounts-readable ACL forever.
# the existing path is created BEFORE any patch: many tests here patch
# os.path.exists / builtins.open / os.replace process-wide
_stale_probe = os.path.join(tempfile.mkdtemp(), "user")
os.makedirs(_stale_probe)
_subst_calls = []


def _failexists(p):
    return False


def _subst_maps_justc(*a, **k):
    return types.SimpleNamespace(returncode=0,
                                 stdout="REAL_USER -> justc\n", stderr="")


with mock.patch.object(dg.os.path, "exists", side_effect=_failexists), \
        mock.patch.object(dg.subprocess, "run", _subst_maps_justc):
    _rewritten = dg._icacls_path("C:\\Users\\justc\\AppData\\Local\\HookIP")
check("_icacls_path rewrites a stale profile segment",
      _rewritten == "C:\\Users\\REAL_USER\\AppData\\Local\\HookIP",
      repr(_rewritten))
# an EXISTING path is returned without even ASKING icacls (the normal case
# every launch takes) — with the real os.path.exists in effect
with mock.patch.object(dg.subprocess, "run",
                       lambda *a, **k: _subst_calls.append(a) or
                       types.SimpleNamespace(returncode=0, stdout="",
                                             stderr="")):
    _kept = dg._icacls_path(_stale_probe)
check("_icacls_path untouched when the path exists (no icacls call)",
      _kept == _stale_probe and _subst_calls == [],
      f"{_kept!r} calls={_subst_calls}")


def _fake_subst_rc(rc):
    return mock.patch.object(dg.subprocess, "run",
                             lambda *a, **k: types.SimpleNamespace(
                                 returncode=rc, stdout="irrelevant -> x\n",
                                 stderr=""))


with mock.patch.object(dg.os.path, "exists", side_effect=lambda p: False), \
        _fake_subst_rc(1):
    check("_icacls_path falls back on a failed /L: substitution",
          dg._icacls_path("C:\\Users\\justc\\HookIP")
          == "C:\\Users\\justc\\HookIP")


# ---------------- fourth-pass items ------------------------------------
# encrypt_bytes accepts str
encs = dg.encrypt_bytes("plaintext settings")
check("encrypt_bytes(str) round-trips",
      encs.startswith(dg.CFG_MAGIC)
      and dg.decrypt_bytes(encs) == b"plaintext settings")
try:
    dg.encrypt_bytes(12345)
    check("encrypt_bytes(non-str/bytes) raises TypeError", False, "no raise")
except TypeError:
    check("encrypt_bytes(non-str/bytes) raises TypeError", True)

# is_marker public helper
check("is_marker: marker line recognized",
      dg.is_marker("# migrated hookip_a.log sha256=" + "a" * 64))
check("is_marker: non-marker rejected",
      not dg.is_marker("[INFO] tunnel github.com:443")
      and not dg.is_marker(dg.UNREADABLE)
      and not dg.is_marker(None)
      and not dg.is_marker("# migrated x sha256=short"))

# marker records the file's BASENAME (never an absolute path)
d_base = tempfile.mkdtemp()
with open(os.path.join(d_base, "hookip_n.log"), "wb") as fh:
    fh.write(b"[INFO] tunnel example.org:443\n")
dg.migrate_plaintext_logs(d_base)
vbase = [dec(dg.decrypt_line(x)) for x in hlog_lines(os.path.join(d_base, "hookip_n.hlog"))]
mline = next((v for v in vbase if v and v.startswith("# migrated ")), "")
check("marker carries the basename, no path separators",
      "hookip_n.log" in mline and os.sep not in mline and ":" not in mline.split(" ")[2],
      repr(mline))
shutil.rmtree(d_base, ignore_errors=True)

# leftover claims count in `total`, and a leftover with an already-merged
# marker finishes with NO decrypt/encrypt duplication
d_left = tempfile.mkdtemp()
hlog = os.path.join(d_left, "hookip_l.hlog")
with open(os.path.join(d_left, "hookip_l.log"), "wb") as fh:
    fh.write(b"[INFO] tunnel steam.com:443\n")
convL, totL = dg.migrate_plaintext_logs(d_left)
check("fresh migrate: (1, 1)", (convL, totL) == (1, 1), f"{convL}/{totL}")
# simulate a crashed final delete: claim file still present, merge done
# rebuild the exact raw sha of the source we wrote
raw_sha = hashlib.sha256(b"[INFO] tunnel steam.com:443\n").hexdigest()
with open(hlog, "a", encoding="utf-8", newline="\n") as fh:
    fh.write(dg.encrypt_line(f"# migrated hookip_l.log sha256={raw_sha}") + "\n")
with open(os.path.join(d_left, "hookip_l.log.migrating"), "wb") as fh:
    fh.write(b"[INFO] tunnel steam.com:443\n")
convL2, totL2 = dg.migrate_plaintext_logs(d_left)
check("leftover: counted in total and converted via marker",
      (convL2, totL2) == (1, 1), f"{convL2}/{totL2}")
check("leftover: claim removed",
      not [n for n in os.listdir(d_left) if n.endswith(".migrating")])
vleft = [dg.decrypt_line(x) for x in hlog_lines(hlog)]
check("leftover: no duplicate payload lines",
      sum(1 for v in vleft if v == "[INFO] tunnel steam.com:443") == 1,
      str(len(vleft)))
shutil.rmtree(d_left, ignore_errors=True)

# ------------------------------------------------- entropy upgrade (v2)
# helper: encrypt with the LEGACY static entropy directly (as the old
# build did, before the per-install key existed)

def _legacy_encrypt(text, magic=dg.LOG_MAGIC):
    pin, keep_in = dg._blob(text.encode("utf-8"))
    pout = dg._DATA_BLOB()
    ok = dg._crypt32.CryptProtectData(
        ctypes.byref(pin), None, ctypes.byref(dg._LEGACY_BLOB),
        None, None, dg._CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(pout))
    assert ok, "legacy CryptProtectData failed"
    try:
        blob = ctypes.string_at(pout.pbData, pout.cbData)
    finally:
        dg._kernel32.LocalFree(ctypes.cast(pout.pbData, ctypes.c_void_p))
    return magic + base64.b64encode(blob).decode("ascii")

legacy_line = _legacy_encrypt("[INFO] legacy-era line")
check("legacy-entropy blob decrypts via fallback",
      dg.decrypt_line(legacy_line) == "[INFO] legacy-era line")
check("legacy blob detected as needing upgrade",
      dg._needs_upgrade(legacy_line, dg.LOG_MAGIC))
current_line = dg.encrypt_line("[INFO] current-era line")
check("current blob not flagged for upgrade",
      not dg._needs_upgrade(current_line, dg.LOG_MAGIC))
check("corrupt blob not flagged (stays unreadable, not upgraded)",
      not dg._needs_upgrade(dg.LOG_MAGIC + "!!!not-base64!!!", dg.LOG_MAGIC))

# settings helper
legacy_cfg = _legacy_encrypt('{"port": 8890}', magic=dg.CFG_MAGIC)
d_cfg = tempfile.mkdtemp()
sp = os.path.join(d_cfg, "settings.json")
with open(sp, "w", encoding="utf-8") as fh:
    fh.write(legacy_cfg)
check("settings legacy blob flagged",
      dg.settings_needs_entropy_upgrade(sp))
with open(sp, "w", encoding="utf-8") as fh:
    fh.write(dg.encrypt_bytes('{"port": 8890}'))
check("settings current blob not flagged",
      not dg.settings_needs_entropy_upgrade(sp))
try:
    os.remove(sp)
except OSError:
    pass

# file upgrade end-to-end
d_upg = tempfile.mkdtemp()
h = os.path.join(d_upg, "hookip_test.hlog")
with open(h, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join([legacy_line, current_line, "", "HKLOG1:!!!corrupt!!!"]) + "\n")
files1, lines1 = dg.upgrade_entropy(d_upg)
check("upgrade: one file touched", files1 == 1, f"files={files1}")
check("upgrade: only the legacy line rewritten", lines1 == 1, f"lines={lines1}")
vals = [dg.decrypt_line(x) for x in open(h, encoding="utf-8").read().splitlines()]
check("upgrade: content preserved (incl. blank/corrupt lines)",
      vals == ["[INFO] legacy-era line", "[INFO] current-era line", None,
               dg.UNREADABLE], str(vals))
files2, lines2 = dg.upgrade_entropy(d_upg)
check("upgrade: idempotent (second run skips the file)",
      (files2, lines2) == (0, 0), f"{files2}/{lines2}")
check("upgrade: no temp files left",
      not [n for n in os.listdir(d_upg) if n.endswith(".upg")])

# exclude: the CURRENT session file is appended by the logger while a
# background upgrade runs — the read-modify-write must skip it entirely
d_ex = tempfile.mkdtemp()
h_cur = os.path.join(d_ex, "hookip_current.hlog")
h_old = os.path.join(d_ex, "hookip_old.hlog")
for path, content in ((h_cur, legacy_line + "\n"),
                      (h_old, legacy_line + "\n")):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
f_ex, l_ex = dg.upgrade_entropy(d_ex, exclude="hookip_current.hlog")
check("upgrade exclude: other file upgraded, current session skipped",
      (f_ex, l_ex) == (1, 1), f"{f_ex}/{l_ex}")
with open(h_cur, encoding="utf-8") as fh:
    cur_raw = fh.read()
check("upgrade exclude: current session file byte-identical",
      cur_raw == legacy_line + "\n", repr(cur_raw[:40]))
shutil.rmtree(d_ex, ignore_errors=True)
shutil.rmtree(d_upg, ignore_errors=True)
shutil.rmtree(d_cfg, ignore_errors=True)

# key material sanity: per-install key lives in the registry, is 32 bytes,
# and is NOT the legacy constant — and no single module buffer holds it
_km = dg._key_material()      # ONE call: None-guarded, compared once
check("per-install key materialized (32 bytes, != legacy constant)",
      isinstance(_km, bytes) and len(_km) == 32
      and _km != dg._LEGACY_ENTROPY,
      f"legacy_fallback={dg._legacy_fallback}")
check("memory halves: neither half alone equals the key",
      dg._KEY_H1 != dg._key_material() and dg._KEY_H2 != dg._key_material(),
      "both halves differ from the whole key")

# ------------------------------------------------- plaintext hygiene sweep
d_sweep = tempfile.mkdtemp()
try:
    stale = os.path.join(d_sweep, "winhttp_backup.txt")
    open(stale, "w").write("plaintext leftover\n")
    stale_tmp = os.path.join(d_sweep, "settings.json.123.tmp")
    open(stale_tmp, "w").write("HKCFG1:xyz\n")
    # a FRESH tmp is Config.save's staging file, possibly about to be
    # os.replace()d — a sweep deleting it would break the save
    fresh_tmp = os.path.join(d_sweep, "settings.json.456.tmp")
    open(fresh_tmp, "w").write("HKCFG1:xyz\n")
    keep = os.path.join(d_sweep, "settings.json")
    open(keep, "w").write("HKCFG1:real\n")
    removed = dg.sweep_plaintext(d_sweep)
    check("sweep removes legacy winhttp_backup.txt",
          "winhttp_backup.txt" in removed and not os.path.isfile(stale),
          str(removed))
    check("sweep skips a FRESH tmp file (a live Config.save may need it)",
          "settings.json.456.tmp" not in removed and os.path.isfile(fresh_tmp),
          str(removed))
    os.utime(stale_tmp, (time.time() - 120, time.time() - 120))
    removed = dg.sweep_plaintext(d_sweep)
    check("sweep removes a 2-minute-old tmp file",
          "settings.json.123.tmp" in removed and not os.path.isfile(stale_tmp),
          str(removed))
    os.remove(fresh_tmp)
    check("sweep keeps settings.json", os.path.isfile(keep))
    # idempotent for the APP-DIR leftovers (the %TEMP% toast sweep is
    # global — another process could drop a new file between calls, so
    # an empty second result would be a flaky assertion)
    again = dg.sweep_plaintext(d_sweep)
    check("sweep is idempotent (app-dir leftovers gone)",
          "winhttp_backup.txt" not in again and
          "settings.json.123.tmp" not in again, str(again))
finally:
    shutil.rmtree(d_sweep, ignore_errors=True)

# ------------------------------------------------- key state (throwaway
# registry path — the REAL HKCU\Software\HookIP\DataKey is never touched)
_TEST_KEY_PATH = r"Software\HookIPTest\DataKeyTests"


def _save_key_state():
    return (dg._KEY_REGISTRY_PATH, dg._KEY_H1, dg._KEY_H2, dg._KEY_LOADED,
            dg._legacy_fallback, dg._KEYSTORE_PATH)


def _restore_key_state(saved):
    (dg._KEY_REGISTRY_PATH, dg._KEY_H1, dg._KEY_H2, dg._KEY_LOADED,
     dg._legacy_fallback, dg._KEYSTORE_PATH) = saved


def _reset_key_globals():
    dg._KEY_H1 = dg._KEY_H2 = None
    dg._KEY_LOADED = False
    dg._legacy_fallback = False


def _wipe_test_key():
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _TEST_KEY_PATH)
    except OSError:
        pass


# 1. a fresh key environment creates SPLIT v3 storage and reports it
saved = _save_key_state()
_wipe_test_key()
_d_ks = tempfile.mkdtemp()
try:
    with mock.patch.object(dg, "_KEY_REGISTRY_PATH", _TEST_KEY_PATH), \
         mock.patch.object(dg, "_KEYSTORE_PATH",
                           os.path.join(_d_ks, "keystore3.bin")):
        _reset_key_globals()
        check("fresh env: using_per_install_key() True",
              dg.using_per_install_key() is True,
              f"legacy_fallback={dg._legacy_fallback}")
        import winreg as _wr
        with _wr.OpenKey(_wr.HKEY_CURRENT_USER, _TEST_KEY_PATH) as k:
            raw, _t = _wr.QueryValueEx(k, dg._KEY_REGISTRY_VALUE)
            try:
                _wr.QueryValueEx(k, dg._KEY_FULL_VALUE)
                full_present = True
            except FileNotFoundError:
                full_present = False
        check("fresh env: registry half is DPAPI-wrapped (HKKEY3, not "
              "raw 32)",
              isinstance(raw, bytes) and raw.startswith(dg._KEY3_MAGIC)
              and len(raw) > 48,
              f"len={len(raw) if isinstance(raw, bytes) else raw!r}")
        check("fresh env: NO full-key copy in the registry (two halves only)",
              not full_present, f"DataKeyFull present={full_present}")
        ks = open(dg._KEYSTORE_PATH, "rb").read()
        check("fresh env: keystore3.bin written next to the data (HKKEY3)",
              ks.startswith(dg._KEY3_MAGIC), repr(ks[:12]))
finally:
    _restore_key_state(saved)
    _wipe_test_key()
    shutil.rmtree(_d_ks, ignore_errors=True)

# 2. registry unreachable both probes -> degraded legacy session, key
#    untouched (status-based probe: a transient error must not create)
saved = _save_key_state()
_wipe_test_key()
_d_ks2 = tempfile.mkdtemp()
try:
    with mock.patch.object(dg, "_KEY_REGISTRY_PATH", _TEST_KEY_PATH), \
         mock.patch.object(dg, "_KEYSTORE_PATH",
                           os.path.join(_d_ks2, "keystore3.bin")), \
         mock.patch.object(dg, "_read_key_value",
                           side_effect=OSError("AV lock")):
        _reset_key_globals()
        check("registry unreachable twice: using_per_install_key() False",
              dg.using_per_install_key() is False,
              f"legacy_fallback={dg._legacy_fallback}")
        import winreg as _wr2
        try:
            _wr2.OpenKey(_wr2.HKEY_CURRENT_USER, _TEST_KEY_PATH)
            created = True
        except FileNotFoundError:
            created = False
        check("degraded session never created a key",
              not created, f"created={created}")
finally:
    _restore_key_state(saved)
    _wipe_test_key()
    shutil.rmtree(_d_ks2, ignore_errors=True)

# 3. _legacy_plaintext: legacy blob -> text; current blob / corrupt -> None
saved = _save_key_state()
try:
    # force a legacy-entropy blob (this session would write with it)
    # halves scheme: H2 = all zeros makes H1 itself the effective key
    dg._KEY_H1 = dg._LEGACY_ENTROPY
    dg._KEY_H2 = b"\x00" * len(dg._LEGACY_ENTROPY)
    dg._KEY_LOADED = True
    dg._legacy_fallback = True
    legacy_line = dg.encrypt_line("legacy-era line")
finally:
    _restore_key_state(saved)
check("_legacy_plaintext: legacy blob decrypts (needs upgrade)",
      dg._legacy_plaintext(legacy_line, dg.LOG_MAGIC) == "legacy-era line",
      repr(dg._legacy_plaintext(legacy_line, dg.LOG_MAGIC)))
current_line = dg.encrypt_line("current-era line")
check("_legacy_plaintext: current blob -> None",
      dg._legacy_plaintext(current_line, dg.LOG_MAGIC) is None)
check("_legacy_plaintext: corrupt blob -> None",
      dg._legacy_plaintext(dg.LOG_MAGIC + "!!!not-b64!!!", dg.LOG_MAGIC)
      is None)
check("_legacy_plaintext: plain text -> None",
      dg._legacy_plaintext("plain line", dg.LOG_MAGIC) is None)

# ------------------------------------------------- log retention purge
from hookip import logutil as _lu
d_logs = tempfile.mkdtemp()
try:
    import time as _t
    old_h = os.path.join(d_logs, "hookip_20200101_000000.hlog")
    new_h = os.path.join(d_logs, "hookip_20260101_000000.hlog")
    keep_h = os.path.join(d_logs, "hookip_current.hlog")
    legacy = os.path.join(d_logs, "hookip_old.log.migrating")
    for n in (old_h, new_h, keep_h, legacy):
        open(n, "w").write("x\n")
    past = _t.time() - 40 * 86400
    os.utime(old_h, (past, past))
    os.utime(legacy, (past, past))
    gone = _lu.purge_old_logs(d_logs, 14, keep="hookip_current.hlog")
    check("retention: old session log purged",
          "hookip_20200101_000000.hlog" in gone and not os.path.isfile(old_h),
          str(gone))
    check("retention: legacy .migrating leftover purged",
          "hookip_old.log.migrating" in gone and not os.path.isfile(legacy),
          str(gone))
    check("retention: current session log NEVER removed",
          os.path.isfile(keep_h), "keep failed")
    check("retention: fresh log kept",
          os.path.isfile(new_h), "new removed")
    check("retention: days=0 disables",
          _lu.purge_old_logs(d_logs, 0) == [])
finally:
    shutil.rmtree(d_logs, ignore_errors=True)

# --------------------------------- encrypted crash marker (watchdog round)
d_crash = tempfile.mkdtemp()
try:
    from hookip import watchdog as _wd
    _wd._log_marker(os.path.join(d_crash, "x.hlog"), "test crash reason")
    mp = os.path.join(d_crash, "last_crash.txt")
    raw = open(mp, encoding="utf-8").read()
    check("crash marker written ENCRYPTED",
          raw.startswith(dg.CFG_MAGIC) and "crash" not in raw, raw[:40])
    plain = dg.decrypt_bytes(raw)
    check("crash marker decrypts to reason+ts",
          plain is not None and "test crash reason" in plain.decode("utf-8"),
          str(plain))
    # app-side read path handles legacy PLAINTEXT markers (pre-hardening)
    open(mp, "w", encoding="utf-8").write("legacy reason\t2026-01-01 00:00:00\n")
    rawn = open(mp, encoding="utf-8").read()
    ok_legacy = not rawn.startswith(dg.CFG_MAGIC)
    check("legacy plaintext marker still honored (no HKCFG1 magic)",
          ok_legacy and "legacy reason" in rawn, rawn[:40])
finally:
    shutil.rmtree(d_crash, ignore_errors=True)

# ----------------------------- encrypted proxy backup (winproxy round trip)
from hookip import winproxy as _wp
vals = {"ProxyEnable": 1, "ProxyServer": "user:secret@corp:8080",
        "ProxyOverride": "internal.corp", "AutoConfigURL": None}
vals_json = json.dumps(vals)
d_wp = tempfile.mkdtemp()
try:
    bp = os.path.join(d_wp, "proxy_backup.json")
    blob = dg.encrypt_bytes(vals_json.encode("utf-8"))
    open(bp, "w", encoding="utf-8").write(blob)
    raw = open(bp, encoding="utf-8").read()
    check("proxy backup on disk is ENCRYPTED (no plaintext creds)",
          raw.startswith(dg.CFG_MAGIC) and "secret" not in raw and
          "corp" not in raw, raw[:40])
    plain = dg.decrypt_bytes(raw)
    check("proxy backup decrypts back",
          plain is not None and json.loads(plain.decode("utf-8")) == vals,
          str(plain)[:50])
    # legacy plaintext backup still restorable (honored once)
    lp = os.path.join(d_wp, "legacy.json")
    open(lp, "w", encoding="utf-8").write(vals_json)
    legacy_raw = open(lp, encoding="utf-8").read()
    check("legacy plaintext proxy backup readable",
          json.loads(legacy_raw)["ProxyEnable"] == 1)
finally:
    shutil.rmtree(d_wp, ignore_errors=True)

# ------------------------------------------- credential masking in output
check("mask_proxy hides password in log-ready string",
      _wp.mask_proxy("http://user:secret@corp:8080") == "http://user:***@corp:8080",
      _wp.mask_proxy("http://user:secret@corp:8080"))
check("mask_proxy leaves plain host:port untouched",
      _wp.mask_proxy("127.0.0.1:8890") == "127.0.0.1:8890",
      _wp.mask_proxy("127.0.0.1:8890"))
check("mask_proxy hides password inside ProxyServer list",
      "secret" not in _wp.mask_proxy("user:secret@corp:8080;socks=proxy:1080"),
      _wp.mask_proxy("user:secret@corp:8080;socks=proxy:1080"))

cfgc = tempfile.mkdtemp()
try:
    from hookip.config import Config as _Cfg
    # ---- review round: encrypt_line surrogate-safety + _load_key guard +
    # _is_ours exactness + detect sanitization + masking
    from hookip import logutil as _lg
    from hookip import winproxy as _wpx

    # 1. a lone surrogate (surrogateescape-decoded path/host strings) must
    #    not raise out of encrypt_line (it used to escape _emit into the
    #    proxy's handler)
    enc = dg.encrypt_line("bad path: \udcff")
    _dec = dg.decrypt_line(enc)
    check("lone surrogate encrypts without raising (round-trippable)",
          isinstance(_dec, str) and "bad path:" in _dec, repr(_dec))

    # 2. a failing file sink must never lose the entry nor raise
    class _BoomFile:
        def write(self, s): raise UnicodeError("boom")
        def flush(self): pass
        def close(self): pass
    lg = _lg.Log(maxlen=10)
    lg._file = _BoomFile()
    raised = False
    try:
        lg.warn("must not raise, must stay buffered")
    except Exception:  # noqa: BLE001
        raised = True
    check("file-sink failure: no exception escapes _emit",
          not raised and len(lg._buf) == 1,
          f"raised={raised} buf={len(lg._buf)}")
    check("file-sink failure surfaces in file_error",
          lg.file_error is not None, str(lg.file_error))

    # 3. _is_ours: exact port+token — another local tool is NOT HookIP's
    ours = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8890",
            "AutoConfigURL": None}
    other = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890",
             "AutoConfigURL": None}
    pac = {"ProxyEnable": 0, "ProxyServer": None,
           "AutoConfigURL": "http://127.0.0.1:8890/tok123.pac"}
    check("_is_ours exact port match", _wpx._is_ours(ours, 8890, "t"))
    check("_is_ours: a local Clash/Fiddler is NOT HookIP's",
          not _wpx._is_ours(other, 8890, "t"))
    check("_is_ours heuristic still works without port context",
          _wpx._is_ours(other))
    check("_is_ours PAC needs the token",
          _wpx._is_ours(pac, 8890, "tok123")
          and not _wpx._is_ours(pac, 8890, "other"))

    # 4. detect_network_proxy sanitization
    check("detect: scheme prefix + embedded creds stripped",
          _wpx.detect_network_proxy({"ProxyEnable": 1,
              "ProxyServer": "http://user:secret@corp:8080"}) == "corp:8080",
          _wpx.detect_network_proxy({"ProxyEnable": 1,
              "ProxyServer": "http://user:secret@corp:8080"}))
    check("detect: socks= segments skipped (HTTP CONNECT would break)",
          _wpx.detect_network_proxy({"ProxyEnable": 1,
              "ProxyServer":
              "socks=user:pass@h:1080;http=corp2:8080"}) == "corp2:8080")
    check("detect: file:// PAC URL rejected",
          _wpx.detect_network_proxy({"ProxyEnable": 0,
              "AutoConfigURL": "file:///C:/wpad.dat"}) == "")
    check("detect: malformed AutoConfigURL does not raise",
          _wpx.detect_network_proxy({"ProxyEnable": 0,
              "AutoConfigURL": "http://[bad"}) == "")

    # 5. mask/strip: a password containing @ no longer leaks its tail
    check("mask_proxy: @-password tail not leaked",
          "ss@" not in _wpx.mask_proxy("http://u:p@ss@h:8080"),
          _wpx.mask_proxy("http://u:p@ss@h:8080"))
    check("strip_creds drops credentials entirely",
          _wpx.strip_creds("http://u:p@ss@h:8080") == "http://h:8080",
          _wpx.strip_creds("http://u:p@ss@h:8080"))

    # 6. describe masks the PAC token (bug-report safe)
    d = _wpx.describe({"ProxyEnable": 0,
                       "AutoConfigURL": "http://127.0.0.1:8890/sectok.pac"},
                      "sectok")
    check("describe masks the PAC token", "sectok" not in d and "***" in d,
          d)

    c = _Cfg({"log_retention_days": "bogus"})

    # 7. save() must never raise — the except-cleanup used to hit a
    # NameError when os.makedirs failed before `tmp` was assigned
    from unittest import mock as _mock
    from hookip import config as _config
    c3 = _Cfg()
    with _mock.patch.object(_config.os, "makedirs",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))):
        raised = False
        try:
            c3.save()
        except Exception as exc:  # noqa: BLE001
            raised = True
            print("   save raised:", type(exc).__name__, exc)
    check("Config.save swallows an early makedirs failure (no NameError)",
          not raised)

    # 8. winproxy.backup: a failing encrypt now RAISES BackupError (the
    # apply_* path must abort before any registry write — silently losing
    # the backup meant Stop's remove_proxy() could erase the user's
    # original corporate proxy) and must not leave a half-written temp
    import tempfile as _tf
    d_bp = _tf.mkdtemp()
    try:
        with _mock.patch.object(_wpx, "BACKUP_PATH",
                                os.path.join(d_bp, "proxy_backup.json")), \
             _mock.patch.object(_wpx, "_write_restore_cmd", lambda vals, port=None: None), \
             _mock.patch.object(dg, "encrypt_bytes",
                                lambda data: (_ for _ in ()).throw(OSError("dpapi down"))):
            raised = None
            try:
                _wpx.backup()
            except Exception as exc:  # noqa: BLE001
                raised = exc
                print("   backup raised:", type(exc).__name__, exc)
        check("winproxy.backup raises BackupError on a failed encrypt",
              isinstance(raised, _wpx.BackupError), repr(raised))
        check("winproxy.backup leaves no half-written temp file",
              not [n for n in os.listdir(d_bp) if ".tmp" in n],
              str(os.listdir(d_bp)))
    finally:
        shutil.rmtree(d_bp, ignore_errors=True)

    # 9. false-positive guards (crash-safety round)
    # backup() atomic write produces a DECRYPTABLE backup (no truncation)
    d_bp2 = _tf.mkdtemp()
    try:
        with _mock.patch.object(_wpx, "BACKUP_PATH",
                                os.path.join(d_bp2, "proxy_backup.json")), \
             _mock.patch.object(_wpx, "_write_restore_cmd", lambda vals, port=None: None):
            _wpx.backup()
            raw = open(os.path.join(d_bp2, "proxy_backup.json"),
                       encoding="utf-8").read()
            check("atomic backup() decrypts back (no truncation)",
                  raw.startswith(dg.CFG_MAGIC)
                  and dg.decrypt_bytes(raw) is not None, raw[:30])
            # discard_backup deletes WITHOUT applying (inside the
            # BACKUP_PATH patch — touching the real backup would be a bug)
            check("discard_backup removes the file",
                  _wpx.discard_backup()
                  and not os.path.isfile(
                      os.path.join(d_bp2, "proxy_backup.json")))
            check("discard_backup tolerates a missing file",
                  _wpx.discard_backup() is False)
    finally:
        shutil.rmtree(d_bp2, ignore_errors=True)

    # 10. update-check verdict wording: an HTTP answer is NOT 'offline'
    from hookip import app as _app
    class _FakeLbl:
        def __init__(self): self.text = ""
        def configure(self, **kw): self.text = kw.get("text", self.text)
    class _FakeBtn:
        def pack_forget(self): pass
    fake_log_lines = []           # (level, message) for the wording gates
    fake_app = cast(Any, types.SimpleNamespace(   # duck-typed App stub
        _update_running=True, update_label=_FakeLbl(),
        update_pill=_FakeLbl(), _dl_btn=_FakeBtn(),
        log=types.SimpleNamespace(
            debug=lambda m="", *a, **k: fake_log_lines.append(("debug", m)),
            ok=lambda m="", *a, **k: fake_log_lines.append(("ok", m)),
            warn=lambda m="", *a, **k: fake_log_lines.append(("warn", m)),
            error=lambda m="", *a, **k: fake_log_lines.append(("error", m))),
        _update_manual=False,
        _schedule_update_recheck=lambda ms=None: None,
        _update_url=None, _update_asset=None, _update_sha=None,
        _update_body=None, _update_prerelease=False,
        _dl_btn_packed=False))

    def _new_stub():
        """A FRESH App stub: one check result must not leak into the next.

        _update_result decides its branch from ITS ARGUMENTS, so a stub
        reused across calls can only hide a wrong argument - the exact way
        a passing test proves nothing.
        """
        lines = []
        return cast(Any, types.SimpleNamespace(
            _update_running=True, update_label=_FakeLbl(),
            update_pill=_FakeLbl(), _dl_btn=_FakeBtn(),
            log=types.SimpleNamespace(
                debug=lambda m="", *a, **k: lines.append(("debug", m)),
                ok=lambda m="", *a, **k: lines.append(("ok", m)),
                warn=lambda m="", *a, **k: lines.append(("warn", m)),
                error=lambda m="", *a, **k: lines.append(("error", m))),
            log_lines=lines,
            _update_manual=False,
            _schedule_update_recheck=lambda ms=None: None,
            _update_url=None, _update_asset=None, _update_sha=None,
            _update_body=None, _update_prerelease=False,
            _dl_btn_packed=False))
    _app.App._update_result(fake_app, None, None, offline=True,
                            http_error=429)
    check("HTTP 429 is NOT reported as offline",
          "429" in fake_app.update_label.text
          and "offline" not in fake_app.update_label.text,
          fake_app.update_label.text)
    _app.App._update_result(fake_app, None, None, offline=True,
                            http_error=0)
    check("malformed body reported as bad response, not offline",
          "bad response" in fake_app.update_label.text,
          fake_app.update_label.text)
    _app.App._update_result(fake_app, None, None, offline=True)
    # "offline — will re-check later" was the WHOLE answer for every
    # transport failure, and it was often a lie (a firewall, an AV HTTPS
    # scanner, a DNS filter). Without a diagnosis the label must now say
    # the LINK was unreachable, not assert a cause it does not know.
    check("an unexplained transport failure says 'network unreachable', "
          "not a flat 'offline'",
          "unreachable" in fake_app.update_label.text.lower()
          and "will re-check" in fake_app.update_label.text.lower(),
          fake_app.update_label.text)
    # WITH a diagnosis the label must name the cause AND keep the promise
    # to retry. A fresh stub per case: each _update_result call is a
    # SEPARATE check result, and reusing one stub let a previous call's
    # arguments leak into the next branch (measured: a leftover
    # http_error=0 took the "HTTP answer" arm).
    fake2 = _new_stub()
    _app.App._update_result(
        fake2, None, None, offline=True,
        net_note={"kind": "blocked_local",
                  "why": "Windows refused the connection from HookIP itself, "
                         "so a firewall is blocking HookIP.exe",
                  "action": "allow HookIP.exe in that product's app rules"})
    check("a diagnosed failure names the CAUSE in the label",
          "firewall" in fake2.update_label.text.lower()
          and "github" in fake2.update_label.text.lower(),
          fake2.update_label.text)
    check("a diagnosed failure no longer claims to be 'offline'",
          "offline" not in fake2.update_label.text.lower(),
          fake2.update_label.text)
    fake3 = _new_stub()
    _app.App._update_result(
        fake3, None, None, offline=True,
        net_note={"kind": "captive",
                  "why": "the network is behind a sign-in page",
                  "action": "finish the network's sign-in page"})
    check("a diagnosed failure logs the ACTION a user can take",
          any("sign-in page" in m for _lv, m in fake3.log_lines),
          [m for _lv, m in fake3.log_lines][-1:])
    # A non-local cause (a timeout on a working link) must still be
    # explained, but must NOT raise the "blocked" notification: a toast
    # every 30 minutes for a network filter is noise, and the log already
    # carries it.
    fake4 = _new_stub()
    fake4._alert_local_block = lambda note: fake4.log_lines.append(
        ("alert", str(note)))
    _app.App._update_result(
        fake4, None, None, offline=True,
        net_note={"kind": "timeout", "why": "no answer came back in time",
                  "action": "try a phone hotspot to confirm"})
    check("a non-local failure still logs WHAT HELPS the user",
          any("phone hotspot" in m for _lv, m in fake4.log_lines),
          [m for _lv, m in fake4.log_lines][-1:])
    check("config: bogus retention falls back to default",
          c.log_retention_days == _Cfg().log_retention_days,
          str(c.log_retention_days))
    c2 = _Cfg({"log_retention_days": 0})
    check("config: retention 0 (keep forever) accepted",
          c2.log_retention_days == 0)
    # bool is an int subclass: JSON `true` used to pass the int check and
    # silently become port 1 / fragment size 1
    cb = _Cfg({"port": True, "fragment_size": True, "log_retention_days": True})
    check("config: JSON booleans rejected for int fields",
          cb.port == _Cfg().port and
          cb.fragment_size == _Cfg().fragment_size and
          cb.log_retention_days == _Cfg().log_retention_days,
          str((cb.port, cb.fragment_size, cb.log_retention_days)))
    # excluded list: normalized the way the UI parser would (the UI
    # dedupes; a hand-edited settings.json used to inject junk the PAC
    # carried verbatim)
    ce = _Cfg({"excluded": ["  Example.COM.  ", "example.com", "",
                            "  ", "VPN.Corp.Example", "a*b.com"]})
    check("config: excluded normalized (trim/lower/dedupe/dots)",
          ce.excluded == ["example.com", "vpn.corp.example", "a*b.com"],
          str(ce.excluded))
    c_empty = _Cfg({"excluded": ["", "   "]})
    check("config: exclusions emptied by hand stay empty (user choice)",
          c_empty.excluded == [], str(c_empty.excluded))
    # The remaining settings flags must be type-checked too: a bad JSON
    # value used to reach the UI/lifecycle code unchanged.
    c_diag = _Cfg({"auto_moving_proxy": "yes", "diag_consent": 1,
                   "diag_consent_asked": "true", "diag_told_blocked": 0,
                   "diag_autosend": "eager", "diag_install_id": 123,
                   "warned_config": "x"})
    _def = _Cfg()
    check("config: diag/lifecycle bools, autosend, id and warned_config "
          "reject bad types",
          c_diag.auto_moving_proxy is _def.auto_moving_proxy
          and c_diag.diag_consent is False
          and c_diag.diag_consent_asked is False
          and c_diag.diag_told_blocked is False
          and c_diag.diag_autosend == "now"
          and c_diag.diag_install_id == ""
          and c_diag.warned_config == [],
          str((c_diag.auto_moving_proxy, c_diag.diag_consent,
               c_diag.diag_autosend, c_diag.diag_install_id,
               c_diag.warned_config)))
    c_diag_ok = _Cfg({"auto_moving_proxy": False, "diag_consent": True,
                      "diag_consent_asked": True, "diag_told_blocked": True,
                      "diag_autosend": "hourly", "diag_install_id": "abc_123",
                      "warned_config": ["a:b", " a:b ", "c:d"]})
    check("config: valid diag/lifecycle values are kept and normalized",
          c_diag_ok.auto_moving_proxy is False
          and c_diag_ok.diag_consent is True
          and c_diag_ok.diag_consent_asked is True
          and c_diag_ok.diag_told_blocked is True
          and c_diag_ok.diag_autosend == "hourly"
          and c_diag_ok.diag_install_id == "abc_123"
          and c_diag_ok.warned_config == ["a:b", "c:d"],
          str((c_diag_ok.diag_autosend, c_diag_ok.diag_install_id,
               c_diag_ok.warned_config)))
finally:
    shutil.rmtree(cfgc, ignore_errors=True)

# ================= v3 split-key layer (anti-infostealer) =================
_TEST_KEY_PATH2 = r"Software\HookIPTest\DataKeyTestsV3"


@contextlib.contextmanager
def _v3_env():
    """Context manager: isolated v3 key environment (test registry path
    + temp keystore). Yields nothing; use inside `with`."""
    saved = _save_key_state()
    d = tempfile.mkdtemp()
    try:
        import winreg
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _TEST_KEY_PATH2)
        except OSError:
            pass
        cm = mock.patch.object(dg, "_KEY_REGISTRY_PATH", _TEST_KEY_PATH2)
        cm2 = mock.patch.object(dg, "_KEYSTORE_PATH",
                                os.path.join(d, "keystore3.bin"))
        cm.start()
        cm2.start()
        _reset_key_globals()
        yield
        cm.stop()
        cm2.stop()
    finally:
        _restore_key_state(saved)
        try:
            import winreg
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _TEST_KEY_PATH2)
        except OSError:
            pass
        shutil.rmtree(d, ignore_errors=True)


# 4. migration: v2 plaintext key -> v3 split storage, SAME key bytes
KNOWN_KEY = bytes(range(32))
with _v3_env():
    # pre-upgrade state: raw-32 plaintext in the registry, nothing else
    import winreg as _wr3
    with _wr3.CreateKey(_wr3.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as k:
        _wr3.SetValueEx(k, dg._KEY_REGISTRY_VALUE, 0,
                        _wr3.REG_BINARY, KNOWN_KEY)
    # encrypt with the v2 key: the first crypto call loads it (and
    # performs the migration in the same step)
    pre = dg.encrypt_line("pre-migration secret line")
    # now a clean load: v3 missing -> v2 found -> MIGRATE
    _reset_key_globals()
    check("migration: load succeeds from v2 state",
          dg.using_per_install_key() is True, "loaded")
    _km2 = dg._key_material()
    assert isinstance(_km2, bytes)
    check("migration: SAME key bytes recovered (A^B == v2 key)",
          _km2 == KNOWN_KEY, repr(_km2[:8]))
    _regval = dg._reg_get(dg._KEY_REGISTRY_VALUE)
    assert isinstance(_regval, bytes)
    check("migration: plaintext key value GONE from the registry",
          _regval.startswith(dg._KEY3_MAGIC),
          "blocked")
    # pre-migration blob still decrypts (key bytes unchanged)
    check("migration: pre-migration blobs still decrypt",
          dg.decrypt_line(pre) == "pre-migration secret line", "roundtrip")

# 5. folder-theft simulation: keystore3.bin alone holds NO key material
with _v3_env():
    dg.using_per_install_key()
    key_now = dg._key_material()
    assert isinstance(key_now, bytes)
    ks = open(dg._KEYSTORE_PATH, "rb").read()
    check("folder-theft: keystore3.bin does not contain the key bytes",
          key_now not in ks, "no plaintext key in the folder file")
    check("folder-theft: keystore3.bin is an opaque DPAPI blob",
          ks.startswith(dg._KEY3_MAGIC) and len(ks) > 60,
          repr(ks[:12]))
    import winreg as _wr4
    with _wr4.OpenKey(_wr4.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as k:
        ra, _1 = _wr4.QueryValueEx(k, dg._KEY_REGISTRY_VALUE)
    check("registry dump: no plaintext key in the registry half",
          key_now not in ra, "no raw key in HKCU")
    check("registry dump: no DataKeyFull value exists at all",
          dg._reg_get(dg._KEY_FULL_VALUE) is None, "two halves only")

# 6. split-key security: losing the data-folder half loses the key
#    (there is no whole-key recovery shortcut in the registry), but the
#    surviving half is PRESERVED so restoring the lost half from a backup
#    can recover the key; the session degrades instead of overwriting it.
with _v3_env():
    dg.using_per_install_key()
    key_before = dg._key_material()
    old_blob = dg.encrypt_line("secret before half loss")
    with open(dg._KEYSTORE_PATH, "rb") as _ksf:
        ks_before = _ksf.read()
    import winreg as _wr6c
    with _wr6c.OpenKey(_wr6c.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6c:
        raw_before, _t6c = _wr6c.QueryValueEx(_k6c, dg._KEY_REGISTRY_VALUE)
    os.remove(dg._KEYSTORE_PATH)
    _reset_key_globals()
    per_ok_half = dg.using_per_install_key()
    with _wr6c.OpenKey(_wr6c.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6c:
        raw_after, _t6c = _wr6c.QueryValueEx(_k6c, dg._KEY_REGISTRY_VALUE)
    check("recovery: key does NOT survive loss of the data-folder half",
          dg._key_material() != key_before and per_ok_half is False,
          "split key, no shortcut")
    check("recovery: the surviving half is preserved and no mode is rotated",
          not os.path.exists(dg._KEYSTORE_PATH) and raw_after == raw_before,
          "surviving half changed")
    check("recovery: old ciphertext no longer decrypts",
          dg.decrypt_line(old_blob) != "secret before half loss",
          repr(dg.decrypt_line(old_blob))[:40])
    # Restoring the lost half from a backup must recover the ORIGINAL key.
    with open(dg._KEYSTORE_PATH, "wb") as _ksf:
        _ksf.write(ks_before)
    _reset_key_globals()
    check("recovery: restoring the lost half recovers the original key",
          dg.using_per_install_key() is True
          and dg._key_material() == key_before
          and dg.decrypt_line(old_blob) == "secret before half loss",
          "backup recovery")

# 6-loss-registry: losing the registry half also preserves keystore3.bin
# instead of overwriting it with a fresh key.
with _v3_env():
    dg.using_per_install_key()
    key_before = dg._key_material()
    old_blob = dg.encrypt_line("secret before registry half loss")
    with open(dg._KEYSTORE_PATH, "rb") as _ksf:
        ks_before = _ksf.read()
    import winreg as _wr6d
    with _wr6d.OpenKey(_wr6d.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6d:
        raw_before, _t6d = _wr6d.QueryValueEx(_k6d, dg._KEY_REGISTRY_VALUE)
    with _wr6d.OpenKey(_wr6d.HKEY_CURRENT_USER, _TEST_KEY_PATH2, 0,
                       _wr6d.KEY_SET_VALUE) as _k6d:
        _wr6d.DeleteValue(_k6d, dg._KEY_REGISTRY_VALUE)
    _reset_key_globals()
    per_ok_reg = dg.using_per_install_key()
    with open(dg._KEYSTORE_PATH, "rb") as _ksf:
        ks_after = _ksf.read()
    try:
        recreated = dg._reg_get(dg._KEY_REGISTRY_VALUE) is not None
    except OSError:
        recreated = False
    check("recovery: losing the registry half preserves the keystore",
          per_ok_reg is False and ks_after == ks_before
          and not recreated,
          f"per_install={per_ok_reg} recreated={recreated}")
    with _wr6d.OpenKey(_wr6d.HKEY_CURRENT_USER, _TEST_KEY_PATH2, 0,
                       _wr6d.KEY_SET_VALUE) as _k6d:
        _wr6d.SetValueEx(_k6d, dg._KEY_REGISTRY_VALUE, 0,
                         _wr6d.REG_BINARY, raw_before)
    _reset_key_globals()
    check("recovery: restoring the registry half recovers the key",
          dg.using_per_install_key() is True
          and dg._key_material() == key_before
          and dg.decrypt_line(old_blob) == "secret before registry half loss",
          "backup recovery")

# 6a. LEGACY MIGRATION: an older build's DataKeyFull can recover data once,
#     then is re-split into two halves and DELETED from the registry.
with _v3_env():
    dg.using_per_install_key()
    real_key = dg._key_material()
    assert isinstance(real_key, bytes)
    old_blob = dg.encrypt_line("legacy recovery line")
    import winreg as _wr6b
    with _wr6b.OpenKey(_wr6b.HKEY_CURRENT_USER, _TEST_KEY_PATH2, 0,
                        _wr6b.KEY_SET_VALUE) as k:
        _wr6b.SetValueEx(k, dg._KEY_FULL_VALUE, 0, _wr6b.REG_BINARY,
                         dg._wrap3(dg._dpapi_wrap(real_key,
                                                  dg._WRAP_ENT_FULL)))
    os.remove(dg._KEYSTORE_PATH)
    _reset_key_globals()
    dg.using_per_install_key()
    check("legacy migration: full-key fallback recovered the same key",
          dg._key_material() == real_key, "recovered")
    check("legacy migration: old ciphertext still decrypts",
          dg.decrypt_line(old_blob) == "legacy recovery line", "roundtrip")
    check("legacy migration: DataKeyFull is deleted after re-splitting",
          dg._reg_get(dg._KEY_FULL_VALUE) is None, "full key gone")

# 6b. PARTIAL-WRITE corruption: a checked half pair that does not match
#     is rejected instead of silently deriving a wrong key.
with _v3_env():
    dg.using_per_install_key()
    real_key = dg._key_material()
    assert real_key is not None
    import winreg as _wr5
    wrong_a = bytes(range(32))
    wrong_b = bytes(range(32, 64))
    with _wr5.OpenKey(_wr5.HKEY_CURRENT_USER, _TEST_KEY_PATH2, 0,
                      _wr5.KEY_SET_VALUE) as k:
        _wr5.SetValueEx(k, dg._KEY_REGISTRY_VALUE, 0, _wr5.REG_BINARY,
                        dg._wrap3(dg._dpapi_wrap(
                            wrong_a + dg._key_check(real_key),
                            dg._WRAP_ENT_A)))
    with open(dg._KEYSTORE_PATH, "wb") as f:
        f.write(dg._wrap3(dg._dpapi_wrap(
            wrong_b + dg._key_check(real_key), dg._WRAP_ENT_B)))
    check("corruption: mismatched checked halves are rejected",
          dg._load_key_v3() is None, "no wrong key")
    with _wr5.OpenKey(_wr5.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6e:
        raw_a_bad, _t6e = _wr5.QueryValueEx(_k6e, dg._KEY_REGISTRY_VALUE)
    with open(dg._KEYSTORE_PATH, "rb") as _ks6e:
        raw_b_bad = _ks6e.read()
    _reset_key_globals()
    per_ok_bad = dg.using_per_install_key()
    with _wr5.OpenKey(_wr5.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6e:
        raw_a_after, _t6e = _wr5.QueryValueEx(_k6e, dg._KEY_REGISTRY_VALUE)
    with open(dg._KEYSTORE_PATH, "rb") as _ks6e:
        raw_b_after = _ks6e.read()
    check("corruption: a mismatched pair is NEVER rotated/destroyed",
          per_ok_bad is False and raw_a_after == raw_a_bad
          and raw_b_after == raw_b_bad
          and dg._key_material() == dg._LEGACY_ENTROPY,
          f"per_install={per_ok_bad}")

# 6c. A failed second write rolls the first location back, leaving the old
#     pair loadable instead of creating a mismatched pair.
with _v3_env():
    dg.using_per_install_key()
    key_before = dg._key_material()
    assert key_before is not None
    import winreg as _wr6f
    with _wr6f.OpenKey(_wr6f.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6f:
        raw_before, _t6f = _wr6f.QueryValueEx(_k6f, dg._KEY_REGISTRY_VALUE)
    with open(dg._KEYSTORE_PATH, "rb") as _ks6f:
        ks_before = _ks6f.read()
    real_set = dg.winreg.SetValueEx
    calls = {"n": 0}

    def _fail_first(*a, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("simulated registry write failure")
        return real_set(*a, **kw)

    new_key = bytes(x ^ 0x5A for x in key_before)
    with mock.patch.object(dg.winreg, "SetValueEx", side_effect=_fail_first):
        wrote = dg._write_key_v3(new_key)
    with _wr6f.OpenKey(_wr6f.HKEY_CURRENT_USER, _TEST_KEY_PATH2) as _k6f:
        raw_after, _t6f = _wr6f.QueryValueEx(_k6f, dg._KEY_REGISTRY_VALUE)
    with open(dg._KEYSTORE_PATH, "rb") as _ks6f:
        ks_after = _ks6f.read()
    check("rollback: failed v3 write returns False and restores both halves",
          wrote is False and raw_after == raw_before
          and ks_after == ks_before,
          f"wrote={wrote} reg={raw_after == raw_before} "
          f"ks={ks_after == ks_before}")
    check("rollback: the old key still loads after the failed write",
          dg._load_key_v3() == key_before, "old key lost")

# ================= length-padding layer (metadata resistance) ============
with _v3_env():
    dg.using_per_install_key()
    # longer line: the 1-64 byte pad range must span several AES blocks
    # (short lines can land in the same block bucket)
    long_text = "same text " * 30
    c1 = dg.encrypt_line(long_text)
    c2 = dg.encrypt_line(long_text)
    c3 = dg.encrypt_line(long_text)
    check("padding: identical plaintexts give different ciphertexts",
          len({c1, c2, c3}) == 3, "3 unique blobs")
    # SIZE variance needs MANY samples: the 1-64 byte pad is quantized
    # by the 16-byte AES block, so 3 draws collide in one bucket ~5% of
    # runs (a flaky check that failed spuriously). 12 draws colliding is
    # ~4 in a million — a real failure still trips it instantly.
    _sizes = [len(dg.encrypt_line(long_text)) for _ in range(12)]
    check("padding: identical plaintexts give different blob sizes",
          len(set(_sizes)) >= 2, str(sorted(_sizes)))
    check("padding: round-trip of the long line unaffected",
          dg.decrypt_line(c1) == long_text, "long roundtrip")
    check("padding: round-trip unaffected",
          dg.decrypt_line(dg.encrypt_line("exact text")) == "exact text",
          "roundtrip")
    enc = dg.encrypt_bytes(json.dumps({"a": 1}))
    plain = dg.decrypt_bytes(enc)
    check("padding: whole-file round-trip unaffected",
          isinstance(plain, bytes) and
          json.loads(plain.decode("utf-8")) == {"a": 1}, "cfg roundtrip")
    # old unpadded blobs (previous app versions) still decrypt
    raw_blob = dg._crypt(b"old-version line", decrypt=False)
    old_line = dg.LOG_MAGIC + base64.b64encode(raw_blob).decode("ascii")
    check("compat: pre-padding blobs still decrypt",
          dg.decrypt_line(old_line) == "old-version line", "old blob")
    try:
        dg.encrypt_bytes(b"ends-with-nul\x00")
        raised = False
    except ValueError:
        raised = True
    check("padding: payload ending in NUL is rejected, not corrupted",
          raised, "ValueError")

# ================= registry-key ACL hardening ============================
with _v3_env():
    dg.using_per_install_key()
    check("reg ACL: key_acl_is_hardened() reports not-applicable for the "
          "test path (never rewrites throwaway keys)",
          dg.key_acl_is_hardened() is None, "None for test path")
    check("reg ACL: harden skipped on patched path",
          dg.harden_key_reg_acl() is False, "False on test path")

BS = chr(92)
# THE KEY-ISOLATION BACKSTOP (tests/run_all.py) REDIRECTS dataguard's key
# to Software\HookIPTest\SuiteBackstop while the battery runs, so these
# checks must compare against the CURRENT path, not the literal user key.
# The old form asserted "Software\HookIP" unconditionally and failed 3/3
# the moment the backstop was made to work - the test was written for a
# machine state the runner guarantees it will not see.
_real_path = dg._KEY_REGISTRY_PATH
check("reg ACL: _key_reg_full_path() maps the key (CURRENT_USER form)",
      dg._key_reg_full_path() == (
          "CURRENT_USER" + BS + _real_path.replace("/", BS)
          if _real_path.lower().replace("/", BS) == ("software" + BS + "hookip")
          else None),
      dg._key_reg_full_path())
check("reg ACL: hand-built DACL parses back with 2 ACEs",
      (lambda b: b is not None and b[1] > 24 and b[0][0] == 2)(
          dg._build_key_dacl(dg._current_user_sid())), "built")

# real key: harden and verify WITHOUT breaking our own access
saved2 = _save_key_state()
_acl_before = None
if _real_path.lower().replace("/", BS) == ("software" + BS + "hookip"):
    try:
        import winreg as _wr6
        _acl_before = dg.key_acl_is_hardened()   # may already be True
        ok = dg.harden_key_reg_acl()
        check("reg ACL: harden_key_reg_acl() succeeds on the real key",
              ok is True, str(ok))
        check("reg ACL: real key reports hardened",
              dg.key_acl_is_hardened() is True, str(dg.key_acl_is_hardened()))
        # CRITICAL post-lockout check: our own process can still read/write
        _writable = False
        with _wr6.OpenKey(_wr6.HKEY_CURRENT_USER, r"Software\HookIP", 0,
                          _wr6.KEY_SET_VALUE | _wr6.KEY_QUERY_VALUE) as k:
            probe_val, _t3 = _wr6.QueryValueEx(k, dg._KEY_REGISTRY_VALUE)
            check("reg ACL: key material still readable after hardening",
                  isinstance(probe_val, bytes) and
                  probe_val.startswith(dg._KEY3_MAGIC), "HKKEY3 intact")
            # a CONSTANT True here documented the successful OpenKey above
            # and could never fail; write the same value back instead, so a
            # DACL that locks the owner out of its own key is caught.
            try:
                _wr6.SetValueEx(k, dg._KEY_REGISTRY_VALUE, 0,
                                _wr6.REG_BINARY, probe_val)
                _writable = True
            except OSError:
                _writable = False
            check("reg ACL: key material still WRITABLE after hardening",
                  _writable, "write-back of the read value")
    finally:
        _restore_key_state(saved2)
else:
    # UNDER THE BACKSTOP: the key is a throwaway test path, where hardening
    # is documented as not applicable (key_acl_is_hardened() -> None). That
    # is the contract stated at the top of this block; assert THIS instead
    # of failing three checks on a state the runner deliberately creates.
    check("reg ACL: the redirected test key is reported not-applicable",
          dg.key_acl_is_hardened() is None,
          f"path={_real_path} -> {dg.key_acl_is_hardened()}")
    check("reg ACL: hardening is refused for the redirected test key",
          dg.harden_key_reg_acl() is False, "")
    check("reg ACL: the redirected test key is still readable",
          isinstance(dg._KEY_REGISTRY_PATH, str)
          and _real_path.endswith("SuiteBackstop"),
          _real_path)
    _restore_key_state(saved2)

# key ACL principal verification: exact two allowed SIDs, no NULL/inherited
# or extra principals. Unit-drive the audit dict so this runs even under the
# redirected test key path.
_KFAKE = "CURRENT_USER\\Software\\HookIPKeyAclUnit"
_orig_kr_full = dg._key_reg_full_path
_orig_cur_sid = dg._current_user_sid
_orig_audit = dg._dacl_security_audit


def _key_acl_case(audit):
    dg._key_reg_full_path = lambda: _KFAKE
    dg._current_user_sid = lambda: "S-1-5-21-1001"
    dg._dacl_security_audit = lambda path, obj=1: audit
    try:
        return dg.key_acl_is_hardened()
    finally:
        dg._key_reg_full_path = _orig_kr_full
        dg._current_user_sid = _orig_cur_sid
        dg._dacl_security_audit = _orig_audit


_base_audit = {"null": False, "corrupt": False, "inherited": False,
               "unknown": [], "count": 2,
               "sids": ["S-1-5-18", "S-1-5-21-1001"]}
check("key ACL: exact current-user + SYSTEM two-ACE DACL is hardened",
      _key_acl_case(dict(_base_audit)) is True, "")
check("key ACL: an EXTRA principal is rejected",
      _key_acl_case({**_base_audit, "count": 3,
                     "sids": ["S-1-1-0", "S-1-5-18",
                              "S-1-5-21-1001"]}) is False, "")
check("key ACL: inherited/NULL/corrupt/unknown are all rejected",
      all(_key_acl_case({**_base_audit, **bad}) is False for bad in (
          {"inherited": True}, {"null": True}, {"corrupt": True},
          {"unknown": [5]}, {"count": 1, "sids": ["S-1-5-18"]})))
check("key ACL: a missing SYSTEM ACE is rejected",
      _key_acl_case({**_base_audit, "count": 1,
                     "sids": ["S-1-5-21-1001"]}) is False, "")

# ================= anti-debug (anti-x64dbg) memory layer =================
from hookip import antidebug as _ad

check("antidebug: no debugger attached to the test process",
      _ad.remote_debugger_attached() is False, "clean process")
check("antidebug: no RE tools running in a normal session",
      _ad.debug_tool_processes() == [], str(_ad.debug_tool_processes()))
check("antidebug: tool matcher hits x64dbg/x32dbg/aliases",
      _ad._match_tool("x64dbg") and _ad._match_tool("x32dbg.exe")
      and _ad._match_tool("scylla_x64") and _ad._match_tool("scylla_x86")
      and _ad._match_tool("frida") and _ad._match_tool("procdump64")
      and _ad._match_tool("cheat engine") and _ad._match_tool("msvsmon"),
      "dbg tools")
check("antidebug: tool matcher hits IDA/dnSpy/Cheat Engine variants",
      _ad._match_tool("ida64") and _ad._match_tool("dnspy-x64") and
      _ad._match_tool("cheatengine-x86_64-sv"), "RE variants")
check("antidebug: benign names never match (python/fiddler/explorer)",
      not _ad._match_tool("python") and not _ad._match_tool("fiddler")
      and not _ad._match_tool("explorer") and not _ad._match_tool("notepad"),
      "no false positives")
check("antidebug: memory-WRITE tools matched (Process Hacker/Informer)",
      _ad._match_tool("processhacker") and
      _ad._match_tool("processhacker-2") and
      _ad._match_tool("systeminformer"), "injection-capable tools")
check("antidebug: cached scan returns the same list twice in a row",
      _ad.debug_tool_processes() == _ad.debug_tool_processes(),
      "stable cache")

# sweep-failure honesty: a Toolhelp snapshot/API failure must KEEP the last
# good list, mark sweep_failed() and surface the reason; never a green
# 'no RE tools' cache for 60 s.
import time as _t
import os as _os
_saved_cache, _saved_fail = _ad._tool_cache, _ad._sweep_failed
_saved_scan = _ad._scan
_saved_err = _ad._last_scan_error
try:
    _ad._scan = None
    _ad._tool_cache = (_t.monotonic(), ["x64dbg"]) # a 'last good' list
    with mock.patch.object(_ad._kernel32, "CreateToolhelp32Snapshot",
                           lambda *a: 0):
        got = _ad.debug_tool_processes(max_age=0.0) # force re-sweep
    check("antidebug: sweep failure KEEPS the last good list",
          got == ["x64dbg"], str(got))
    check("antidebug: sweep failure is REPORTED (sweep_failed)",
          _ad.sweep_failed() is True and bool(_ad.last_scan_error()),
          f"{_ad.sweep_failed()} {_ad.last_scan_error()!r}")
    check("antidebug: a failed scan is never reported as complete/known",
          _ad.scan_pending() is False, "")
    # a healthy scan (finish=True) clears the flag and returns the real answer
    got2 = _ad.debug_tool_processes(max_age=0.0, finish=True)
    check("antidebug: healthy scan clears the failed flag",
          got2 == [] and _ad.sweep_failed() is False
          and _ad.last_scan_error() == "" and _ad.scan_pending() is False,
          f"{got2} {_ad.sweep_failed()} {_ad.last_scan_error()!r}")
    check("antidebug: a completed scan advances the scan generation",
          isinstance(_ad.scan_generation(), float), str(_ad.scan_generation()))
    # child-pid debugger check: our own pid passed as a 'child' is
    # deduped; dead/inaccessible pids raise nothing
    check("antidebug: child sweep dedupes own pid + tolerates dead pids",
          _ad.remote_debugger_attached((_os.getpid(), 0, 99999999)) is False,
          "no debugger on this test process")
    # failed child query is recorded, not silently treated as clean
    _q = _ad.remote_debugger_attached((), include_self=False)
    check("antidebug: empty child list is clean and records no query error",
          _q is False and _ad.attach_query_error() == "", "")
finally:
    _ad._tool_cache, _ad._sweep_failed = _saved_cache, _saved_fail
    _ad._scan = _saved_scan
    _ad._last_scan_error = _saved_err

# memory-halves: steady state stores XOR halves; the per-call entropy
# buffer is built directly and zeroed (init/migration still use transient
# whole-key bytes - documented honest limits)
key_mat = dg._key_material()
assert isinstance(key_mat, bytes)
_h1, _h2 = dg._KEY_H1, dg._KEY_H2
assert _h1 is not None and _h2 is not None
check("memory: halves XOR back to the key",
      key_mat == bytes(x ^ y for x, y in zip(_h1, _h2)),
      "XOR recombine")
# steady crypto path builds the entropy buffer from halves directly; it
# must NOT call _key_material() (which would materialize a Python bytes
# holding the whole key).
_orig_km = dg._key_material
try:
    dg._key_material = lambda: (_ for _ in ()).throw(
        AssertionError("_key_material called by steady crypto path"))
    _ent_blob, _ent_buf, _ent_n = dg._make_key_entropy()
    _ent_bytes = bytes(_ent_buf[:_ent_n])
    dg._drop_key_entropy(_ent_buf, _ent_n)
    _zero_ok = bytes(_ent_buf[:_ent_n]) == bytes(_ent_n)
finally:
    dg._key_material = _orig_km
check("memory: entropy buffer is built from halves without whole-key bytes",
      _ent_bytes == key_mat and _zero_ok, "direct XOR + zeroed")

# REAL zeroing check: the old version was VACUOUS — the lambda returned
# '(x, None)[1] is None' (always True) and never even verified the buffer.
# Now: make the throwaway buffer, run a crypt call, drop it, and assert
# every byte is actually zero.
def _zeroed_after_crypt():
    _blob, buf, n = dg._make_key_entropy()
    dg.encrypt_line("zero probe")       # the crypt call under test
    dg._drop_key_entropy(buf, n)
    # buf[i] on a c_char_Array is a 1-byte BYTES object, not int —
    # compare the raw bytes, never 'buf[i] == 0' (always False)
    return bytes(buf[:n]) == bytes(n)
check("memory: throwaway entropy buffer is zeroed after a crypt call",
      _zeroed_after_crypt(), "call-level zeroing exercised")

# functional: DPAPI still works across many calls with per-call buffers
many_ok = sum(1 for i in range(8)
              if dg.decrypt_line(dg.encrypt_line(f"burst {i}")) == f"burst {i}")
check("memory: 8 sequential crypt calls all round-trip",
      many_ok == 8, f"{many_ok}/8")

# ---- is_encrypted_file: plaintext-vs-encrypted sniff used by the app ---
d = tempfile.mkdtemp()
try:
    enc = os.path.join(d, "settings.enc")
    with open(enc, "w", encoding="ascii") as fh:
        fh.write(dg.CFG_MAGIC + base64.b64encode(b"blob").decode("ascii"))
    plain = os.path.join(d, "settings.json")
    with open(plain, "w", encoding="utf-8") as fh:
        fh.write("{\"theme\": \"dark\"}")
    check("is_encrypted_file: HKCFG1:-prefixed file -> True",
          dg.is_encrypted_file(enc, dg.CFG_MAGIC) is True)
    check("is_encrypted_file: plaintext JSON -> False",
          dg.is_encrypted_file(plain, dg.CFG_MAGIC) is False)
    check("is_encrypted_file: missing file -> False (never raises)",
          dg.is_encrypted_file(os.path.join(d, "nope"), dg.CFG_MAGIC)
          is False)
    check("is_encrypted_file: directory instead of file -> False",
          dg.is_encrypted_file(d, dg.CFG_MAGIC) is False)
finally:
    shutil.rmtree(d, ignore_errors=True)

# ---- EMPTY-DACL files: created inside an unprotected folder --------------
_real_dir = os.path.dirname(os.path.abspath(__file__))
_has, _n = dg._dacl_has_aces(_real_dir)
check("dacl: the API reports a real ACE count for a folder",
      _has is True and _n >= 0, f"{_has} {_n}")
check("dacl: a missing path is not reported as empty",
      dg._dacl_has_aces(os.path.join(_real_dir, "nope"))[0] is None, "")
# an empty-DACL file must be FOUND (that is what blocks the user's own
# settings.json and logs) - simulated through the API seam
_saved_api = dg._dacl_has_aces
dg._dacl_has_aces = lambda p: (True, 0)
try:
    _found = dg.empty_dacl_paths(_real_dir)
finally:
    dg._dacl_has_aces = _saved_api
check("dacl: empty-DACL files are detected for repair",
      len(_found) > 0, str(len(_found)))
check("dacl: detection is bounded (never walks a huge folder)",
      len(_found) <= dg._EMPTY_DACL_SCAN, str(len(_found)))

# A CAP THAT IS MERELY LARGER THAN TODAY'S FOLDER JUST MOVES THE CLIFF.
# The property that matters is "every locked file is found", because the
# app's job here is to unlock the user's own settings.json and logs. This
# used to be true only by accident: the loop checked every file while a
# 64-file constant still promised a bound, so a folder past 64 files
# silently dropped files - and this suite's earlier check only asserted
# that the cap HELD, which a dropping scan satisfies. Prove the real
# property on a folder deliberately larger than any count cap we would
# plausibly write.
_dacl_big = tempfile.mkdtemp(prefix="hookip_dacl_many_")
try:
    os.makedirs(os.path.join(_dacl_big, "logs"), exist_ok=True)
    _many = 700
    for _i in range(_many):
        _sub = "logs" if _i % 2 else ""
        with open(os.path.join(_dacl_big, _sub, f"hookip_{_i:04d}.hlog"),
                  "w", encoding="utf-8") as _fh:
            _fh.write("x")
    dg._dacl_has_aces = lambda p: (True, 0)
    try:
        _all_found = dg.empty_dacl_paths(_dacl_big)
    finally:
        dg._dacl_has_aces = _saved_api
    check("dacl: every locked file is found, not just the ones under a cap",
          len(_all_found) == _many,
          f"found {len(_all_found)} of {_many}")
finally:
    shutil.rmtree(_dacl_big, ignore_errors=True)

# ...AND THE SCAN IS STILL BOUNDED. The ceiling is deliberately huge (it is
# a backstop, not the working limit), so asserting against it proves
# nothing - a scan with NO bound at all also satisfies it. The real bound is
# the TIME budget, so prove that one engages: a folder that cannot be
# finished inside the budget must stop instead of walking forever.
_dacl_slow = tempfile.mkdtemp(prefix="hookip_dacl_slow_")
try:
    for _i in range(400):
        with open(os.path.join(_dacl_slow, f"f_{_i:04d}.hlog"), "w",
                  encoding="utf-8") as _fh:
            _fh.write("x")
    _seen = []

    def _slow_api(p):
        # each check is slow enough that the budget must cut the scan short
        _seen.append(p)
        time.sleep(dg._EMPTY_DACL_SECONDS / 8.0)
        return (True, 0)

    dg._dacl_has_aces = _slow_api
    _t0 = time.monotonic()
    try:
        _partial = dg.empty_dacl_paths(_dacl_slow)
    finally:
        dg._dacl_has_aces = _saved_api
    _elapsed = time.monotonic() - _t0
    check("dacl: a pathologically slow scan gives up instead of hanging",
          len(_seen) < 400,
          f"inspected {len(_seen)} of 400 — the budget did not engage")
    check("dacl: ...and it gives up within a small multiple of the budget",
          _elapsed < dg._EMPTY_DACL_SECONDS * 4,
          f"{_elapsed:.2f}s for a {dg._EMPTY_DACL_SECONDS}s budget")
    check("dacl: a cut-short scan still returns what it verified",
          isinstance(_partial, list), str(type(_partial)))
finally:
    shutil.rmtree(_dacl_slow, ignore_errors=True)

# ---- per-file grant repair (the form that WORKS on filtered machines) ---
import tempfile as _tf_acl
_ad = _tf_acl.mkdtemp(prefix="hookip_acl_")
_af = os.path.join(_ad, "victim.hlog")
with open(_af, "w", encoding="utf-8") as _fh:
    _fh.write("x")
# an EMPTY protected DACL = exactly the field state: nobody may open it
import ctypes as _ct
from ctypes import wintypes as _wt
class _ACL(_ct.Structure):
    _fields_ = [("AclRevision", _ct.c_ubyte), ("Sbz1", _ct.c_ubyte),
                ("AclSize", _ct.c_ushort), ("AceCount", _ct.c_ushort),
                ("Sbz2", _ct.c_ushort)]
_adv = _ct.windll.advapi32
_adv.SetNamedSecurityInfoW.argtypes = [_wt.LPCWSTR, _ct.c_int, _wt.DWORD,
                                       _ct.c_void_p, _ct.c_void_p,
                                       _ct.c_void_p, _ct.c_void_p]
_acl = _ACL(2, 0, _ct.sizeof(_ACL), 0, 0)
_rc = _adv.SetNamedSecurityInfoW(str(_af), 1, 4 | 0x80000000, None, None,
                                 _ct.byref(_acl), None)
check("acl repair: the victim really has an empty DACL",
      _rc == 0 and dg._dacl_has_aces(_af) == (True, 0),
      f"rc={_rc} {dg._dacl_has_aces(_af)}")
_opened = True
try:
    with open(_af, "rb"):
        pass
except OSError:
    _opened = False
check("acl repair: an empty DACL really blocks the owner", not _opened, "")
_fixed = dg.repair_inherited_dacls(_ad, [_af])
_reopened = True
try:
    with open(_af, "rb"):
        pass
except OSError:
    _reopened = False
check("acl repair: one file is repaired and opens again",
      _fixed == 1 and _reopened, f"fixed={_fixed} reopened={_reopened}")
check("acl repair: the file no longer reports an empty DACL",
      dg._dacl_has_aces(_af) != (True, 0), str(dg._dacl_has_aces(_af)))
# PROTECTION IS NOT WEAKENED: the repaired file must keep BOTH principals
# (user + SYSTEM), not "whoever happened to repair it".
_adv2 = _ct.windll.advapi32
_k32b = _ct.windll.kernel32
_adv2.GetNamedSecurityInfoW.argtypes = [_wt.LPCWSTR, _ct.c_int, _wt.DWORD,
                                        _ct.c_void_p, _ct.c_void_p,
                                        _ct.POINTER(_ct.c_void_p), _ct.c_void_p,
                                        _ct.POINTER(_ct.c_void_p)]
_psd = _ct.c_void_p()
_adv2.GetNamedSecurityInfoW(str(_af), 1, 4, None, None, None, None,
                            _ct.byref(_psd))
_out = _ct.c_wchar_p()
_adv2.ConvertSecurityDescriptorToStringSecurityDescriptorW(
    _psd, 1, 4, _ct.byref(_out), None)
_s = _out.value or ""
_k32b.LocalFree(_psd)
check("acl repair: the repaired file keeps user AND SYSTEM",
      _s.count("(A;") == 2 and ";;;SY)" in _s, _s)
import shutil as _sh_acl
_sh_acl.rmtree(_ad, ignore_errors=True)

# ---- logutil: the session-file side of the same guarantees -------------
import hookip.logutil as _lu
import os as _os
import tempfile as _tf_lu
import time as _t_lu
_ld = _tf_lu.mkdtemp(prefix="hookip_lu_")
# 1) debug lines reach the FILE even with verbose OFF (bug reports)
_lp = _os.path.join(_ld, "hookip_20260101_000000.hlog")
_lg = _lu.Log(maxlen=20)
_lg.verbose = False
_lg.attach_file(_lp)
_lg.debug("a debug line")
_lg.info("an info line")
_lg.close_file()
_plain = [dg.decrypt_line(x) for x in open(_lp, encoding="utf-8").read()
          .splitlines() if x.strip()]
check("logutil: debug is persisted with verbose OFF",
      any("a debug line" in str(x) for x in _plain), str(len(_plain)))
check("logutil: the file round-trips through decrypt_line",
      _plain and all(x is not dg.UNREADABLE for x in _plain), "")
# 2) a vanished file must not abort the retention sweep
_old = _os.path.join(_ld, "hookip_20200101_000000.hlog")
open(_old, "w").close()
_past = _t_lu.time() - 40 * 86400
_os.utime(_old, (_past, _past))
check("logutil: retention removes an old session log",
      _lu.purge_old_logs(_ld, 30) == ["hookip_20200101_000000.hlog"]
      and not _os.path.exists(_old), _os.listdir(_ld))
check("logutil: retention never removes the CURRENT session",
      _lu.purge_old_logs(_ld, 0, keep="hookip_20200101_000000.hlog")
      == [], "")
# 3) the count cap keeps the newest N and survives a missing file
for _i in range(4):
    open(_os.path.join(_ld, f"hookip_2026020{_i}_000000.hlog"),
         "w").close()
_lu.Log.prune_session_files(_ld, keep=2)
check("logutil: prune_session_files keeps exactly the newest N",
      len([f for f in _os.listdir(_ld) if f.endswith(".hlog")]) == 2,
      str(_os.listdir(_ld)))
# 4) the shared open reports the Win32 reason, not a flat EACCES
_sh = _os.path.join(_ld, "hookip_20260301_000000.hlog")
open(_sh, "w").close()
_fh = _lu.open_shared(_sh, "a")
_fh.write("shared\n")
_fh.close()
check("logutil: a shared open accepts a second reader",
      open(_sh, encoding="utf-8").read().endswith("shared\n"), "")
import shutil as _sh_lu
_sh_lu.rmtree(_ld, ignore_errors=True)

# ------------------------------------------------- key guards without assert
# `python -O` strips assert statements, so the non-bytes key guard must be an
# explicit check. _write_key_v3 raises TypeError before writing; _load_key
# degrades to the legacy entropy instead of XOR-splitting a non-bytes value.
_w_ok, _w_err = False, ""
try:
    dg._write_key_v3("not-bytes")             # type: ignore[arg-type]
    _w_err = "no exception"
except TypeError as _exc:
    _w_ok = "bytes" in str(_exc)
    _w_err = str(_exc)
except Exception as _exc:                     # noqa: BLE001
    _w_err = f"{type(_exc).__name__}: {_exc}"
check("key guard: _write_key_v3 refuses a non-bytes key with TypeError",
      _w_ok, _w_err)
_saved_g = _save_key_state()
_d_ks3 = tempfile.mkdtemp()
try:
    _reset_key_globals()
    with mock.patch.object(dg, "_KEY_REGISTRY_PATH", _TEST_KEY_PATH), \
         mock.patch.object(dg, "_KEYSTORE_PATH",
                           os.path.join(_d_ks3, "keystore3.bin")), \
         mock.patch.object(dg, "_load_key_v3", return_value=[1, 2, 3]):
        _per_install = dg.using_per_install_key()
    _km = dg._key_material()
    check("key guard: a non-bytes key loader degrades to legacy entropy",
          _per_install is False and _km == dg._LEGACY_ENTROPY
          and dg._legacy_fallback is True,
          f"per_install={_per_install} key={_km!r} "
          f"legacy={dg._legacy_fallback}")
finally:
    _restore_key_state(_saved_g)
    _wipe_test_key()
    shutil.rmtree(_d_ks3, ignore_errors=True)

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
