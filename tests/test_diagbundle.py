"""Tests for hookip.diagbundle — local-only redacted report bundles.

Run: python tests/test_diagbundle.py"""
import os
import sys
import tempfile
import time
import types
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import diagbundle
_diag_src = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "diagbundle.py"),
    encoding="utf-8").read()


RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name +
          (" " + str(extra) if (extra and not cond) else ""), flush=True)


def _log(text):
    # the REAL Log.export_text filters below min_rank; emulate that so the
    # bundle's INFO+-only contract is actually exercised
    def export(min_rank=0):
        return "\n".join(
            ln for ln in text.splitlines()
            if not (min_rank >= 1 and "[DEBUG]" in ln))
    return types.SimpleNamespace(export_text=export)


def _cfg():
    return types.SimpleNamespace(
        port=8890, strategy="smart", fragment_size=2, doh_enabled=True,
        proxy_mode="manual", remember=True, minimize_to_tray=True,
        start_with_windows=False, env_proxy=False, upstream_failover=True,
        log_retention_days=14, excluded=["localhost"],
        upstream_proxy="user:secret@10.0.0.1:8080")


# ---- 1. redaction happens before writing -------------------------------
src = ("[INFO ] resolve api.example.com -> 1.2.3.4\n"
       "C:\\Users\\alice\\HookIP\\logs x\n"
       "http://user:pw@10.0.0.1:8080/proxy alice@example.com\n")
out = diagbundle.redact(src, username="alice", hostname="ALICE-PC")
check("redact: username path removed", "alice" not in out.lower(), out)
check("redact: computer name removed", "ALICE-PC" not in out, out)
check("redact: proxy credentials removed",
      "user:pw@" not in out and "<redacted>@" in out, out)
check("redact: e-mail removed", "alice@example.com" not in out, out)
check("redact: hostnames kept for diagnosis",
      "api.example.com" in out and "1.2.3.4" in out, out)
_hout = diagbundle.redact(
    "box alice-pc and ALICE-PC, but not xalice-pc",
    username="nobody-here", hostname="ALICE-PC")
check("redact: hostname is removed case-insensitively as a whole token",
      _hout.lower().count("alice-pc") == 1 and "xalice-pc" in _hout
      and _hout.count("<host>") == 2, _hout)
_hfqdn = diagbundle.redact(
    "host=ALICE-PC.local path=\\\\ALICE-PC\\share ALICE-PC. end",
    username="nobody-here", hostname="ALICE-PC")
check("redact: hostname is removed in FQDN, UNC and sentence-end forms",
      "alice-pc" not in _hfqdn.lower()
      and "<host>.local" in _hfqdn
      and "\\\\<host>\\share" in _hfqdn
      and "<host>. end" in _hfqdn, _hfqdn)
_udot = diagbundle.redact("contact alice. now", username="alice",
                          hostname="NOT-THE-HOST")
check("redact: username followed by a period is removed",
      "alice" not in _udot.lower() and "<user>." in _udot, _udot)


# ---- 2. build_bundle is local and INFO+ only --------------------------
d = tempfile.mkdtemp(prefix="hookip_bundle_")
try:
    info_text = ("[2026-01-01 00:00:00] [INFO ] started\n"
                 "[2026-01-01 00:00:01] [DEBUG] resolve secret.example.com -> 9.9.9.9\n"
                 "[2026-01-01 00:00:02] [WARN ] DoH unreachable\n")
    path = diagbundle.build_bundle(_log(info_text), _cfg(), d,
                                   username="alice", hostname="ALICE-PC")
    check("bundle: build_bundle writes a ZIP", bool(path) and os.path.isfile(path),
          path)
    with zipfile.ZipFile(path) as zf:
        body = zf.read("report.txt").decode("utf-8")
    check("bundle: INFO/WARN retained", "started" in body and
          "DoH unreachable" in body, body[:200])
    check("bundle: DEBUG line excluded", "resolve secret.example.com" not in body,
          body[:300])
    check("bundle: upstream address/creds absent",
          "10.0.0.1" not in body and "secret" not in body, body[:300])
    check("bundle: manifest carries version",
          '"version"' in body and '"platform"' in body, body[:200])
finally:
    import shutil
    shutil.rmtree(d, ignore_errors=True)


# ---- 3. auto collection keeps a bounded number of bundles -------------
d2 = tempfile.mkdtemp(prefix="hookip_bundles_")
try:
    for i in range(diagbundle._MAX_BUNDLES + 3):
        p = os.path.join(d2, "hookip_report_20260101_00000%d_abc%d.zip" % (i, i))
        with open(p, "wb") as fh:
            fh.write(b"x")
        os.utime(p, (time.time() - (20 - i), time.time() - (20 - i)))
    diagbundle.prune_bundles(d2)
    left = [n for n in os.listdir(d2) if n.endswith(".zip")]
    check("bundle: pruning keeps only the newest 5",
          len(left) == diagbundle._MAX_BUNDLES, str(left))
finally:
    import shutil
    shutil.rmtree(d2, ignore_errors=True)


# ---- 4. auto_collect writes locally and stays bounded ----------------
d3 = tempfile.mkdtemp(prefix="hookip_auto_")
try:
    for i in range(diagbundle._MAX_BUNDLES + 2):
        p = os.path.join(d3, "hookip_report_old_%d.zip" % i)
        with open(p, "wb") as fh:
            fh.write(b"x")
        os.utime(p, (time.time() - 50 + i, time.time() - 50 + i))
    made = diagbundle.auto_collect(_log("[INFO ] crash\n"), _cfg(), d3)
    check("auto: crash bundle written locally", bool(made) and
          os.path.isfile(made), made)
    zips = [n for n in os.listdir(d3) if n.endswith(".zip")]
    check("auto: local bundle count stays bounded",
          len(zips) <= diagbundle._MAX_BUNDLES, str(zips))
    check("auto: message does NOT promise an upload",
          "Send report" not in _diag_src and "never uploaded" in _diag_src, "")
finally:
    import shutil
    shutil.rmtree(d3, ignore_errors=True)

# ---- 4b. the AUTOMATIC crash bundle never persists browsing history ---
d3b = tempfile.mkdtemp(prefix="hookip_auto_scrub_")
try:
    _browsing = (
        "[2026-01-01 00:00:00] [INFO ] started\n"
        "[2026-01-01 00:00:01] [INFO ] tunnel intranet-node7:443 "
        "api.example.com -> 10.9.8.7\n"
        "[2026-01-01 00:00:02] [WARN ] failed https://secret.example.com/path "
        "token abcdef0123456789abcdef\n"
        "[2026-01-01 00:00:03] [INFO ] opened "
        "https://alice.example.com/secret?token=abc\n"
        "[2026-01-01 00:00:04] [INFO ] opened "
        "https://ALICE-PC.corp.example.com/private/doc\n"
        "[2026-01-01 00:00:05] [INFO ] config "
        "C:/Users/alice/AppData/Local/secret\n")
    _auto = diagbundle.auto_collect(
        _log(_browsing), _cfg(), d3b, username="alice", hostname="ALICE-PC",
        extra_logs=[("previous session tail", _browsing)])
    with zipfile.ZipFile(_auto) as _za:
        _zbody = _za.read("report.txt").decode("utf-8")
    _last = _zbody[_zbody.index("--- log (this session) ---"):]
    check("auto scrub: hostnames do not survive in the crash bundle",
          "api.example.com" not in _last and "secret.example.com" not in _last
          and "intranet-node7" not in _last, _last[:400])
    check("auto scrub: IPs, URLs and tokens do not survive",
          "10.9.8.7" not in _last and "https://" not in _last
          and "abcdef0123456789abcdef" not in _last, _last[:400])
    check("auto scrub: URL containing username/hostname leaves NO suffix",
          "example.com/secret" not in _last
          and "corp.example.com/private" not in _last
          and "token=abc" not in _last and "alice" not in _last
          and "ALICE-PC" not in _last, _last[:600])
    check("auto scrub: forward-slash Windows user path is removed",
          "AppData" not in _last and "/Users/" not in _last,
          _last[:600])
    _short_bundle = diagbundle._report_text(
        _log("C:/Users/bob/AppData/Local/secret\n"), _cfg(), "bob", "H1",
        extra_logs=[("x", "a.com b.com")], scrub_identifiers=True)
    _short_tail = _short_bundle.rsplit("--- x ---", 1)[-1]
    check("auto scrub: short username path removed and short hostname "
          "does not corrupt safe tokens",
          "bob" not in _short_bundle and "AppData" not in _short_bundle
          and "a.com" not in _short_bundle and "b.com" not in _short_bundle
          and "\x00" not in _short_bundle and "<host>" not in _short_tail
          and "<host:" in _short_tail, _short_tail[:300])
    check("auto scrub: hostname is replaced by a salted token",
          "<host:" in _last, _last[:400])
    check("auto scrub: the diagnostic message itself is kept",
          "started" in _last and "tunnel" in _last
          and "failed" in _last, _last[:400])
    check("auto scrub: header says identifiers were tokenized",
          "salted tokens" in _zbody, _zbody[:200])
finally:
    import shutil
    shutil.rmtree(d3b, ignore_errors=True)



# ---- redactor hardening (real weak spots) ------------------------------
_short = diagbundle.redact("A normal sentence about api.example.com",
                           username="a", hostname="PC")
check("redact: a 1-char username does not shred the report",
      "<user>" not in _short and "api.example.com" in _short, _short)
_sh2 = diagbundle.redact("admin ran alice2.test", username="ali",
                         hostname="PC")
check("redact: a 3-char username is not replaced inside words",
      _sh2 == "admin ran alice2.test", _sh2)
_long = diagbundle.redact("C:\\Users\\alice\\x alice alice2",
                          username="alice", hostname="PC")
check("redact: a real username is still redacted as a whole token",
      "C:\\Users\\<user>\\x <user> alice2" == _long, _long)
_bare = diagbundle.redact("network proxy user:secret@10.0.0.1:8080",
                          username="alice", hostname="PC")
check("redact: bare user:pass@host credentials are removed",
      "secret" not in _bare and "<redacted>@10.0.0.1:8080" in _bare, _bare)
_mail = diagbundle.redact("mail alice@example.com now",
                          username="alice", hostname="PC")
check("redact: an e-mail is still tagged, not mangled by the cred rule",
      "alice@example.com" not in _mail, _mail)

# ---- the report carries the environment it needs ----------------------
import tempfile as _tf2
_d4 = _tf2.mkdtemp(prefix="hookip_db4_")
try:
    _p4 = diagbundle.build_bundle(_log("started"), _cfg(), _d4)
    with zipfile.ZipFile(_p4) as _z:
        _body4 = _z.read("report.txt").decode("utf-8")
    check("bundle: the OS/platform line is present",
          '"platform":' in _body4 and '"os":' in _body4, _body4[:200])
    check("bundle: the machine tier is recorded",
          '"tier":' in _body4 and '"max_connections":' in _body4, "")
    check("bundle: the native parser state is recorded",
          '"native":' in _body4 and '"usable":' in _body4, "")
    check("bundle: the always-direct list is recorded",
          '"always_direct":' in _body4 and "deepai.org" in _body4, "")
finally:
    import shutil as _sh4
    _sh4.rmtree(_d4, ignore_errors=True)

# ---- pruning survives a file that vanished mid-list -------------------
_d5 = _tf2.mkdtemp(prefix="hookip_db5_")
try:
    _paths5 = []
    for i in range(7):
        _x = os.path.join(_d5, "hookip_report_2026010%d_00000_abc.zip" % i)
        with open(_x, "w", encoding="utf-8") as _fh:
            _fh.write("x")
        os.utime(_x, (time.time() + i, time.time() + i))
        _paths5.append(_x)
    _gone = _paths5[0]
    _real_getmtime = os.path.getmtime

    def _boom(p):
        if p == _gone:
            raise OSError("vanished")
        return _real_getmtime(p)

    with __import__("unittest.mock", fromlist=["patch"]).patch(
            "os.path.getmtime", _boom):
        diagbundle.prune_bundles(_d5)
    _left5 = [n for n in os.listdir(_d5) if n.endswith(".zip")]
    check("prune: a vanished file does not abort the whole prune",
          len(_left5) == diagbundle._MAX_BUNDLES, str(sorted(_left5)))
finally:
    import shutil as _sh5
    _sh5.rmtree(_d5, ignore_errors=True)

# ---- extra sections + per-part redaction ------------------------------
_d6 = _tf2.mkdtemp(prefix="hookip_db6_")
try:
    _p6 = diagbundle.build_bundle(
        _log("started cleanly"), _cfg(), _d6, username="alice",
        hostname="ALICE-PC",
        extra_logs=[("previous session ended",
                     "reason: crash\twhen: 2026-01-01 00:00:00"),
                    ("previous session log (tail)",
                     "C:\\Users\\alice\\x\nalice@example.com line")])
    with zipfile.ZipFile(_p6) as _z6:
        _b6 = _z6.read("report.txt").decode("utf-8")
    check("bundle: the crash marker reaches the report",
          "previous session ended" in _b6 and "reason: crash" in _b6, "")
    check("bundle: the previous session tail reaches the report",
          "previous session log (tail)" in _b6 and "line" in _b6, "")
    check("bundle: supplementary sections are redacted too",
          "C:\\Users\\alice" not in _b6 and "alice@example.com" not in _b6,
          "")
    check("bundle: the redaction placeholder is not itself rewritten",
          _b6.count("<user>") >= 1 and "\"<user>\"" not in _b6, "")
    check("bundle: the header still marks this session's log",
          "--- log (this session) ---" in _b6, "")
finally:
    import shutil as _sh6
    _sh6.rmtree(_d6, ignore_errors=True)

# a username that LOOKS like the placeholder must not corrupt the report
_d7 = _tf2.mkdtemp(prefix="hookip_db7_")
try:
    _p7 = diagbundle.build_bundle(_log("started"), _cfg(), _d7,
                                  username="user", hostname="host")
    with zipfile.ZipFile(_p7) as _z7:
        _b7 = _z7.read("report.txt").decode("utf-8")
    check("bundle: an account literally named user/host is handled once",
          "HookIP diagnostic report" in _b7 and "<user><host>" not in _b7,
          _b7[:120])
finally:
    import shutil as _sh7
    _sh7.rmtree(_d7, ignore_errors=True)

print()
print("Summary: %d/%d passed" % (sum(1 for _, c in RESULTS if c), len(RESULTS)))
sys.exit(0 if all(c for _, c in RESULTS) else 1)
