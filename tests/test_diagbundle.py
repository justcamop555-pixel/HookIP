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



print()
print("Summary: %d/%d passed" % (sum(1 for _, c in RESULTS if c), len(RESULTS)))
sys.exit(0 if all(c for _, c in RESULTS) else 1)
