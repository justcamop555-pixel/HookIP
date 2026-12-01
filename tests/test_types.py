"""Type-check suite: runs Pyright (the same engine as Pylance in VS Code)
over hookip/ and tests/ so the class of problem the editor flags is
caught HERE — before anyone has to paste a screenshot into chat.

A pinned version keeps the verdict stable across runs. Skips (never
fails) when npx/node is unavailable, so a CI box without node still
runs the behavioral battery. Fails with the full error list when the
type checker finds anything — a red suite line in the battery, not a
screenshot.

HARD EVIDENCE RULE (the bug this once had): a failed npx download
(offline, registry error, typosquatted package) ALSO exits 1 — the same
code as 'findings' — but its output contains no pyright summary line.
The old parser treated any exit 1 with no '- error:' lines as a CLEAN
PASS: an offline machine turned the type check into a lying green. Now
a verdict requires pyright's own summary line ('N errors, N warnings,
N informations') in the output; without it the suite SKIPs."""
import os
import re
import shutil
import subprocess
import sys
from typing import NoReturn

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


def skip(reason) -> NoReturn:   # NoReturn: pyright must know the paths after it cannot fall through
    """One skip path for every 'the checker could not produce a verdict'
    case — the three cloned print/Summary/exit blocks used to drift
    apart. Prints the SKIP label the battery harness requires for a
    0-check suite to count as a legitimate pass."""
    print(f"SKIP type check ({reason})")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0)


PYRIGHT_VER = "1.1.414"   # pin: same engine, same verdict, every run

# pyright always ends with this line; npm failures never produce it
SUMMARY_RE = re.compile(r"\b\d+ errors?, \d+ warnings?, \d+ informations?")

npx = shutil.which("npx") or shutil.which("npx.cmd")
if not npx:
    skip("no npx/node on PATH — install node or run npx pyright manually")

cmd = [npx, "-y", f"pyright@{PYRIGHT_VER}", "hookip", "tests"]
try:
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                          timeout=420)
except (OSError, subprocess.TimeoutExpired) as exc:
    skip(f"pyright could not run: {exc}")

out = (proc.stdout or "") + (proc.stderr or "")
summary = SUMMARY_RE.search(out)
if proc.returncode not in (0, 1):
    # 0 = clean, 1 = findings; anything else is a tool/environment
    # failure — skip rather than break the battery for it
    skip(f"pyright exited {proc.returncode}, not a findings code")
if summary is None:
    # exit 1 is ALSO what npm prints for a failed download (offline,
    # E404, proxy blocks the registry). Without pyright's summary line
    # there is NO verdict — skip, never a silent pass.
    npm_failed = "npm error" in out
    skip(f"no pyright summary in output "
         f"(exit {proc.returncode}{' — npm/download failure' if npm_failed else ''})")

errors = [ln for ln in out.splitlines() if " - error:" in ln]
warnings = [ln for ln in out.splitlines() if " - warning:" in ln]
check("pyright: no type errors in hookip/ and tests/", not errors,
      f"{len(errors)} error(s)")
if warnings and not errors:
    # warnings alone keep the suite green (the pinned standard mode
    # does not produce them today) but must be visible
    print(f"    note: {len(warnings)} warning(s) reported — see full report")
if errors:
    for ln in errors[:40]:
        print("    " + ln.strip())
    # full report for the fixer:
    print("    (full report above; run: npx -y pyright@" + PYRIGHT_VER +
          " hookip tests)")
    print("    summary: " + summary.group(0))

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
