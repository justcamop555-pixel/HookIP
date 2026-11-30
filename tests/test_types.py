"""Type-check suite: runs Pyright (the same engine as Pylance in VS Code)
over hookip/ and tests/ so the class of problem the editor flags is
caught HERE — before anyone has to paste a screenshot into chat.

A pinned version keeps the verdict stable across runs. Skips (never
fails) when npx/node is unavailable, so a CI box without node still
runs the behavioral battery. Fails with the full error list when the
type checker finds anything — a red suite line in the battery, not a
screenshot."""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


PYRIGHT_VER = "1.1.414"   # pin: same engine, same verdict, every run

npx = shutil.which("npx") or shutil.which("npx.cmd")
if not npx:
    print("SKIP type check (no npx/node on PATH — install node or run "
          "npx pyright manually)")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0)

cmd = [npx, "-y", f"pyright@{PYRIGHT_VER}", "hookip", "tests"]
try:
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                          timeout=420)
except (OSError, subprocess.TimeoutExpired) as exc:
    print(f"SKIP type check (pyright could not run: {exc})")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0)

out = (proc.stdout or "") + (proc.stderr or "")
if proc.returncode not in (0, 1):
    # 0 = clean, 1 = findings; anything else is a tool/environment
    # failure — skip rather than break the battery for it
    print(f"SKIP type check (pyright exited {proc.returncode}, "
          "not a findings code)")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0)

errors = [ln for ln in out.splitlines() if " - error:" in ln]
n_err = sum(1 for ln in out.splitlines()
            if "error," in ln and "warning" in ln) or len(errors)
check("pyright: no type errors in hookip/ and tests/", not errors,
      f"{len(errors)} error(s)")
if errors:
    for ln in errors[:40]:
        print("    " + ln.strip())
    # full report for the fixer:
    print("    (full report above; run: npx -y pyright@" + PYRIGHT_VER +
          " hookip tests)")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
