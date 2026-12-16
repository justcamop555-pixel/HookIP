"""No source file may ship UTF-8 mojibake.

A real report arrived in Supabase reading "failed <mojibake> all 3 strategies
tried": an em dash whose UTF-8 bytes had been read as latin-1 and re-encoded,
baked into hookip/proxy.py (212 occurrences, some inside user-facing log
strings). The damage is invisible until a user reads their own error message
back from the server, so the whole tree is scanned here.

The signatures are assembled from code points so this file never matches its
own scan.
"""
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

# "â€" is what the UTF-8 bytes of a curly punctuation character look like
# after they were decoded as latin-1 and re-encoded as UTF-8.
_A2 = "\u00e2\u20ac"
SIGNATURES = [
    _A2 + "\u201d",        # em dash
    _A2 + "\u201c",        # en dash
    _A2 + "\u2122",        # right single quote
    _A2 + "\u0153",        # left double quote
    _A2 + "\u009d",        # right double quote
    _A2 + "\u00a6",        # ellipsis
    # THE ARROW NOBODY CHECKED: an arrow (U+2192) damaged the SAME way -
    # decoded as latin-1 and re-encoded - becomes a lead byte plus two
    # whole BMP characters, so the result IS valid UTF-8 and the six
    # sequences above never matched it. It shipped 13 times in
    # hookip/proxy.py, three of them inside user-facing error text
    # ("check the user:pass@ in Settings -> Upstream proxy"). Same for the
    # multiplication sign (x) inside a rate string.
    _A2 + "\u2020\u2019",  # arrow (U+2192)
    _A2 + "\u00b7",        # middle dot (U+00B7)
    _A2 + "\u2030",        # per mille (U+2030)
    "\u00c3\u00a9",        # e-acute
    "\u00c3\u00a8",        # e-grave
]

FAILED = []
SCANNED = 0


def check(name, cond, detail=""):
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILED.append(name)


for base in ("hookip", "tests", "packaging"):
    d = os.path.join(ROOT, base)
    if not os.path.isdir(d):
        continue
    for fn in sorted(os.listdir(d)):
        if not fn.endswith((".py", ".sql", ".txt", ".bat")):
            continue
        p = os.path.join(d, fn)
        raw = io.open(p, "rb").read()
        SCANNED += 1
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            check(f"{base}/{fn} is valid UTF-8", False, str(exc))
            continue
        hits = sum(text.count(sig) for sig in SIGNATURES)
        check(f"{base}/{fn} has no mojibake", hits == 0,
              f"{hits} double-encoded sequence(s)")

check(f"files scanned ({SCANNED}) is not zero", SCANNED > 0)

# the exact user-facing string that reached Supabase, spelled correctly
import re                                                    # noqa: E402
src = io.open(os.path.join(ROOT, "hookip", "proxy.py"),
              encoding="utf-8").read()
m = re.search(r'f"\{host\}:\{port\} failed (\S+) "', src)
check("the strategy failure message uses a real em dash",
      bool(m) and m.group(1) == "\u2014", repr(m.group(1)) if m else "no match")

print(f"\nSummary: {SCANNED + 2 - len(FAILED)}/{SCANNED + 2} passed")
if FAILED:
    sys.exit(1)
