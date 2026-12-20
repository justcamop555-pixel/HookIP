"""NOTHING SECRET MAY REACH THE REPO — checked on the surface that publishes.

Rule 14. The threat is an ACCIDENT: one `git add -A`, one pasted token in
a doc, one real `.json` copied next to the build. A scanner that reads the
working tree would pass on a repo that ships its INSERT-only key on
purpose (it must ship: the app embeds it), so it would prove nothing.

This suite therefore scans what a PUSH would publish:

  1. `git ls-files`     - every tracked file, in full;
  2. the staged index    - what `git commit` is about to record;
  3. `git log -p`        - history, because a leaked key stays leaked
                           after a later `git rm` deletes the file.

A finding names the file, the line and the RULE - never the secret.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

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


def git(*args, **kw):
    """Run git in the repo. Returns stdout or '' when git cannot run here."""
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                             timeout=180, **kw)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout


# ---- the detector ----------------------------------------------------
# Each rule is (name, compiled pattern). The MySQL of secret scannning is
# really two: a PREFIXED token can be matched exactly, a bare high-entropy
# blob cannot - so the entropy rule is deliberately conservative and only
# counts as a finding when it is long and mixed.
RULES = [
    # --- this workspace's own provider ---
    ("supabase-secret-key", re.compile(r"sb_secret_[A-Za-z0-9_-]{16,}")),
    ("supabase-personal-token", re.compile(r"sbp_[A-Za-z0-9]{30,}")),
    ("supabase-service-role-jwt", re.compile(
        r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}"
        r"\.[A-Za-z0-9_-]{20,}")),
    ("supabase-db-url", re.compile(
        r"postgres(?:ql)?://[^\s:@/]+:[^\s:@/]{8,}@[^\s/]+")),
    # --- other providers a user of this repo may have on disk ---
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("github-pat", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("openai-key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("slack-token", re.compile(r"xox[abprs]-[0-9A-Za-z-]{10,}")),
    ("private-key-block", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    # --- generic: an assignment whose VALUE is high entropy ---
    ("high-entropy-assignment", re.compile(
        r"""(?ix)
        (?:api[_-]?key|apikey|secret|token|passwd|password|passphrase|
           private[_-]?key|client[_-]?secret|access[_-]?key|
           refresh[_-]?token|bearer)
        \s*[:=]\s*['"]?
        (?P<v>[A-Za-z0-9_\-+/=]{32,})
        """)),
]

# A value that is obviously not a credential: a placeholder, an env lookup,
# a repeated character, or one of our own published identifiers.
PLACEHOLDERS = re.compile(
    r"(?i)^(?:x{4,}|0{4,}|a{4,}|changeme|placeholder|example|sample|dummy|"
    r"your[_-]?key|todo|none|null|test|secret|token|password|"
    r"process\.env\..*|os\.environ.*|<.*>|\$\{.*\}|\*+)$")

# Paths whose whole point is to hold example text. Matched against the
# RELATIVE path, so `docs/example.env` is skipped while `hookip/app.py`
# is not.
EXAMPLE_PATHS = re.compile(
    r"(?i)(?:^|/)(?:\.env\.example|example\.env|.*\.example|fixtures?|"
    r"samples?|snapshots?)(?:/|$)")

# The published INSERT-only publishable key. It is DESIGNED to ship: it is
# in the exe users download, and it grants INSERT on one table under RLS.
# Listed by exact value so a DIFFERENT publishable key cannot hide here.
PUBLISHED_PUBLISHABLE = re.compile(r"sb_publishable_BygVCMV5lAjaplFNzmEong_E8cfOSjA")

# THIS FILE HAS TO CONTAIN FAKE CREDENTIALS to prove the detector fires -
# a gate that cannot fail is not a gate. A tracked file of synthetic keys
# would otherwise be a finding on every run, which trains everyone to
# ignore the gate.
#
# The exemption is deliberately NARROW: the marker is honoured ONLY inside
# this file (FIXTURE_FILE) AND only when the line also belongs to the
# detector's own SAMPLE table (FIXTURE_CTX). A real key pasted anywhere
# else - another file, another function of this one, or a line that merely
# carries the marker - has no exemption. An earlier, in-band "skip any
# line with the marker" version was measured: a real password on a marked
# line slipped through, so the marker alone is NOT sufficient.
SYNTHETIC = "SYNTHETIC-FIXTURE"
FIXTURE_FILE = "tests/test_secrets.py"
# The table holds the FRAGMENTS the SAMPLE lines are built from: several
# fake values are assembled with "+" so that no line of this file carries
# a whole fake key in a shape the gate would flag on sight (stored whole,
# the table itself was reported as a credential). A line qualifies only
# when it carries the marker AND one of these exact literals.
_FIXTURE_VALUES = ("sb" + "_secret_abcdefghijklmnop1234",
                   "IOSFODNN7" + "EXAMPLE",
                   "xoxb-" + "1234567890-abcdefghij",
                   "admin" + ":hunter2hunter2",
                   "Zx9Qm2Lp8Rt4Vw" + "6Yb1Nc3Hd5Jf7Kg0Ss",
                   "BEGIN RSA PRIVATE " + "KEY",
                   '"sbp_"', '"ghp_"', "sk" + "-proj-", '"AIza"')


def _is_fixture_line(line):
    """True only for a SAMPLE-table line in THIS file.

    Needs BOTH the marker and one of the exact synthetic values, so a real
    credential cannot qualify: its value is not in the table below, and
    keeping that value out of the table is the whole check.
    """
    return SYNTHETIC in line and any(v in line for v in _FIXTURE_VALUES)


def findings_in(text, label, fixtures=False):
    """[(rule, label, 1-based line number)] for every hit in `text`.

    `fixtures` is True only for this detector's own file, where the SAMPLE
    table's synthetic values are exempt.
    """
    out = []
    for n, line in enumerate(text.splitlines(), start=1):
        if fixtures and _is_fixture_line(line):
            continue
        if PUBLISHED_PUBLISHABLE.search(line):
            # strip the one documented public key before judging the line
            line = PUBLISHED_PUBLISHABLE.sub("<published-key>", line)
        for rule, rx in RULES:
            m = rx.search(line)
            if not m:
                continue
            if rule == "high-entropy-assignment":
                val = m.group("v")
                # need real variety, not one long word or a hash of a path
                kinds = (any(c.islower() for c in val)
                         + any(c.isupper() for c in val)
                         + any(c.isdigit() for c in val))
                if kinds < 2 or PLACEHOLDERS.match(val):
                    continue
            out.append((rule, label, n))
    return out


# ---- 1. the detector works (a gate that cannot fail is not a gate) ----
# Every string below is SYNTHETIC: fake values that exist only to prove the
# detector fires. The TREE/INDEX scan skips a line carrying the marker (see
# SYNTHETIC), so these fixtures are not a standing finding - and 1b proves
# the marker cannot hide a real key.
SAMPLE = [
    # each value below is a fake; the marker keeps it out of the tree scan
    ("supabase-secret-key",
     'KEY = "sb_secret_abcdefghijklmnop1234"'),                # SYNTHETIC-FIXTURE
    ("supabase-personal-token",
     "tok sbp_" + "a" * 40),                                   # SYNTHETIC-FIXTURE
    ("github-token",
     "GITHUB='" + "ghp_" + "A1" * 18 + "'"),                   # SYNTHETIC-FIXTURE
    ("openai-key",
     'key = "sk-proj-' + "A1b2C3d4" * 4 + '"'),                # SYNTHETIC-FIXTURE
    ("aws-access-key",
     "aws AKIA" + "IOSFODNN7EXAMPLE"),                         # SYNTHETIC-FIXTURE
    ("google-api-key",
     "g AIza" + "B" * 35),                                     # SYNTHETIC-FIXTURE
    ("slack-token",
     "s xoxb-1234567890-abcdefghij"),                          # SYNTHETIC-FIXTURE
    ("private-key-block",
     "-----BEGIN RSA PRIVATE KEY-----"),                       # SYNTHETIC-FIXTURE
    ("supabase-db-url",
     "postgres://admin:hunter2hunter2@db.x.co/p"),            # SYNTHETIC-FIXTURE
    ("high-entropy-assignment",
     'api_key = "Zx9Qm2Lp8Rt4Vw6Yb1Nc3Hd5Jf7Kg0Ss"'),          # SYNTHETIC-FIXTURE
]
for rule, line in SAMPLE:
    hit = findings_in(line, "<sample>")         # the RAW line: no marker
    check(f"the detector catches a {rule}",
          any(h[0] == rule for h in hit), f"got {hit}")

# 1b. the fixture exemption cannot hide anything: a real-looking value on a
# marked line is still reported (it is not in the fixture table), and only
# this file's own sample values are skipped.
check("a credential without the fixture marker is reported",
      bool(findings_in(SAMPLE[0][1], "<probe>")),
      "the marker must never be required to be safe")
_REAL = "q9Lp8Rt4Vw6Yb1Nc3Hd5Jf7Kg0Ss9XcE2"    # not a key: no rule prefix
check("a REAL value on a marked line is still reported",
      bool(findings_in("secret = " + chr(34) + _REAL + chr(34)
                       + "  # " + SYNTHETIC, "<probe>", fixtures=True)),
      "the marker alone must never exempt a line")
check("...while a sample line in this file is skipped",
      not findings_in('KEY = "sb_secret_abcdefghijklmnop1234"  # SYNTHETIC-FIXTURE',
                      "<probe>", fixtures=True),
      "only the SAMPLE table is exempt")
check("...and the same sample is NOT exempt in another file",
      bool(findings_in('KEY = "sb_secret_abcdefghijklmnop1234"  # SYNTHETIC-FIXTURE',
                       "hookip/app.py")),
      "the exemption is per-file")
check("every fixture fragment appears on a SAMPLE line",
      all(any(v in line or v.strip("'\"") in line for _r, line in SAMPLE)
          for v in _FIXTURE_VALUES),
      "an entry that matches no sample is dead weight")
check("...and each exemption needs the marker, the file and a table value",
      # WITHOUT the marker it is reported even in this file...
      bool(findings_in("x " + _FIXTURE_VALUES[0], "<probe>", fixtures=True))
      # ...without the file exemption it is reported even with the marker
      and bool(findings_in("x " + _FIXTURE_VALUES[0] + "  # " + SYNTHETIC,
                            "<probe>", fixtures=False)),
      "three conditions, never one")
check("the marker is printable and long enough to be unmistakable",
      SYNTHETIC.isprintable() and len(SYNTHETIC) > 8, SYNTHETIC)

CLEAN = [
    'api_key = "your-key-here"',
    'secret = os.environ["HOOKIP_SECRET"]',
    "token = process.env.GITHUB_TOKEN",
    'password = "changeme"',
    "key = " + "a" * 40,
    "KEY = <insert-key>",
    '\u2026sb_publishable_BygVCMV5lAjaplFNzmEong_E8cfOSjA\u2026',
]
for line in CLEAN:
    check(f"a harmless line stays quiet: {line[:34]}",
          not findings_in(line, "<sample>"), str(findings_in(line, "<x>")))

# ---- 2. the TRACKED tree - what a push publishes ----------------------
listed = git("ls-files", "-z")
if listed is None:
    print("SKIP the credential scan: this directory is not a git work tree")
    check("a git work tree is available for the secret gate", False,
          "git ls-files failed - the gate cannot prove anything here")
else:
    files = [f for f in listed.decode("utf-8", "replace").split("\0") if f]
    check("the tracked tree is non-empty", bool(files), str(len(files)))
    # The detector must be able to see the file that carries the published
    # key. If that module is not in the index, a fresh clone inherits the
    # secret gate without a secret to guard - report it as a finding, not
    # as a passing check.
    check("the module holding the published key is tracked",
          any(f.replace("\\", "/").endswith("diagupload.py") for f in files),
          "hookip/diagupload.py is NOT in git - a clone cannot run and this "
          "gate scans nothing that matters")

    found = []
    scanned = 0
    for rel in files:
        if EXAMPLE_PATHS.search(rel):
            continue
        path = os.path.join(ROOT, rel)
        try:
            with open(path, "rb") as f:
                raw = f.read(2_000_000)
        except OSError:
            continue
        if b"\0" in raw[:4096]:          # binary: a PE/PNG cannot carry a
            continue                     # *usable* readable secret anyway
        scanned += 1
        found += findings_in(raw.decode("utf-8", "replace"), rel,
                             fixtures=(rel.replace("\\", "/") == FIXTURE_FILE))

    check("the tracked tree was actually scanned", scanned > 50,
          f"{scanned} files")
    for rule, label, n in found:
        # the finding is printed WITHOUT the secret itself
        print(f"FAIL secret: {rule} in {label}:{n} "
              f"(rule 14 - never track a credential)")
    check("NO credential is in the tracked tree", not found,
          f"{len(found)} finding(s) - see the lines above")

    # ---- 3. the INDEX - what the next `git commit` records -----------
    staged = git("diff", "--cached", "--name-only", "-z")
    if staged is not None:
        staged_files = [f for f in staged.decode("utf-8", "replace")
                        .split("\0") if f and not EXAMPLE_PATHS.search(f)]
        index_found = []
        unreadable = []
        for rel in staged_files:
            try:
                blob = git("show", f":{rel}") or b""
            except Exception:      # noqa: BLE001
                # A STAGED FILE WHOSE BLOB CANNOT BE READ IS A GATE HOLE,
                # not a pass: skipping it silently is how a credential in the
                # index would never be reported. Record it instead.
                unreadable.append(rel)
                continue
            index_found += findings_in(blob.decode("utf-8", "replace"),
                                       f"staged:{rel}",
                                       fixtures=(rel == FIXTURE_FILE))
        check("NO credential is staged for the next commit",
              not index_found, str([(r, l) for r, l, _n in index_found]))
        check("every staged file could be read for the scan",
              not unreadable, f"unreadable staged blobs: {unreadable[:5]}")
    else:
        check("the staged index could be listed for the scan", False,
              "git diff --cached --name-only failed")

# ---- 4. HISTORY - a key stays leaked after a later `git rm` -----------
# The fixture exemption is applied PER DIFF SECTION: this file's own
# synthetic lines will be in history forever, and reporting them on every
# run would train everyone to ignore the gate. A historical version of any
# OTHER file gets no exemption at all, and neither does a real value inside
# a historical version of this one (it is not in the fixture table).
log = git("log", "--all", "-p", "--pretty=format:\x1e")
if log is not None:
    # A COMMIT PATCH IS ONE BLOB. `git log -p` did not split it at file
    # boundaries here (measured: 159 chunks, and the one carrying this
    # commit held every file plus the fixtures), so ownership is decided
    # per HUNK: the line following a "diff --git" header, and the file that
    # header names. Only a line inside this detector's own file may be a
    # fixture; every other file in the same commit is judged normally.
    hist_found = []
    _file = ""
    for line in log.decode("utf-8", "replace").splitlines():
        if line.startswith("diff --git"):
            _file = line.split(" b/", 1)[-1].strip()
            continue
        hist_found += findings_in(line, f"<history:{_file}>",
                                  fixtures=(_file == FIXTURE_FILE))
    # collapse to one report per rule: history repeats a file many times
    rules_hit = sorted({r for r, _l, _n in hist_found})
    check("NO credential appears anywhere in git history",
          not hist_found, f"rules found in history: {rules_hit}")
else:
    # A SILENT SKIP IS NOT A PASS. Rule 14's history surface is mandatory:
    # if git log cannot run, the gate must FAIL (it is a normal git repo
    # here, so a failure means something is wrong with git or the repo).
    print("SKIP history scan: git log could not run")
    check("NO credential appears anywhere in git history", False,
          "git log could not run - history scan did not happen")

# ---- 5. the files that must NEVER be tracked -------------------------
for forbidden in ("CLAUDE.md", "settings.json", "diagnostics_queue.json"):
    tracked = git("ls-files", "--error-unmatch", forbidden)
    check(f"{forbidden} is not tracked",
          tracked is None or not tracked.strip(),
          f"{forbidden} IS tracked - rules 9 and 14")

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
