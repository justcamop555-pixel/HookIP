"""Rule 0 gate: no non-English LETTER may appear in user-facing text.

Every string LITERAL in hookip/ and tests/ is scanned, plus docs/FAQ.txt
and README.md. Allowed, because each has a non-English reason to exist:
  - typographic symbols (arrows, dashes, bullets, U+2211 summation);
  - IDN test vectors (a non-English name that must round-trip through
    punycode) - without one, that code path has no test;
  - literals inside a comment-driven mojibake scanner (they are the
    CORRUPTION being detected, not text being shown).

The regression this guards: rule 0 was violated twice in shipped code -
a double-encoded middle dot in FAQ.txt ("Â· TEST", which the user reads)
and a GREEK CAPITAL SIGMA used as the "session total" glyph, which is a
letter, not a symbol. Both were found by measurement, not assumed.
"""
import ast
import pathlib
import re
import sys
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parent.parent
TYPO_OK = set("—–‑•·→←↑↓↻↺✓✔✗✘●○■□▲▼◆★☆⚠⏸⏹⏳▶⬇⬆∞≈≥≤±×÷…’‘“”"
              "\u00a0\u200b␣∑─│├└◌🔍✖")
IDN_HINT = re.compile(r"\.(de|com|example|test|net|org)\b|\bbücher\b|"
                      r"ex[äa]mple|\bIDN\b|punycode", re.I)
# A literal that is CLEARLY a corruption/probe input, not text shown to a
# user: the mojibake scanner in test_app_logic.py matches corruption on
# purpose, and test_encoding.py feeds bad byte sequences to the decoder.
CORRUPTION_HINT = re.compile(r"mojibake|latin-1|utf-?8|decode|encode|"
                             r"Ã|Â|â€|\ufffd", re.I)
# A test module whose WHOLE purpose is encoding/IDN length verification may
# carry a decoder table or an over-long name: those are inputs, not text.
DECODER_SUITE = {"test_encoding.py", "test_dnsmsg.py"}
# Unicode-correctness fixtures: a dotted/dotless i whose .lower() changes
# length is the very case under test, so it cannot be spelled in ASCII.
UNICODE_FIXTURE = re.compile(r"İ|ı")

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'} {name} {detail}".rstrip())


def letters_in(text):
    return [c for c in text if ord(c) > 127 and c not in TYPO_OK
            and unicodedata.category(c).startswith("L")]


def scanned_literals():
    for p in sorted(list((ROOT / "hookip").rglob("*.py"))
                    + list((ROOT / "tests").rglob("*.py"))):
        src = p.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                yield p, node.lineno, node.value


def main():
    # THIS FILE builds the trap it is checking for; exempt it by name
    # instead of drilling a hole in the rule for everyone else.
    _self = pathlib.Path(__file__).name
    bad = [(p.name, ln, "".join(letters_in(t)), t.strip()[:60])
           for p, ln, t in scanned_literals()
           if p.name != _self
           and p.name not in DECODER_SUITE
           and letters_in(t) and not IDN_HINT.search(t)
           and not CORRUPTION_HINT.search(t)
           and not UNICODE_FIXTURE.search(t)]
    check("english: no non-English letter in a user-facing string",
          not bad, f"{len(bad)} -> {bad[:3]}")

    docs = []
    for doc in (ROOT / "docs" / "FAQ.txt", ROOT / "README.md"):
        if not doc.exists():
            continue
        for i, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if letters_in(line):
                docs.append((doc.name, i, line.strip()[:60]))
                break
    check("english: the shipped docs are English and not mojibake",
          not docs, f"{len(docs)} -> {docs[:3]}")

    # the sigma lesson, stated as an invariant over SHIPPED LITERALS: a
    # comment may explain the old bug (and mentions the letter on purpose),
    # but no string the app can draw may contain the Greek letter.
    sig = [(p.name, ln)
           for p, ln, t in scanned_literals()
           if p.parent.name == "hookip" and "\u03a3" in t]
    check("english: the total glyph is the SYMBOL (U+2211), never the "
          "Greek letter (U+03A3)", not sig, str(sig[:3]))

    # directions/arrows stay allowed: the status bar needs them
    check("english: the arrow/typographic set is still permitted",
          not letters_in("↓ ↑ · — • →"), "")

    print(f"\n  Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} "
          "passed")
    return 0 if all(c for _, c in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
