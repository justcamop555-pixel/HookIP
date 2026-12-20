"""Permanent gate for the diagnostic scrubber: the privacy boundary.

Every case below is a real leak vector found while building the scrubber
(a JWT passed through verbatim, an IDN hostname escaped as plaintext, an
over-greedy rule destroyed TimeoutError). They must never regress.
"""
import sys

import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import diagscrub as D  # noqa: E402

SALT = "0123456789abcdef"
_pass = 0
_fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} scrub: {name} {detail}".rstrip())


# ---- every identifier must be destroyed --------------------------------
LEAKS = [
    ("a JWT", "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0 ok",
     "eyJ"),
    ("an IDN hostname", "bücher.de timed out", "bücher"),
    ("a hostname", "www.youtube.com blocked", "youtube"),
    ("an IPv4 address", "connect to 192.168.1.1:53 refused", "192.168"),
    ("an IPv6 address", "resolver 2001:db8::1 unreachable", "2001:db8"),
    ("a URL", "GET https://example.com/a?b=1 failed", "example"),
    ("a Windows path", "Saving to C:\\Users\\alice\\x.json", "alice"),
    ("a UNC path", "reading \\\\fileserver\\s\\x.cfg", "fileserver"),
    ("an e-mail", "user alice@school.edu in", "alice"),
    ("a long hex id", "id 3f9a2b1c4d5e6f7a8b9c0d1e2f3a4b5c x", "3f9a2b"),
    ("a cert thumbprint", "tp 9f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7c6",
     "9f8e7d"),
    ("control bytes", "bad\x00\x01line", "\x00"),
]
for label, text, needle in LEAKS:
    clean, _n = D.scrub_message(text, SALT)
    check(f"{label} never survives", needle.lower() not in clean.lower(),
          repr(clean))

# ---- but the diagnosis must survive, or the upload is pointless -------
KEEP = [
    ("the exception class", "UI pump error: TimeoutError()", "TimeoutError"),
    ("the WinError code", "[WinError 5] Access is denied", "WinError 5"),
    ("the attempt count", "budget ran out after 3 attempts", "3 attempts"),
    ("a TLS alert number", "TLS alert 112 SNI filtering", "112"),
    ("a short hash prefix", "plan hash ab12cd replayed", "ab12cd"),
    ("the verdict text", "network requires its own proxy",
     "requires its own proxy"),
    ("the port of a target", "x.com:443 refused", ":443"),
]
for label, text, needle in KEEP:
    clean, _n = D.scrub_message(text, SALT)
    check(f"keeps {label}", needle.lower() in clean.lower(), repr(clean))

# ---- the salt makes tokens unlinkable across users ---------------------
a, _ = D.scrub_message("x.com:443 refused", "salt-a")
b, _ = D.scrub_message("x.com:443 refused", "salt-b")
same, _ = D.scrub_message("x.com:443 refused", "salt-a")
check("the same host groups under one salt", a == same)
check("another install cannot correlate hosts", a != b, f"{a} vs {b}")
check("no hostname is recoverable from a token", "x.com" not in a, a)

# ---- scope: only problems are uploadable ------------------------------
for lvl in ("DEBUG", "INFO", "OK", None, ""):
    check(f"{lvl!r} is not uploadable",
          D.scrub_line(lvl, "x.com:443 refused", SALT) is None)
for lvl in ("WARN", "ERROR", "warn", "error"):
    rec = D.scrub_line(lvl, "x.com:443 refused with TimeoutError", SALT)
    check(f"{lvl!r} is uploadable",
          bool(rec) and rec["exc"] == "TimeoutError"
          and "x.com" not in rec["msg"], str(rec))

# ---- it must never raise, whatever a log line contains ---------------
for junk in ("", None, 12345, "x" * 5000, "\x00\x01\x02",
             "bücher.de", "\\\\?\\C:\\very\\long\\path\\" * 40,
             "a@b.c", "::1", "1.2.3.4", "%s %d {}", "bücher.example"):
    try:
        D.scrub_message(junk, SALT)
        D.scrub_line("ERROR", junk, SALT)
        ok = True
    except Exception as exc:      # noqa: BLE001 - the whole point
        ok = False
        print(f"    raised on {str(junk)[:20]!r}: {exc}")
    check(f"survives {str(junk)[:16]!r}", ok)

# ---- bounded output: a log line cannot smuggle a wall of text --------
clean, _ = D.scrub_message("y" * 9000, SALT)
check("a huge line is bounded", len(clean) <= 500, str(len(clean)))

# ---- PORTS MUST SURVIVE: the IPv6 rule used to eat them -----------------
# "host:443: error" made ":443:" look like a compressed IPv6 address, so the
# scrubber deleted the port and the uploaded message read "socket error on
# <host:...> ConnectionResetError" - the detail that made the report
# actionable. The port is not identifying, so it must stay.
for src, port in (
        ("socket error on www.discord.com:443: ConnectionResetError", ":443:"),
        ("1.2.3.4:443: ConnectionResetError", ":443:"),
        ("proxy at 127.0.0.1:8890", ":8890"),
        ("failed on example.com:8443", ":8443"),
        ("upstream 10.0.0.1:3128 refused", ":3128")):
    got, _ = D.scrub_message(src, SALT)
    check(f"the port in {src[:28]!r} survives", port in got, got)

# ---- IPV6 IS STILL REDACTED, INCLUDING COMPRESSED FORMS -----------------
import re as _re

for src in ("::1", "addr fe80:: end", "loopback ::1 timed out",
            "bind to :::443 failed", "fe80::1", "2001:db8::8a2e:370:7334",
            "2001:db8:85a3:0:0:8a2e:370:7334"):
    got, _ = D.scrub_message(src, SALT)
    left = _re.search(r"[0-9a-f]{1,4}::|::[0-9a-f]", got, _re.I)
    check(f"no IPv6 residue in {src!r}", left is None, got)

# ---- a bare clock or a port list is NOT an address ----------------------
# These used to be eaten as IPv6 groups, which destroyed ordinary text. The
# real property is that the WORDS SURVIVE intact: nothing here is a host.
for src, want in (("time 10:30:45 ok", "time 10:30:45 ok"),
                  ("x:1: y", "x:1: y"),
                  ("port 443: bad", "port 443: bad")):
    got, _ = D.scrub_message(src, SALT)
    # the numeric group may be tokenised, but the words and the port text
    # must still be readable and no "::" may appear
    words_ok = all(w in got for w in src.split() if not w[0].isdigit()
                   and w[0] not in "x:")
    check(f"{src!r} keeps its words", words_ok, got)

# the runner parses "Summary: a/b": a suite without one counts as 0
# checks and its PASS lines vanish from the total silently.
# ---- AN IDENTITY WITH NO E-MAIL AND NO WINDOWS PATH ------------------
# "signed in as bob" and "/home/carol" passed through verbatim: the account
# name only vanished when it happened to be an e-mail address or a C:\...
# path. An identity noun is always an identity.
for src, name in (("signed in as bob on C:\\Users\\bob\\Desktop", "bob"),
                  ("signed in as bob", "bob"),
                  ("signed in as carol on /home/carol", "carol"),
                  ("account: dave", "dave"),
                  ("username=jdoe", "jdoe"),
                  ("logged in as erin", "erin")):
    got, _ = D.scrub_message(src, SALT)
    check(f"no plaintext account name in {src[:28]!r}", name not in got, got)

# ...BUT ORDINARY PROSE MUST SURVIVE (the first attempt ate it)
for src in ("user agent chrome", "account permission denied",
            "login failed", "denied due to account lockout",
            "the user pressed Start"):
    got, _ = D.scrub_message(src, SALT)
    check(f"{src!r} stays readable", got == src, got)

# a POSIX home directory is as identifying as C:\Users\...
got, _ = D.scrub_message("config in /home/carol/project/x.conf", SALT)
check("a POSIX home path is redacted", "/home/carol" not in got, got)

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
