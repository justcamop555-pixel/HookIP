"""Scrub a HookIP diagnostic line before it can ever leave the machine.

NOT A DUPLICATE OF diagbundle.redact(). That one prepares a report the USER
reviews on their own disk: it removes the user/host name, credentials,
e-mails and SIDs, but deliberately keeps hostnames, IPs, URLs, tokens and
ids, because they are what makes a local report useful. THIS module is for
data that LEAVES the machine, so every identifier must die. Measured on
the same input, diagbundle.redact left "www.youtube.com", "192.168.1.1",
"https://example.com/a?b=1" and a full JWT intact.

They are therefore LAYERED, not alternatives: diagbundle.redact() first
(identity), then this (identifiers). Never collapse them into one rule -
two threat models need two rules, and a future "cleanup" that merges them
silently reopens one of the two holes.

DESIGN CONSTRAINT: this runs on the emit path, and it must be unable to
leak. Anything it cannot positively classify is DROPPED, not passed
through - a scrubber that guesses is worse than no uploader at all.

What survives: level, error CLASS, counts, timings, and the shape of the
message with every identifier replaced by a salted token.
"""
import hashlib
import re

# A per-install salt: the same host hashes the same on ONE machine (so a
# repeated failure groups), but a leaked dataset cannot be reversed or
# cross-referenced with another user's.
_MAX_MSG = 500
# Tokens this module itself introduces; anything else with angle brackets
# came from the input and must not survive scrub_line().
_SAFE_TOKEN = re.compile(r"<host:[0-9a-f]{12}>|<redacted>")

# Things that must never survive, whatever they look like.
# \w covers non-ASCII letters, so an IDN ("b\u00fccher.de") is caught
_HOST = re.compile(
    r"(?<![\w.-])((?:[\w](?:[\w-]*[\w])?\.)+[a-z\u00a1-\uffff]{2,63})(?![\w-])",
    re.IGNORECASE)
# A sentence-ending period is a delimiter, not part of an identifier; a
# fifth dot-octet (1.2.3.4.5) or a following word is still rejected.
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")
# IPv6 NEEDS HEAVY ANCHORING: a loose "groups of 0-4 hex separated by colons"
# matched the PORT COLON in "host:443: error" (":443:" looked like a
# compressed address), so the scrubber deleted the port and the message
# read "socket error on <host:...> ConnectionResetError" - the one detail
# that made the report useful. Two alternatives, because an address is
# EITHER fully expanded (8 groups: {7,} separators) OR contains a literal
# "::" (1-7 groups around it). A bare ":443:" satisfies neither.
# It must also never start on a bare ":" - nothing precedes a compressed
# prefix - and a trailing group may hold an embedded IPv4 tail.
_IPV4_TAIL = r"(?:\d{1,3}\.){3}\d{1,3}"
_IPV6 = re.compile(
    r"(?<![\w:])(?:"
    r"(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}"                  # full, 8 groups
    r"|(?:[0-9a-f]{1,4}:){6}" + _IPV4_TAIL +               # full, IPv4 tail
    r"|(?:[0-9a-f]{1,4}:){1,5}:(?:[0-9a-f]{1,4}:){0,4}"
    + _IPV4_TAIL +                                          # compressed + IPv4
    r"|::(?:[0-9a-f]{1,4}:){0,4}" + _IPV4_TAIL +           # ::ffff:1.2.3.4
    r"|[0-9a-f]{1,4}(?::[0-9a-f]{0,4})*::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?"
    r"|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?"           # ::1, ::
    r")(?![\w:])"
    # ":::443" is a bind wildcard with a port, not an address: the lookbehind
    # above rejects it (a colon may not precede), so the colon+port is
    # scrubbed on its own rather than left in plaintext.
    r"|(?<![\w]):::\d{1,5}(?![\w:])",
    re.IGNORECASE)
# Placeholders that identity redaction inserts before this scrubber runs:
# a URL/path around them must still be consumed WHOLE, or its suffix and
# query survive in plaintext after the '<' stops the character class.
_PLACE = (r"(?:<host:[0-9a-f]{12}>|<user>|<host>|<redacted>"
          r"|<email>|<sid>)")
_URL = re.compile(r"[a-z][a-z0-9+.-]*://(?:" + _PLACE + r"|[^\s'\"<>])+",
                  re.IGNORECASE)
# A scheme-less host followed by a path/query ("www.example.com/secret?
# token=...") is a URL too: tokenising only the host left the path and
# credentials in plaintext.
_BARE_URL = re.compile(
    r"(?<![\w.-])(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|localhost|"
    + _PLACE + r")(?::\d{1,5})?/(?:" + _PLACE + r"|[^\s'\"<>])+",
    re.IGNORECASE)
# C:\Users\<someone>\... and \\server\share; forward-slash Windows paths
# (C:/Users/...) were missed and leaked in the automatic crash bundle.
_PATH = re.compile(r"(?:[a-z]:[\\/]|\\\\)(?:" + _PLACE + r"|[^\s'\"<>])*",
                   re.IGNORECASE)
# POSIX paths: /home/carol/project. A Windows path was covered, a Unix home
# directory was NOT - "signed in as carol on /home/carol" kept the account
# name in plaintext.
_POSIX_PATH = re.compile(r"(?<![\w:/])/(?:home|Users|tmp|var|opt|root)"
                          r"/(?:" + _PLACE + r"|[^\s'\"<>])*")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
# AN IDENTITY NOUN IS ALWAYS AN IDENTITY: "signed in as bob", "user bob",
# "account: bob". Without this, an account name with no e-mail address and
# no Windows path survived scrubbing verbatim (measured: "signed in as bob"
# and "/home/carol" both passed through).
#
# IT MUST BE NARROW. A blanket "user|account" rule ate the diagnostics
# themselves: "account permission denied" became "account <redacted>",
# "login failed" lost its verb, "user agent" its noun. So a bare noun only
# counts when a SEPARATOR follows it (": jdoe", "= bob"); the phrases that
# are unambiguous keep their plain form.
_IDENTITY = re.compile(
    r"\b(signed in as|logged in as|signed as|user name|username|real name|"
    r"display name|full name)\b\s*[:=]?\s*[\w.@\\/-]{2,}"
    r"|\b(user|account|login|owner|profile)\b\s*[:=]\s*[\w.@\\/-]{2,}",
    re.IGNORECASE)
# a proxy CONNECT target: host:port
_ENDPOINT = re.compile(r"(?<![\w.])([\w.-]+):(\d{1,5})(?![\w.])")
# SINGLE-LABEL INTERNAL HOSTNAMES have no dot for _HOST to match:
# "intranet-node7", "build-agent-02". Require a hyphen AND a digit AND a
# letter so ordinary single words and ISO dates are not mis-scrubbed.
_SINGLE_HOST = re.compile(
    r"(?<![\w.-])((?=[A-Za-z0-9-]*[A-Za-z])(?=[A-Za-z0-9-]*[0-9])"
    r"(?=[A-Za-z0-9-]*-)[A-Za-z0-9][A-Za-z0-9-]{2,62})(?![\w-])")
# LONG HEX IS NEVER DIAGNOSTIC: a 20+ char hex run is a session id, a token,
# a certificate thumbprint or a payload dump - never something worth
# uploading. Short runs (a 6-char hash prefix) are kept so a repeated bug
# still groups across users.
_HEXBLOB = re.compile(r"(?<![\w-])[0-9a-f]{20,}(?![\w-])", re.IGNORECASE)
# base64/url-safe blobs: long, mixed case, includes digits. The inner
# [.] and [-] are part of the match so a dot-separated JWT is caught
# WHOLE - matching only its segments left the token in plaintext.
# OPAQUE means: has digits AND mixed case, or is simply very long.
# Without the digit rule this also ate "TimeoutError", destroying the
# one field the upload exists to carry.
_B64BLOB = re.compile(
    r"(?<![\w-])(?:[A-Za-z0-9+/_-]{40,}|(?=[A-Za-z0-9+/_-]*[0-9])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[A-Z])[A-Za-z0-9+/_-]{16,})(?:[.-][A-Za-z0-9+/_-]{8,})*(?![\w-])")
# Things that are already safe and must keep their meaning.
_SAFE_CLASSES = (
    "TimeoutError", "ConnectionRefusedError", "ConnectionResetError",
    "OSError", "SSLError", "SSLCertVerificationError", "socket.timeout",
    "ValueError", "KeyError", "IndexError", "AttributeError", "TypeError",
    "RuntimeError", "MemoryError", "PermissionError", "FileNotFoundError",
    "OverflowError", "UnicodeDecodeError", "struct.error", "ResolveError",
    "ConnectDead", "UpstreamDied", "UpstreamRefused", "ClientAbortError",
    "DpiReset", "UpRefused", "AbortError",
)

_LEVELS = {"DEBUG", "INFO", "OK", "WARN", "ERROR"}

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _token(value, salt):
    return hashlib.blake2b((salt + "|" + value.lower()).encode(),
                           digest_size=6).hexdigest()


def scrub_message(msg, salt):
    """Return (clean_text, redactions). Never raises on odd input."""
    n = 0

    def _sub_host(m):
        nonlocal n
        n += 1
        return "<host:" + _token(m.group(1), salt) + ">"

    def _sub_generic(m):
        nonlocal n
        n += 1
        return "<redacted>"

    def _sub_identity(m):
        """Keep the NOUN ("signed in as"), drop the name after it.

        The noun is what tells a maintainer this was an identity, and it
        names no one; the name is the only identifying part. The pattern is
        an alternation, so the noun is in whichever group matched.
        """
        nonlocal n
        n += 1
        word = m.group(1) or m.group(2) or ""
        sep = ":" if ":" in m.group(0) or "=" in m.group(0) else ""
        return (word + sep if sep else word) + " <redacted>"

    try:
        s = str(msg or "")
    except Exception:      # noqa: BLE001 - Never raises on odd input
        s = ""
    # control bytes would corrupt a JSON payload or a log viewer, and
    # nothing diagnostic needs them
    s = _CTRL.sub("", s)
    # ORDER MATTERS: URLs and paths first (they contain hosts and \),
    # then addresses, then bare hostnames.
    s = _URL.sub(_sub_generic, s)
    s = _BARE_URL.sub(_sub_generic, s)
    s = _PATH.sub(_sub_generic, s)
    s = _POSIX_PATH.sub(_sub_generic, s)
    s = _EMAIL.sub(_sub_generic, s)
    # opaque blobs FIRST: they may contain dots/colons that the address
    # patterns below would otherwise carve up and leave fragments behind
    s = _B64BLOB.sub(_sub_generic, s)
    s = _HEXBLOB.sub(_sub_generic, s)

    def _sub_ep(m):
        nonlocal n
        n += 1
        # keep the PORT (diagnostic) and hash only the host
        return "<host:" + _token(m.group(1), salt) + ">:" + m.group(2)

    # IPv6 BEFORE endpoint: an IPv6 address contains hex groups such as
    # "85a3:0" and "8a2e:370" that the host:port pattern otherwise eats as
    # endpoints, leaving most of the address in plaintext. IPv4 dotted
    # addresses cannot match this pattern, so an IPv4:port endpoint below
    # still keeps its diagnostic port.
    s = _IPV6.sub(_sub_generic, s)
    s = _ENDPOINT.sub(_sub_ep, s)
    def _sub_ipv4(m):
        nonlocal n
        n += 1
        return "<host:" + _token(m.group(0), salt) + ">"

    s = _IPV4.sub(_sub_ipv4, s)
    s = _HOST.sub(_sub_host, s)
    s = _SINGLE_HOST.sub(_sub_host, s)
    # LAST: an identity noun swallows whatever name follows it, whatever
    # that name looks like. Running it earlier would have eaten the
    # diagnostics themselves ("account permission denied", "user agent").
    s = _IDENTITY.sub(_sub_identity, s)
    # BOUNDED OUTPUT: a wall of punctuation has no diagnostic value and
    # could bloat every row (the uploader also caps fields, but the
    # scrubber's own contract is bounded).
    return s[:_MAX_MSG], n


def scrub_line(level, msg, salt, ts=None):
    """One uploadable record, or None when nothing safe can be said."""
    lvl = str(level or "").upper()
    if lvl not in _LEVELS:
        lvl = "INFO"
    # a crash post-mortem only needs the problems
    if lvl not in ("WARN", "ERROR"):
        return None
    clean, n = scrub_message(msg, salt)
    exc = None
    for cls in _SAFE_CLASSES:
        if cls in clean:
            exc = cls
            break
    # a line that still contains angle brackets we did not introduce is
    # not confidently safe (balanced or not; '<host:' must not bypass it)
    leftover_brackets = _SAFE_TOKEN.sub("", clean)
    if "<" in leftover_brackets or ">" in leftover_brackets:
        return None
    return {
        "level": lvl,
        "exc": exc,
        "msg": clean[:500],
        "redactions": n,
        "ts": ts,
    }
