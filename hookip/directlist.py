"""Built-in always-DIRECT hosts.

WHY: the DeepAI Code desktop app keeps long-lived HTTPS calls to its API and
download hosts. Routing those through the local fragmented proxy was observed
to interrupt them (streamed responses and auth/download flows reset mid-flight),
which looked like "internet off" while DeepAI was running. These hosts now
NEVER enter the tunnel — they are direct in the Windows bypass list, the served
PAC and the tunnel-side match alike.

Matches are exact-or-subdomain, so a lookalike such as notdeepai.org or
evil-deepai.org is NOT bypassed (the classic suffix trap). The list is
deliberately small and service-scoped: user exclusions in Settings remain the
user's own; this is not a general "AI sites direct" switch.
"""

ALWAYS_DIRECT_SUFFIXES = (
    "deepai.org",          # web/API/auth/API2/downloads (all subdomains)
    # the desktop updater/downloader — NOT under deepai.org
    "deepai-code-downloads.kmbaragona.workers.dev",
)


def _host_py(host):
    """Comparable host: lowercase, no scheme/path, no trailing dot, no
    :port, no IPv6 brackets. CONNECT targets and PAC hosts arrive in the
    host shapes; an absolute URL is tolerated so a future caller cannot
    silently miss the bypass (the failure mode this list exists to stop)."""
    s = str(host or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    if "/" in s:
        s = s.split("/", 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.rstrip(".")
    if s.startswith("[") and "]" in s:
        s = s[1:].split("]", 1)[0]
    elif s.count(":") == 1 and s.rsplit(":", 1)[1].isdigit():
        s = s.rsplit(":", 1)[0]
    return s.strip(".")


def _host(host):
    """Normalized host, served by Rust when available, else Python."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.direct_host(str(host or ""))
            if got is not None:
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _host_py(host)


def _matches_py(host):
    h = _host_py(host)
    if not h:
        return False
    return any(h == suffix or h.endswith("." + suffix)
               for suffix in ALWAYS_DIRECT_SUFFIXES)


def matches(host):
    """True when `host` is a built-in always-DIRECT host or subdomain."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.direct_matches(str(host or ""))
            if got is not None:
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _matches_py(host)


def patterns():
    """The suffixes in Settings/ProxyOverride pattern form."""
    return list(ALWAYS_DIRECT_SUFFIXES)


def _pac_rules_py():
    out = []
    for suffix in ALWAYS_DIRECT_SUFFIXES:
        out.append(f"(host == '{suffix}' || shExpMatch(host, '*.{suffix}'))")
    return out


def pac_rules():
    """FindProxyForURL rules for the built-in direct hosts. Exact host
    AND subdomains, matching matches() on the tunnel side."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.direct_pac_rules()
            if (isinstance(got, list)
                    and len(got) == len(ALWAYS_DIRECT_SUFFIXES)):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _pac_rules_py()
