"""Redacted local diagnostic report bundles for HookIP.

Collection keeps INFO and above only, redacts identity/credentials,
and writes one LOCAL ZIP. Bundles never leave the machine.
"""
import json
import os
import platform
import re
import secrets
import socket
import sys
import time
import zipfile

from . import __version__, __build_id__

_MAX_TEXT = 2_000_000
_MAX_BUNDLES = 5


def _user_name():
    try:
        return os.environ.get("USERNAME", "") or ""
    except Exception:
        return ""


def _computer_name():
    try:
        return socket.gethostname() or ""
    except Exception:
        return ""


def redact(text, username=None, hostname=None):
    """Redact paths, user/host names, proxy creds, e-mails and SIDs."""
    txt = str(text or "")
    try:
        user = str(username if username is not None else _user_name())
        host = str(hostname if hostname is not None else _computer_name())
        # credentials and full e-mails FIRST: replacing the bare user
        # name first turned 'alice@test.com' into '<user>@test.com'
        txt = re.sub(
            r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@",
            r"\1<redacted>@", txt)
        # BARE "user:pass@host" (no scheme) is how an upstream proxy is
        # TYPED in Settings and how some tools log it. Only the scheme
        # form was redacted, so a credentials string could survive into a
        # report that users attach to bug reports.
        txt = re.sub(
            r"(?i)(?<![\w.@-])[^\s/@:]+:[^\s/@]+@(?=[A-Za-z0-9\[.])",
            "<redacted>@", txt)
        txt = re.sub(
            r"(?i)\b(Proxy-Authorization|Authorization|Bearer|"
            r"password|passwd|token|secret|api[_-]?key)"
            r"(\s*[:=]\s*)\S+", r"\1\2<redacted>", txt)
        txt = re.sub(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "<email>", txt)
        txt = re.sub(r"\bS-1-5-21(?:-\d+){3,4}\b", "<sid>", txt)
        if user:
            txt = re.sub(re.escape("C:\\Users\\" + user),
                         r"C:\\Users\\<user>", txt, flags=re.I)
            # A SHORT USERNAME MUST NOT SHRED THE REPORT: `txt.replace`
            # with a 1-2 char name ("a", "ad") rewrote every occurrence
            # INSIDE words - "A normal sentence" became
            # "A norm<user>l sentence" and the hostnames that make the
            # report useful disappeared. Only a name long enough to be
            # distinctive is replaced, and only as a whole token.
            if len(user) >= 4:
                # A dot is a delimiter (sentence end, DNS label boundary),
                # not part of the protected token; letters/digits/hyphens
                # still block substring matches.
                txt = re.sub(r"(?<![\w-])" + re.escape(user)
                             + r"(?![\w-])", "<user>", txt, flags=re.I)
        txt = re.sub(r"(?i)(C:\\Users\\)[^\\\s\"']+",
                     r"\1<user>", txt)
        if host:
            # Case-insensitive whole-token replacement: raw str.replace()
            # missed "alice-pc" when the hostname was "ALICE-PC" and could
            # shred substrings of unrelated words.
            txt = re.sub(
                r"(?<![\w-])" + re.escape(host) + r"(?![\w-])",
                "<host>", txt, flags=re.I)
    except Exception:
        return txt
    return txt


def _safe_cfg(cfg):
    out = {}
    for key in ("port", "strategy", "fragment_size", "doh_enabled",
                "proxy_mode", "remember", "minimize_to_tray",
                "start_with_windows", "env_proxy", "upstream_failover",
                "log_retention_days"):
        try:
            out[key] = getattr(cfg, key, None)
        except Exception:
            pass
    try:
        out["excluded_count"] = len(getattr(cfg, "excluded", ()) or ())
    except Exception:
        out["excluded_count"] = None
    try:
        out["upstream_configured"] = bool(
            str(getattr(cfg, "upstream_proxy", "") or "").strip())
    except Exception:
        out["upstream_configured"] = False
    return out


_LOG_PREFIX = re.compile(r"^(\[[^\]]*\]\s*\[[^\]]*\]\s*)(.*)$")
_SAFE_BUNDLE_TOKEN = re.compile(r"<host:[0-9a-f]{12}>|<redacted>")
_SAFE_BUNDLE_SPLIT = re.compile(r"(<host:[0-9a-f]{12}>|<redacted>)")


def _scrub_lines(text, salt):
    """Replace identifiers on every line with salted tokens.

    Used for the AUTOMATIC crash bundle: that file is written without the
    user asking, so it must never persist plaintext browsing history
    (hostnames, URLs, IPs, paths, tokens). Structured log brackets keep
    their timestamp/level; only the message body is scrubbed."""
    from . import diagscrub
    out = []
    for raw in str(text or "").splitlines():
        m = _LOG_PREFIX.match(raw)
        if m:
            clean, _n = diagscrub.scrub_message(m.group(2), salt)
            out.append(m.group(1) + clean)
        else:
            clean, _n = diagscrub.scrub_message(raw, salt)
            out.append(clean)
    return "\n".join(out)


def _report_text(log, cfg, username, hostname, extra_logs=None,
                 scrub_identifiers=False):
    """Full report text: manifest + THIS session's INFO+ log.

    extra_logs (optional) is a list of (label, text) SUPPLEMENTARY
    sections - the crash marker and the tail of the previous session - so
    "it crashed before you looked" is answerable from one bundle.

    REDACTION ORDER MATTERS: every piece is redacted BEFORE it is
    assembled. The old code redacted only the FINAL blob, and the
    username/hostname are replaced with the literal strings "<user>" and
    "<host>" - so a second pass replaced the "<user>" text it had just
    written whenever the account name looked like it. Each part now
    passes through redact() exactly once.

    scrub_identifiers=True (the automatic crash bundle) ALSO replaces
    hostnames/IPs/URLs/tokens with salted tokens: an unasked-for file on
    disk must not contain plaintext browsing history."""

    def _red(t):
        return redact(t, username=username, hostname=hostname)

    salt = secrets.token_hex(12)

    def _finish(t):
        text = str(t or "")
        if not scrub_identifiers:
            return _red(text)
        # SCRUB FIRST, THEN IDENTITY REDACT. redact() inserts literal
        # "<user>"/"<host>" placeholders; when it ran first inside a URL or
        # path, the scrubber's patterns stopped at the '<' and left the rest
        # of the URL/path (host suffix, secret path, query) in plaintext.
        # Scrub first removes URLs/paths/hosts whole, then redact() catches
        # any stray account/computer name. Safe tokens are split out and
        # left untouched while redact() runs on the surrounding chunks, so a
        # short hostname like "H1" cannot match inside a sentinel/token.
        text = _scrub_lines(text, salt)
        out = []
        for piece in _SAFE_BUNDLE_SPLIT.split(text):
            if not piece:
                continue
            if _SAFE_BUNDLE_TOKEN.fullmatch(piece):
                out.append(piece)
            else:
                out.append(_red(piece))
        return "".join(out)

    try:
        body = _finish(log.export_text(min_rank=1))
    except Exception:
        body = ""
    if len(body) > _MAX_TEXT:
        body = "...[truncated]...\n" + body[-_MAX_TEXT:]
    meta = {
        "app": "HookIP",
        "version": __version__,
        "build_id": __build_id__,
        "captured": time.strftime("%Y-%m-%d %H:%M:%S"),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "config": _safe_cfg(cfg),
    }
    # ENVIRONMENT: a report without the OS build / hardware tier / native
    # parser state cannot answer "is this the same machine class?" or "is
    # the C++ helper even loaded?". All values are non-identifying.
    try:
        meta["os"] = {"platform": platform.platform(),
                      "machine": platform.machine()}
    except Exception:      # noqa: BLE001 - a report must still be written
        pass
    try:
        from . import perf as _perf
        _p = _perf.profile()
        meta["machine"] = {
            "tier": _p.tier,
            "cores": _p.cores,
            "physical_cores": _p.physical,
            "ram_gb": round(_p.ram_gb) if _p.ram_gb else 0,
            "max_connections": _p.max_connections,
        }
        # THE TIER THE HELPER WAS GIVEN: the diagnostic report can say what
        # the machine is AND what the native helper was told about it.
        try:
            from . import native as _nat_tier
            _hw = _nat_tier.hw_tier()
            if _hw >= 0:
                meta["machine"]["native_tier"] = _hw
                meta["machine"]["native_tier_name"] = _nat_tier.hw_tier_name()
        except Exception:      # noqa: BLE001 - a report field, never fatal
            pass
    except Exception:      # noqa: BLE001
        pass
    try:
        from . import native as _native
        _nat = _native.selfcheck()
        meta["native"] = {"usable": bool(_nat.get("ok")),
                          "state": _nat.get("state")}
        # WHICH HELPER LOADED: the Rust one and the C++ one satisfy the same
        # ABI, so a report that names only the file cannot say which
        # implementation produced the numbers. Reported, never guessed.
        if _nat.get("impl_name"):
            meta["native"]["impl"] = _nat.get("impl_name")
        if _nat.get("language"):
            meta["native"]["language"] = _nat.get("language")
        _unwrapped = _native.api_report().get("unwrapped") or []
        if _unwrapped:
            # a helper export nothing wraps is a BUILD problem the report
            # should carry, not something to rediscover by hand
            meta["native"]["unwrapped"] = list(_unwrapped)
        # THE TWO HANDLERS: which handler serves each strategy right now and
        # which helper implements the native side (nativehandlers.both_agree).
        # A report that says only "usable: true" cannot tell a reader whether
        # the helper really took 'smart' or the Python fallback did.
        try:
            from . import nativehandlers as _nh
            meta["native"]["handlers"] = _nh.both_agree()
        except Exception:      # noqa: BLE001 - a report field, never fatal
            pass
    except Exception:      # noqa: BLE001
        pass
    try:
        from . import directlist as _dl
        meta["always_direct"] = list(_dl.ALWAYS_DIRECT_SUFFIXES)
    except Exception:      # noqa: BLE001
        pass
    host_note = ("hostnames replaced by salted tokens"
                 if scrub_identifiers else "hostnames are kept for diagnosis")
    head = ("HookIP diagnostic report\n"
            "(INFO and above only; username/computer/credentials redacted; "
            + host_note + ")\n"
            + _red(json.dumps(meta, sort_keys=True, indent=2))
            + "\n\n--- log (this session) ---\n")
    parts = [head + body]
    for label, text in (extra_logs or ()):
        if not text:
            continue
        _t = _finish(str(text))
        if len(_t) > _MAX_TEXT:
            _t = "...[truncated]...\n" + _t[-_MAX_TEXT:]
        parts.append(f"\n\n--- {label} ---\n" + _t)
    return "".join(parts)


def build_bundle(log, cfg, out_dir, username=None, hostname=None,
                 extra_logs=None, scrub_identifiers=False):
    """Write one redacted report ZIP into out_dir. Returns the path."""
    try:
        user = str(username if username is not None else _user_name())
        host = str(hostname if hostname is not None else _computer_name())
        text = _report_text(log, cfg, user, host, extra_logs,
                            scrub_identifiers=scrub_identifiers)
        try:
            os.makedirs(out_dir, exist_ok=True)
        except OSError:
            pass
        path = os.path.join(out_dir, "hookip_report_"
                            + time.strftime("%Y%m%d_%H%M%S")
                            + "_" + secrets.token_hex(3) + ".zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("report.txt", text)
        return path
    except Exception:
        return ""


def prune_bundles(out_dir, keep=_MAX_BUNDLES):
    """Keep the newest N report ZIPs; never raises."""
    try:
        paths = [os.path.join(out_dir, n) for n in os.listdir(out_dir)
                 if n.startswith("hookip_report_") and n.endswith(".zip")]

        def _mtime(p):
            # ONE vanished/AV-locked file used to raise out of the sort and
            # abort the WHOLE prune, so bundles grew without bound. A file
            # that cannot be stat-ed sorts last (it is the least useful).
            try:
                return os.path.getmtime(p)
            except OSError:
                return 0.0

        paths.sort(key=_mtime, reverse=True)
        for p in paths[keep:]:
            try:
                os.remove(p)
            except OSError:
                pass
    except Exception:
        pass


def auto_collect(log, cfg, out_dir, extra_logs=None, username=None,
                 hostname=None):
    """Automatic LOCAL bundle after a detected crash - never uploads.

    extra_logs carries the crash CONTEXT (marker + previous session tail),
    so the bundle explains what preceded the restart instead of starting
    at the line "HookIP started". Written WITHOUT the user asking, so
    every identifier (hostname/IP/URL/token) is replaced by a salted
    token: no plaintext browsing history is persisted.
    """
    path = build_bundle(log, cfg, out_dir, extra_logs=extra_logs,
                        username=username, hostname=hostname,
                        scrub_identifiers=True)
    if path:
        prune_bundles(out_dir)
        try:
            log.ok("Crash report bundle saved locally (redacted INFO+): "
                   + os.path.basename(path) + " - Diagnostics -> Build "
                   "report bundle re-creates it; bundles are never uploaded.")
        except Exception:
            pass
    return path





