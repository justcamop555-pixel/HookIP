"""Redacted local diagnostic report bundles for HookIP.

Collection keeps INFO and above only, redacts identity/credentials,
and writes one LOCAL ZIP. Bundles never leave the machine.
"""
import json
import os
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
            txt = txt.replace(user, "<user>")
        txt = re.sub(r"(?i)(C:\\Users\\)[^\\\s\"']+",
                     r"\1<user>", txt)
        if host:
            txt = txt.replace(host, "<host>")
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


def _report_text(log, cfg, username, hostname):
    try:
        body = log.export_text(min_rank=1)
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
    head = ("HookIP diagnostic report\n"
            "(INFO and above only; username/computer/credentials redacted; "
            "hostnames are kept for diagnosis)\n"
            + json.dumps(meta, sort_keys=True, indent=2)
            + "\n\n--- log ---\n")
    return redact(head + body, username=username, hostname=hostname)


def build_bundle(log, cfg, out_dir, username=None, hostname=None):
    """Write one redacted report ZIP into out_dir. Returns the path."""
    try:
        user = str(username if username is not None else _user_name())
        host = str(hostname if hostname is not None else _computer_name())
        text = _report_text(log, cfg, user, host)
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
        paths.sort(key=os.path.getmtime, reverse=True)
        for p in paths[keep:]:
            try:
                os.remove(p)
            except OSError:
                pass
    except Exception:
        pass


def auto_collect(log, cfg, out_dir):
    """Automatic LOCAL bundle after a detected crash - never uploads."""
    path = build_bundle(log, cfg, out_dir)
    if path:
        prune_bundles(out_dir)
        try:
            log.ok("Crash report bundle saved locally (redacted INFO+): "
                   + os.path.basename(path) + " - Diagnostics -> Build "
                   "report bundle re-creates it; bundles are never uploaded.")
        except Exception:
            pass
    return path





