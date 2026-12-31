"""Release-time safety guards: live update checker and download verification.

Covers the post-publish checker (no fabricated checksum/asset false pass,
tag/version agreement, only verdict=update accepted) and the installed
updater's fail-closed PE FileVersion / architecture guards.
Run: python tests/test_release_guards.py
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import urllib.error
from email.message import Message
from typing import Any
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def _load_checker():
    path = os.path.join(ROOT, "tests", "check_update_live.py")
    spec = importlib.util.spec_from_file_location("hookip_live_check", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load check_update_live.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cl = _load_checker()
EXE = "https://github.com/justcamop555-pixel/HookIP/releases/download/v9.9.9/HookIP.exe"
SHA = EXE + ".sha256"


def _run_main(argv, native=None, urlopen=None, probe=True, digest="a" * 64):
    """Run check_update_live.main with isolated version + probes."""
    saved_cl_ver = cl.__version__
    saved_app_ver = appmod.__version__
    out = io.StringIO()
    native_fn = native if native is not None else (
        lambda *a, **k: {
            "ok": True, "fallback_python": False, "latest": "v9.9.9",
            "prerelease": False, "asset": EXE, "sha_asset": SHA})
    try:
        setattr(cl, "__version__", "9.9.9")
        patches = [
            mock.patch.object(cl.updatecheck, "native_check", native_fn),
            mock.patch.object(cl, "_probe_asset", lambda u: probe),
            mock.patch.object(cl, "_fetch_sha_digest",
                              lambda u: digest if digest else None),
        ]
        if urlopen is not None:
            patches.append(mock.patch.object(cl.urllib.request, "urlopen",
                                             urlopen))
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            with contextlib.redirect_stdout(out):
                code = cl.main(argv)
    finally:
        setattr(cl, "__version__", saved_cl_ver)
        appmod.__version__ = saved_app_ver
    return code, out.getvalue()


class _Resp:
    def __init__(self, body=b"", url="", status=200):
        self._body = body
        self._url = url
        self.status = status

    def read(self, n=-1):
        return self._body[:n] if n is not None and n >= 0 else self._body

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return None


def _checker_helpers():
    check("guard: untrusted asset URL is never probed",
          cl._probe_asset("https://evil.example/HookIP.exe") is False
          and cl._fetch_sha_digest("https://evil.example/HookIP.exe.sha256")
          is None, "")
    seen = []

    def fake_head_then_range(req, timeout=None):
        seen.append((req.get_method(), req.full_url))
        if req.get_method() == "HEAD":
            raise urllib.error.HTTPError(req.full_url, 405, "no HEAD",
                                         Message(), None)
        return _Resp(b"x", status=206)

    with mock.patch.object(cl.urllib.request, "urlopen",
                           fake_head_then_range):
        ok = cl._probe_asset(EXE)
    check("guard: asset probe falls back from HEAD to a ranged GET",
          ok is True and [m for m, _ in seen] == ["HEAD", "GET"], str(seen))

    def fake_sha(req, timeout=None):
        return _Resp((digest_hex + "  HookIP.exe\n").encode())

    digest_hex = hashlib.sha256(b"x").hexdigest()
    with mock.patch.object(cl.urllib.request, "urlopen", fake_sha):
        got = cl._fetch_sha_digest(SHA)
    check("guard: checksum probe accepts a valid 64-hex digest",
          got == digest_hex, str(got))
    with mock.patch.object(cl.urllib.request, "urlopen",
                           lambda *a, **k: _Resp(b"<html>error</html>")):
        bad = cl._fetch_sha_digest(SHA)
    check("guard: checksum probe rejects an HTML/error body", bad is None,
          str(bad))


def _checker_main():
    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"])
    check("guard: live checker passes with reachable exe + valid sha",
          code == 0 and "asset check: OK" in out
          and "sha256 check: OK" in out, out[-300:])

    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"],
        native=lambda *a, **k: {
            "ok": True, "fallback_python": False, "latest": "v9.9.9",
            "prerelease": False, "asset": EXE, "sha_asset": None})
    check("guard: native response with no sha asset fails (never derived)",
          code == 1 and "no published .sha256 asset" in out
          and "asset check: OK" in out, out[-300:])

    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"], probe=False)
    check("guard: unreachable exe asset fails the live verdict",
          code == 1 and "asset probe" in out, out[-300:])

    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"], digest="")
    check("guard: missing/invalid .sha256 asset fails the live verdict",
          code == 1 and "valid 64-hex digest" in out, out[-300:])

    code, out = _run_main(
        ["--expect-tag", "v0.0.0", "--from-version", "9.9.8"],
        native=lambda *a, **k: {
            "ok": True, "fallback_python": False, "latest": "v0.0.0",
            "prerelease": False, "asset": EXE, "sha_asset": SHA})
    check("guard: --expect-tag must equal the local published version",
          code == 1 and "--expect-tag" in out
          and "does not match the published" in out, out[-300:])

    with mock.patch.object(appmod.App, "_update_rule",
                           staticmethod(lambda *a, **k: "test")):
        code, out = _run_main(
            ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"])
    check("guard: verdict=test is not accepted as a live update proof",
          code == 1 and "verdict=test" in out, out[-300:])

    release = {
        "tag_name": "v9.9.9", "prerelease": False, "draft": False,
        "html_url": "https://github.com/x/y/releases/tag/v9.9.9",
        "body": "notes",
        "assets": [{"name": "HookIP.exe", "browser_download_url": EXE}],
    }

    def api_no_sha(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            return _Resp(json.dumps(release).encode(), url)
        raise AssertionError("unexpected URL " + url)

    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"],
        native=lambda *a, **k: None, urlopen=api_no_sha)
    check("guard: API release with exe but no sha asset fails (never derived)",
          code == 1 and "no published .sha256 asset" in out
          and "asset check: OK" in out, out[-300:])

    def fallback_missing_assets(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            raise urllib.error.URLError("API rate limited")
        if url.endswith("/releases/latest"):
            return _Resp(b"", "https://github.com/x/y/releases/tag/v9.9.9")
        raise urllib.error.HTTPError(url, 404, "missing", Message(), None)

    code, out = _run_main(
        ["--expect-tag", "v9.9.9", "--from-version", "9.9.8"],
        native=lambda *a, **k: None, urlopen=fallback_missing_assets,
        probe=False, digest="")
    check("guard: redirect fallback cannot pass with fabricated missing assets",
          code == 1 and "asset probe" in out
          and "sha256 check: FAILED" in out, out[-300:])


# ---------------------------------------------------------------------------
# Updater download guards (fail closed on unreadable PE metadata)
# ---------------------------------------------------------------------------

class _Queue(list):
    def put(self, item):
        self.append(item)


def _download_app(tmpdir: str) -> Any:
    q = _Queue()
    lines = []

    def _log(level, msg):
        lines.append((level, msg))

    app = types.SimpleNamespace(
        root=types.SimpleNamespace(after=lambda *a, **k: None),
        log=types.SimpleNamespace(
            debug=lambda m: _log("debug", m), info=lambda m: _log("info", m),
            warn=lambda m: _log("warn", m), error=lambda m: _log("error", m),
            ok=lambda m: _log("ok", m)),
        _ui_queue=q,
        _update_asset_url=EXE,
        _update_sha_url=SHA,
        _update_sha_pre=None,
        _update_body="",
        _pending_ver="v9.9.9",
        _downloaded_ok=False,
        _dl_progress=lambda *a, **k: None,
        UPDATE_REPO="justcamop555-pixel/HookIP",
    )
    return app, lines, q


def _run_download(version, arch, tmpdir, payload=b"UPDATED-EXE-BYTES" * 32):
    sha = hashlib.sha256(payload).hexdigest()
    app: Any
    app, lines, q = _download_app(tmpdir)
    exe = os.path.join(tmpdir, "HookIP.exe")

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if url.endswith(".sha256"):
            return io.BytesIO((sha + "  HookIP.exe\n").encode())
        return io.BytesIO(payload)

    with mock.patch.object(appmod.sys, "frozen", True, create=True), \
            mock.patch.object(appmod.sys, "executable", exe), \
            mock.patch.object(appmod, "_UPDATE_GUARD_TEST_BYPASS", False), \
            mock.patch.object(appmod, "_windows_file_version",
                              lambda path: version), \
            mock.patch.object(appmod, "_pe_arch_ok",
                              lambda path, platform_arch: arch), \
            mock.patch.object(cl.urllib.request, "urlopen", fake_urlopen), \
            mock.patch.object(cl.urllib.request, "build_opener",
                              lambda *a, **k: (_ for _ in ()).throw(
                                  OSError("proxy blocked"))):
        appmod.App._download_worker(app, EXE)
    return app, lines, q, os.path.isfile(os.path.join(tmpdir,
                                                       "HookIP.exe.new"))


def _download_guards():
    with tempfile.TemporaryDirectory() as td:
        app, lines, q, written = _run_download("9.9.9.0", True, td)
        check("guard: valid FileVersion + x64 PE installs normally",
              written and ("dl_done", (True,)) in q, str(lines[-2:]))

    with tempfile.TemporaryDirectory() as td:
        app, lines, q, written = _run_download("", True, td)
        check("guard: unreadable PE FileVersion is refused (fail closed)",
              not written and ("dl_done", (False,)) in q
              and any("no readable PE FileVersion" in m for _l, m in lines),
              str(lines[-2:]))

    with tempfile.TemporaryDirectory() as td:
        app, lines, q, written = _run_download("9.9.8.0", True, td)
        check("guard: mismatched PE FileVersion is refused",
              not written and ("dl_done", (False,)) in q
              and any("release tag says" in m for _l, m in lines),
              str(lines[-2:]))

    with tempfile.TemporaryDirectory() as td:
        app, lines, q, written = _run_download("9.9.9.0", None, td)
        check("guard: unreadable PE architecture is refused (fail closed)",
              not written and ("dl_done", (False,)) in q
              and any("PE architecture" in m for _l, m in lines),
              str(lines[-2:]))

    with tempfile.TemporaryDirectory() as td:
        app, lines, q, written = _run_download("9.9.9.0", False, td)
        check("guard: wrong-architecture PE is refused",
              not written and ("dl_done", (False,)) in q
              and any("mislabelled" in m for _l, m in lines),
              str(lines[-2:]))


def main():
    _checker_helpers()
    _checker_main()
    _download_guards()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
