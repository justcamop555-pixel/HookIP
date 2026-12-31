"""Rust update engine: parity, dispatch, fallback and regression checks.

Runs the pure Rust update logic through HookIPCore.dll, proves the native
worker dispatch and generated UI result shape, and locks down the Python
fallback fixes (bounded reads, redirect trust, TLS detection, retry policy).
No test in this suite touches the network: the Rust fetch is stubbed.
"""
import inspect
import json
import os
import ssl
import sys
import time
import types
import urllib.error
import urllib.request
from typing import Any
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import app as appmod  # noqa: E402
from hookip import rustcore, updatecheck  # noqa: E402

RESULTS: list[tuple[str, bool]] = []


def check(name: str, cond: bool, detail: object = "") -> None:
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name
          + (" " + str(detail) if detail else ""))


class _Q:
    def __init__(self) -> None:
        self.items: list[object] = []

    def put(self, item: object) -> None:
        self.items.append(item)


class _FakeBtn:
    def __init__(self) -> None:
        self.text = ""
        self.state = ""
        self.command = None
        self.packed = True
        self.config: dict[str, object] = {}

    def configure(self, **kw: object) -> None:
        self.config.update(kw)
        if "text" in kw:
            self.text = str(kw["text"])
        if "state" in kw:
            self.state = str(kw["state"])
        if "command" in kw:
            self.command = kw["command"]

    def cget(self, key: str) -> object:
        return self.config.get(key, "")

    def pack(self, *a: object, **k: object) -> None:
        self.packed = True

    def pack_forget(self) -> None:
        self.packed = False


class _Log:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def debug(self, *a: object, **k: object) -> None:
        self.lines.append("debug " + " ".join(map(str, a)))

    def info(self, *a: object, **k: object) -> None:
        self.lines.append("info " + " ".join(map(str, a)))

    def warn(self, *a: object, **k: object) -> None:
        self.lines.append("warn " + " ".join(map(str, a)))

    def error(self, *a: object, **k: object) -> None:
        self.lines.append("error " + " ".join(map(str, a)))

    def ok(self, *a: object, **k: object) -> None:
        self.lines.append("ok " + " ".join(map(str, a)))


def _fake_app() -> Any:
    q = _Q()
    return types.SimpleNamespace(
        root=types.SimpleNamespace(after=lambda *a, **k: None,
                                   after_cancel=lambda *a: None),
        _ver_tuple=appmod.App._ver_tuple,
        _set_dl_btn_visible=lambda vis: None,
        _set_pill=lambda *a, **k: None,
        _dl_btn=_FakeBtn(), update_label=_FakeBtn(), update_pill=_FakeBtn(),
        _dl_btn_packed=False, _downloading=False, _installing=False,
        _pending_ver="", _update_manual=False, _update_running=True,
        _update_url=None, _update_body="", _update_asset_url=None,
        _update_sha_url=None, _downloaded_path=None,
        _download_update=lambda *a, **k: None,
        _schedule_update_recheck=lambda ms=None: None,
        _update_timeout_aid=None,
        UPDATE_REPO=appmod.App.UPDATE_REPO,
        _ui_queue=q, _update_gen=1,
        log=_Log())


def _ver_tuple_py(text: object) -> tuple[int, ...]:
    try:
        core = (str(text).strip().lstrip("vV").split("+", 1)[0]
                .split("-", 1)[0])
        parts: list[int] = []
        for p in core.split(".")[:4]:
            s = p.strip()
            if not s or not s.isdigit():
                return (0,)
            parts.append(int(s))
        if len(parts) < 3:
            parts += [0] * (3 - len(parts))
        return tuple(parts)
    except (ValueError, OverflowError):
        return (0,)


def _rule_py(latest: object, local: object, prerelease: bool,
             manual: bool, test_build: bool) -> str:
    if not latest:
        return "none"
    remote = _ver_tuple_py(latest)
    local_v = _ver_tuple_py(local)
    if remote == (0,):
        return "none"
    def trim(v: tuple[int, ...]) -> tuple[int, ...]:
        t = list(v)
        while len(t) > 1 and t[-1] == 0:
            t.pop()
        return tuple(t)
    if trim(remote) == trim(local_v):
        return "current"
    if remote < local_v:
        return "ahead"
    if prerelease and not manual:
        return "prerelease"
    if test_build:
        return "test"
    return "update"


def test_capability_and_old_dll_compat() -> None:
    check("native update: built core exposes the updater exports",
          rustcore.update_available(), rustcore.load_error())
    saved = rustcore._update_ready
    try:
        raw = object()
        got = rustcore._configure_update(raw)  # type: ignore[arg-type]
        check("native update: an old DLL without update exports degrades "
              "optionally instead of failing the load",
              got is False and rustcore.update_available() is False)
        check("native update: bridge calls refuse cleanly when unavailable",
              rustcore.update_ver_tuple("1.2.3") is None
              and rustcore.update_rule("1.2.3", "1.2.2", False, False, False)
              is None)
    finally:
        rustcore._update_ready = saved


def test_version_and_rule_parity() -> None:
    cases = [
        "v1.1.1", "1.1.1", "v1.2.0-beta", "1.2.0+build.42",
        "v1.2.0-beta.3+build.7", "1.2", "V2.0", "v1.2.20.150",
        "1.2.20.150+build.7", "garbage", "", "v", "v9.9.9evil",
        "v1.x", "1..2", " v1.3 ", "0", "v0.0.0", "1.2.3.4.5",
    ]
    ok = True
    detail = ""
    for text in cases:
        got = updatecheck.version_tuple(text)
        want = _ver_tuple_py(text)
        if got != want:
            ok = False
            detail = f"{text!r}: rust={got} py={want}"
            break
    check("native update: version tuple matches the Python reference", ok,
          detail)
    check("native update: App._ver_tuple serves the Rust tuple",
          appmod.App._ver_tuple("v1.2.20.150") == (1, 2, 20, 150)
          and appmod.App._ver_tuple("v9.9.9evil") == (0,))

    rules = [
        ("", "1.3.3", False, False, False),
        ("v1.3.3.0", "1.3.3", False, False, False),
        ("v0.9.0", "1.3.3", False, False, False),
        ("v9.0.0-beta", "1.3.3", True, False, False),
        ("v9.0.0-beta", "1.3.3", True, True, False),
        ("v9.0.0", "1.3.3", False, False, True),
        ("v9.0.0", "1.3.3", False, False, False),
        ("nightly", "1.3.3", False, False, False),
        ("v1.3.4", "1.3.3", True, False, False),
    ]
    ok = True
    detail = ""
    for latest, local, pre, manual, test_b in rules:
        got = updatecheck.update_rule(latest, local, pre, manual, test_b)
        want = _rule_py(latest, local, pre, manual, test_b)
        if got != want or got is None:
            ok = False
            detail = f"{latest!r}/{local}: rust={got} py={want}"
            break
    check("native update: update rule matches the Python reference", ok,
          detail)
    saved_ver = appmod.__version__
    try:
        appmod.__version__ = "1.3.3"
        check("native update: App._update_rule serves the Rust decision",
              appmod.App._update_rule("v9.0.0", False, manual=False,
                                      test_build=False) == "update"
              and appmod.App._update_rule("v1.3.3.0", False) == "current")
        appmod.__version__ = "1.3.3-dev"
        check("native update: dev builds still compare on the numeric quad",
              appmod.App._update_rule("v1.3.3", False) == "current"
              and appmod.App._update_rule("v1.4.0", False) == "update")
    finally:
        appmod.__version__ = saved_ver

    check("native update: Python fallback works when the bridge raises",
          updatecheck.update_rule("1.0.0", "0.9.0", False, False, False)
          is not None)
    with mock.patch.object(rustcore, "update_rule",
                           side_effect=RuntimeError("broken core")):
        check("native update: a raising rule bridge returns None for Python",
              updatecheck.update_rule("1.0.0", "0.9.0", False, False,
                                      False) is None)


def test_release_parity() -> None:
    repo = "o/r"
    base = f"https://github.com/{repo}/releases/download/v2.0.0"
    body = json.dumps({
        "tag_name": "v2.0.0",
        "html_url": f"https://github.com/{repo}/releases/tag/v2.0.0",
        "prerelease": False,
        "body": "notes",
        "assets": [
            {"name": "HookIP-Test_x64.exe",
             "browser_download_url": base + "/HookIP-Test_x64.exe"},
            {"name": "HookIP_x64.exe",
             "browser_download_url": base + "/HookIP_x64.exe?d=1"},
            {"name": "HookIP.exe",
             "browser_download_url": base + "/HookIP.exe"},
            {"name": "HookIP.exe.sha256",
             "browser_download_url": base + "/HookIP.exe.sha256"},
            {"name": "bad", "browser_download_url": "http://evil/x.exe"},
            None, "x", 42,
        ],
    })
    info = updatecheck.release_info(body, True, "AMD64", repo)
    py_asset, py_sha = appmod._pick_update_pair(
        json.loads(body)["assets"], "AMD64")
    check("native update: release parser matches Python asset pairing",
          isinstance(info, dict) and info.get("ok") is True
          and info.get("latest") == "v2.0.0"
          and info.get("asset") == py_asset
          and info.get("sha_asset") == py_sha
          and info.get("prerelease") is False,
          f"{info}")
    check("native update: sha derivation keeps query after .sha256",
          appmod._sha_url_for(base + "/HookIP_x64.exe?d=1")
          == base + "/HookIP_x64.exe.sha256?d=1")
    no_sha = json.dumps({
        "tag_name": "v2.0.0", "assets": [
            {"name": "HookIP_x64.exe",
             "browser_download_url": base + "/HookIP_x64.exe?d=1"}]})
    info2 = updatecheck.release_info(no_sha, False, "AMD64", repo)
    check("native update: derived checksum URL keeps the query suffix",
          isinstance(info2, dict)
          and info2.get("sha_asset")
          == base + "/HookIP_x64.exe.sha256?d=1", f"{info2}")

    # Manual array chooses the highest version, not an older pre-release
    # that happened to be created after a newer stable release.
    manual = json.dumps([
        {"tag_name": "v1.0.0-beta", "prerelease": True, "draft": False},
        {"tag_name": "v2.0.0", "prerelease": False, "draft": False},
        {"tag_name": "v3.0.0", "prerelease": False, "draft": True},
    ])
    info3 = updatecheck.release_info(manual, True, "AMD64", repo)
    check("native update: manual list picks the highest non-draft version",
          isinstance(info3, dict) and info3.get("latest") == "v2.0.0"
          and info3.get("prerelease") is False, f"{info3}")

    # Strict JSON field types: hostile/wrong-typed fields are ignored.
    hostile = json.dumps({
        "tag_name": 123, "prerelease": "false", "body": 7,
        "assets": "not-a-list", "html_url": "http://evil.example/x",
    })
    info4 = updatecheck.release_info(hostile, False, "AMD64", repo)
    check("native update: wrong-typed release fields fail closed",
          isinstance(info4, dict) and info4.get("latest") == ""
          and info4.get("prerelease") is False
          and info4.get("body") is None
          and info4.get("asset") is None
          and str(info4.get("url", "")).startswith(
              f"https://github.com/{repo}/releases"), f"{info4}")

    bad = updatecheck.release_info("{not json", False, "AMD64", repo)
    bom = updatecheck.release_info(
        "\ufeff" + json.dumps({"tag_name": "v1.0.0"}), False, "AMD64", repo)
    deep = updatecheck.release_info("[" * 100 + "]" * 100, False, "AMD64",
                                    repo)
    check("native update: malformed/BOM/deep JSON is reported, not accepted",
          isinstance(bad, dict) and bad.get("ok") is False
          and isinstance(bom, dict) and bom.get("ok") is False
          and isinstance(deep, dict) and deep.get("ok") is False,
          f"{bad} {bom} {deep}")

    arm = json.dumps({
        "tag_name": "v2.0.0", "assets": [
            {"name": "HookIP_x64.exe",
             "browser_download_url": base + "/HookIP_x64.exe"},
            {"name": "HookIP_ARM64.exe",
             "browser_download_url": base + "/HookIP_ARM64.exe"},
            {"name": "HookIP_ARM64.exe.sha256",
             "browser_download_url": base + "/HookIP_ARM64.exe.sha256"},
        ]})
    info5 = updatecheck.release_info(arm, False, "ARM64", repo)
    check("native update: ARM64 picks its own exe and checksum",
          isinstance(info5, dict)
          and str(info5.get("asset", "")).endswith("HookIP_ARM64.exe")
          and str(info5.get("sha_asset", "")).endswith(
              "HookIP_ARM64.exe.sha256"), f"{info5}")

    wrong = json.dumps({
        "tag_name": "v2.0.0", "assets": [
            {"name": "HookIP_x64.exe",
             "browser_download_url": base + "/HookIP_x64.exe"},
            {"name": "HookIP_x64.exe.sha256",
             "browser_download_url": base + "/HookIP_x64.exe.sha256"},
        ]})
    info6 = updatecheck.release_info(wrong, False, "ARM64", repo)
    check("native update: no cross-architecture fallback asset pair",
          isinstance(info6, dict) and info6.get("asset") is None,
          f"{info6}")


def test_native_dispatch_and_fallback() -> None:
    fake = _fake_app()
    seen: dict[str, object] = {}

    def fake_native(repo: str, manual: bool, arch: str, local_version: str,
                    test_build: bool, timeout_ms: int = 20000) -> dict:
        seen.update(repo=repo, manual=manual, arch=arch,
                    local_version=local_version, test_build=test_build,
                    timeout_ms=timeout_ms)
        return {
            "ok": True, "latest": "v99.0.0",
            "url": "https://github.com/o/r/releases/tag/v99.0.0",
            "offline": False,
            "asset": "https://github.com/o/r/releases/download/v99.0.0/HookIP.exe",
            "sha_asset": "https://github.com/o/r/releases/download/v99.0.0/HookIP.exe.sha256",
            "prerelease": False, "body": "notes", "http_error": None,
            "tls_note": None, "relay": True,
            "transport_error": None, "dns_failed": False,
            "fallback_python": False,
        }

    with mock.patch.object(updatecheck, "native_check", fake_native), \
            mock.patch.object(appmod.App, "_local_block_note",
                              staticmethod(lambda: None)):
        handled = appmod.App._update_worker_native(
            fake, 1, time.monotonic() + 15)
    check("native update: worker native path queues the 11-field result",
          handled is True and len(fake._ui_queue.items) == 1
          and fake._ui_queue.items[0][0] == "update"
          and len(fake._ui_queue.items[0][1]) == 11,
          str(fake._ui_queue.items)[:200])
    if fake._ui_queue.items:
        res = fake._ui_queue.items[0][1]
        check("native update: dispatched result carries generation metadata",
              isinstance(res, appmod._UpdateResult)
              and getattr(res, "_update_gen", None) == 1
              and res[0] == "v99.0.0" and res[2] is False
              and res[5] is False and fake._update_relay is True
              and fake._update_running is False,
              f"gen={getattr(res, '_update_gen', None)} relay="
              f"{getattr(fake, '_update_relay', None)}")
    _to = seen.get("timeout_ms")
    check("native update: dispatch passes repo/manual/arch/version/budget",
          seen.get("repo") == fake.UPDATE_REPO
          and seen.get("manual") is False
          and seen.get("test_build") is False
          and isinstance(_to, (int, float)) and int(_to) > 1000, str(seen))

    # Fallback flag hands the check to Python without queueing.
    fake2 = _fake_app()
    fb = dict(fake_native("", False, "", "", False))
    fb["fallback_python"] = True
    with mock.patch.object(updatecheck, "native_check",
                           lambda *a, **k: fb):
        handled2 = appmod.App._update_worker_native(
            fake2, 1, time.monotonic() + 15)
    check("native update: DNS failure fallback hands off to Python",
          handled2 is False and not fake2._ui_queue.items
          and fake2._update_running is True)

    # Stale generation drops the result.
    fake3 = _fake_app()
    fake3._update_gen = 2
    with mock.patch.object(updatecheck, "native_check", fake_native):
        handled3 = appmod.App._update_worker_native(
            fake3, 1, time.monotonic() + 15)
    check("native update: stale generation queues nothing",
          handled3 is True and not fake3._ui_queue.items)

    # Transport error maps through reach.classify; TLS has its own note.
    fake4 = _fake_app()
    terr = dict(fake_native("", False, "", "", False))
    terr.update(latest=None, url=None, offline=True, asset=None,
                sha_asset=None, relay=False,
                transport_error={"code": 12007,
                                 "message": "name not resolved (WinINet 12007)"})
    with mock.patch.object(updatecheck, "native_check",
                           lambda *a, **k: terr), \
            mock.patch.object(appmod.App, "_local_block_note",
                              staticmethod(lambda: None)):
        appmod.App._update_worker_native(fake4, 1, time.monotonic() + 15)
    note4 = fake4._ui_queue.items[0][1][10] if fake4._ui_queue.items else None
    check("native update: WinInet transport error becomes a reach note",
          isinstance(note4, dict) and bool(note4.get("kind"))
          and bool(note4.get("why")), str(note4))

    fake5 = _fake_app()
    tls = dict(fake_native("", False, "", "", False))
    tls.update(latest=None, url=None, offline=True, asset=None,
               sha_asset=None, relay=False,
               tls_note="certificate common name mismatch (WinInet 12038)",
               transport_error=None)
    with mock.patch.object(updatecheck, "native_check",
                           lambda *a, **k: tls):
        appmod.App._update_worker_native(fake5, 1, time.monotonic() + 15)
    res5 = fake5._ui_queue.items[0][1] if fake5._ui_queue.items else None
    check("native update: TLS failure keeps tls_note without net_note",
          res5 is not None and bool(res5[9]) and res5[10] is None,
          str(res5))

    # HOOKIP_UPDATE_NATIVE=0 must prevent any native fetch call.
    called: list[object] = []
    with mock.patch.dict(os.environ, {"HOOKIP_UPDATE_NATIVE": "0"}), \
            mock.patch.object(rustcore, "update_check",
                              lambda *a, **k: called.append(a)):
        got = updatecheck.native_check("o/r", False, "AMD64", "1.0", False)
    check("native update: env disable skips the native fetch entirely",
          got is None and not called)

    # Dispatch argument plumbing through updatecheck to rustcore.
    captured: dict[str, object] = {}

    def fake_rc(*a: object, **k: object) -> dict:
        captured["args"] = a
        return {"ok": True, "latest": "v1"}

    with mock.patch.dict(os.environ, {"HOOKIP_UPDATE_NATIVE": "1"}), \
            mock.patch.object(rustcore, "update_available", lambda: True), \
            mock.patch.object(rustcore, "update_check", fake_rc):
        got2 = updatecheck.native_check("o/r", True, "ARM64", "1.0", True,
                                        12345)
    check("native update: bridge forwards repo/manual/arch/version/flags",
          isinstance(got2, dict) and captured.get("args")
          == ("o/r", True, "ARM64", "1.0", True, 12345),
          str(captured.get("args")))


def test_result_generation_guard() -> None:
    fake = _fake_app()
    fake._update_gen = 5
    scheduled: list[object] = []
    fake._schedule_update_recheck = lambda ms=None: scheduled.append(ms)
    fake._update_running = True
    fake._update_timeout_aid = 99

    class _Root:
        def after_cancel(self, aid: object) -> None:
            scheduled.append(("cancel", aid))

    fake.root = _Root()
    appmod.App._update_result(
        fake, "v99.0.0", "https://github.com/o/r/releases/tag/v99.0.0",
        offline=False, asset=None, sha_asset=None, prerelease=False,
        _gen=4)
    check("native update: stale generation result touches no state",
          fake._update_running is True
          and fake._update_timeout_aid == 99
          and not scheduled and fake._dl_btn.text == "")


def test_direct_fetch_regressions() -> None:
    import http.client as _hc

    records: dict[str, Any] = {}

    class _Resp:
        def __init__(self, status: int, loc: str = "",
                     body: bytes = b"", explode: bool = False) -> None:
            self.status = status
            self.reason = "X"
            self.headers: dict[str, str] = {}
            self._loc = loc
            self._body = body
            self._explode = explode
            self.read_bytes = 0

        def getheader(self, name: str) -> str | None:
            if name.lower() == "location" and self._loc:
                return self._loc
            return None

        def read(self, n: int = -1) -> bytes:
            if self._explode:
                raise AssertionError("body must not be read")
            if n is None or n < 0:
                out = self._body
                self._body = b""
                return out
            out = self._body[:n]
            self._body = self._body[n:]
            self.read_bytes += len(out)
            return out

    class _Conn:
        def __init__(self, host: str, port: int, timeout: float = 0,
                     context: object = None) -> None:
            records.setdefault("hosts", []).append(host)
            self.status = int(records.get("next_status", 200))
            self.loc = str(records.get("next_loc", ""))
            self.body = records.get("next_body", b"ok")
            self.explode = bool(records.get("explode", False))
            self.closed = False

        def request(self, method: str, path: str,
                    headers: dict[str, str] | None = None) -> None:
            records.setdefault("paths", []).append(path)

        def getresponse(self) -> _Resp:
            body = self.body if isinstance(self.body, bytes) else b"ok"
            return _Resp(self.status, self.loc, body, self.explode)

        def close(self) -> None:
            self.closed = True

    def _direct(url: str, timeout: float = 3.0) -> Any:
        req = urllib.request.Request(url)
        with mock.patch.object(_hc, "HTTPSConnection", _Conn), \
                mock.patch.object(appmod.App, "_secure_ip_if_os_dns_fails",
                                  staticmethod(lambda host, cfg=None: "")):
            return appmod.App._update_fetch_direct(
                req, {"X-Test": "1"}, timeout, None)

    # Happy path with the minimal no-arg read fake still works.
    class _NoArgResp:
        status = 200
        reason = "OK"
        headers: dict[str, str] = {}

        def getheader(self, _n: str) -> None:
            return None

        def read(self) -> bytes:
            return b"ok"

    class _NoArgConn:
        def __init__(self, host: str, port: int, timeout: float = 0,
                     context: object = None) -> None:
            self.closed = False

        def request(self, method: str, path: str,
                    headers: dict[str, str] | None = None) -> None:
            return None

        def getresponse(self) -> _NoArgResp:
            return _NoArgResp()

        def close(self) -> None:
            self.closed = True

    with mock.patch.object(_hc, "HTTPSConnection", _NoArgConn), \
            mock.patch.object(appmod.App, "_secure_ip_if_os_dns_fails",
                              staticmethod(lambda host, cfg=None: "")):
        resp = appmod.App._update_fetch_direct(
            urllib.request.Request("https://github.com/x"), {}, 3, None)
    check("native update: direct fetch accepts a minimal read() response",
          resp.read() == b"ok")

    # Untrusted redirect is rejected before any second connection.
    records.clear()
    records.update(next_status=302, next_loc="http://evil.example/x")
    blocked = False
    try:
        _direct("https://github.com/x")
    except OSError:
        blocked = True
    check("native update: direct fetch refuses an http redirect before dial",
          blocked and records.get("hosts") == ["github.com"],
          f"blocked={blocked} hosts={records.get('hosts')}")

    # Error status is raised before reading an exploding body.
    records.clear()
    records.update(next_status=500, explode=True)
    got_http = False
    try:
        _direct("https://github.com/x")
    except urllib.error.HTTPError as exc:
        got_http = exc.code == 500
    check("native update: direct fetch checks status before reading body",
          got_http and records.get("hosts") == ["github.com"])

    # Oversized body is rejected without unbounded buffering.
    records.clear()
    records.update(next_status=200, next_body=b"x" * (2 * 1024 * 1024 + 64))
    too_big = False
    try:
        _direct("https://github.com/x")
    except OSError as exc:
        too_big = "too large" in str(exc)
    check("native update: direct fetch rejects an oversized body",
          too_big, str(too_big))

    # The local trust helper also refuses a non-https mirror redirect.
    resp_obj = types.SimpleNamespace(
        geturl=lambda: "http://gh-proxy.com/x",
        close=lambda: None)
    bad_relay = False
    try:
        appmod._check_final_url(resp_obj, "update", "gh-proxy.com")
    except OSError:
        bad_relay = True
    check("native update: relay host trust requires https",
          bad_relay)


def test_worker_tls_and_retry_regressions() -> None:
    # TLS wrapped in URLError must stay a TLS diagnosis and skip direct.
    fake = _fake_app()
    calls: list[str] = []

    def tls_urlopen(req: object, timeout: float | None = None) -> object:
        url = getattr(req, "full_url", str(req))
        calls.append(str(url))
        raise urllib.error.URLError(
            ssl.SSLCertVerificationError("certificate verify failed"))

    fake._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("direct retry must not run after a TLS failure"))
    with mock.patch.object(urllib.request, "urlopen", tls_urlopen), \
            mock.patch.object(urllib.request, "_opener", None):
        appmod.App._update_worker_impl(fake)
    res = fake._ui_queue.items[0][1] if fake._ui_queue.items else None
    check("native update: URLError-wrapped TLS is kept as tls_note",
          res is not None and bool(res[9]) and res[10] is None
          and bool(res[2]), str(res))

    # 403 on github.com (not api.github.com) retries direct; 403 on API does
    # not double-burn the rate limit.
    fake2 = _fake_app()
    fake2._update_manual = False
    direct_calls: list[str] = []

    class _R:
        def __init__(self, url: str, body: bytes) -> None:
            self._url = url
            self._body = body

        def geturl(self) -> str:
            return self._url

        def read(self, n: int = -1) -> bytes:
            return self._body[:n] if n >= 0 else self._body

        def __enter__(self) -> "_R":
            return self

        def __exit__(self, *a: object) -> None:
            return None

    _no_hdrs: Any = None

    def fake_urlopen(req: object, timeout: float | None = None) -> object:
        url = getattr(req, "full_url", str(req))
        if "api.github.com" in url:
            raise urllib.error.HTTPError(url, 403, "rate limit", _no_hdrs, None)
        if url.endswith("/releases/latest"):
            raise urllib.error.HTTPError(url, 403, "proxy refused", _no_hdrs,
                                         None)
        raise OSError("unexpected " + str(url))

    def fake_direct(req: object, *a: object, **k: object) -> _R:
        url = getattr(req, "full_url", str(req))
        direct_calls.append(url)
        return _R("https://github.com/o/r/releases/tag/v99.0.0",
                  b"release page")

    fake2._update_fetch_direct = fake_direct
    with mock.patch.object(urllib.request, "urlopen", fake_urlopen), \
            mock.patch.object(urllib.request, "_opener", None):
        appmod.App._update_worker_impl(fake2)
    res2 = fake2._ui_queue.items[0][1] if fake2._ui_queue.items else None
    check("native update: non-API 403 retries direct and finds the tag",
          res2 is not None and res2[0] == "v99.0.0" and res2[2] is False
          and any("releases/latest" in u for u in direct_calls),
          f"res={res2} direct={direct_calls}")

    # Non-string tag / non-bool prerelease are refused consistently.
    fake3 = _fake_app()
    bad_json = _R("https://api.github.com/x", json.dumps({
        "tag_name": 123, "prerelease": "false", "body": 7,
        "assets": []}).encode())
    def fake_urlopen3(req: object, timeout: float | None = None) -> object:
        url = getattr(req, "full_url", str(req))
        if "api.github.com" in url:
            return bad_json
        raise OSError("no fallback")
    fake3._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
        OSError("direct blocked"))
    with mock.patch.object(urllib.request, "urlopen", fake_urlopen3), \
            mock.patch.object(urllib.request, "_opener", None):
        appmod.App._update_worker_impl(fake3)
    res3 = fake3._ui_queue.items[0][1] if fake3._ui_queue.items else None
    check("native update: wrong-typed tag/prerelease are ignored by Python",
          res3 is not None and res3[0] == "" and res3[5] is False,
          str(res3))

    # Oversized API body takes the malformed path instead of buffering.
    fake4 = _fake_app()
    huge = _R("https://api.github.com/x", b"x" * (2 * 1024 * 1024 + 1))
    with mock.patch.object(urllib.request, "urlopen",
                           lambda req, timeout=None: huge), \
            mock.patch.object(urllib.request, "_opener", None):
        fake4._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
            OSError("direct blocked"))
        appmod.App._update_worker_impl(fake4)
    res4 = fake4._ui_queue.items[0][1] if fake4._ui_queue.items else None
    check("native update: oversized API body is rejected as malformed",
          res4 is not None and res4[7] == 0 and res4[0] in (None, ""),
          str(res4))

    # API 404 + fallback network failure must NOT be labelled private repo.
    def _worker_404(redirect_mode: str) -> Any:
        f = _fake_app()
        f._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
            OSError("direct blocked"))

        def fo(req: object, timeout: float | None = None) -> object:
            url = getattr(req, "full_url", str(req))
            if "api.github.com" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found",
                                             _no_hdrs, None)
            if url.endswith("/releases/latest"):
                if redirect_mode == "500":
                    raise urllib.error.HTTPError(url, 500, "Server Error",
                                                 _no_hdrs, None)
                if redirect_mode == "private":
                    raise urllib.error.HTTPError(url, 404, "Not Found",
                                                 _no_hdrs, None)
                return _R("https://github.com/o/r/releases", b"")
            raise OSError("mirror blocked")
        with mock.patch.object(urllib.request, "urlopen", fo), \
                mock.patch.object(urllib.request, "_opener", None):
            appmod.App._update_worker_impl(f)
        return f._ui_queue.items[0][1] if f._ui_queue.items else None

    r_net = _worker_404("500")
    r_empty = _worker_404("200")
    r_priv = _worker_404("private")
    check("native update: API 404 without a 404 fallback is not private repo",
          r_net is not None and r_net[7] is None
          and r_empty is not None and r_empty[7] is None,
          f"net={r_net} empty={r_empty}")
    check("native update: API 404 confirmed by github redirect keeps 404",
          r_priv is not None and r_priv[7] == 404, str(r_priv))


def test_updatecheck_source_contract() -> None:
    src = inspect.getsource(updatecheck)
    app_src = open(appmod.__file__, encoding="utf-8").read()
    check("native update: app routes the worker through updatecheck",
          "_update_worker_native" in app_src
          and "updatecheck.native_check" in app_src
          and "updatecheck.version_tuple" in app_src
          and "updatecheck.update_rule" in app_src)
    check("native update: the bridge module stays a thin fallback layer",
          "rustcore.update_check" in src
          and "rustcore.update_ver_tuple" in src
          and "return None" in src)


def main() -> int:
    test_capability_and_old_dll_compat()
    test_version_and_rule_parity()
    test_release_parity()
    # The battery's sitecustomize disables the native fetch by default; this
    # suite stubs updatecheck.native_check, so enable dispatch for this test.
    with mock.patch.dict(os.environ, {"HOOKIP_UPDATE_NATIVE": "1"}):
        test_native_dispatch_and_fallback()
    test_result_generation_guard()
    test_direct_fetch_regressions()
    test_worker_tls_and_retry_regressions()
    test_updatecheck_source_contract()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
