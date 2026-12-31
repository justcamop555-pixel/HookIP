"""Tests for the update checker's version comparison (offline, no Tk).
Run: python tests/test_update.py"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# This legacy suite drives the pure-Python worker (mocked urllib/HTTPConnection).
# Force that fallback so no mocked-urllib test can ever reach WinInet; the Rust
# engine has its own parity and dispatch tests in test_update_native.py.
os.environ["HOOKIP_UPDATE_NATIVE"] = "0"

from hookip import app as appmod  # noqa: E402

RESULTS = []


def check(name, cond, extra: object = ""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)


vt = appmod.App._ver_tuple
cases = [
    ("v1.1.1", (1, 1, 1)),
    ("1.1.1", (1, 1, 1)),
    ("v1.2.0-beta", (1, 2, 0)),
    ("1.2.0+build.42", (1, 2, 0)),          # build-ID suffix must not crash
    ("v1.2.0-beta.3+build.7", (1, 2, 0)),   # both suffixes at once
    ("1.2", (1, 2, 0)),                     # short tag padded
    ("V2.0", (2, 0, 0)),
    ("v1.2.20.150", (1, 2, 20, 150)),  # 4-part build tag
    ("1.2.20.150+build.7", (1, 2, 20, 150)),
    ("garbage", (0,)),                      # unparseable never claims newer
    ("", (0,)),
]
for s, want in cases:
    got = vt(s)
    check(f"_ver_tuple({s!r})", got == want, f"got {got}, want {want}")

# ordering logic used by _update_result
local_ahead = vt("1.2.0+build.5") > vt("1.1.1")
check("local build ahead of GitHub is detected", local_ahead)
check("no downgrade offer for equal versions",
      not (vt("1.1.1") > vt("1.1.1+build.9")))
check("real update still detected",
      vt("1.2.0") > vt("1.1.1+build.9"))
check("four-part build tag compares newer than its base release",
      vt("1.2.20.150") > vt("1.2.20"), "")

# CHANNEL ORDERING: a -dev build must sort below its own stable release,
# or the updater keeps offering (and one-click installing) a downgrade.
vk = appmod.App._ver_key
check("dev build sorts below its stable release",
      vk("v1.2.21-dev") < vk("1.2.21"), f"{vk('v1.2.21-dev')} {vk('1.2.21')}")
check("dev build above the previous stable release",
      vk("1.2.22-dev") > vk("1.2.21"), "")
check("stable build unaffected by the channel suffix",
      vk("1.2.21") == vt("1.2.21") + (1,), "")
check("unparseable version never claims newer through _ver_key",
      vk("garbage") == (0,) and not vk("garbage") > vk("0.0.1"), "")

# ---- update-flow: download ownership, same-name auto-install ----------
import types
from typing import Any
from unittest import mock as _mock


class _FakeBtn:
    def __init__(self):
        self.text = ""
        self.state = ""
        self.command = None
        self.packed = True

    def configure(self, **kw):
        self.text = kw.get("text", self.text)
        self.state = kw.get("state", self.state)
        self.command = kw.get("command", self.command)

    def pack_forget(self):
        self.packed = False

    def pack(self, **kw):
        self.packed = True

    def winfo_manager(self):
        # _set_dl_btn_visible asks for the REAL placement: a stub without
        # this method raised AttributeError, which _update_result's
        # TclError/RuntimeError/AttributeError guard swallowed - so the
        # recheck (armed AFTER that call) never ran in any test here, and
        # three checks failed for a reason that had nothing to do with
        # the code under test.
        return "pack" if self.packed else ""


class _Queue(list):
    """list that answers .put like a queue.Queue (threads push dicts/tuples)."""
    def put(self, item):
        self.append(item)


def _newer_than_local():
    """A tag that really IS newer than this build (version-relative).

    Hardcoded "v1.2.99" fixtures went STALE the moment the app reached
    v1.3: the rule classifies an older tag as "ahead" (rule 8: installed
    builds are never downgraded), so the test asserted behavior the app
    is not supposed to have. The fixture is derived from __version__ now.
    """
    parts = [int(x) for x in
             appmod.__version__.lstrip("vV").split("+", 1)[0]
             .split("-", 1)[0].split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    a, b, c = parts
    return f"v{a}.{b}.{c + 99}"


def _newer_is_older():
    """True when the local build is already past the fixture."""
    return appmod.App._ver_tuple(_newer_than_local()) < \
        appmod.App._ver_tuple(appmod.__version__)

def make_fake_app(frozen=False) -> Any:
    q = _Queue()
    return types.SimpleNamespace(
        root=types.SimpleNamespace(after=lambda *a, **k: None),
        # THE REAL VERSION PARSER, on every fake: `_update_result` compares
        # the tag with `self._ver_tuple` to reach its verdict (per call),
        # and a fake without it raised inside the method's broad guard -
        # the release was announced on the label and never bound.
        _ver_tuple=appmod.App._ver_tuple,
        on_close=lambda *a, **k: None,
        # it. A stub missing the two branch helpers below made the FIRST
        # statement of the "update available" branch raise AttributeError
        # (self._set_pill), which _update_result's TclError/RuntimeError/
        # AttributeError guard swallowed - so the asset URL was never bound
        # and six checks failed against a fake that could not reach the
        # code they test (1c reported "None != new release", and the stale
        # binding was never cleared on any branch).
        _set_dl_btn_visible=lambda vis: None,
        _set_pill=lambda *a, **k: None,
        _dl_btn=_FakeBtn(), update_label=_FakeBtn(), update_pill=_FakeBtn(),
        _dl_btn_packed=False, _downloading=False, _installing=False,
        _pending_ver="v1.2.1", _update_manual=False,
        _update_running=True, _update_url=None, _update_body="",
        # THE ATTRIBUTE EVERY UPDATE RESULT BINDS. _update_result sets
        # _update_asset_url on every adopting path, and a fake without
        # it made the suite die with AttributeError (no summary at all)
        # instead of reading "None != new release".
        _update_asset_url=None, _update_sha_url=None,
        _downloaded_path=None,
        _download_update=lambda *a, **k: None,
        _update_worker=lambda *a, **k: None,
        _download_worker=lambda *a, **k: None,
        _ui_queue=q, _schedule_update_recheck=lambda ms=None: q.append(("recheck", ms)),
        log=types.SimpleNamespace(
            debug=lambda *a, **k: None, ok=lambda *a, **k: None,
            warn=lambda *a, **k: None, error=lambda *a, **k: None,
            info=lambda *a, **k: None))


# 1. a running download OWNS the button: a concurrent check result must
#    not rebind or hide it (the reported 'check interrupts download' bug)
app = make_fake_app()
app._downloading = True
app._dl_btn.configure(state="disabled", text="downloading… 3.0 MB")
appmod.App._update_result(app, None, None, offline=True, http_error=429)
check("check-during-download leaves the button owned by the download",
      app._dl_btn.text == "downloading… 3.0 MB" and app._dl_btn.state == "disabled",
      f"text={app._dl_btn.text!r} state={app._dl_btn.state!r}")

# 1b. a check DURING a download must not rebind the checksum sources:
#     the in-flight file was verified against the NEW release's checksum
#     and a good download was deleted as a false mismatch
app1b = make_fake_app()
app1b._downloading = True
app1b._update_sha_url = "https://github.com/old/HookIP.exe.sha256"
app1b._update_sha_pre = "a" * 64
app1b._update_body = "old notes"
app1b._update_asset_url = "https://github.com/old/HookIP.exe"
app1b._ver_tuple = appmod.App._ver_tuple   # the REAL version parser
with _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    # a tag that really IS newer (a hardcoded "v1.2.99" fixture went stale
    # at v1.3: the rule classifies an older tag as "ahead", so the check
    # asserted a download binding its own branch never produces)
    appmod.App._update_result(app1b, _newer_than_local(), "u",
                              asset="https://github.com/new/HookIP.exe",
                              sha_asset="https://github.com/new/HookIP.exe.sha256",
                              sha_pre="b" * 64, body="new notes")
check("check-during-download does NOT rebind checksum sources",
      app1b._update_sha_url == "https://github.com/old/HookIP.exe.sha256"
      and app1b._update_sha_pre == "a" * 64
      and app1b._update_asset_url == "https://github.com/old/HookIP.exe"
      and app1b._update_body == "old notes"
      and app1b._pending_ver == "v1.2.1",
      f"{app1b._update_sha_url} {app1b._pending_ver}")
# with NO download running the same result rebinds normally
app1c = make_fake_app()
app1c._ver_tuple = appmod.App._ver_tuple
with _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _newer = _newer_than_local()
    appmod.App._update_result(app1c, _newer, "u", asset="https://github.com/new/HookIP.exe",
                              sha_asset="https://github.com/new/HookIP.exe.sha256",
                              sha_pre="b" * 64, body="new notes")
check("without a download the new release state is adopted",
      app1c._update_asset_url == "https://github.com/new/HookIP.exe"
      and app1c._pending_ver == _newer, str(app1c._pending_ver))

# 1d. a TEST build never offers the one-click download (the frozen
#     install path would run the stable exe under the -Test file name,
#     carrying the [TEST] title marker with the wrong icon story)
app1d = make_fake_app()
app1d._update_asset_url = "stale"
app1d._ver_tuple = appmod.App._ver_tuple
with _mock.patch.object(appmod, "_test_build", lambda: True), \
     _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._update_result(app1d, _newer, "u",
                              asset="https://github.com/new/HookIP.exe",
                              sha_asset="https://github.com/new/HookIP.exe.sha256",
                              sha_pre="b" * 64, body="notes")
check("test build: asset URL cleared, no self-update",
      app1d._update_asset_url is None,
      f"{app1d._update_asset_url} pending={app1d._pending_ver}")
# and a direct _download_update call on a test build is refused too
app1e = make_fake_app()
app1e._update_asset_url = "https://github.com/new/HookIP.exe"
_dl_flags = []
app1e.log = types.SimpleNamespace(
    debug=lambda *a, **k: None, ok=lambda *a, **k: None,
    warn=lambda *a, **k: _dl_flags.append("warn"), error=lambda *a, **k: None)
with _mock.patch.object(appmod, "_test_build", lambda: True):
    appmod.App._download_update(app1e)
check("test build: direct download refused, flag untouched",
      app1e._downloading is False, str(app1e._downloading))

# 2. dl_done(False): download flag cleared, button back to Download
app2 = make_fake_app()
app2._downloading = True
appmod.App._handle_dl_done(app2, False)
check("failed download clears the _downloading flag",
      app2._downloading is False)
check("failed download restores the Download button",
      "⬇ Download" in app2._dl_btn.text and app2._dl_btn.state == "normal",
      app2._dl_btn.text)

# 3. dl_done(True) on a frozen build schedules the AUTO-install (no
#    manual step, no second app)
import os
import tempfile
import shutil

app3 = make_fake_app()
app3._downloading = True
_dest3 = os.path.join(tempfile.mkdtemp(), "HookIP.exe.new")
open(_dest3, "wb").write(b"NEW-BYTES")
app3._downloaded_path = _dest3
with _mock.patch.object(appmod.sys, "frozen", True, create=True):
    appmod.App._handle_dl_done(app3, True)
check("verified download schedules auto-install on a frozen build",
      ("auto_install", ()) in app3._ui_queue, str(app3._ui_queue))
check("button shows installing…", app3._dl_btn.text == "installing…")

# 4. the same-name swap: running exe renamed to .old, the verified
#    download takes its EXACT name, waiter relaunches HookIP.exe
d = tempfile.mkdtemp()
try:
    exe = os.path.join(d, "HookIP.exe")
    dest = os.path.join(d, "HookIP.exe.new")
    open(exe, "wb").write(b"OLD-BYTES")
    open(dest, "wb").write(b"NEW-BYTES")
    app4 = make_fake_app()
    app4._downloaded_path = dest
    spawned = []
    after_calls = []
    with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
         _mock.patch.object(appmod.sys, "executable", exe), \
         _mock.patch.object(appmod.os, "getpid", lambda: 4242), \
         _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None), \
         _mock.patch.object(appmod.subprocess, "Popen",
                            lambda args, **k: spawned.append(args) or None), \
         _mock.patch.object(appmod.tk, "TclError", RuntimeError):
        app4.root = types.SimpleNamespace(
            after=lambda ms, fn: after_calls.append((ms, fn)))
        appmod.App._install_downloaded(app4, auto=True)
    check("same-name swap: running exe now holds the NEW bytes",
          open(exe, "rb").read() == b"NEW-BYTES")
    _olds = [n for n in os.listdir(d)
             if n.startswith("HookIP.exe.old")]
    check("previous version preserved as a unique .old backup",
          len(_olds) == 1
          and open(os.path.join(d, _olds[0]), "rb").read()
          == b"OLD-BYTES", str(_olds))
    check("download file consumed (no second copy)",
          not os.path.isfile(dest))
    check("waiter waits for the REAL pid then starts HookIP.exe",
          bool(spawned) and "Wait-Process -Id 4242" in " ".join(spawned[0])
          and "HookIP.exe" in " ".join(spawned[0]), str(spawned))
    check("app closes itself after scheduling the install",
          bool(after_calls), str(after_calls))

    # 5. a FAILED swap must put the RUNNING exe back (the old flow left
    #    HookIP.exe renamed away and the shortcut broken)
    os.remove(exe + ".old") if os.path.exists(exe + ".old") else None
    open(exe, "wb").write(b"OLD2")
    os.remove(dest) if os.path.exists(dest) else None
    open(dest, "wb").write(b"NEW2")
    app5 = make_fake_app()
    app5._downloaded_path = dest
    real_replace5 = appmod.os.replace
    def failing_replace(a, b):
        # the first move (exe -> .old) succeeds, the swap of the download
        # into place fails, so the rollback (old -> exe) must REALLY run
        # (the old test failed EVERY replace, so exe was never moved and
        # the "restores the exe" assertion passed vacuously)
        if os.path.normcase(os.path.abspath(str(a))) == \
                os.path.normcase(os.path.abspath(dest)):
            raise OSError("locked")
        return real_replace5(a, b)
    with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
         _mock.patch.object(appmod.sys, "executable", exe), \
         _mock.patch.object(appmod.os, "replace", failing_replace), \
         _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        appmod.App._install_downloaded(app5, auto=True)
    check("failed swap restores the running exe",
          open(exe, "rb").read() == b"OLD2", open(exe, "rb").read())
    check("failed swap keeps the verified download for a manual retry",
          os.path.isfile(dest))
    check("failed swap clears the _installing guard",
          app5._installing is False)
    check("failed swap re-enables the button for a retry",
          app5._dl_btn.state == "normal"
          and app5._dl_btn.text == "▶ Install now",
          f"{app5._dl_btn.state!r} {app5._dl_btn.text!r}")
    check("failed swap names the failure in the label",
          "install failed" in str(app5.update_label.text),
          str(app5.update_label.text))
finally:
    shutil.rmtree(d, ignore_errors=True)
check("beta tag does not beat newer stable",
      not (vt("1.1.9-beta") > vt("1.2.0")))



# ---- checksum-source fallbacks (the 'No checksum could be obtained' ----
#      toast root cause) --------------------------------------------------
import io as _io2
import urllib.request as _urlreq
def test_sha_pre_fallback_chain():
    """_download_worker checksum chain: .sha256 asset -> check-time
    pre-fetched sha (github.com, API-rate-limit-proof) -> release notes.
    The middle source is what fixed the repeated 'No checksum could be
    obtained' refusals when the API was rate-limited."""
    got_ok = []
    import hashlib as _hl
    payload = b'PRE-FETCH-SHA-TEST' * 50
    sha = _hl.sha256(payload).hexdigest()
    d = tempfile.mkdtemp()
    app = make_fake_app()
    app._update_body = ""              # notes carry no sha either
    app._downloaded_ok = False
    app._dl_progress = lambda *a, **k: None
    app.log = types.SimpleNamespace(
        debug=lambda *a, **k: None, warn=lambda *a, **k: None,
        error=lambda *a, **k: None, info=lambda *a, **k: None,
        ok=lambda *a, **k: got_ok.append(a[0]))
    app._update_asset_url = ("https://github.com/r/HookIP/releases/download/"
                             "v9.9.9/HookIP.exe")
    app._update_sha_url = None         # asset fetch will find nothing
    app._update_sha_pre = sha          # the NEW middle source
    app._pending_ver = "v9.9.9"
    exe = os.path.join(d, 'HookIP.exe')

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if url.endswith(".sha256"):
            raise OSError("checksum asset unreachable (rate-limited CDN)")
        return _io2.BytesIO(payload)

    with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
         _mock.patch.object(appmod, "_UPDATE_GUARD_TEST_BYPASS", True), \
         _mock.patch.object(appmod.sys, "executable", exe), \
         _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
         _mock.patch.object(_urlreq, "build_opener",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("x"))):
        appmod.App._download_worker(app, 'https://github.com/r/HookIP/releases/'
                                    'download/v9.9.9/HookIP.exe')
    newexe = os.path.join(d, 'HookIP.exe.new')
    check("a cached checksum verifies the download when the asset is down",
          os.path.isfile(newexe) and open(newexe, 'rb').read() == payload,
          "download refused" if not os.path.isfile(newexe) else "ok")
    # the verify log names the source
    check("checksum source logged as a previously cached checksum",
          any("cached checksum" in m for m in got_ok), str(got_ok))


def test_empty_cached_checksum_cannot_bypass_verification():
    """A blank/malformed cached digest must not count as a checksum source:
    it used to pass `is not None`, skip the notes and download-time re-probe
    sources AND the final hash comparison, and write the download UNVERIFIED."""
    captured = []
    d = tempfile.mkdtemp()
    try:
        app = make_fake_app()
        app._update_body = ""
        app._downloaded_ok = False
        app._dl_progress = lambda *a, **k: None
        app._ui_queue = types.SimpleNamespace(
            put=lambda item: captured.append(item))
        app.log = types.SimpleNamespace(
            debug=lambda *a, **k: None, warn=lambda *a, **k: None,
            error=lambda *a, **k: None, info=lambda *a, **k: None,
            ok=lambda *a, **k: None)
        app._update_asset_url = ("https://github.com/r/HookIP/releases/"
                                 "download/v9.9.9/HookIP.exe")
        app._update_sha_url = None
        app._update_sha_pre = ""          # blank, NOT a checksum
        app._pending_ver = "v9.9.9"
        exe = os.path.join(d, 'HookIP.exe')
        payload = b'UNVERIFIED-SHOULD-BE-REFUSED' * 20

        def fake_urlopen(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith(".sha256"):
                raise OSError("checksum asset unreachable")
            return _io2.BytesIO(payload)

        with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
             _mock.patch.object(appmod.sys, "executable", exe), \
             _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
             _mock.patch.object(_urlreq, "build_opener",
                                lambda *a, **k: (_ for _ in ()).throw(
                                    OSError("x"))):
            appmod.App._download_worker(
                app, 'https://github.com/r/HookIP/releases/download/'
                'v9.9.9/HookIP.exe')
        newexe = os.path.join(d, 'HookIP.exe.new')
        check("blank cached checksum cannot install an unverified download",
              not os.path.isfile(newexe)
              and any(it[0] == "dl_done" and it[1] == (False,)
                      for it in captured),
              f"file={os.path.isfile(newexe)} queue={captured!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_update_requests_bypass_proxy_caches():
    """A work/corporate proxy caches releases/latest and the API JSON.

    The user report: an ETHERNET connection at work never saw a new
    release, while the browser did - the proxy kept answering with the
    old cached JSON because the request carried no cache directives.
    Every update request (API, redirect fallback, download) must send
    Cache-Control: no-cache / Pragma: no-cache.
    """
    seen = []

    def fake_urlopen(req, timeout=None):
        hdrs = dict(getattr(req, "headers", {}) or {})
        seen.append(hdrs)
        raise OSError("stop here")

    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._update_gen = 0
    with _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
            _mock.patch.object(_urlreq, "build_opener",
                               lambda *a, **k: (_ for _ in ()).throw(
                                   OSError("no direct path"))):
        try:
            appmod.App._update_worker_impl(app)
        except Exception:      # noqa: BLE001 - the worker reports via queue
            pass
    _blob = " ".join(" ".join(f"{k}:{v}" for k, v in h.items())
                     for h in seen).lower()
    check("update: requests revalidate through a proxy cache",
          seen and "no-cache" in _blob and "pragma" in _blob,
          str(seen[:1]))
    import inspect as _insp
    _src_dl = _insp.getsource(appmod.App._download_worker)
    check("update: the download does not accept a cached asset",
          "no-cache" in _src_dl and "Pragma" in _src_dl, "")

def test_worker_redirect_populates_checksum_sources():
    """API rate-limited (403) -> the releases/latest redirect still finds
    the tag. The check reads NO checksum (it is a version read, one extra
    fetch was the old violation): asset/sha_asset URLs are derived
    locally from the tag and the .sha256 is fetched only after Download."""
    import urllib.error as _uerr

    class _RateLimitError(_uerr.HTTPError):
        """Mimics the 403 the rate-limited API returns (an HTTPError
        subclass so _update_worker's except branch catches it)."""
        def __init__(self, url):
            # hdrs=None is what the real API 403 looks like; the checker
            # wants a Message — the fake deliberately passes None
            hdrs: Any = None   # real API 403 ships no headers; checker wants a Message
            super().__init__(url, 403, "API rate limit exceeded", hdrs, None)

    sha_line = ("ab" * 32) + "  HookIP.exe" + chr(10)

    seen_urls = []

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        seen_urls.append(url)
        if "api.github.com" in url:
            raise _RateLimitError(url)
        class R:
            def __init__(self, u): self._u = u
            def geturl(self): return self._u
            def read(self, n=-1): return sha_line.encode()
            def __enter__(self): return self
            def __exit__(self, *a): return None
        if url.endswith("/releases/latest"):
            return R("https://github.com/justcamop555-pixel/HookIP/"
                     "releases/tag/v9.9.9")
        return R(url)

    captured = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(put=lambda item: captured.append(item))
    with _mock.patch.object(_urlreq, "urlopen", fake_urlopen),          _mock.patch.object(_urlreq, "build_opener",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("direct blocked"))):
        appmod.App._update_worker(app)
    kinds = [k for k, _a in captured]
    check("worker emitted one update result", kinds == ["update"], str(kinds))
    if len(captured[0][1]) != 11:
        check("worker result carries the reach diagnosis (11 fields)", False,
              f"{len(captured[0][1])} fields: the UI queue outside "
              "_update_result must carry net_note too")
        return
    (_latest, _url, _off, _asset, _sha_asset, _pre, _body,
     _herr, sha_pre, _tls, _note) = captured[0][1]
    check("rate-limited check still resolves the tag",
          _latest == "v9.9.9" and _off is False, f"{_latest} off={_off}")
    check("check derives the .sha256 URL without fetching it",
          sha_pre is None and _sha_asset and _sha_asset.endswith(
              "v9.9.9/HookIP.exe.sha256"),
          f"pre={str(sha_pre)[:12]}… asset={_sha_asset}")
    check("check made no .sha256 network request",
          not any(".sha256" in u for u in seen_urls), str(seen_urls))
    check("exe asset derived from the .sha256 asset name",
          _asset and _asset.endswith("v9.9.9/HookIP.exe"), str(_asset))
    # THE REASON MUST SURVIVE THE HOP. api.github.com raised OSError here
    # and the fallback still found the tag, so there is NO reason to report
    # (nothing is blocking the user) - but a check that silently dropped the
    # slot would make the UI unable to name a cause ever again.
    check("worker result still carries the diagnosis SLOT (net_note)",
          _note is None or isinstance(_note, dict), repr(_note))


def test_worker_redirect_no_releases_not_a_bogus_tag():
    """Regression: a repo with NO releases redirects /releases/latest to
    the PLAIN releases page (no '/tag/' in the final URL) — the old rsplit
    returned the WHOLE URL as the 'tag', so the verdict compared against a
    URL string and said 'build ahead of GitHub' nonsense."""
    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            raise OSError("api blocked")
        class R:
            def __init__(self, u): self._u = u
            def geturl(self): return self._u
            def read(self, n=-1): return b"{}"
            def __enter__(self): return self
            def __exit__(self, *a): return None
        if url.endswith("/releases/latest"):
            # the no-releases redirect: plain releases page
            return R("https://github.com/justcamop555-pixel/HookIP/releases")
        return R(url)

    captured = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(put=lambda item: captured.append(item))
    app._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
        OSError("direct blocked"))
    with _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
         _mock.patch.object(_urlreq, "build_opener",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("direct blocked"))):
        appmod.App._update_worker(app)
    _vals = captured[0][1] if captured else ()
    ok10 = len(_vals) == 11
    if ok10:
        (_latest, _url, _off, _a, _s, _p, _b, _herr, _pre,
         _tls, _note) = _vals
    else:
        _latest, _off, _a, _s = None, None, None, None
    check("no-releases redirect is NOT mistaken for a tag",
          ok10 and _latest is None and _off is True
          and _a is None and _s is None, f"latest={_latest!r} off={_off!r}")


# the worker-death net: the finally in _update_worker clears the flag
# even when the worker body raises (a fake-worker run can't exercise the
# real body's finally, so the guard is pinned at source level)
import inspect as _inspect
def test_worker_has_finally_net():
    _src_w = _inspect.getsource(appmod.App._update_worker)
    check("_update_worker clears _update_running in a finally",
          "finally:" in _src_w
          and "self._update_running = False" in _src_w, _src_w[-400:])

test_worker_has_finally_net()


def test_check_updates_thread_start_failure_clears_flag():
    """'can't start new thread' on a loaded machine left the check flag
    stuck True forever too."""
    app = make_fake_app()
    app._update_running = False
    app.log = types.SimpleNamespace(
        debug=lambda *a, **k: None, ok=lambda *a, **k: None,
        warn=lambda *a, **k: None, error=lambda *a, **k: None,
        info=lambda *a, **k: None)
    real_thread = appmod.threading.Thread
    def dead_thread(*a, **k):
        raise RuntimeError("can't start new thread")
    with _mock.patch.object(appmod.threading, "Thread", dead_thread):
        appmod.App.check_updates(app, manual=True)
    check("thread-start failure clears the check flag",
          app._update_running is False, str(app._update_running))
    # the watchdog armed for the failed start must not linger: it would
    # later fail an unrelated in-flight check
    _aid = getattr(app, "_update_timeout_aid", None)
    check("thread-start failure does not leave a stale watchdog",
          _aid is None or _aid not in app._after_ids, str(_aid))


test_check_updates_thread_start_failure_clears_flag()


def test_update_timeout_watchdog_clears_checking():
    """A DNS/proxy hang can outlive the worker's deadline; the 25 s
    main-thread watchdog must clear 'checking…' and _update_running so the
    next click is not answered with 'already running'."""
    app = make_fake_app()
    app._update_running = True
    warns = []
    app.log = types.SimpleNamespace(
        debug=lambda *a, **k: None, ok=lambda *a, **k: None,
        warn=lambda *a, **k: warns.append(a[0] if a else ""),
        error=lambda *a, **k: None, info=lambda *a, **k: None)
    appmod.App._update_timeout(app)
    check("update timeout: clears the running flag",
          app._update_running is False, str(app._update_running))
    check("update timeout: leaves a visible failure message",
          "timed out" in str(app.update_label.text), app.update_label.text)
    check("update timeout: warns without raising",
          bool(warns) and "timed out" in warns[0], str(warns))

    # a missing lazy-Settings label must not crash a late result out of the
    # UI pump (the old AttributeError left the row on checking forever)
    missing = make_fake_app()
    del missing.update_label
    try:
        appmod.App._update_result(missing, None, None, offline=True,
                                  http_error=0)
        ok = True
    except Exception as exc:  # noqa: BLE001
        ok = False
        print("missing-label error:", repr(exc))
    check("update result with missing label: no crash", ok)


test_update_timeout_watchdog_clears_checking()


def test_stale_update_worker_cannot_clear_new_check():
    """A timed-out worker can finish after a NEW check started. Its finally
    must not clear the new check's _update_running (generation guard)."""
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._update_gen = 0
    app._update_running = True
    import urllib.request as _urlreq2

    def fake_urlopen(*a, **k):
        app._update_gen = 1          # a newer check started meanwhile
        raise OSError("blocked")

    with _mock.patch.object(_urlreq2, "urlopen", fake_urlopen):
        appmod.App._update_worker(app)
    check("update generation: stale worker cannot clear the new flag",
          app._update_running is True, str(app._update_running))


test_stale_update_worker_cannot_clear_new_check()


def test_update_worker_exception_reports_fast_failure():
    """An unexpected body exception must not leave 'checking…' for 25 s:
    the wrapper clears the flag and queues a failure result immediately."""
    app = make_fake_app()
    app._update_gen = 1
    app._update_running = True
    app._ui_queue = _Queue()
    errors = []
    app.log = types.SimpleNamespace(
        debug=lambda *a, **k: None, ok=lambda *a, **k: None,
        warn=lambda *a, **k: None, info=lambda *a, **k: None,
        error=lambda *a, **k: errors.append(a[0] if a else ""))
    app._update_worker_impl = lambda: (_ for _ in ()).throw(
        RuntimeError("worker boom"))
    appmod.App._update_worker(app)
    check("update worker exception: flag cleared immediately",
          app._update_running is False, str(app._update_running))
    check("update worker exception: failure result queued",
          app._ui_queue and app._ui_queue[0][0] == "update"
          and app._ui_queue[0][1][0] is None
          and app._ui_queue[0][1][2] is True, str(app._ui_queue))
    check("update worker exception: logged", bool(errors), str(errors))


test_update_worker_exception_reports_fast_failure()


def test_download_update_thread_start_failure_clears_flag():
    """Same trap on the download side: the button used to stick on
    'downloading…' forever with no dl_done ever arriving."""
    app = make_fake_app()
    app._update_asset_url = "https://github.com/r/HookIP.exe"
    app._downloading = False
    app.log = types.SimpleNamespace(
        debug=lambda *a, **k: None, ok=lambda *a, **k: None,
        warn=lambda *a, **k: None, error=lambda *a, **k: None,
        info=lambda *a, **k: None)
    def dead_thread(*a, **k):
        raise RuntimeError("can't start new thread")
    with _mock.patch.object(appmod.threading, "Thread", dead_thread):
        appmod.App._download_update(app)
    check("download thread-start failure clears _downloading",
          app._downloading is False and app._dl_btn.state == "normal",
          f"{app._downloading} {app._dl_btn.state}")


test_download_update_thread_start_failure_clears_flag()



def test_worker_asset_sha_pairing():
    """A mixed asset set must not pair an exe with a DIFFERENT file's
    checksum (the download would verify against the wrong hash and a
    GOOD file would be deleted as a false mismatch)."""
    import json as _json

    def api_response(assets):
        data = _json.dumps({
            "tag_name": "v2.0.0", "html_url": "https://github.com/r/releases/tag/v2.0.0",
            "prerelease": False, "body": "notes",
            "assets": [{"name": n, "browser_download_url":
                        f"https://github.com/r/releases/download/v2.0.0/{n}"}
                       for n in assets]}).encode()
        class R:
            def read(self, n=-1): return data
            def __enter__(self): return self
            def __exit__(self, *a): return None
        return R()

    def run_with(assets, sha_file=None):
        sha_line = ("cd" * 32) + "  " + (sha_file or "HookIP.exe") + chr(10)
        def fake_urlopen(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith(".sha256"):
                class S:
                    def read(self, n=-1): return sha_line.encode()
                    def __enter__(self): return self
                    def __exit__(self, *a): return None
                return S()
            return api_response(assets)
        captured = []
        app = make_fake_app()
        app.UPDATE_REPO = appmod.App.UPDATE_REPO
        app._ui_queue = types.SimpleNamespace(put=lambda item: captured.append(item))
        with _mock.patch.object(_urlreq, "urlopen", fake_urlopen),              _mock.patch.object(_urlreq, "build_opener",
                                lambda *a, **k: (_ for _ in ()).throw(OSError("x"))):
            appmod.App._update_worker(app)
        # (latest, url, off, asset, sha_asset, pre, body, err, sha_pre, tls)
        return captured[0][1]

    # mixed set with a matching exe present: re-paired to the matching exe
    (l, u, off, a, sa, pre, b, e, sp, _tls, _nn) = run_with(
        ["HookIP.exe", "HookIP_x64.exe", "HookIP_x64.exe.sha256"])
    check("mixed assets re-paired exe with ITS checksum",
          a and a.endswith("v2.0.0/HookIP_x64.exe") and
          sa.endswith("v2.0.0/HookIP_x64.exe.sha256"),
          f"asset={a}")
    # mixed set with NO matching exe: fail closed (no one-click download)
    (l, u, off, a, sa, pre, b, e, sp, _tls, _nn) = run_with(
        ["HookIP.exe", "HookIP_x64.exe.sha256"])
    check("no exe matching the published checksum -> no download button",
          a is None and sa.endswith("HookIP_x64.exe.sha256"), f"asset={a}")
    # consistent set untouched
    (l, u, off, a, sa, pre, b, e, sp, _tls, _nn) = run_with(
        ["HookIP_x64.exe", "HookIP_x64.exe.sha256"])
    check("consistent asset set passes through unchanged",
          a.endswith("HookIP_x64.exe") and sa.endswith("HookIP_x64.exe.sha256"))


test_sha_pre_fallback_chain()
test_empty_cached_checksum_cannot_bypass_verification()
test_worker_redirect_populates_checksum_sources()
test_update_requests_bypass_proxy_caches()
test_worker_asset_sha_pairing()


def test_worker_fetches_no_checksum_at_check_time():
    """NORMAL API path: the check reads the version/asset metadata ONLY.
    It must NOT fetch the .sha256 asset at check time (the promise: "it
    reads a version number and nothing else" / "nothing downloads until
    you click Download"). The download worker fetches it on click."""
    import json as _json
    seen_urls = []
    sha_line = (("ef" * 32) + "  HookIP.exe" + chr(10)).encode()

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        seen_urls.append(url)
        if url.endswith(".sha256"):
            class S:
                def read(self, n=-1): return sha_line
                def __enter__(self): return self
                def __exit__(self, *a): return None
            return S()
        data = _json.dumps({
            "tag_name": "v3.0.0", "html_url": "https://github.com/r/tag/v3.0.0",
            "prerelease": False, "body": "notes",
            "assets": [{"name": n, "browser_download_url":
                        f"https://github.com/r/releases/download/v3.0.0/{n}"}
                       for n in ("HookIP.exe", "HookIP.exe.sha256")]}).encode()
        class R:
            def read(self, n=-1): return data
            def __enter__(self): return self
            def __exit__(self, *a): return None
        return R()

    captured = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(put=lambda item: captured.append(item))
    with _mock.patch.object(_urlreq, "urlopen", fake_urlopen),          _mock.patch.object(_urlreq, "build_opener",
                            lambda *a, **k: (_ for _ in ()).throw(OSError("x"))):
        appmod.App._update_worker(app)
    (l, u, off, a, sa, pre, b, e, sp, _tls, _nn) = captured[0][1]
    check("normal API check returns NO prefetched checksum",
          sp is None, f"pre={str(sp)[:12]}…")
    check("normal API check issued exactly ONE request (no .sha256 GET)",
          len(seen_urls) == 1 and not any(".sha256" in x for x in seen_urls),
          str(seen_urls))
    check("normal API check still binds the asset URLs for Download",
          a and a.endswith("/HookIP.exe") and sa and sa.endswith(
              "/HookIP.exe.sha256"), f"{a} {sa}")


def test_download_time_reprobe():
    """Download-time 4th source: when the .sha256 asset URL, the
    check-time fetch and the notes ALL yield nothing, the worker now
    re-probes the tag's .sha256 straight from github.com before
    refusing. One transient CDN failure must not kill a good download."""
    got_ok = []
    import hashlib as _hl
    payload = b'REPROBE-SHA-TEST' * 40
    sha = _hl.sha256(payload).hexdigest()
    d = tempfile.mkdtemp()
    try:
        app = make_fake_app()
        app.UPDATE_REPO = appmod.App.UPDATE_REPO
        app._update_body = ""            # notes carry no sha
        app._downloaded_ok = False
        app._dl_progress = lambda *a, **k: None
        app.log = types.SimpleNamespace(
            debug=lambda *a, **k: None, warn=lambda *a, **k: None,
            error=lambda *a, **k: None, info=lambda *a, **k: None,
            ok=lambda *a, **k: got_ok.append(a[0]))
        app._update_asset_url = ("https://github.com/r/HookIP/releases/"
                                 "download/v9.8.8/HookIP.exe")
        app._update_sha_url = None       # source 1 unavailable
        app._update_sha_pre = None       # source 2 unavailable
        app._pending_ver = "v9.8.8"
        exe = os.path.join(d, 'HookIP.exe')

        def fake_urlopen(req, timeout=None):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith(".sha256"):
                class S:
                    def read(self, n=-1): return (sha + "  HookIP.exe\n").encode()
                    def __enter__(self): return self
                    def __exit__(self, *a): return None
                return S()
            return _io2.BytesIO(payload)

        with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
                _mock.patch.object(appmod, "_UPDATE_GUARD_TEST_BYPASS", True), \
                _mock.patch.object(appmod.sys, "executable", exe), \
                _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
                _mock.patch.object(_urlreq, "build_opener",
                                   lambda *a, **k: (_ for _ in ()).throw(OSError("x"))):
            appmod.App._download_worker(
                app, 'https://github.com/r/HookIP/releases/'
                'download/v9.8.8/HookIP.exe')
        newexe = os.path.join(d, 'HookIP.exe.new')
        check("download-time re-probe rescues the download",
              os.path.isfile(newexe) and open(newexe, 'rb').read() == payload,
              "download refused" if not os.path.isfile(newexe) else "ok")
        check("checksum source logged as download-time re-probe",
              any("re-probe" in m for m in got_ok), str(got_ok))
    finally:
        shutil.rmtree(d, ignore_errors=True)


test_worker_fetches_no_checksum_at_check_time()
test_download_time_reprobe()


# ---- BACKGROUND UPDATE CHECKS: launch + 30 min while nothing is new ----
# The README/FAQ/SETUP contract: one quiet check 6 s after launch; while
# there is NOTHING NEW (up to date / ahead / retry after failure) the
# check quietly repeats every 30 minutes; it STOPS after it finds a newer
# release (the answer is known) or when the user downloads/closes. The
# old code re-armed from the tick unconditionally, so it polled forever
# even after offering a release; the result now owns the decision.
_src = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "app.py"), encoding="utf-8").read()
check("launch arms exactly one automatic check",
      _src.count("self.root.after(6000, self._update_recheck_tick)") == 1, "")
check("the recheck interval is 30 min, not a poll",
      "_UPDATE_RECHECK_MS = 30 * 60 * 1000" in _src, "")
_tick_src = appmod.App._update_recheck_tick.__doc__ or ""
check("a started check does not blindly re-arm the 30-minute timer",
      "_schedule_update_recheck()" in _src[
          _src.index("def _update_recheck_tick"):_src.index(
              "def _cancel_update_recheck")],
      "")

_q2 = []
_app2 = make_fake_app()
_app2.log = types.SimpleNamespace(   # hookip's own log, not App's
    debug=lambda *a, **k: None, ok=lambda *a, **k: None,
    warn=lambda *a, **k: None, error=lambda *a, **k: None,
    info=lambda *a, **k: None)
_app2._schedule_update_recheck = lambda ms=None: _q2.append(("default" if ms is None else ms, appmod.App._UPDATE_RECHECK_MS))
appmod.App._update_result(_app2, None, None, offline=True, http_error=429)
check("a FAILED check arms the retry (the text finally tells the truth)",
      _q2 == [("default", appmod.App._UPDATE_RECHECK_MS)],
      str(_q2))
_q2.clear()
appmod.App._update_result(_app2, None, None, offline=True, http_error=None)
check("an OFFLINE check arms the retry too",
      _q2 == [("default", appmod.App._UPDATE_RECHECK_MS)],
      str(_q2))

# up to date / nothing new -> quietly repeat every 30 minutes
_q2.clear()
_app_cur = make_fake_app()
_app_cur._schedule_update_recheck = lambda ms=None: _q2.append(
    "default" if ms is None else ms)
_app_cur._cancel_update_recheck = lambda: _q2.append("cancel")
appmod.App._update_result(_app_cur, appmod.__version__, "u", offline=False)
check("up-to-date check arms the next 30-minute recheck",
      _q2 == ["cancel", "default"], str(_q2))

# a newer release -> answer known, chain stops (no further polling)
_q2.clear()
_app_new = make_fake_app()
_app_new._schedule_update_recheck = lambda ms=None: _q2.append(
    "default" if ms is None else ms)
_app_new._ver_tuple = lambda s: appmod.App._ver_tuple(s)
_app_new._update_toasted = set()
_app_new._cancel_update_recheck = lambda: _q2.append("cancel")
with _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._update_result(
        _app_new, "v99.0.0",
        "https://github.com/r/HookIP/releases/tag/v99.0.0",
        offline=False, http_error=None,
        asset="https://github.com/r/HookIP/releases/download/v99.0.0/HookIP.exe",
        sha_asset="https://github.com/r/HookIP/releases/download/v99.0.0/HookIP.exe.sha256",
        prerelease=False, body="notes")
check("a NEWER release arms no retry and cancels any pending one",
      _q2 == ["cancel"], str(_q2))

# tick: a check that starts leaves the timer decision to its result; a
# check that could not start is retried on the same interval
_tick_events = []
_tick_app = types.SimpleNamespace(
    _closing=None, _update_running=False, _update_recheck_aid=7,
    check_updates=lambda manual=False: _tick_events.append(
        ("check", manual)) or True,
    _schedule_update_recheck=lambda *a, **k: _tick_events.append(("sched",)))
appmod.App._update_recheck_tick(_tick_app)  # type: ignore[arg-type]
check("tick: a started check is not re-armed by the tick",
      _tick_events == [("check", False)], str(_tick_events))
_tick_events.clear()
_tick_app.check_updates = lambda manual=False: _tick_events.append(
    ("check", manual)) or False
appmod.App._update_recheck_tick(_tick_app)  # type: ignore[arg-type]
check("tick: a check that could not start retries on the interval",
      _tick_events == [("check", False), ("sched",)], str(_tick_events))

# automatic failures stay quiet; only a newer release tells the user
_quiet = make_fake_app()
_quiet_alerts = []
_quiet._alert_local_block = lambda note: _quiet_alerts.append(note)
_quiet._update_manual = False
appmod.App._update_result(
    _quiet, None, None, offline=True,
    net_note={"kind": "app_blocked", "why": "firewall block",
              "action": "allow it"})
check("automatic update failure is quiet (no local-block toast)",
      _quiet_alerts == [], str(_quiet_alerts))
_manual = make_fake_app()
_manual_alerts = []
_manual._alert_local_block = lambda note: _manual_alerts.append(note)
_manual._update_manual = True
appmod.App._update_result(
    _manual, None, None, offline=True,
    net_note={"kind": "app_blocked", "why": "firewall block",
              "action": "allow it"})
check("manual failed check still raises the local-block alert",
      len(_manual_alerts) == 1, str(_manual_alerts))


# ---- STALE ASSET BINDING: a re-check that finds NO usable asset pair ----
# used to leave the PREVIOUS release's exe URL bound: the button kept
# pointing at the old version while the pill said the new one — clicking
# it downloaded the OLD exe.
# version-RELATIVE test data: hardcoded versions broke on every version
# bump (a 'newer release' became 'up to date' and the stale-binding
# contract silently stopped being exercised)
def _bump_ver(v):
    # TOLERANT OF 1-, 2- AND 3-PART VERSIONS: v1.3 is a published release
    # shape (rule 13 allows any version string), and unpacking three parts
    # killed the whole UPDATE SUITE at import with
    # "ValueError: not enough values to unpack" - the battery reported the
    # suite as "0/0 (no summary - suite bug?)" and blamed the app instead.
    parts = [x for x in v.lstrip("vV").split(".") if x.isdigit()]
    nums = [int(x) for x in parts[:3]] or [0]
    while len(nums) < 3:
        nums.append(0)
    a, b, c = nums
    return f"v{a}.{b}.{c + 1}"

_next_ver = _bump_ver(appmod.__version__)
app_sa = make_fake_app()
app_sa._ver_tuple = appmod.App._ver_tuple
app_sa._update_toasted = set()
app_sa._update_asset_url = None
app_sa._update_sha_url = None
app_sa._update_body = None
appmod.App._update_result(
    app_sa, _next_ver, f"https://github.com/r/HookIP/releases/tag/{_next_ver}",
    asset=f"https://github.com/r/releases/download/{_next_ver}/HookIP.exe",
    sha_asset=None, prerelease=False, body="notes")
# the check itself sets the binding first (newer release available)...
check("a newer release binds the asset URL",
      app_sa._update_asset_url is not None, str(app_sa._update_asset_url))
# ...then a SECOND check of the same release WITHOUT a usable pair must
# clear the binding (fail-closed), not keep serving the stale URL
appmod.App._update_result(
    app_sa, _next_ver, f"https://github.com/r/HookIP/releases/tag/{_next_ver}",
    asset=None, sha_asset=None, prerelease=False, body="")
check("no-usable-pair re-check clears the stale asset binding",
      app_sa._update_asset_url is None and app_sa._pending_ver is None
      and app_sa._update_sha_url is None and app_sa._update_body is None,
      str((app_sa._update_asset_url, app_sa._pending_ver)))
# and a binding left over from an OLD check is dropped when up to date
app_sa2 = make_fake_app()
app_sa2._ver_tuple = appmod.App._ver_tuple
app_sa2._update_asset_url = "https://old/HookIP.exe"
appmod.App._update_result(app_sa2, appmod.__version__, "u", offline=False)
check("up-to-date check clears the stale binding too",
      app_sa2._update_asset_url is None and app_sa2._pending_ver is None,
      str(app_sa2._update_asset_url))
# ...but NOT while a download is in flight: the download owns its checksum
# sources and version, exactly as the newer-release branch already guards
app_dl = make_fake_app()
app_dl._ver_tuple = appmod.App._ver_tuple
app_dl._downloading = True
app_dl._update_asset_url = "https://github.com/r/releases/download/x/HookIP.exe"
app_dl._update_sha_url = "https://github.com/r/releases/download/x/HookIP.exe.sha256"
app_dl._pending_ver = "v9.9.9"
appmod.App._update_result(app_dl, appmod.__version__, "u", offline=False)
check("up-to-date result DURING a download leaves its sources alone",
      app_dl._update_sha_url is not None
      and app_dl._update_asset_url is not None
      and app_dl._pending_ver == "v9.9.9",
      str((app_dl._update_sha_url, app_dl._pending_ver)))


def _mid_download(ver, prerelease):
    """A fake app with a transfer genuinely in flight, plus the result of a
    concurrent re-check that reached the given verdict."""
    a = make_fake_app()
    a._ver_tuple = appmod.App._ver_tuple
    a._downloading = True
    a._update_asset_url = "https://github.com/r/releases/download/x/HookIP.exe"
    a._update_sha_url = "https://github.com/r/releases/download/x/HookIP.exe.sha256"
    a._update_body = "notes"
    a._pending_ver = "v9.9.9"
    a._update_manual = False
    appmod.App._update_result(a, ver, "u", offline=False,
                              prerelease=prerelease, asset=None)
    return a


# The 'ahead' and 'prerelease' branches go through _drop_binding() rather than
# the explicit `if not dl_locked` blocks. Unguarded, they wiped a live
# download's checksum source to None, so _download_update verified the
# in-flight file against nothing and deleted a GOOD download as a mismatch.
_af = _mid_download("v0.0.1", False)
check("build-ahead result DURING a download leaves its sources alone",
      _af._update_asset_url is not None and _af._update_sha_url is not None
      and _af._pending_ver == "v9.9.9" and _af._update_body == "notes",
      str((_af._update_asset_url, _af._update_sha_url, _af._pending_ver)))
_pf = _mid_download("v999.0.0-beta", True)
check("pre-release result DURING a download leaves its sources alone",
      _pf._update_asset_url is not None and _pf._update_sha_url is not None
      and _pf._pending_ver == "v9.9.9" and _pf._update_body == "notes",
      str((_pf._update_asset_url, _pf._update_sha_url, _pf._pending_ver)))
# ...and the clearing contract still holds when NO transfer owns the state:
# the guard must not be a blanket "never clear".
_af_idle = make_fake_app()
_af_idle._ver_tuple = appmod.App._ver_tuple
_af_idle._update_asset_url = "https://github.com/r/releases/download/x/HookIP.exe"
_af_idle._update_sha_url = "https://x.sha256"
_af_idle._pending_ver = "v9.9.9"
appmod.App._update_result(_af_idle, "v0.0.1", "u", offline=False)
check("build-ahead with NO download still drops the stale binding",
      _af_idle._update_asset_url is None and _af_idle._update_sha_url is None
      and _af_idle._pending_ver is None,
      str((_af_idle._update_asset_url, _af_idle._pending_ver)))
_pf_idle = make_fake_app()
_pf_idle._ver_tuple = appmod.App._ver_tuple
_pf_idle._update_asset_url = "https://github.com/r/releases/download/x/HookIP.exe"
_pf_idle._update_sha_url = "https://x.sha256"
_pf_idle._pending_ver = "v9.9.9"
appmod.App._update_result(_pf_idle, "v999.0.0-beta", "u", offline=False,
                          prerelease=True)
check("pre-release with NO download still drops the stale binding",
      _pf_idle._update_asset_url is None and _pf_idle._update_sha_url is None
      and _pf_idle._pending_ver is None,
      str((_pf_idle._update_asset_url, _pf_idle._pending_ver)))


# ---- SELF-HEALING UPDATE LAUNCH (the wild 'Failed to load Python DLL') --
# The remote user's machine: antivirus deleted the freshly extracted
# python315.dll; the updated exe died in the PyInstaller bootloader and
# the old waiter left HookIP.exe = the broken file with the working
# version stranded as HookIP.exe.old.
_ws = " ".join(str(a) for a in (spawned[0] if spawned else []))
check("waiter retries the launch (AV scan races clear on a fresh extract)",
      "for ($i = 1; $i -le 3; $i++)" in _ws, _ws[:200])
# THE WINDOW IS THE ONEFILE CHILD'S, NOT THE PARENT'S: -PassThru returns
# the PyInstaller bootloader PARENT, whose MainWindowTitle is ALWAYS empty
# (measured on the shipped exe: parent '', child 'HookIP v1.3.3'). The
# first waiter read only the parent's title, so the bootloader's 'Error'
# dialog was never seen - the retry never ran and no rollback happened.
check("waiter reads the window title of the whole process tree "
      "(the onefile child owns the window)",
      "Get-CimInstance Win32_Process" in _ws
      and "ParentProcessId=$procId" in _ws
      and "Get-Process -Id $procId" in _ws
      and "MainWindowTitle" in _ws, _ws[:200])
check("waiter rejects ANY non-app launch window (bootloader error, "
      "already-running dialog, SmartScreen) — HasExited alone cannot see it",
      "$_ -notlike 'HookIP v*' -and $_ -ne 'tk'" in _ws
      and "$bad_ticks -ge 8" in _ws
      and "taskkill /PID $p.Id /T /F" in _ws
      and "Stop-Process" in _ws, _ws[:200])
check("waiter accepts the app's own window title as the success signal",
      "$_ -like 'HookIP v*'" in _ws, _ws[:200])
check("waiter ignores Tk's default 'tk' title while the app is starting "
      "(measured 535 ms -> 1421 ms before 'HookIP v...')",
      "$_ -ne 'tk'" in _ws, "")
check("waiter rolls back to HookIP.exe.old when the update cannot start",
      "Copy-Item $old $exe -Force" in _ws, _ws[:200])
check("rollback writes the note for the next launch",
      ".rollback" in _ws and "Set-Content" in _ws, _ws[:200])
check("the note is written only when the rollback COPY succeeded",
      "if ($copied) {" in _ws, _ws[:260])
# A SYNTAX ERROR IN THE WAITER SCRIPT MEANS NO RELAUNCH AT ALL after an
# update. Parse the real generated script with PowerShell's own parser
# (parse only - the script is never executed here).
import subprocess as _sp_w
_d_ps = tempfile.mkdtemp(prefix="waitps_")
try:
    _f_ps = os.path.join(_d_ps, "waiter.ps1")
    with open(_f_ps, "w", encoding="utf-8") as _fh:
        _fh.write(spawned[0][-1] if spawned else "")
    _parse = (
        "$e=$null; [void][System.Management.Automation.Language.Parser]"
        "::ParseFile('%s', [ref]$null, [ref]$e); "
        "if ($e -and $e.Count -gt 0) { $e | ForEach-Object { $_.Message }; "
        "exit 1 } else { 'SYNTAX OK' }" % _f_ps.replace("'", "''"))
    _r_ps = _sp_w.run(["powershell", "-NoProfile", "-Command", _parse],
                      capture_output=True, text=True, timeout=60)
    check("waiter script is valid PowerShell (parsed, not executed)",
          _r_ps.returncode == 0 and "SYNTAX OK" in _r_ps.stdout,
          (_r_ps.stdout + _r_ps.stderr)[:160])
except Exception as _exc_ps:  # noqa: BLE001 - a missing parser is a FAIL
    check("waiter script is valid PowerShell (parsed, not executed)",
          False, f"{type(_exc_ps).__name__}: {_exc_ps}")
finally:
    shutil.rmtree(_d_ps, ignore_errors=True)

# _consume_update_rollback_note: report + clear, None when absent
_d = tempfile.mkdtemp()
try:
    _note = os.path.join(_d, "HookIP.exe.rollback")
    check("rollback note: absent -> None",
          appmod._consume_update_rollback_note(_d) is None, "")
    with open(_note, "w", encoding="utf-8") as _fh:
        _fh.write("update failed to start: today\n")
    _got = appmod._consume_update_rollback_note(_d)
    check("rollback note: text returned and the file cleared",
          _got and "update failed to start" in _got
          and not os.path.isfile(_note), str(_got))
    # a renamed copy's waiter writes <its own name>.rollback; the reader
    # must look for the RUNNING exe's name, not only HookIP.exe
    _note2 = os.path.join(_d, "HookIP_renamed.exe.rollback")
    with open(_note2, "w", encoding="utf-8") as _fh:
        _fh.write("renamed rollback\n")
    _got2 = appmod._consume_update_rollback_note(_d, "HookIP_renamed.exe")
    check("rollback note: a renamed exe's note is found and cleared",
          _got2 == "renamed rollback" and not os.path.isfile(_note2),
          repr(_got2))
    check("rollback note: startup passes the running exe name",
          "_consume_update_rollback_note(\n"
          "            os.path.dirname(os.path.abspath(sys.executable)),\n"
          "            os.path.basename(os.path.abspath(sys.executable)))"
          in _src, "")
finally:
    shutil.rmtree(_d, ignore_errors=True)
check("startup picks up the rollback note",
      "_rb = _consume_update_rollback_note(" in _src, "")
check("startup rollback pickup notifies with an antivirus hint",
      "update rolled back" in _src and "antivirus" in _src, "")

# ---- DOWNLOAD HARDENING: size cap + stale .part cleanup ----------------
check("download stream has a 1 GiB hard cap (no OOM before verification)",
      "1_073_741_824" in _src, "")
check("stale .part files from dead downloads are cleaned up",
      'startswith(dest_name + ".part")' in _src, "")
# ---- DOWNLOAD HARDENING: size cap + stale .part cleanup ----------------
def _survives_destroyed_window():
    """Does check_updates' FIRST label write survive a dead Tk window?

    This check used to read `check("...", "checking…", "")` - a non-empty
    STRING as the condition, i.e. always true and asserting nothing. The
    real contract: a tray-menu "Check for updates" racing the app's close
    makes `update_label.configure` raise TclError (or AttributeError when
    the lazy Settings tab never built); the write must be swallowed so the
    check itself still runs.
    """
    import inspect as _insp
    src = _insp.getsource(appmod.App.check_updates)
    guarded = ("update_label.configure" in src
               and ("TclError" in src or "RuntimeError" in src
                    or "AttributeError" in src))
    # and it must be inside a try that swallows - a bare call would raise
    try:
        i = src.index("update_label.configure")
    except ValueError:
        return False
    window = src[max(0, i - 400):i + 200]
    return guarded and "try:" in window and "except" in window


check("check_updates' first label write survives a destroyed window",
      _survives_destroyed_window())

# ---- UPDATE URL TRUST: only https on GitHub's own domains ---------------
def test_update_url_trust():
    t = appmod._trusted_update_url
    for good in ("https://github.com/o/r/releases/download/v1/HookIP.exe",
                 "https://objects.githubusercontent.com/x/y",
                 "https://API.GitHub.com/repos/o/r"):
        check(f"trusted: {good[:48]}", t(good) is True, "")
    for bad in ("http://github.com/o/r/HookIP.exe",          # plain http
                "https://evil.com/github.com/HookIP.exe",     # path trick
                "https://github.com.evil.com/x",              # suffix trick
                "https://notgithub.com/x",                    # lookalike
                "https://evilgithubusercontent.com/x",        # no dot boundary
                "file:///C:/Windows/System32/calc.exe",
                "ms-msdt:/id PCWDiagnostic",
                "javascript:alert(1)", "", None, 123):
        check(f"refused: {str(bad)[:48]!r}", t(bad) is False, "")

    class _Resp:
        def __init__(self, final):
            self._f, self.closed = final, False
        def geturl(self):
            return self._f
        def close(self):
            self.closed = True
    ok = _Resp("https://github.com/o/r/x")
    check("final-url: a trusted end URL passes through",
          appmod._check_final_url(ok) is ok and not ok.closed, "")
    bad_resp = _Resp("http://github.com/o/r/x")
    try:
        appmod._check_final_url(bad_resp, "update")
        raised = False
    except OSError:
        raised = True
    check("final-url: an https->http redirect is refused and closed",
          raised and bad_resp.closed, "")
    check("final-url: a response without geturl() is not judged",
          appmod._check_final_url(object()) is not None, "")

    opened = []
    import webbrowser as _wb
    with _mock.patch.object(_wb, "open", lambda u: opened.append(u)):
        appmod._open_release_page("file:///C:/evil.exe", "o/r")
        appmod._open_release_page(
            "https://github.com/o/r/releases/tag/v2", "o/r")
    check("browser: an untrusted URL falls back to the repo Releases page",
          opened[0] == "https://github.com/o/r/releases", str(opened))
    check("browser: a trusted URL is opened as-is",
          opened[1] == "https://github.com/o/r/releases/tag/v2", str(opened))


test_update_url_trust()

print()

# ---- update relaunch: arch-correct asset + no-write install fallback --
def test_update_asset_and_install_fallback():
    """The two relaunch failures from the field: (1) an ARM64 user got
    the x64 asset because the code took the first .exe in the API list;
    (2) a copy living in a non-writable folder was still swapped in
    place, failed, and left no new app. The asset picker must be
    arch-aware, and a non-writable install must relaunch the download
    from where it landed (no admin) instead of attempting the swap."""
    def u(n):
        return f"https://github.com/o/r/releases/download/v9/{n}"
    assets = [
        {"name": "HookIP_x64.exe", "browser_download_url": u("HookIP_x64.exe")},
        {"name": "HookIP_ARM64.exe", "browser_download_url": u("HookIP_ARM64.exe")},
        {"name": "HookIP-Test_x64.exe", "browser_download_url": u("HookIP-Test_x64.exe")},
        {"name": "HookIP.exe", "browser_download_url": u("HookIP.exe")},
    ]
    check("asset pick: x64 machine gets the x64 build",
          appmod._pick_update_asset(assets, "AMD64") == u("HookIP_x64.exe"))
    check("asset pick: ARM64 machine gets the ARM64 build",
          appmod._pick_update_asset(assets, "ARM64") == u("HookIP_ARM64.exe"))
    check("asset pick: a TEST build is never offered",
          appmod._pick_update_asset(
              [{"name": "HookIP-Test_x64.exe",
                "browser_download_url": u("HookIP-Test_x64.exe")}],
              "AMD64") is None)
    check("asset pick: canonical HookIP.exe is the fallback",
          appmod._pick_update_asset(
              [{"name": "HookIP.exe",
                "browser_download_url": u("HookIP.exe")}],
              "ARM64") == u("HookIP.exe"))
    # A MALFORMED `assets` LIST MUST NOT CRASH THE UPDATE CHECK. Everything
    # the updater knows about a release is read out of this list with
    # .get(), so one `null` item raised AttributeError - which is NOT a
    # ValueError, so the worker's "malformed API response" handler never
    # caught it: the exception escaped the body, `finally` cleared the
    # running flag BEFORE the result was queued, and the pill stayed on
    # "checking..." with nothing said.
    for _label, _payload in (("a null item", [None]),
                             ("a string item", ["HookIP_x64.exe"]),
                             ("a number item", [42]),
                             ("a string list", "assets"),
                             ("a number list", 42),
                             ("a dict list", {"a": 1})):
        try:
            _got = appmod._pick_update_asset(_payload, "AMD64")
            _ok = _got is None
        except Exception as _exc:        # noqa: BLE001 - that is the failure
            _ok = False
            _got = f"{type(_exc).__name__}: {_exc}"
        check(f"asset pick: survives {_label}", _ok, str(_got))
    # ...and still FINDS the real asset among junk
    check("asset pick: junk items do not hide the real asset",
          appmod._pick_update_asset(
              [None, "x", 42, {"name": "HookIP_x64.exe",
                               "browser_download_url": u("HookIP_x64.exe")}],
              "AMD64") == u("HookIP_x64.exe"))

    exe_dir = tempfile.mkdtemp()
    dest_dir = tempfile.mkdtemp()
    try:
        exe = os.path.join(exe_dir, "HookIP.exe")
        dest = os.path.join(dest_dir, "HookIP.exe.new")
        open(exe, "wb").write(b"OLD-RUNNING")
        open(dest, "wb").write(b"NEW-ASSET")
        a = make_fake_app()
        a._downloaded_path = dest
        spawned = []
        after_calls = []
        with _mock.patch.object(appmod.sys, "frozen", True, create=True), \
                _mock.patch.object(appmod.sys, "executable", exe), \
                _mock.patch.object(appmod.os, "getpid", lambda: 4242), \
                _mock.patch.object(appmod.notify, "notify",
                                   lambda *a, **k: None), \
                _mock.patch.object(appmod.subprocess, "Popen",
                                   lambda args, **k: spawned.append(args) or None), \
                _mock.patch.object(appmod.tk, "TclError", RuntimeError):
            a.root = types.SimpleNamespace(
                after=lambda ms, fn: after_calls.append((ms, fn)))
            appmod.App._install_downloaded(a, auto=True)
        check("install fallback: the running exe is NOT renamed/replaced",
              open(exe, "rb").read() == b"OLD-RUNNING")
        new_exe = os.path.join(dest_dir, "HookIP_new.exe")
        check("install fallback: the download is renamed to a real .exe "
              "(ShellExecute will not start a .new file)",
              os.path.isfile(new_exe)
              and open(new_exe, "rb").read() == b"NEW-ASSET")
        ps = " ".join(spawned[0]) if spawned else ""
        check("install fallback: the waiter starts the renamed exe",
              new_exe.replace("'", "''") in ps, ps[:200])
        check("install fallback: it still waits for the old PID and has a",
              "Wait-Process -Id 4242" in ps and "restart" in ps.lower())
        check("install fallback: the app closes to let it start",
              bool(after_calls))
    finally:
        shutil.rmtree(exe_dir, ignore_errors=True)
        shutil.rmtree(dest_dir, ignore_errors=True)


test_update_asset_and_install_fallback()


# ---- update-check performance / state-conflict regressions -------------
def test_update_check_performance_and_stale_state():
    """An up-to-date check must not fetch the release checksum (one
    HTTPS request, not two), and a non-update result must not leave a
    download binding from a previous check behind."""
    import json as _json
    import urllib.error as _uerr
    from unittest import mock as _mock2

    sha_calls = []
    api_calls = []

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            api_calls.append(url)
            data = _json.dumps({
                "tag_name": f"v{appmod.__version__}",
                "html_url": "https://github.com/r/releases/tag/current",
                "prerelease": False, "body": "notes",
                "assets": [
                    {"name": "HookIP.exe",
                     "browser_download_url": "https://github.com/r/HookIP.exe"},
                    {"name": "HookIP.exe.sha256",
                     "browser_download_url": "https://github.com/r/HookIP.exe.sha256"},
                ]}).encode()
            class _R:
                def read(self, n=-1): return data
                def __enter__(self): return self
                def __exit__(self, *a): return None
            return _R()
        if url.endswith(".sha256"):
            sha_calls.append(url)
            raise AssertionError("checksum fetched for an up-to-date release")
        raise AssertionError("unexpected URL " + url)

    captured = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(put=lambda item: captured.append(item))
    with _mock2.patch.object(_urlreq, "urlopen", fake_urlopen), \
            _mock2.patch.object(_urlreq, "build_opener",
                               lambda *a, **k: (_ for _ in ()).throw(OSError("x"))):
        appmod.App._update_worker(app)
    (l, u, off, a, sa, pre, b, e, sp, _tls, _nn) = captured[0][1]
    check("up-to-date check skips the checksum round-trip",
          not sha_calls and sp is None, f"sha_calls={sha_calls} sp={sp}")
    check("up-to-date check still makes exactly one API request",
          len(api_calls) == 1, str(api_calls))

    class _Rate(Exception):
        pass

    api_403 = []
    opener_calls = []

    def fake_403(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            api_403.append(url)
            hdrs: Any = None
            raise _uerr.HTTPError(url, 403, "rate limit", hdrs, None)
        if url.endswith("/releases/latest"):
            class _R2:
                def geturl(self):
                    return ("https://github.com/justcamop555-pixel/HookIP/"
                            "releases/tag/v" + appmod.__version__)
                def read(self, n=-1): return b""
                def __enter__(self): return self
                def __exit__(self, *a): return None
            return _R2()
        raise AssertionError("unexpected " + url)

    def opener(*a, **k):
        opener_calls.append(1)
        raise OSError("direct blocked")

    captured2 = []
    app2 = make_fake_app()
    app2.UPDATE_REPO = appmod.App.UPDATE_REPO
    app2._ui_queue = types.SimpleNamespace(put=lambda item: captured2.append(item))
    with _mock2.patch.object(_urlreq, "urlopen", fake_403), \
            _mock2.patch.object(_urlreq, "build_opener", opener):
        appmod.App._update_worker(app2)
    check("HTTP 403 is not retried direct (double rate-limit burn)",
          not opener_calls and len(api_403) == 1,
          f"opener={opener_calls} api={len(api_403)}")
    (_l3, _u3, _off3, *_rest3) = captured2[0][1]
    check("HTTP 403 still resolves the newest tag via the redirect",
          _l3 == "v" + appmod.__version__ and _off3 is False, str(_l3))

    # stale binding from an older check must not survive build-ahead
    stale = make_fake_app()
    stale._update_asset_url = "https://github.com/old/HookIP.exe"
    stale._update_sha_url = "https://github.com/old/HookIP.exe.sha256"
    stale._update_body = "old"
    stale._pending_ver = "v9.9.9"
    appmod.App._update_result(stale, "v0.9.0", "u")
    check("build-ahead result drops the old download binding",
          stale._update_asset_url is None and stale._update_sha_url is None
          and stale._update_body is None and stale._pending_ver is None)

    # same for an unoffered pre-release
    pre_app = make_fake_app()
    pre_app._update_manual = False
    pre_app._update_asset_url = "https://github.com/old/HookIP.exe"
    pre_app._update_sha_url = "https://github.com/old/HookIP.exe.sha256"
    pre_app._update_body = "old"
    pre_app._pending_ver = "v9.9.9"
    appmod.App._update_result(pre_app, "v9.0.0-beta", "u",
                              asset="https://github.com/new/HookIP.exe",
                              prerelease=True)
    check("unoffered pre-release result drops the old binding",
          pre_app._update_asset_url is None
          and pre_app._pending_ver is None,
          f"{pre_app._update_asset_url} {pre_app._pending_ver}")


test_worker_redirect_no_releases_not_a_bogus_tag()
test_update_check_performance_and_stale_state()



# VERSION RESOURCE: the exe's embedded FileVersion must carry the
# FULL release tag (v1.2.20.150, not a truncated 1.2.20.0) — a
# stale/truncated stamp is what made Properties disagree with the
# app title after a build-tag release.
import subprocess as _sp_v
_rv = _sp_v.run(
    [sys.executable, os.path.join('packaging', 'gen_version_info.py'),
     '--exe-name', 'HookIP.exe'],
    capture_output=True, text=True, timeout=60)
check('release resource: generator succeeds',
      _rv.returncode == 0, _rv.stderr[-200:])
# The current release version may be 3- or 4-part; the generator pads
# the FILEVERSION tuple but must stamp the exact live version string.
check('release resource: current version stamped',
      appmod.__version__ in _rv.stdout
      and 'ProductVersion' in _rv.stdout, _rv.stdout[:200])
# A dev/test version carries a suffix ("1.4.0-dev", "1.4.0+build.7"): the
# generator used to call int() on the whole component and abort the build
# with a traceback. It must parse the numeric core and pad the quad.
import importlib.util as _ilu
_gvi_spec = _ilu.spec_from_file_location(
    "gen_version_info_probe",
    os.path.join("packaging", "gen_version_info.py"))
if _gvi_spec is None or _gvi_spec.loader is None:
    raise RuntimeError("packaging/gen_version_info.py not found")
_gvi = _ilu.module_from_spec(_gvi_spec)
_gvi_spec.loader.exec_module(_gvi)
import hookip as _hookip_pkg
_orig_ver_pkg = _hookip_pkg.__version__
_out_dev = os.path.join(tempfile.gettempdir(), "hookip_vi_dev_test.txt")
_rc_dev = 99
_dev_txt = ""
try:
    _hookip_pkg.__version__ = "1.4.0-dev"
    _argv_saved = sys.argv[:]
    sys.argv = ["gen_version_info.py", "--out", _out_dev]
    try:
        _rc_dev = _gvi.main()
    finally:
        sys.argv = _argv_saved
    if os.path.isfile(_out_dev):
        _dev_txt = open(_out_dev, encoding="utf-8").read()
finally:
    _hookip_pkg.__version__ = _orig_ver_pkg
    try:
        os.remove(_out_dev)
    except OSError:
        pass
check("release resource: a suffixed version (-dev) builds with its numeric quad",
      _rc_dev == 0 and "'1.4.0.0'" in _dev_txt, f"rc={_rc_dev}")



# INSTALLER ENCODING: 'irm ... | iex' in Windows PowerShell 5.1
# decoded a UTF-8 BOM into the first token ('i>>?#requires'), so
# the one-liner installer failed before its first statement. The
# script must be pure ASCII and BOM-free.
_inst_path = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), 'install.ps1')
_inst = open(_inst_path, 'rb').read()
check('install.ps1: no UTF-8 BOM',
      not _inst.startswith(b'\\xef\\xbb\\xbf'), _inst[:6].hex())
check('install.ps1: pure ASCII (PS 5.1 irm safe)',
      all(byte < 128 for byte in _inst),
      str(sorted({b for b in _inst if b > 127})))
_inst_text = _inst.decode('ascii')
check('install.ps1: reuses an existing HookIP install folder',
      'PSBoundParameters.ContainsKey("Destination")' in _inst_text
      and 'CurrentVersion' in _inst_text and 'Run' in _inst_text, '')
check('install.ps1: rejects non-PE downloads before install',
      'missing MZ header' in _inst_text
      and 'New-Object byte[] 2' in _inst_text, '')
# A REDIRECTED/LOCKED-DOWN PROFILE has no Desktop path: the old script
# called Join-Path with an empty string and died before downloading, which
# is one of the 'install did not work' reports. The fallback must run
# BEFORE $dest is built.
check('install.ps1: an empty Desktop falls back before $dest is built',
      _inst_text.index("if (-not $Destination) {")
      < _inst_text.index('$dest = Join-Path $Destination'), '')
# A LOCKED TARGET (HookIP still running) used to surface after a full
# download as a raw sharing violation. The probe tests the FILE, not the
# process list (process names differ from file names).
check('install.ps1: a locked target is refused before the download',
      'FileShare]::None' in _inst_text
      and _inst_text.index('FileShare]::None')
      < _inst_text.index('function Get-Asset'), '')
# RELEASE NOTES CAN CARRY SEVERAL 64-HEX DIGESTS: comparing against the
# first one deleted a good download and printed SHA-256 MISMATCH.
check('install.ps1: the checksum accepts ANY published digest',
      'Select-Object -Unique' in _inst_text
      and '-notin @($expected)' in _inst_text, '')
# irm | iex shares the caller's session: this must not leave
# $ErrorActionPreference at Stop.
check('install.ps1: restores the caller ErrorActionPreference',
      '$__prevEAP' in _inst_text
      and _inst_text.count('$__prevEAP') >= 2, '')
check('install.ps1: validates its own syntax text (balanced braces)',
      _inst_text.count('{') == _inst_text.count('}'),
      f"{_inst_text.count('{')} vs {_inst_text.count('}')}")
# NEVER write the download over the installed exe before validating it:
# a failed download / HTML page / checksum mismatch used to DELETE the
# user's working install. Download to .new, verify there, then swap with
# a restore of the old exe if the swap fails.
check('install.ps1: downloads to a .new file, never over the installed exe',
      '$tmp = "$dest.new"' in _inst_text
      and '-OutFile $dest ' not in _inst_text
      and 'Get-FileHash $tmp' in _inst_text,
      '')
check('install.ps1: checksum is fail-closed (no unverified install)',
      'No SHA-256 checksum could be obtained' in _inst_text
      and 'skipping verification' not in _inst_text, '')
check('install.ps1: swap restores the old exe when replacing fails',
      '$old = "$dest.old"' in _inst_text
      and 'Move-Item -LiteralPath $old -Destination $dest -Force' in _inst_text
      and 'Move-Item -LiteralPath $tmp -Destination $dest -Force' in _inst_text,
      '')
check('install.ps1: checksum temp file stays out of the install folder',
      'HookIP.exe.sha256.$PID' in _inst_text
      and 'Join-Path $Destination "HookIP.exe.sha256"' not in _inst_text, '')
check('install.ps1: checksum also tried via the release redirect',
      'releases/latest/download/HookIP.exe.sha256' in _inst_text, '')

# RELEASE BUILD: urllib.request imports the stdlib 'email' package;
# excluding it produced a crash-on-check release and a stuck
# 'Update check already running.' flag.
_bat_path = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), 'packaging', 'build_exe.bat')
_bat = open(_bat_path, encoding='utf-8', errors='replace').read()
check('release build: does not exclude stdlib email',
      '--exclude-module email' not in _bat, '')
# VERSION-RESOURCE FAILURE MUST NOT MOVE THE PREVIOUS EXE AWAY: the stale
# artifact guard moves dist\<name>.exe to .prev, and a failing version
# generator exiting after that move left dist\ with no exe at all.
check('release build: version resource is generated before the stale move',
      _bat.index('python packaging\\gen_version_info.py')
      < _bat.index('move /y "dist\\%EXE_NAME%.exe" '
                   '"dist\\%EXE_NAME%.exe.prev"'), '')
_src_w = _inspect.getsource(appmod.App._update_worker_impl)
check('update worker: import failure clears _update_running',
      'import json as _json' in _src_w
      and '_update_running = False' in _src_w
      and 'except Exception as exc' in _src_w, '')



# VERSION-RESOURCE GUARD: a release asset can be stale/mislabelled
# under a newer tag. The updater must compare the downloaded EXE's
# FileVersion with the tag before installing it.
_src_ver = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), 'hookip', 'app.py'),
    encoding='utf-8').read()
check('update: PE FileVersion is read and compared to the tag',
      '_windows_file_version' in _src_ver
      and '_version_quad' in _src_ver
      and 'the release tag says' in _src_ver, '')
check('update: four-part tag matches its file version',
      appmod._version_quad('v1.2.20.150') == (1, 2, 20, 150)
      and appmod._version_quad('1.2.20.150') == (1, 2, 20, 150), '')
check('update: stale .0 asset is a mismatch',
      appmod._version_quad('1.2.20.0') != appmod._version_quad('v1.2.20.150'),
      '')



# CUSTOM UPDATE RULE: one pure decision shared by the UI and the
# post-publish live checker. Stable, pre-release, TEST builds and
# build-ahead must not disagree about the same tag.
_rule = appmod.App._update_rule
check("update rule: newer stable is offered",
      _rule("v99.0.0", False) == "update", "")
check("update rule: same version is current",
      _rule(appmod.__version__, False) == "current", "")
check("update rule: older tag never downgrades",
      _rule("v0.0.1", False) == "ahead", "")
check("update rule: newer pre-release is auto-hidden",
      _rule("v99.0.0-beta", True) == "prerelease", "")
check("update rule: manual check offers that pre-release",
      _rule("v99.0.0-beta", True, manual=True) == "update", "")
check("update rule: TEST build cannot self-update",
      _rule("v99.0.0", False, test_build=True) == "test", "")
check("update rule: no release info is none",
      _rule("", False) == "none", "")



# ARCHITECTURE GUARD: FileVersion equality is not enough - a correct
# tag built for the OTHER CPU installs and then dies in the bootloader.
import struct as _struct
_pd = tempfile.mkdtemp(prefix='hookip_pe_')
try:
    def _mk_pe(machine):
        buf = bytearray(128)
        buf[:2] = b'MZ'
        _struct.pack_into('<I', buf, 0x3C, 64)
        buf[64:68] = b'PE\0\0'
        _struct.pack_into('<H', buf, 68, machine)
        p = os.path.join(_pd, 'pe_%04x.exe' % machine)
        with open(p, 'wb') as fh:
            fh.write(buf)
        return p
    _x = _mk_pe(0x8664)
    _a = _mk_pe(0xAA64)
    check("update: PE x64 machine is read",
          appmod._pe_machine(_x) == 0x8664, str(appmod._pe_machine(_x)))
    check("update: x64 asset accepted on AMD64",
          appmod._pe_arch_ok(_x, 'AMD64') is True, '')
    check("update: ARM64 asset refused on AMD64",
          appmod._pe_arch_ok(_a, 'AMD64') is False, '')
    check("update: ARM64 asset accepted on ARM64",
          appmod._pe_arch_ok(_a, 'ARM64') is True, '')
    _src_arch = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), 'hookip', 'app.py'),
        encoding='utf-8').read()
    check("update: architecture guard runs before os.replace",
          '_pe_arch_ok(tmp, platform.machine())' in _src_arch
          and _src_arch.index('_pe_arch_ok(tmp, platform.machine())')
          < _src_arch.index('os.replace(tmp, dest)'), '')
    _bat = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), 'packaging', 'build_exe.bat'),
        encoding='utf-8', errors='replace').read()
    check("build: 32-bit Python cannot produce an x64-named exe",
          "struct.calcsize('P') == 8" in _bat, '')
    check("build: release ARCH comes from the real Python machine",
          "platform.machine()" in _bat and "PYARCH" in _bat, '')
    check("build: packaging never auto-installs pip dependencies",
          "pip install" in _bat and "python -m pip install" not in
          _bat.replace("echo   python -m pip install", ""),
          "the build must stop and print the command, not run pip")
    _doc_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    _contrib_txt = open(os.path.join(_doc_root, "docs",
        "CONTRIBUTING.md"), encoding="utf-8").read()
    _setup_txt = open(os.path.join(_doc_root, "docs",
        "SETUP.md"), encoding="utf-8").read()
    check("docs: CONTRIBUTING and SETUP name the real 39 + 62 export counts",
          "all 39 symbols" in _contrib_txt and "all 62" in _contrib_txt
          and "all 39 symbols" in _setup_txt and "all 62" in _setup_txt, "")
finally:
    import shutil
    shutil.rmtree(_pd, ignore_errors=True)

# ---------------------------------------------------------------------
# THE DOCS MUST NOT CONTRADICT THE CODE.
#
# Every user-facing statement about updating said "MANUAL ONLY: no start-up
# check, no timers" while the app DID arm a check 6 s after launch and chain
# another every 30 minutes. Nothing failed, because no test compared the
# words to the behaviour - the drift survived a whole release. This gate
# does, and it is deliberately two-sided: the LAUNCH CHECK must exist in the
# code, and no doc or tooltip may still claim it does not.
# ---------------------------------------------------------------------
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_APP = open(os.path.join(_ROOT, "hookip", "app.py"),
            encoding="utf-8", errors="replace").read()
check("docs: the launch check the docs describe really exists",
      "self.root.after(6000, self._update_recheck_tick)" in _APP,
      "the 6 s launch arm is gone - update the docs to match")
check("docs: the 30-minute interval is what the docs say",
      appmod.App._UPDATE_RECHECK_MS == 30 * 60 * 1000,
      f"{appmod.App._UPDATE_RECHECK_MS}")

# Phrases that assert "nothing ever runs on its own". Any of these in a
# user-facing file is a lie while the launch arm above is present.
_FORBIDDEN = (
    "manual only", "manual-only", "no start-up check",
    "never checks on its own", "runs only when you click",
)
_bad = []
for _rel in ("README.md", "docs/SETUP.md", "docs/FAQ.txt",
             "docs/README.miuix.md"):
    _p = os.path.join(_ROOT, _rel.replace("/", os.sep))
    try:
        _txt = open(_p, encoding="utf-8", errors="replace").read().lower()
    except OSError:
        continue
    for _ph in _FORBIDDEN:
        if _ph in _txt:
            _bad.append(f"{_rel}: {_ph!r}")
check("docs: no doc claims updates never run on their own",
      not _bad, ", ".join(_bad[:3]))

# ...and the same rule for the tooltip the user actually hovers. COMMENT
# LINES ARE EXCLUDED: a `#` note explaining the history ("this used to say
# MANUAL-ONLY") is not a promise to the user, and matching it would make the
# gate fire on its own documentation. A user-facing claim lives in a string.
_code_lines = []
for _ln in _APP.splitlines():
    _s = _ln.strip()
    if _s.startswith("#"):
        continue
    _code_lines.append(_ln)
_CODE = "\n".join(_code_lines).lower()
_tip_bad = [p for p in _FORBIDDEN if p in _CODE]
check("docs: the Check-for-updates tooltip does not claim it never runs "
      "automatically", not _tip_bad, ", ".join(_tip_bad[:3]))

# The docs must also state the thing that IS true, or the fix has swung too
# far: a check never downloads and never installs.
_readme = open(os.path.join(_ROOT, "README.md"), encoding="utf-8",
               errors="replace").read().lower()
check("docs: README says a check never downloads or installs",
      "nothing downloads until you click" in _readme
      or "never downloads and never installs" in _readme, "")

# ---- the DOWNLOAD also uses the secure-DNS answer ------------------------
# The check falls back to HookIP's DoH resolver when Windows cannot find a
# host (reach.resolve_over_https). The download did not: on a DNS-filtered
# network the check SUCCEEDED via DoH and the download then died with
# gaierror - the user was told an update existed and could not get it.
# The download's direct attempt now pins the resolved address on the
# CONNECTION, so the URL (and with it the Host header, TLS SNI and the
# redirect verification) still carries the real hostname.
_dl_seen = {}
_dl_app = make_fake_app()
_dl_app.UPDATE_REPO = appmod.App.UPDATE_REPO
_dl_app._update_body = ""
_dl_app._dl_progress = lambda *a, **k: None
_dl_app.log = types.SimpleNamespace(
    debug=lambda *a, **k: None, warn=lambda *a, **k: None,
    error=lambda *a, **k: None, info=lambda *a, **k: None,
    ok=lambda *a, **k: None)
_dl_app._pending_ver = "v9.9.9"


class _FakeOpener:
    def open(self, req, timeout=None):
        _dl_seen["url"] = getattr(req, "full_url", str(req))
        raise OSError("stop before the network")


_HANDLER_SENTINEL = object()


def _fake_handler(cfg=None):
    _dl_seen["handler_cfg"] = cfg
    return _HANDLER_SENTINEL


def _fake_build_opener(*args, **kw):
    # the opener must be BUILT WITH the secure handler (build_opener skips
    # its default HTTPSHandler for an instance of that class). Adding it
    # afterwards with add_handler APPENDS: the default handler stays first
    # in the chain and raises the DNS error before the secure one runs.
    _dl_seen["opener_args"] = args
    return _FakeOpener()


_dl_app.cfg = object()


with _mock.patch.object(appmod.App, "_doh_https_handler",
                        staticmethod(_fake_handler)), \
        _mock.patch.object(_urlreq, "urlopen",
                           lambda *a, **k: (_ for _ in ()).throw(
                               OSError("proxy path dead"))), \
        _mock.patch.object(_urlreq, "build_opener", _fake_build_opener):
    try:
        appmod.App._download_worker(
            _dl_app, "https://github.com/r/HookIP/releases/download/"
                     "v9.9.9/HookIP.exe")
    except Exception:      # noqa: BLE001 - the stubbed open raises on purpose
        pass
check("download: the direct attempt builds the secure-DNS handler",
      _dl_seen.get("handler_cfg") is _dl_app.cfg,
      str(_dl_seen.get("handler_cfg")))
check("download: ...and passes it to build_opener (replaces the default)",
      _HANDLER_SENTINEL in (_dl_seen.get("opener_args") or ()), "")
check("download: the request URL keeps the real hostname",
      str(_dl_seen.get("url", "")).startswith(
          "https://github.com/"), str(_dl_seen.get("url")))

# The REAL opener keeps no default HTTPSHandler next to the secure one.
_real_opener = _urlreq.build_opener(
    _urlreq.ProxyHandler({}),
    appmod.App._doh_https_handler(None))
_real_https = getattr(_real_opener, "handle_open", {}).get("https", [])
check("download: the secure handler replaces the default HTTPS handler",
      len(_real_https) == 1
      and type(_real_https[0]).__name__ == "_Handler",
      str([type(x).__name__ for x in _real_https]))

# CONNECT() RESOLVES THE HOST THROUGH THE DoH FALLBACK - and resolves it
# PER HOST, because a GitHub asset URL on github.com redirects to
# release-assets.githubusercontent.com (a single pinned IP would dial
# github.com's address with the CDN's SNI name and fail the certificate).
import socket as _sock_mod  # noqa: E402

_dl_srv = _sock_mod.socket()
_dl_srv.bind(("127.0.0.1", 0))
_dl_srv.listen(1)
_dl_port = _dl_srv.getsockname()[1]
_dl_peer = {}


def _dl_accept():
    try:
        _c, _a = _dl_srv.accept()
        _dl_peer["addr"] = _a
        _c.close()
    except OSError:
        pass


import threading as _thr  # noqa: E402
_thr.Thread(target=_dl_accept, daemon=True).start()

_dl_hosts = []


def _dl_doh_stub(host, cfg=None, log=None):
    _dl_hosts.append(host)
    if host == "release-assets.githubusercontent.com":
        return "127.0.0.1"
    return ""            # a normally resolvable host is left to the OS


import ssl as _ssl_mod  # noqa: E402

_dl_ctx = _ssl_mod.create_default_context()
_dl_ctx.check_hostname = False
_dl_ctx.verify_mode = _ssl_mod.CERT_NONE

with _mock.patch.object(appmod.App, "_secure_ip_if_os_dns_fails",
                        staticmethod(_dl_doh_stub)):
    _dl_handler = appmod.App._doh_https_handler(None)
    _dl_captured = {}

    class _DlProbe:
        def __call__(self, cls, req, **kw):
            _dl_captured["cls"] = cls
            raise OSError("stop")

    _dl_handler.do_open = _DlProbe()  # type: ignore[method-assign]
    try:
        _dl_handler.https_open(_urlreq.Request("https://example.invalid/x"))
    except OSError:
        pass
    _dl_conn = _dl_captured["cls"](
        "release-assets.githubusercontent.com", _dl_port, timeout=3,
        context=_dl_ctx)
    try:
        _dl_conn.connect()
    except Exception:      # noqa: BLE001 - the listener is not TLS
        pass
    try:
        _dl_srv.close()
    except OSError:
        pass
    import time as _time_mod
    _time_mod.sleep(0.2)

check("download: connect() asks the DoH fallback for the CONNECTED host",
      "release-assets.githubusercontent.com" in _dl_hosts, str(_dl_hosts))
check("download: ...and dials the address DoH returned",
      _dl_peer.get("addr", ("",))[0] == "127.0.0.1", str(_dl_peer))


# ---- 24b. direct updater fetch keeps the DoH dial address --------------
import http.client as _http_client  # noqa: E402
_dial_seen: list[Any] = []
_made_conns: list[Any] = []


class _FakeHTTPS:
    def __init__(self, host, port=None, timeout=None, context=None):
        self.host = host
        self.port = port
        self._create_connection = self._real_dial
        _made_conns.append(self)

    def _real_dial(self, addr, timeout=None, source=None):
        _dial_seen.append((addr, timeout))
        return None

    def request(self, method, path, headers=None):
        self.requested = (method, path, headers)

    def getresponse(self):
        return types.SimpleNamespace(
            status=200, reason="OK", headers={},
            getheader=lambda _k: None, read=lambda: b"ok")

    def close(self):
        self.closed = True


with _mock.patch.object(_http_client, "HTTPSConnection", _FakeHTTPS), \
     _mock.patch.object(
         appmod.App, "_secure_ip_if_os_dns_fails",
         staticmethod(lambda host, cfg=None: "203.0.113.9")):
    _fd_resp = appmod.App._update_fetch_direct(
        _urlreq.Request("https://github.com/x"), {"X-Test": "1"}, 3, None)
_fd_conn = _made_conns[-1]
_fd_conn._create_connection(("github.com", 443), 3, None)
check("direct update fetch keeps Host/SNI as the name and dials the DoH IP",
      _fd_conn.host == "github.com"
      and _fd_conn.requested[2].get("Host") == "github.com"
      and _dial_seen and _dial_seen[0][0] == ("203.0.113.9", 443)
      and _fd_resp.read() == b"ok",
      f"{_fd_conn.host} {_dial_seen} {_fd_conn.requested}")


# ---- 25. GitHub unreachable: a public relay may NAME the version --------
# "some users couldnt reach new of versio": a school/country filter that
# blackholes github.com AND api.github.com (but the internet works). Both
# hosts must fail with a transport error; a relay of the GitHub API then
# supplies the tag, while a relay can never supply the exe URL.
def test_mirror_name_only_fallback():
    import json as _js

    class R:
        def __init__(self, u, body=b"{}"):
            self._u = u
            self._b = body

        def geturl(self):
            return self._u

        def read(self, n=-1):
            return self._b[:n] if n is not None and n >= 0 else self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return None

    relay_json = _js.dumps([
        {"tag_name": "v99.0.0", "draft": False, "prerelease": False,
         "body": "notes", "assets": []},
    ]).encode()

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "github.com" in url and "gh-" not in url:
            # BOTH GitHub hosts blackholed (connect timeout / reset)
            raise OSError("github is filtered")
        if "gh-proxy.com" in url or "ghfast.top" in url:
            return R(url, relay_json)
        raise OSError("unexpected " + url)

    captured = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(
        put=lambda item: captured.append(item))

    def _no_direct(*a, **k):
        raise OSError("direct blocked")

    # the real worker calls self._update_fetch_direct; without this the
    # old test raised AttributeError before the relay and the error-result
    # tuple (10 items, skipped by the len==11 guard) made the checks pass
    app._update_fetch_direct = _no_direct
    with _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
            _mock.patch.object(_urlreq, "build_opener",
                               lambda *a, **k: (_ for _ in ()).throw(
                                   OSError("direct blocked"))):
        appmod.App._update_worker(app)
    check("mirror: a relay naming the version still produces an answer",
          len(captured) == 1 and captured[0][0] == "update"
          and len(captured[0][1]) == 11,
          str([(c[0], len(c[1]) if len(c) > 1 else -1)
               for c in captured]))
    if captured and len(captured[0][1]) == 11:
        (latest, url, offline, asset, sha_asset, pre, body, herr,
         sha_pre, tls, note) = captured[0][1]
        check("mirror: the relay's tag reaches the update rule",
              latest == "v99.0.0" and offline is False,
              f"{latest} off={offline}")
        check("mirror: the link still points at the real GitHub page",
              url.startswith("https://github.com/") and "/tag/v99.0.0" in url,
              url)
        check("mirror: the relay NEVER supplies a download URL or checksum "
              "(canonical GitHub URLs derived locally, no fetch)",
              asset == ("https://github.com/justcamop555-pixel/HookIP/"
                        "releases/download/v99.0.0/HookIP.exe")
              and sha_asset == ("https://github.com/justcamop555-pixel/HookIP/"
                                "releases/download/v99.0.0/HookIP.exe.sha256")
              and sha_pre is None,
              f"{asset} {sha_asset} {sha_pre}")
    # a relay that answers HTML/garbage is skipped, not trusted
    check("mirror: garbage relay output yields no tag",
          appmod._mirror_latest_tag(
              "r/x", lambda u: "<html>not json") is None)
    # no version-shaped tag (e.g. a repo with only a draft or junk tag)
    check("mirror: a non-version tag is not offered",
          appmod._mirror_latest_tag(
              "r/x", lambda u: _js.dumps([{"tag_name": "beta"}])
          ) is None)
    # _mirror_release_body returns the maintainer-typed notes for the tag
    check("mirror: release notes are found for the tag",
          appmod._mirror_release_body(
              "r/x", "v1.0.0",
              lambda u: _js.dumps([{"tag_name": "v1.0.0",
                                    "body": ("ab" * 32) + "  HookIP.exe"}])
          ) == ("ab" * 32) + "  HookIP.exe")
    # the published .sha256 digest through the relay: a real 64-hex is
    # accepted, junk is refused, and the URL keeps the relay prefix
    _mseen = []

    def _mget(u):
        _mseen.append(u)
        if u.endswith("HookIP.exe.sha256"):
            return ("cd" * 32) + "  HookIP.exe"
        raise OSError("nope")

    check("mirror: the published .sha256 digest is fetched via the relay",
          appmod._mirror_tag_sha("r/x", "v1.0.0", _mget) == "cd" * 32
          and _mseen and _mseen[0].startswith("https://gh-proxy.com/")
          and "github.com/r/x/releases/download/v1.0.0/" in _mseen[0]
          and "https://https://" not in _mseen[0],
          str(_mseen[:1]))
    check("mirror: junk checksum from a relay is refused",
          appmod._mirror_tag_sha("r/x", "v1.0.0",
                                 lambda u: "<html>nope") is None)
    # a prerelease entry in the relay's release list must not be offered
    # as a stable update (GitHub's /releases/latest excludes drafts AND
    # prereleases; the relay serves the whole /releases array)
    check("mirror: a prerelease entry is skipped",
          appmod._mirror_latest_tag(
              "r/x", lambda u: _js.dumps([
                  {"tag_name": "v99.1.0", "draft": False,
                   "prerelease": True},
                  {"tag_name": "v99.0.0", "draft": False,
                   "prerelease": False}])) == "v99.0.0", "")

    # THE RELAY ENDPOINT ITSELF IS ALLOWED, NOT ANY FOREIGN HOST: the
    # trust check must accept a response from the mirror the caller asked
    # (a system-proxy fetch to gh-proxy.com was rejected as "untrusted",
    # forcing the direct route; behind a required proxy the check died).
    class _R:
        def __init__(self, u):
            self._u = u
            self.closed = False

        def geturl(self):
            return self._u

        def close(self):
            self.closed = True

    _mresp = _R("https://gh-proxy.com/https://api.github.com/repos/r/x/"
                "releases")
    check("mirror: the requested relay host is allowed by the URL trust check",
          appmod._check_final_url(_mresp, "update check",
                                  "gh-proxy.com") is _mresp
          and not _mresp.closed, "")
    _evil = _R("https://evil.example/steal")
    try:
        appmod._check_final_url(_evil, "update check", "gh-proxy.com")
        _evil_refused = False
    except OSError:
        _evil_refused = True
    check("mirror: a cross-host redirect is still refused",
          _evil_refused and _evil.closed, "redirect was allowed")
    check("mirror: the relay host helper only allows listed mirrors",
          appmod._mirror_request_host(
              "https://gh-proxy.com/https://api.github.com/x") == "gh-proxy.com"
          and appmod._mirror_request_host("https://evil.example/x") == "", "")

    # The relay response carries release metadata, but the check must NOT
    # parse it for a checksum or issue another relay request; it derives
    # the canonical GitHub HookIP.exe URLs locally and fetches the checksum
    # only after Download is clicked.
    _sha_note = "ab" * 32
    _json_sha = _js.dumps([
        {"tag_name": "v99.0.0", "draft": False, "prerelease": False,
         "body": f"SHA-256 {_sha_note} HookIP.exe", "assets": []},
    ]).encode()
    _relay_urls = []

    def _fake_sha_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        _relay_urls.append(url)
        if "gh-proxy.com" in url:
            return R(url, _json_sha)
        raise OSError("github is filtered")

    _cap2 = []
    _app2 = make_fake_app()
    _app2.UPDATE_REPO = appmod.App.UPDATE_REPO
    _app2._ui_queue = types.SimpleNamespace(
        put=lambda item: _cap2.append(item))
    _app2._update_fetch_direct = _no_direct
    with _mock.patch.object(_urlreq, "urlopen", _fake_sha_urlopen), \
            _mock.patch.object(_urlreq, "build_opener",
                               lambda *a, **k: (_ for _ in ()).throw(
                                   OSError("direct blocked"))):
        appmod.App._update_worker(_app2)
    _ok2 = bool(_cap2) and len(_cap2[0][1]) == 11
    if _ok2:
        (latest2, _url2, offline2, asset2, sha_asset2, _pre2, _body2,
         _herr2, sha_pre2, _tls2, _note2) = _cap2[0][1]
        check("mirror: check derives canonical HookIP.exe URLs without "
              "fetching a checksum",
              latest2 == "v99.0.0" and offline2 is False
              and sha_pre2 is None
              and asset2 == ("https://github.com/"
                             f"{appmod.App.UPDATE_REPO}/releases/download/"
                             "v99.0.0/HookIP.exe")
              and sha_asset2 and sha_asset2.endswith("/HookIP.exe.sha256")
              and "HookIP_x64.exe" not in str(asset2),
              f"{asset2} {sha_asset2} {sha_pre2}")
        check("mirror: no extra relay/checksum request during the check",
              sum("gh-proxy.com" in u for u in _relay_urls) == 1
              and not any(".sha256" in u for u in _relay_urls),
              str(_relay_urls))
    else:
        check("mirror: check derives canonical HookIP.exe URLs without "
              "fetching a checksum", False, str(_cap2)[:200])


test_mirror_name_only_fallback()


# ---- 2026-12 round: update failures reported by users ------------------


def test_stale_proxy_opener_is_refreshed():
    """H1: urllib.request.urlopen's module opener caches getproxies() at
    first use. The launch check runs before Start, so a proxy enabled later
    was never seen; a changed proxy table must rebuild the opener."""
    import urllib.request as _ur
    calls = []
    class ProxyHandler:
        def __init__(self, proxies):
            self.proxies = proxies
    class _FakeOpener:
        handlers = [ProxyHandler({"http": "http://127.0.0.1:9"})]
    class _FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return None
    def fake_urlopen(req, timeout=None):
        calls.append(("urlopen", timeout))
        return _FakeResp()
    def fake_build_opener(*a, **k):
        calls.append(("build_opener",))
        return _FakeOpener()
    installed = []
    with _mock.patch.object(_ur, "_opener", _FakeOpener()), \
         _mock.patch.object(_ur, "getproxies", lambda: {}), \
         _mock.patch.object(_ur, "build_opener", fake_build_opener), \
         _mock.patch.object(_ur, "install_opener",
                            lambda op: installed.append(op)), \
         _mock.patch.object(_ur, "urlopen", fake_urlopen):
        appmod._open_with_current_proxy("https://api.github.com/x", 5)
    check("stale proxy opener: changed proxy table rebuilds the opener",
          len(installed) == 1
          and [c[0] for c in calls] == ["build_opener", "urlopen"],
          str(calls))
    calls.clear()
    with _mock.patch.object(_ur, "_opener", _FakeOpener()), \
         _mock.patch.object(_ur, "getproxies",
                            lambda: {"http": "http://127.0.0.1:9"}), \
         _mock.patch.object(_ur, "build_opener", fake_build_opener), \
         _mock.patch.object(_ur, "install_opener",
                            lambda op: installed.append(op)), \
         _mock.patch.object(_ur, "urlopen", fake_urlopen):
        appmod._open_with_current_proxy("https://api.github.com/x", 5)
    check("stale proxy opener: unchanged proxy table keeps the opener",
          len(installed) == 1
          and "build_opener" not in [c[0] for c in calls], str(calls))


test_stale_proxy_opener_is_refreshed()


def test_install_failure_missing_file_restores_button():
    d = tempfile.mkdtemp()
    try:
        app2 = make_fake_app()
        app2._downloaded_path = os.path.join(d, "gone.exe.new")
        with _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
            appmod.App._install_downloaded(app2, auto=True)
        check("install failure (missing file): button enabled + label",
              app2._dl_btn.state == "normal"
              and "install failed" in str(app2.update_label.text)
              and app2._installing is False,
              f"{app2._dl_btn.state!r} {app2.update_label.text!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)


test_install_failure_missing_file_restores_button()


def test_update_pair_prefers_matching_checksum():
    repo = "https://github.com/r/r"
    assets = [
        {"name": "HookIP_x64.exe",
         "browser_download_url": f"{repo}/HookIP_x64.exe"},
        {"name": "HookIP.exe",
         "browser_download_url": f"{repo}/HookIP.exe"},
        {"name": "HookIP.exe.sha256",
         "browser_download_url": f"{repo}/HookIP.exe.sha256"},
    ]
    exe, sha = appmod._pick_update_pair(assets, "AMD64")
    check("update pair: preferred exe without a checksum does not hide a valid pair",
          bool(exe) and exe.endswith("/HookIP.exe")
          and bool(sha) and sha.endswith("/HookIP.exe.sha256"),
          f"{exe} {sha}")
    exe2, sha2 = appmod._pick_update_pair(assets[:2], "AMD64")
    check("update pair: release without any .sha256 keeps top exe + derived name",
          bool(exe2) and exe2.endswith("/HookIP_x64.exe")
          and sha2 is None, f"{exe2} {sha2}")
    bad = [assets[1], {"name": "HookIP_x64.exe.sha256",
                       "browser_download_url":
                       f"{repo}/HookIP_x64.exe.sha256"}]
    exe3, sha3 = appmod._pick_update_pair(bad, "AMD64")
    check("update pair: mismatched checksum set fails closed",
          exe3 is None and bool(sha3)
          and sha3.endswith("HookIP_x64.exe.sha256"), f"{exe3} {sha3}")


test_update_pair_prefers_matching_checksum()


def test_checksum_probe_uses_asset_name_first():
    seen = []
    class R:
        def __init__(self, body):
            self.body = body
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return None
        def read(self, n=-1):
            return self.body[:n] if n is not None and n >= 0 else self.body
    def fake_fetch(u, timeout):
        seen.append(u)
        if u.endswith("/HookIP_ARM64.exe.sha256"):
            return R(("f" * 64 + "  HookIP_ARM64.exe").encode())
        return R(b"")
    found = appmod._tag_checksum("r/r", "v9.9.9", fake_fetch,
                                 exe_name="HookIP_ARM64.exe")
    check("checksum probe checks the asset's OWN .sha256 first",
          bool(found) and found[0] == "f" * 64 and len(seen) == 1
          and seen[0].endswith("/HookIP_ARM64.exe.sha256"),
          f"{found} {seen}")


test_checksum_probe_uses_asset_name_first()


def test_update_rule_trailing_zero_and_garbage():
    r = appmod.App._update_rule
    cur = appmod.__version__
    check("update rule: trailing-zero tag of the same version is current",
          r("v" + cur + ".0", False) == "current"
          and r("v" + cur, False) == "current",
          f"{r('v' + cur + '.0', False)} {r('v' + cur, False)}")
    check("update rule: unparseable tag is none, not ahead",
          r("nightly", False) == "none" and r("v", False) == "none",
          f"{r('nightly', False)} {r('v', False)}")
    app = make_fake_app()
    app._update_manual = True
    with _mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        appmod.App._update_result(app, "nightly", "https://github.com/x")
    check("update result: unrecognised tag says so, offers no pill/download",
          "unrecognised tag" in str(app.update_label.text)
          and app._update_asset_url is None,
          f"{app.update_label.text!r} {app._update_asset_url!r}")


test_update_rule_trailing_zero_and_garbage()


def test_update_toast_routes_through_app_toast():
    seen = []
    class A:
        def _toast(self, title, msg, **kw):
            seen.append((title, msg))
            return True
    appmod._notify_checked_for(A(), "t", "m", timeout_s=5)
    check("update toast: routed through app._toast (notify_checked)",
          len(seen) == 1 and seen[0] == ("t", "m"), str(seen))
    import inspect as _inspect
    dw = _inspect.getsource(appmod.App._download_worker)
    ins = _inspect.getsource(appmod.App._install_downloaded)
    check("update toasts: download/install paths do not bypass the checker",
          "notify.notify(" not in dw and "notify.notify(" not in ins)


test_update_toast_routes_through_app_toast()


def test_malformed_api_tries_redirect_fallback():
    class R:
        def __init__(self, u, b):
            self._u, self._b = u, b
        def geturl(self):
            return self._u
        def read(self, n=-1):
            return self._b
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return None
    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            return R(url, b"<html>captive portal</html>")
        if url.endswith("/releases/latest"):
            return R("https://github.com/x/y/releases/tag/v99.0.0", b"")
        raise OSError("no")
    cap = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._ui_queue = types.SimpleNamespace(put=lambda item: cap.append(item))
    app._update_fetch_direct = lambda *a, **k: (_ for _ in ()).throw(
        OSError("direct blocked"))
    with _mock.patch.object(_urlreq, "_opener", None), \
         _mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
         _mock.patch.object(_urlreq, "build_opener",
                            lambda *a, **k: (_ for _ in ()).throw(
                                OSError("direct blocked"))):
        appmod.App._update_worker(app)
    ok = bool(cap) and len(cap[0][1]) == 11
    if ok:
        latest, _u, off, asset, _s, _p, _b, _h, _sp, _t, _n = cap[0][1]
        check("malformed API body (captive portal) still tries the redirect fallback",
              latest == "v99.0.0" and off is False
              and bool(asset) and asset.endswith("/HookIP.exe"),
              f"{latest} {off} {asset}")
    else:
        check("malformed API body (captive portal) still tries the redirect fallback",
              False, str(cap)[:200])


test_malformed_api_tries_redirect_fallback()


def test_manual_check_sees_prerelease_via_list():
    import json as _js
    class R:
        def __init__(self, u, b):
            self._u, self._b = u, b
        def geturl(self):
            return self._u
        def read(self, n=-1):
            return self._b
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return None
    seen = []
    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        seen.append(url)
        body = _js.dumps([
            {"tag_name": "v99.1.0-beta", "prerelease": True, "draft": False,
             "html_url": "https://github.com/x/y/releases/tag/v99.1.0-beta",
             "body": "notes", "assets": []},
            {"tag_name": "v99.0.0", "prerelease": False, "draft": False,
             "html_url": "https://github.com/x/y/releases/tag/v99.0.0",
             "body": "notes", "assets": []},
        ]).encode()
        return R(url, body)
    cap = []
    app = make_fake_app()
    app.UPDATE_REPO = appmod.App.UPDATE_REPO
    app._update_manual = True
    app._ui_queue = types.SimpleNamespace(put=lambda item: cap.append(item))
    with _mock.patch.object(_urlreq, "_opener", None), \
         _mock.patch.object(_urlreq, "urlopen", fake_urlopen):
        appmod.App._update_worker(app)
    ok = bool(cap) and len(cap[0][1]) == 11
    if ok:
        latest, _u, off, _a, _s, pre, _b, _h, _sp, _t, _n = cap[0][1]
        check("manual check lists releases so a newer pre-release is offered",
              latest == "v99.1.0-beta" and pre is True and off is False
              and any("/releases?per_page=10" in u for u in seen),
              f"{latest} {pre} {seen}")
    else:
        check("manual check lists releases so a newer pre-release is offered",
              False, str(cap)[:200])


test_manual_check_sees_prerelease_via_list()


def test_startup_order_and_waiter_title():
    import inspect as _inspect
    src = io.open(appmod.__file__, encoding="utf-8").read()
    m = src.find("def run(")
    i_mutex = src.find("acquire_single_instance_resilient()", m)
    i_rb = src.find("_rb = _consume_update_rollback_note(", m)
    check("startup: rollback note consumed AFTER the single-instance check",
          0 < i_mutex < i_rb, f"mutex={i_mutex} note={i_rb}")
    check("startup: fresh .old backup is kept for the waiter's rollback",
          "os.path.getmtime(old) > 600" in src)
    ins = _inspect.getsource(appmod.App._install_downloaded)
    check("waiter: ignores the plain 'HookIP' already-running dialog title",
          "$_ -ne 'HookIP'" in ins)
    check("waiter: rollback copy retried and recovered exe fallback present",
          "HookIP_recovered.exe" in ins and "for ($r = 1; $r -le 3; $r++)" in ins)


test_startup_order_and_waiter_title()


print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
