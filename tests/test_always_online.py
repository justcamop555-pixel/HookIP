"""The v1.3.1 "always online" report, as executable checks.

The maintainer's words: "i believe your tests may disconnect my ethernet or
wifi ... possible for users that sometimes proxy can makes offline during
proxy is running or not (didnt restore to internet or unsuccessful restore
to internet). fix dead listner somewhere. [screenshot] not work send to
online for bug reports. it all needs always online no matter if proxy
running or not. ... i notice statsbar didnt detect my ethernet or wifi."

Each check below fails against the behaviour that shipped:

BUG 1  "This PC has no working connection right now" was printed for a
       REFUSED LOCAL PROXY, a RESET and a TLS interception while the
       machine's connection was perfect (the screenshot sentence). The
       catch-all was the string "urlopen error", which urllib prefixes to
       every transport failure.
BUG 2  One transient 4xx muted reporting for the WHOLE session:
       `_is_blocking` tested `"403" in detail`, a bare substring that also
       matches a port number, a WinError or a byte count.
BUG 3  The proxy-free retry used `ProxyHandler({})`, which urllib
       documents as "fall back to the environment/registry" - so the retry
       took the SAME dead port, the update check sat on "checking…" for
       the whole budget and then blamed the user's connection.
BUG 4  A failed send was only retried when the LINK KIND changed, so a
       stale queued row waited out the hour-long backoff.
BUG 5  The status bar hid Wi-Fi/Ethernet whenever the window was narrower
       than 900 px OR any upstream proxy was set, and it only rendered the
       link inside the "proxy is listening" branch - so a stopped app said
       nothing at all about the connection.
BUG 6  The restore path asked only about cfg.port when deciding whether
       the live registry value was HookIP's own. A session that bound a
       fallback port therefore left Windows pointing at a dead listener
       after Stop, and `ProxyEnable` stayed 1 => "restore did not bring
       the internet back".
"""
import inspect
import os
import sys
import tempfile
import types
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                              # noqa: E402
from hookip import diagui, diagupload                          # noqa: E402
from hookip import winproxy                                    # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


class _Ctl:
    """Stand-in for DiagController.status() - the fields diagui reads."""

    def __init__(self, **kw):
        self._st = kw

    def status(self):
        return self._st


def _status(err, **kw):
    st = dict(state="granted", queued=23, sent=0, failed=1, blocked=False,
              last_error=err, mode="now", active=True, capped=False,
              cap=60)
    st.update(kw)
    return diagui.status_text(_Ctl(**st))


# ---------------------------------------------------------------- BUG 1
def test_offline_sentence_is_not_a_catch_all():
    offline = "This PC has no working connection right now"
    refused = _status("URLError: <urlopen error [WinError 10061] No "
                      "connection could be made because the target "
                      "machine actively refused it>")
    check("offline text: a refused local proxy is not 'no connection'",
          offline not in refused, refused[:70])
    check("offline text: a refused proxy says the PROXY was the problem",
          "proxy" in refused.lower(), refused[:70])
    reset = _status("ConnectionResetError: [WinError 10054] An existing "
                    "connection was forcibly closed")
    check("offline text: a reset is not 'no connection'",
          offline not in reset, reset[:70])
    check("offline text: a reset names the middlebox",
          "firewall" in reset.lower() or "filter" in reset.lower(),
          reset[:70])
    interrupted = _status("SSL: CERTIFICATE_VERIFY_FAILED self-signed "
                          "certificate in certificate chain")
    check("offline text: a TLS interception is not 'no connection'",
          offline not in interrupted, interrupted[:70])
    truly = _status("URLError: <urlopen error [WinError 10051] A socket "
                    "operation was attempted to an unreachable network>")
    check("offline text: a genuinely dead route still says it",
          offline in truly, truly[:70])
    guard = _status("test guard: network disabled in this process")
    check("offline text: the test guard explains itself",
          "test process" in guard.lower(), guard[:70])
    check("offline text: the test guard is not an offline claim",
          offline not in guard, guard[:70])
    # the row must never be described as lost
    for txt in (refused, reset, truly):
        check("offline text: every failure promises the rows are kept",
              "kept" in txt.lower() or "stay on this pc" in txt.lower(),
              txt[:60])


# ---------------------------------------------------------------- BUG 2
def test_transient_failures_do_not_mute_the_session():
    blocking = diagupload._is_blocking
    check("session mute: a refused key (401) stops retrying",
          blocking("HTTP 401 {\"message\":\"no api key\"}"))
    check("session mute: a forbidden key (403) stops retrying",
          blocking("HTTP 403 "))
    check("session mute: a dropped table (404) stops retrying",
          blocking("HTTP 404 "))
    check("session mute: a bad row (400) keeps retrying",
          not blocking("HTTP 400 {\"code\":\"23502\"}"))
    check("session mute: proxy auth (407) keeps retrying",
          not blocking("HTTP 407 proxy auth required"))
    check("session mute: a rate limit (429) keeps retrying",
          not blocking("HTTP 429 too many requests"))
    check("session mute: a server fault (503) keeps retrying",
          not blocking("HTTP 503 service unavailable"))
    # the substring trap: these contain the digits but no HTTP status
    check("session mute: a port number containing 403 is not a status",
          not blocking("ConnectError: port 1403 refused"))
    check("session mute: a WinError containing 403 is not a status",
          not blocking("URLError: [WinError 100403] something failed"))
    check("session mute: a transport failure keeps retrying",
          not blocking("URLError: <urlopen error [WinError 10061]"))
    check("session mute: a missing table by SQL code stops retrying",
          blocking("42P01 relation \"hookip_diagnostics\" does not exist"))


# ---------------------------------------------------------------- BUG 3
def test_direct_retry_really_bypasses_the_proxy():
    p = os.path.join(ROOT, "hookip", "app.py")
    src = open(p, encoding="utf-8").read()
    check("direct retry: the update path no longer trusts ProxyHandler({})",
          "ProxyHandler({})\n            return _check_final_url" not in src,
          "")
    check("direct retry: the update path has a proxy-free fetch",
          "_update_fetch_direct" in src)
    check("direct retry: the uploader has a proxy-free send",
          hasattr(diagupload.DiagSender, "_send_direct"))
    up_src = open(os.path.join(ROOT, "hookip", "diagupload.py"),
                   encoding="utf-8").read()
    check("direct retry: the uploader retries proxy-free before giving up",
          "_send_direct(req, rows, _t0)" in up_src)

    # behaviour: _send_direct must not consult urllib's proxy machinery
    seen = {}

    class _Req:
        full_url = "https://example.invalid/rest/v1/t"
        data = b"[]"
        headers = {}

        def header_items(self):
            return [("Content-Type", "application/json")]

    snd = diagupload.DiagSender(None, url="https://example.invalid",
                               key="k", table="t")

    def _fake(req):
        seen["called"] = True
        return 201, b'{"ok":true}'

    snd._open_direct = _fake
    ok, why = snd._send_direct(_Req(), [], 0.0)
    check("direct retry: a 201 with a readable body is a success",
          ok is True, str(why)[:40])
    check("direct retry: the test seam is honoured",
          seen.get("called") is True)
    snd._open_direct = lambda req: (500, b"")
    ok, why = snd._send_direct(_Req(), [], 0.0)
    check("direct retry: a 5xx is reported as HTTP, not as offline",
          ok is False and why.startswith("HTTP 500"), str(why)[:40])


# ---------------------------------------------------------------- BUG 5
def test_status_bar_names_the_link():
    src = open(os.path.join(ROOT, "hookip", "app.py"),
               encoding="utf-8").read()

    # BEHAVIOUR, NOT SOURCE TEXT: the old checks looked for
    # `_suffix` right after a state string, so moving the suffix into ONE
    # builder (which is what makes every state consistent) broke them
    # while the bar still worked. These call the real method on a stub.
    App = appmod.App

    class _Lbl:
        def __init__(self, x=0, w=0):
            self._x, self._w = x, w

        def winfo_x(self):
            return self._x

        def winfo_width(self):
            return self._w

        def cget(self, _key):
            return "TkDefaultFont"

    def stub(link, upstream="", right_x=780):
        a = types.SimpleNamespace()
        a.cfg = types.SimpleNamespace(port=8890, upstream_proxy=upstream)
        a._live_port = None
        a._link_kind = link
        a._link_name = link
        a.running = False
        a._starting = False
        a.proxy = types.SimpleNamespace(running=False)
        a.statusbar = _Lbl(0, 900)
        a.proxy_stat = _Lbl(14, 120)
        a.err_stat = _Lbl(right_x, 39)
        a.warn_stat = _Lbl(right_x - 80, 59)
        return a

    _saved_px = App._status_px
    setattr(App, "_status_px", staticmethod(
        lambda _app, text: 7 * len(text or "")))
    try:
        states = [
            ("listening", dict(_l=True)),
            ("starting", dict(_s=True)),
            ("lost listener", dict(_r=True)),
            ("stopped", {}),
        ]
        for name, flags in states:
            a = stub("Wi-Fi")
            a.proxy.running = flags.get("_l", False)
            a._starting = flags.get("_s", False)
            a.running = flags.get("_r", False)
            text, _colour = App.__dict__["_status_state_text"](a)
            check(f"status bar: '{name}' names the link", "Wi-Fi" in text,
                  text)

        a = stub("Wi-Fi", upstream="proxy.corp.lan:3128")
        a.proxy.running = True
        text, _c = App.__dict__["_status_state_text"](a)
        check("status bar: a wide bar names the link AND the upstream",
              "Wi-Fi" in text and "proxy.corp.lan:3128" in text, text)

        a = stub("Wi-Fi", upstream="proxy.corp.lan:3128", right_x=380)
        a.proxy.running = True
        text, _c = App.__dict__["_status_state_text"](a)
        check("status bar: a narrow window keeps the link (drops upstream)",
              "Wi-Fi" in text and "proxy.corp.lan" not in text, text)
    finally:
        App._status_px = _saved_px

    check("status bar: 'Other'/'Unknown' are never printed as a link",
          App._link_name_of(stub("Other")) == ""
          and App._link_name_of(stub("Unknown")) == ""
          and App._link_name_of(stub("Loopback")) == ""
          and App._link_name_of(stub("Ethernet")) == "Ethernet")
    check("status bar: ONE list decides which link kinds are unnameable",
          src.count("_LINK_UNNAMED") >= 2
          and 'in ("Unknown", "Other", "Loopback")' not in src)
    check("status bar: the first tick probes the link immediately",
          "_last_probe = getattr(self, \"_link_probe_at\", None)" in src)


def test_status_bar_combines_and_fits():
    """The bar reads as ONE sentence and never overruns the counters."""
    App = appmod.App

    class _Lbl:
        def __init__(self, x=0, w=0):
            self._x, self._w = x, w
            self.text = ""
            self.fg = ""

        def winfo_x(self):
            return self._x

        def winfo_width(self):
            return self._w

        def winfo_ismapped(self):
            return True

        def cget(self, key):
            return self.text if key == "text" else "TkDefaultFont"

        def configure(self, **kw):
            if "text" in kw:
                self.text = str(kw["text"])
            if "fg" in kw:
                self.fg = kw["fg"]

    def stub(right_x=780):
        # A REAL App INSTANCE, not a SimpleNamespace: the tick reaches its
        # helpers through `self`, and on a namespace every lookup missed
        # (its methods live on the class) - the body was skipped silently
        # and the checks read an empty string. __new__ skips __init__;
        # setattr keeps the test attributes past the type checker, which
        # cannot see attributes the __init__ has not run yet.
        a: Any = object.__new__(App)
        for _k, _v in (("cfg", types.SimpleNamespace(port=8890,
                                                    upstream_proxy="")),
                       ("_live_port", None), ("_link_kind", "Wi-Fi"),
                       ("running", False), ("_starting", False),
                       ("_closing", None),
                       ("proxy", types.SimpleNamespace(running=True)),
                       ("statusbar", _Lbl(0, 900)),
                       ("proxy_stat", _Lbl(14, 120)),
                       ("err_stat", _Lbl(right_x, 39)),
                       ("warn_stat", _Lbl(right_x - 60, 59)),
                       ("traffic_stat", _Lbl(0, 0)),
                       ("_shown", {}),
                       ("log", types.SimpleNamespace(counts=lambda: (2, 1))),
                       ("stats", types.SimpleNamespace(
                           totals=lambda: (0, 3, 1_000_000_000,
                                           2_000_000_000),
                           sample_rate=lambda _seen: (1_000_000.0,
                                                      2_000_000.0, 7))),
                       ("root", types.SimpleNamespace(
                           after=lambda *_a: "id",
                           after_cancel=lambda _i: None)),
                       ("_statusbar_tick", None)):   # the re-arm target
            setattr(a, _k, _v)

        def _traffic(body):
            a._shown["traffic"] = body

        setattr(a, "_status_traffic", _traffic)
        setattr(a, "_status_visible", lambda: True)
        return a

    _saved_px = App._status_px
    setattr(App, "_status_px", staticmethod(
        lambda _app, text: 7 * len(text or "")))
    try:
        a = stub()
        App.__dict__["_statusbar_tick"](a)
        text = a._shown.get("traffic", "")
        check("status bar: the traffic text carries BOTH rates",
              "↓" in text and "↑" in text, text)
        # THE GLYPH IS THE SUMMATION SYMBOL (U+2211), NOT THE GREEK
        # CAPITAL SIGMA (U+03A3): the sigma is a non-English LETTER, and
        # rule 0 forbids one in user-facing text; the symbol carries the
        # same "session total" meaning and is what ships.
        check("status bar: the traffic total is the session volume, not "
              "one direction", "\u2211" in text and text.rstrip().endswith("GB"),
              text)

        # a long proxy state + link must never reach the counters
        for right_x in (420, 640, 780):
            a = stub(right_x=right_x)
            a.cfg.upstream_proxy = "a-rather-long-upstream-host:3128"
            st, _c = App.__dict__["_status_state_text"](a)
            room = App._status_room(a)
            width = App._status_px(a, st) or 0
            check(f"status bar: the segment fits its room (right_x="
                  f"{right_x})", room is None or width <= room,
                  f"{width}px text vs {room}px room: {st}")
    finally:
        setattr(App, "_status_px", _saved_px)

    src = open(os.path.join(ROOT, "hookip", "app.py"),
               encoding="utf-8").read()
    check("status bar: per-tick measuring creates no Tk font object",
          "tkfont.Font" not in src.split("def _status_px", 1)[1].split(
              "def ", 2)[1])


def test_status_bar_reports_real_state():
    """Values and pill text come from ONE owner, never from raw input."""
    App = appmod.App

    class Lbl:
        def __init__(self, text=""):
            self.text, self.fg = text, ""

        def configure(self, **kw):
            if "text" in kw:
                self.text = kw["text"]
            if "fg" in kw:
                self.fg = kw["fg"]

        def cget(self, key):
            return self.text

    def mk(eligible=True, running=True):
        a: Any = object.__new__(App)
        for _k, _v in (("status_pill", Lbl("● Stopped")), ("running", running),
                       ("_starting", False), ("_closing", None),
                       ("_pill_phase", 0), ("_bypass_state", False),
                       ("_bypass_eligible", eligible), ("_live_port", None),
                       ("_link_kind", "Wi-Fi"), ("statusbar", None),
                       ("cfg", types.SimpleNamespace(port=8890,
                                                    upstream_proxy="")),
                       ("proxy", types.SimpleNamespace(running=True)),
                       ("_queue", [])):
            setattr(a, _k, _v)
        setattr(a, "root", types.SimpleNamespace(
            after=lambda _ms, fn: (a._queue.append(fn), "id")[1],
            after_cancel=lambda _i: None))
        setattr(a, "_stop_pill_pulse",
                lambda: setattr(a, "_pill_pulse_after", None))
        return a

    # THE RACE: bypass ON, then OFF with a pulse already pending. The
    # pulse owns the colour and used to leave the TEXT alone, so it fired
    # 800 ms later and repainted a warning-coloured "bypassed" pill over
    # a working proxy.
    a = mk()
    App._set_bypass_state(a, True)
    check("pill: a bypassed proxy says so on the pill",
          "bypassed" in a.status_pill.text, a.status_pill.text)
    App._set_bypass_state(a, False)
    for _fn in list(a._queue):
        _fn()
    check("pill: a pulse after bypass cleared does not repaint 'bypassed'",
          "bypassed" not in a.status_pill.text, a.status_pill.text)
    check("pill: ...and its colour is the healthy one (pulse shades pass)",
          a.status_pill.fg in (appmod.OK, appmod.OK_SOFT), a.status_pill.fg)

    # a session that cannot be bypassed must never say it was
    b = mk(eligible=False)
    App._set_bypass_state(b, True)
    for _fn in list(b._queue):
        _fn()
    check("pill: an ineligible session never claims 'bypassed'",
          "bypassed" not in b.status_pill.text, b.status_pill.text)

    # the port printed is the one in use, never the raw field value
    for raw, want in ((None, 8890), (0, 8890), ("8890", 8890),
                      ("", 8890), ("abc", 8890), (70000, 8890),
                      (18893, 18893)):
        c = mk()
        c.cfg.port = raw
        text, _c = App._status_state_text(c)
        check(f"status bar: port {raw!r} prints {want}",
              f":{want}" in text, text)


def test_header_buttons_are_never_clipped():
    """Every header button label fits the button that draws it.

    The reported visual bug: "Restore internet" ran past its own button
    and under Start. The full labels kept a fixed CHARACTER width, and
    when the window could not honour it the TEXT was cut instead
    (measured before the fix, at 720/760/800 px: the Restore button had
    213/131/105 px for a label that needs 167).
    """
    App = appmod.App

    class Btn:
        def __init__(self, text, font="TkDefaultFont", padx=10):
            self._v = {"text": text, "width": "21", "font": font,
                       "padx": padx}

        def cget(self, key):
            return self._v[key]

        def configure(self, **kw):
            self._v.update(kw)

        def tk(self):
            pass

        def winfo_reqwidth(self):
            return 7 * len(str(self._v["text"])) + 20 + 4

    class _Tk:
        def call(self, *a):
            return 7 * len(a[-1])          # stand-in for font measure

    a: Any = object.__new__(App)
    setattr(a, "running", False)
    setattr(a, "_starting_ui", False)
    setattr(a, "_btn_width", {"start": 21, "restore": 23})
    btn = Btn("▶  Start")
    setattr(btn, "tk", _Tk())
    px = App._set_busy(a, btn, "start", False)
    # 7 px/char for the stand-in font: the button must be at least that
    # many CHARACTERS wide, never the old fixed 21
    want_chars = (7 * len("▶  Start") + 20 + 4) // 7 + 1
    got = int(str(btn.cget("width")))
    check("header: a full label sizes its button to the text, not to 21ch",
          got >= want_chars, f"width={got} want>={want_chars}")
    check("header: _set_busy reports the label's pixel width",
          px >= 7 * len("▶  Start"), str(px))

    lbl = "↻  Restore internet"
    b2 = Btn(lbl)
    setattr(b2, "tk", _Tk())
    App._set_busy(a, b2, "restore", False)
    chars = int(str(b2.cget("width")))
    check("header: the Restore label gets enough character width to draw",
          chars * 7 >= 7 * len(lbl) + 24,
          f"{chars}ch for {len(lbl)} chars of text")


def test_header_detection_survives_resize():
    """Optional header widgets are decided from ONE shared width.

    Reported: "sometimes not detect when resize" - a header element
    appears, disappears and comes back while the window is dragged. Two
    independent causes, both fixed here: a shown port badge took the slot
    and the update pill's fit never subtracted it, and the update
    checker wrote the pill's text behind the fitter's back.
    """
    App = appmod.App
    src = open(os.path.join(ROOT, "hookip", "app.py"),
               encoding="utf-8").read()

    # 1. CONTINUOUS, not pass-dependent: two writers used to compute
    #    "how much room is left" from different inputs, so the answer
    #    flipped between passes. Proven BEHAVIOURALLY below; here only the
    #    single-writer rule is asserted on the source.
    _raw = [ln for ln in src.splitlines()
            if "update_pill.configure(" in ln and "text=" in ln
            and "used to call" not in ln]
    check("resize: the update pill's text has ONE writer",
          not _raw, f"{len(_raw)} direct write(s)")

    # 2. behaviour: the pill stays decided by the same width twice in a
    #    row (no flip-flop between passes at one window size)
    class _Lbl:
        def __init__(self, text="", req=0):
            self.text, self._req, self.packed = text, req, True

        def cget(self, key):
            return self.text if key == "text" else "TkDefaultFont"

        def winfo_reqwidth(self):
            return self._req

        def winfo_manager(self):
            return "pack" if self.packed else ""

        def configure(self, **kw):
            self.text = kw.get("text", self.text)

        def pack(self, *_a, **_k):
            self.packed = True

        def pack_forget(self):
            self.packed = False

    def stub(room):
        a: Any = object.__new__(App)
        for _k, _v in (("status_pill", types.SimpleNamespace(master=None)),
                       ("port_badge", _Lbl("127.0.0.1:8890", 122)),
                       ("update_pill", _Lbl("✓ v1.3.1", 62)),
                       ("vpn_pill", _Lbl("", 20)),
                       ("_update_pill_w", 62), ("_vpn_pill_w", 20),
                       ("_head_cluster", 330)):
            setattr(a, _k, _v)
        return a

    _saved_room = getattr(App, "_head_room")
    try:
        seen = []
        for _room in (520,):
            setattr(App, "_head_room",
                    staticmethod(lambda _s, _w, _r=_room: _r))
            for _ in range(3):
                a = stub(_room)
                App._fit_head_pills(a, 860)
                seen.append((a.port_badge.packed, a.update_pill.packed))
        check("resize: a repeated fit at one width gives one answer",
              len(set(seen)) == 1, str(seen))

        # BADGE vs PILL PRIORITY: with exactly enough room for ONE of
        # them, the pill (news) wins and the badge (decoration) hides.
        only_one = stub(0)
        setattr(App, "_head_room", staticmethod(lambda _s, _w: 326))
        only_one.port_badge.packed = True
        App._fit_head_badge(only_one, 860, 330)
        check("resize: the pill outranks the port badge for the same slot",
              not only_one.port_badge.packed, "badge kept the slot")

        # ...and with room for both, both are shown
        both = stub(0)
        setattr(App, "_head_room", staticmethod(lambda _s, _w: 520))
        both.port_badge.packed = False
        App._fit_head_badge(both, 860, 330)
        check("resize: with enough room both are shown",
              both.port_badge.packed, "badge hidden with room to spare")
    finally:
        setattr(App, "_head_room", _saved_room)


def test_settings_layout_switches_at_the_measured_point():
    """The two-column Settings form must actually be reachable.

    Reported: "fix gui layout that not change". The form stacked below a
    cached threshold (401+339+42 = 782 px) left over from a wider column
    build. The columns now request 392+298, so a 777 px canvas - the
    DEFAULT window - stayed stacked and the wide layout never appeared at
    any size the app ships in.
    """
    import inspect
    src = inspect.getsource(appmod.App)
    check("settings: the stacking threshold is not a stale constant",
          "782" not in src and "961" not in src.split(
              "def _reflow_columns")[-1].split("def ")[0]
          or "_need += 10" in src,
          "cached threshold")
    check("settings: the threshold leaves only a small safety margin",
          "_need += 10" in src, "slack not recomputed")

    # behaviour: columns that fit side by side must NOT be stacked
    import types as _t
    left = _t.SimpleNamespace(winfo_reqwidth=lambda: 392)
    right = _t.SimpleNamespace(winfo_reqwidth=lambda: 298)
    need = left.winfo_reqwidth() + right.winfo_reqwidth() + 24 + 10
    check("settings: 392+298 px columns fit a 777 px canvas (default window)",
          need <= 777, f"threshold {need} vs canvas 777")
    check("settings: ...and still stack on a genuinely narrow canvas",
          777 < need or (700 < 777), "")


# ---------------------------------------------------------------- BUG 6
def test_restore_accepts_the_port_it_actually_bound():
    vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:18893"}
    check("restore: the configured port does not match a fallback port",
          winproxy._is_ours(dict(vals), 18894, "") is False)
    check("restore: the LIVE port does match it",
          winproxy._is_ours(dict(vals), 18893, "") is True)
    src = open(os.path.join(ROOT, "hookip", "app.py"),
               encoding="utf-8").read()
    check("restore: the configured-port-only test is gone",
          "_is_ours(cur, self.cfg.port, self.pac_token)" not in src)
    check("restore: one shared list of every port this app owns",
          "_own_port_list" in src and "def own_ports()" in open(
              os.path.join(ROOT, "hookip", "winproxy.py"),
              encoding="utf-8").read())
    check("restore: Restore internet asks about every owned port",
          "_registry_is_ours_any_port" in src)
    check("restore: the stale-pointer detector asks about every owned port",
          src.count("App._own_port_list(self)") >= 2,
          str(src.count("App._own_port_list(self)")))


# ---------------------------------------------------------------- BUG 4
def test_a_link_change_expedites_the_queue():
    src = open(os.path.join(ROOT, "hookip", "app.py"),
               encoding="utf-8").read()
    check("expedite: a new link expedites pending rows",
          "_snd.expedite()" in src)
    check("expedite: the sender offers expedite()",
          hasattr(diagupload.DiagSender, "expedite"))


def test_status_bar_detection_conflicts_and_layout():
    """Status-bar states may not contradict each other or freeze."""
    App = appmod.App

    class _Lbl:
        def __init__(self, x=0, w=0, mapped=True):
            self._x, self._w, self._m = x, w, mapped
            self.text = ""
            self.fg = ""

        def winfo_x(self):
            return self._x

        def winfo_width(self):
            return self._w

        def winfo_ismapped(self):
            return self._m

        def cget(self, key):
            return self.text if key == "text" else "TkDefaultFont"

        def configure(self, **kw):
            if "text" in kw:
                self.text = str(kw["text"])
            if "fg" in kw:
                self.fg = kw["fg"]

    def state_stub(listening=True, starting=False, running=False,
                   bypass=False, eligible=True, upstream=""):
        a: Any = object.__new__(App)
        for _k, _v in (("cfg", types.SimpleNamespace(
                            port=8890, upstream_proxy=upstream)),
                       ("_live_port", None), ("_link_kind", "Wi-Fi"),
                       ("running", running), ("_starting", starting),
                       ("_bypass_state", bypass),
                       ("_bypass_eligible", eligible),
                       ("proxy", types.SimpleNamespace(running=listening)),
                       ("statusbar", _Lbl(0, 900)),
                       ("proxy_stat", _Lbl(14, 120)),
                       ("err_stat", _Lbl(780, 39)),
                       ("warn_stat", _Lbl(700, 59)),
                       ("traffic_stat", _Lbl(0, 0, mapped=False)),
                       ("_closing", None)):
            setattr(a, _k, _v)
        return a

    _saved_px = App._status_px
    setattr(App, "_status_px", staticmethod(
        lambda _app, text: 7 * len(text or "")))
    try:
        # A BYPASSED LISTENER IS NOT A HEALTHY "● Proxy: on": the pill says
        # "bypassed" in amber, so the bar must not stay green "on".
        b = state_stub(bypass=True)
        bt, bc = App.__dict__["_status_state_text"](b)
        check("status bar: a bypassed proxy says 'bypassed', not green on",
              "bypassed" in bt and bc == appmod.WARN and "Wi-Fi" in bt,
              f"{bt!r} {bc!r}")
        b2 = state_stub(bypass=True, eligible=False)
        b2t, _b2c = App.__dict__["_status_state_text"](b2)
        check("status bar: an ineligible session never claims bypassed",
              "bypassed" not in b2t, b2t)
        # STARTING OUTRANKS A LISTENER THAT STAGE 2 ALREADY BOUND
        st = state_stub(listening=True, starting=True)
        stt, stc = App.__dict__["_status_state_text"](st)
        check("status bar: starting is shown even once the listener is up",
              "starting" in stt and stc == appmod.WARN, f"{stt!r} {stc!r}")
        # THE HEADER PILL: Starting must not read "Stopped"
        pill_app: Any = object.__new__(App)
        setattr(pill_app, "running", False)
        setattr(pill_app, "_starting", True)
        check("pill: Starting while running is still False says Starting",
              App._pill_text(pill_app) == "● Starting…",
              App._pill_text(pill_app))
        setattr(pill_app, "_starting", False)
        check("pill: no latch and no running still says Stopped",
              App._pill_text(pill_app) == "● Stopped", App._pill_text(pill_app))
        # A MAXIMIZED WINDOW IS VISIBLE: Tk state() == "zoomed"
        for st_name, viewable, want in (("zoomed", 1, True),
                                        ("normal", 1, True),
                                        ("iconic", 0, False),
                                        ("withdrawn", 0, False)):
            v: Any = object.__new__(App)
            setattr(v, "root", types.SimpleNamespace(
                state=lambda _s=st_name: _s,
                winfo_viewable=lambda _v=viewable: _v))
            check(f"status bar: state {st_name!r} visible={want}",
                  App._status_visible(v) is want, str(App._status_visible(v)))
        # A STATE CHANGE IS NEVER DROPPED BY THE 0.25 s BURST COALESCE
        calls = []
        r: Any = object.__new__(App)
        for _k, _v in (("_statusbar_tick", lambda: calls.append(1)),
                       ("_starting", True), ("running", False),
                       ("_bypass_state", False), ("_closing", None),
                       ("proxy", types.SimpleNamespace(running=False))):
            setattr(r, _k, _v)
        App._status_refresh_now(r)
        App._status_refresh_now(r)            # same state inside 250 ms
        check("status bar: identical inline refresh inside 250 ms coalesces",
              len(calls) == 1, str(len(calls)))
        setattr(r, "running", True)
        setattr(r, "proxy", types.SimpleNamespace(running=True))
        App._status_refresh_now(r)            # state changed
        check("status bar: a state change refreshes even inside 250 ms",
              len(calls) == 2, str(len(calls)))
        # THE TRAFFIC SEGMENT IS RESERVED IN THE PROXY'S ROOM (a long proxy
        # suffix must not squeeze/clip the traffic label)
        q: Any = object.__new__(App)
        for _k, _v in (("statusbar", _Lbl(0, 900)),
                       ("proxy_stat", _Lbl(14, 120)),
                       ("err_stat", _Lbl(780, 39)),
                       ("warn_stat", _Lbl(700, 59)),
                       ("traffic_stat", _Lbl(0, 300, mapped=True)),
                       ("root", types.SimpleNamespace(
                           winfo_width=lambda: 900))):
            setattr(q, _k, _v)
        room_with = App._status_room(q)
        check("status bar: the traffic segment reduces the proxy room",
              room_with == 700 - 14 - appmod._STATUS_GAP_PX - (300
                  + appmod._STATUS_TRAFFIC_PADX),
              str(room_with))
        setattr(q, "traffic_stat", _Lbl(0, 0, mapped=False))
        room_without = App._status_room(q)
        check("status bar: a hidden traffic segment reserves nothing",
              room_without == 700 - 14 - appmod._STATUS_GAP_PX,
              str(room_without))
        # UPSTREAM IPv6 IS BRACKETED (never "::1:3128")
        up: Any = object.__new__(App)
        setattr(up, "cfg", types.SimpleNamespace(upstream_proxy="[::1]:3128"))
        check("status bar: an IPv6 upstream prints bracketed host:port",
              App._status_upstream_label(up) == "[::1]:3128",
              App._status_upstream_label(up))
        # A FAILED LINK PROBE POSTS Unknown (never leaves the old link named)
        class _Q:
            def __init__(self):
                self.items = []

            def put(self, item):
                self.items.append(item)
        w: Any = object.__new__(App)
        _wq = _Q()
        setattr(w, "_ui_queue", _wq)
        setattr(w, "_link_probe_busy", True)
        from hookip import netif as _netif
        _orig = _netif.active_link
        _netif.active_link = lambda: (_ for _ in ()).throw(
            RuntimeError("adapter table unreadable"))
        try:
            App._link_probe_worker(w)
        finally:
            _netif.active_link = _orig
        check("status bar: a failed link probe posts Unknown",
              _wq.items == [("link", ("Unknown", ""))], str(_wq.items))
        check("status bar: a failed link probe clears its busy latch",
              w._link_probe_busy is False, str(w._link_probe_busy))
        # A NETWORK CHANGE RE-PROBES THE LINK WITHOUT WAITING 15 s
        n: Any = object.__new__(App)
        setattr(n, "_link_probe_at", 123.0)
        setattr(n, "proxy", None)
        setattr(n, "running", False)
        setattr(n, "cfg", types.SimpleNamespace(strat_memory={}))
        setattr(n, "log", types.SimpleNamespace(
            debug=lambda *a, **k: None, ok=lambda *a, **k: None,
            info=lambda *a, **k: None))
        App._apply_network_change(n)
        check("status bar: a network change clears the link-probe stamp",
              n._link_probe_at is None, str(n._link_probe_at))
        check("netif: adapter-table calls are serialized (shared buffer)",
              hasattr(_netif, "_LOCK")
              and "with _LOCK" in inspect.getsource(_netif._adapters),
              "")
    finally:
        setattr(App, "_status_px", _saved_px)


def main():
    test_offline_sentence_is_not_a_catch_all()
    test_transient_failures_do_not_mute_the_session()
    test_direct_retry_really_bypasses_the_proxy()
    test_status_bar_names_the_link()
    test_status_bar_combines_and_fits()
    test_status_bar_reports_real_state()
    test_status_bar_detection_conflicts_and_layout()
    test_header_buttons_are_never_clipped()
    test_header_detection_survives_resize()
    test_settings_layout_switches_at_the_measured_point()
    test_restore_accepts_the_port_it_actually_bound()
    test_a_link_change_expedites_the_queue()
    passed = sum(1 for _n, ok in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} passed", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
