"""First-launch consent card + the Settings controls for diagnostics.

Design rules taken from the project's own promise:
  * NO is a first-class button, not a dismissed dialog. One click, and it
    is never asked again.
  * The card states what is sent in the user's words, not in ours.
  * "What exactly is sent?" shows the REAL payload the scrubber produces -
    generated from a live sample, not a hand-written example that could
    drift from the code.
"""
import json
import tkinter as tk
from tkinter import ttk

from . import diagscrub, diagupload
from . import theme as _aero
from .tooltips import Tooltip


def _stage3_call(name, *args):
    """Call an optional Rust stage-3 helper; None means use the Python path."""
    try:
        from . import rustcore
        if rustcore.available():
            fn = getattr(rustcore, name, None)
            if fn is not None:
                return fn(*args)
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return None

_SAMPLE = ("www.youtube.com:443 failed after TimeoutError; "
           "signed in as alice@school.edu on C:\\Users\\alice\\Desktop")


def bind_wheel(pane):
    """Let the MOUSE WHEEL and a TRACKPAD scroll `pane` (a Text).

    These report windows live OUTSIDE the main app, so they never get the
    app's wheel wiring - and the app EMPTIES Tk's own Text class wheel
    binding (App._own_class_wheel) to stop double-scrolling its own panes.
    That disarm is global to the interpreter, so a bare tk.Text here had
    NO wheel handling at all: the scrollbar's thumb was the only way
    through a long report (measured: a notch left the view at 0.000).

    One handler owns the notch on both platforms (Windows/macOS send
    <MouseWheel> with a +/-120 delta, X11 sends Button-4/Button-5), with
    Shift for the sideways gesture. Tk 9 delivers a laptop precision
    touchpad / high-resolution wheel as <TouchpadScroll> (both axes
    packed into %D, in pixels) - bound here too, or the report was dead
    on a laptop while working on a desktop mouse. Never raises: a report
    window must open even if a binding is refused.
    """
    def _notch(event):
        try:
            num = getattr(event, "num", 0)
            # Tk 9.0.4/win32 reaches a <Button-4> script with num=8 and a
            # <Button-5> script with num=9, and reports type '4' for BOTH.
            # Testing `num in (4, 5)` alone therefore read every Button
            # wheel event as "delta 0 -> force UP" and a scroll-down notch
            # moved the report the wrong way (or nowhere, at the top).
            if num in (4, 5):
                up = num == 4
            elif num in (8, 9):
                up = num == 8
            else:
                delta = int(getattr(event, "delta", 0) or 0)
                if not delta:
                    return "break"
                up = delta > 0
            shift = bool(getattr(event, "state", 0) & 0x0001)
            if shift:
                pane.xview_scroll(-3 if up else 3, "units")
            else:
                pane.yview_scroll(-3 if up else 3, "units")
        except (tk.TclError, AttributeError, TypeError, ValueError):
            pass
        return "break"

    def _touch(event):
        try:
            raw = int(getattr(event, "delta", 0) or 0) & 0xFFFFFFFF
            if raw >= 0x80000000:
                raw -= 0x100000000
            dx = raw >> 16
            low = raw & 0xFFFF
            dy = low - 0x10000 if low >= 0x8000 else low
            if not dx and not dy:
                return "break"
            try:
                scale = max(0.5, min(4.0, float(
                    pane.tk.call("tk", "scaling")) * 0.75))
            except (tk.TclError, AttributeError, TypeError, ValueError):
                scale = 1.0
            if int(getattr(event, "state", 0) or 0) & 0x4:
                scale *= 3.0
            if dx:
                px = max(1, int(round(abs(dx) * scale)))
                pane.xview_scroll(-px if dx > 0 else px, "pixels")
            if dy:
                px = max(1, int(round(abs(dy) * scale)))
                pane.yview_scroll(-px if dy > 0 else px, "pixels")
        except (tk.TclError, AttributeError, TypeError, ValueError):
            pass
        return "break"

    for _seq in ("<MouseWheel>", "<Button-4>", "<Button-5>",
                 "<Shift-MouseWheel>", "<Shift-Button-4>", "<Shift-Button-5>"):
        try:
            pane.bind(_seq, _notch, add="+")
        except (tk.TclError, AttributeError):
            return pane
    try:
        pane.bind("<TouchpadScroll>", _touch, add="+")
    except (tk.TclError, AttributeError):
        pass
    return pane


def _wrap_for(screen_w: int) -> int:
    """Text width that fits the SMALLEST screen, not just this one.

    A fixed wraplength clipped the card's sentences on a 1366x768 laptop
    with 125% scaling (the card is centred on a ~1090 px work area). The
    card is ~120 px wider than the text it holds, so the wrap follows the
    screen and never exceeds the old comfortable value.
    """
    return max(260, min(520, screen_w - 140))


def _line(parent, text, colour, size=11, bold=False, wrap=520):
    return tk.Label(parent, text=text, bg=parent.cget("bg"), fg=colour,
                    font=("Segoe UI", size, "bold" if bold else "normal"),
                    anchor="w", justify="left", wraplength=wrap)


def sample_payload(salt: str, context: str = "",
                   install_id: str = "") -> str:
    """The real thing, produced by the real row builder.

    THIS MUST NOT BE A HAND-WRITTEN DICT. It used to be, and it silently
    drifted: after `context` was added to every record, the consent card
    still showed a four-field example that omitted app_version, install_id
    AND context - so a user was asked to consent to something different
    from what the app sends. Building the example through DiagQueue.push()
    means the preview cannot disagree with the wire again: add a field to
    the row and this follows automatically.
    """
    row = None
    try:
        from . import diagupload
        q = diagupload.DiagQueue("", salt=salt)      # memory only: no path
        q.push("ERROR", _SAMPLE, _sample_version(),
               install_id or "0" * 32, context)
        rows = q.snapshot()
        row = rows[0] if rows else None
    except Exception:      # noqa: BLE001 - a preview must never break
        row = None
    if row is None:
        # last resort: the same shape, so the card is never blank
        rec = diagscrub.scrub_line("ERROR", _SAMPLE, salt)
        row = {"level": "ERROR", "exc": rec["exc"] if rec else None,
               "msg": rec["msg"] if rec else "", "redactions": 0}
    return json.dumps(row, indent=2)


def _sample_version() -> str:
    """The version a real row would carry, without importing the app."""
    try:
        from .diagctl import app_version
        return app_version()
    except Exception:      # noqa: BLE001
        return "1.0.0.0"


def ask_consent(parent, salt, on_answer, context="", install_id=""):
    """Show the card once. on_answer(True|False) is called exactly once."""
    win = tk.Toplevel(parent)
    win.title("HookIP — help improve it?")
    win.configure(bg=_aero.PANEL)
    win.resizable(False, False)
    win.transient(parent)
    try:
        win.grab_set()
    except tk.TclError:
        pass

    # SIZE THE CARD TO THE SCREEN IT OPENS ON: a fixed 520 px wrap was
    # wider than the work area on a small laptop, so the sentences were
    # clipped at the window edge and the buttons pushed off-screen.
    try:
        _sw = win.winfo_screenwidth()
    except tk.TclError:
        _sw = 1280
    _wrap = _wrap_for(_sw)

    body = tk.Frame(win, bg=_aero.PANEL, padx=24, pady=20)
    # NO expand=True ON THE CONTENT: packing it with expand=True turned
    # every pixel the card was taller than its content into a blank gap
    # between the last bullet and the buttons (measured: 115 px empty on a
    # 490 px card). The card is now sized BY its content.
    body.pack(fill="both", expand=False)
    # GRID, NOT PACK, INSIDE THE CARD: pack() places siblings in pack order,
    # so moving the preview row to sit above its own button meant re-packing
    # every sibling - and a pack() call carrying `before=` re-targets the
    # widget's MASTER to the sibling's container (the row ended up a child
    # of the toplevel, laid out behind the body, and the card showed a
    # 296 px blank band with no example). Grid rows are explicit positions:
    # row 0/1 = text, row 2 = facts, row 3 = preview, row 4 = toggle.
    body.columnconfigure(0, weight=1)
    _PV_ROW = 3
    _pv_row = tk.Frame(body, bg=_aero.PANEL)

    _line(body, "Share anonymous error reports?", _aero.FG, 14,
          bold=True, wrap=_wrap).grid(row=0, column=0, sticky="ew")
    _line(body, "When something goes wrong, HookIP can send the error — "
                "nothing else — so it can be fixed.", _aero.MUTED, 11,
          wrap=_wrap).grid(row=1, column=0, sticky="ew", pady=(6, 10))

    facts = tk.Frame(body, bg=_aero.PANEL)
    facts.grid(row=2, column=0, sticky="ew")
    for mark, text in (
            # THE WORDING MUST MATCH THE FIELDS. It used to promise "an
            # error code", which the app has never sent, and it did not
            # mention the settings summary (context) that it now does.
            ("✓", "What is sent: the error type, which HookIP settings were "
                  "active (fragmentation strategy, proxy mode, secure DNS "
                  "on or off), a count of what was removed, a random "
                  "install id, and one line of text with every web address, "
                  "file path and e-mail removed or replaced by an "
                  "unreadable code."),
            ("✓", "What is never sent: your browsing history, the sites you "
                  "visit, your name, your files, or anything that "
                  "identifies you."),
            ("✓", "You can look at the exact message first, turn this off at "
                  "any time in Settings, and delete what is waiting."),
            ("✓", "Off unless you say yes. Saying no is remembered.")):
        row = tk.Frame(facts, bg=_aero.PANEL)
        row.pack(fill="x", pady=2)
        tk.Label(row, text=mark, bg=_aero.PANEL, fg=_aero.OK,
                 font=("Segoe UI", 11, "bold")).pack(side="left", padx=(0, 8),
                                                     anchor="n")
        tk.Label(row, text=text, bg=_aero.PANEL, fg=_aero.FG,
                 font=("Segoe UI", 10), anchor="w", justify="left",
                 wraplength=_wrap - 50).pack(side="left", fill="x")

    # THE PREVIEW MUST SHOW THE WHOLE RECORD. A fixed height=8 with
    # wrap="word" meant the wrapped `msg` line pushed `install_id` below
    # the box's bottom edge - the ONE field a user most wants to see before
    # consenting was the one they could not see, and there was no
    # scrollbar. Size it from the CONTENT, and keep a scrollbar for the
    # pathological case (a very long message on a narrow screen).
    preview = tk.Text(_pv_row, height=1, bg=_aero.LOG_BG, fg=_aero.FG,
                      insertbackground=_aero.FG,
                      selectbackground=_aero.SELECT_BG,
                      selectforeground=_aero.SELECT_FG,
                      highlightthickness=1, highlightbackground=_aero.BORDER_SOFT,
                      highlightcolor=_aero.FIELD_BORDER,
                      relief="flat", font=("Consolas", 9), wrap="word")
    vsb = tk.Scrollbar(_pv_row, orient="vertical", command=preview.yview,
                        width=10, bg=_aero.PANEL, troughcolor=_aero.LOG_BG,
                        activebackground=_aero.PANEL_ALT_HOVER, bd=0,
                        highlightthickness=0)
    preview.configure(yscrollcommand=vsb.set)
    # DO NOT PLACE THE ROW YET: an empty preview must cost ONE line of text,
    # not a scrollbar's height. The scrollbar has its own requested height
    # (51 px) and, packed with fill="y" into a row that never filled its
    # own height, it stretched the collapsed row from 18 px to 51 px - the
    # visible dead space on the card.
    preview.pack(in_=_pv_row, side="left", fill="both", expand=True)
    vsb.pack(in_=_pv_row, side="right", fill="y")
    preview.insert("1.0", "Press “What exactly is sent?” to see the "
                           "message this would send.")
    preview.configure(state="disabled")
    bind_wheel(preview)
    # the preview is a real scrollable, selectable surface inside the
    # dialog; it had no tip while every main-window control does.
    Tooltip(preview,
            "The exact message that would be sent if you share. It is the "
            "real payload with personal details removed - read it before "
            "choosing. You can scroll it if it is taller than the box.")
    Tooltip(vsb,
            "Scroll the example message. It only appears when the message "
            "is longer than the box.")

    _SHOWN = "Hide the example"
    _HIDDEN = "What exactly is sent?"
    shown = {"on": False}

    def _show():
        """Toggle the example between shown and hidden.

        It used to be one-way and unlabelled: the button always read "What
        exactly is sent?", clicking it again did nothing, and the example
        could never be put away - so a user who opened it had no way back
        to the card. Now it toggles and says which way it will go.
        """
        if shown["on"]:
            shown["on"] = False
            preview.configure(state="normal")
            preview.delete("1.0", "end")
            preview.insert("1.0", "Press “What exactly is sent?” to see the "
                                   "message this would send.")
            preview.configure(state="disabled", height=1)
            # grid_remove() keeps the row's GRID SLOT, and Tk still reserves
            # the widget's requested height inside the row: the collapsed
            # card kept 284 px of invisible space and reopened short (597 px
            # instead of 723). Collapse the row itself to one line.
            _pv_row.configure(height=1)
            _pv_row.grid_remove()
            win.update_idletasks()
            toggle.configure(text=_HIDDEN)
            toggle_tip.set_text(
                "Show the exact message that would be sent, so you can "
                "read it before deciding. Click again to hide the example.")
            win.geometry("")
            win.update_idletasks()
            _recentre()
            return
        shown["on"] = True
        payload = sample_payload(salt, context, install_id)
        # ROW 3 IS THE SLOT DIRECTLY ABOVE THE TOGGLE (row 4). Grid keeps it
        # there no matter when the row is shown, which pack() could not: a
        # pack() carrying `before=` re-targets the widget's MASTER to the
        # sibling's container, and the row became a child of the TOPLEVEL -
        # a 296 px blank band with the example invisible.
        #
        # SHOW IT FIRST, THEN MEASURE: displaylines() depends on the text
        # widget's ACTUAL width, and while the row is still collapsed the
        # box is 1 line tall and wide-open, so the first measure after a
        # hide reported 11 lines where the real layout needs 20 - the card
        # reopened 126 px short.
        _pv_row.grid(row=_PV_ROW, column=0, sticky="ew", pady=(12, 0))
        preview.configure(state="normal")
        preview.delete("1.0", "end")
        preview.insert("1.0", payload)
        preview.configure(height=4)         # give it a real width to wrap in
        win.update_idletasks()
        lines = 0
        try:
            # Text.count returns a TUPLE (count, indices); the indices entry
            # is None when none were asked for, so take the count alone.
            _c = preview.count("1.0", "end", "displaylines")
            _first = _c[0] if isinstance(_c, tuple) else _c
            lines = int(_first) if _first is not None else 0
        except (tk.TclError, TypeError, ValueError, IndexError):
            lines = 0
        if lines <= 0:
            lines = payload.count("\n") + 2
        # CAP TO THE SCREEN: a very long message on a short screen must
        # scroll inside the box, not push the buttons off the bottom.
        try:
            _sh = win.winfo_screenheight()
        except tk.TclError:
            _sh = 900
        room = max(4, (_sh - 320) // 16)
        preview.configure(state="disabled", height=max(4, min(lines + 1, 20,
                                                               room)))
        toggle.configure(text=_SHOWN)
        toggle_tip.set_text(
            "Put the example message away and go back to the short card. "
            "Your answer is not affected.")
        win.geometry("")
        win.update_idletasks()
        _recentre()

    def _recentre():
        """Keep the card centred as it grows or shrinks."""
        try:
            px, py = parent.winfo_rootx(), parent.winfo_rooty()
            pw, ph = parent.winfo_width(), parent.winfo_height()
            w, h = win.winfo_width(), win.winfo_height()
            win.geometry(f"+{px + (pw - w) // 2}+{py + (ph - h) // 3}")
        except tk.TclError:
            pass

    toggle = tk.Button(body, text=_HIDDEN, bg=_aero.PANEL,
                       fg=_aero.ACCENT, relief="flat",
                       activebackground=_aero.PANEL, activeforeground=_aero.ACCENT,
                       font=("Segoe UI", 9, "underline"), cursor="hand2",
                       command=_show)
    toggle.grid(row=4, column=0, sticky="w", pady=(4, 0))
    # the label toggles between two texts, so the tip must move with it:
    # one fixed tip would describe the opposite action half the time.
    toggle_tip = Tooltip(toggle,
                         "Show the exact message that would be sent, so you "
                         "can read it before deciding. Click again to hide "
                         "the example.")

    answered = {"done": False}

    def _answer(yes: bool):
        if answered["done"]:
            return
        answered["done"] = True
        try:
            win.grab_release()
        except tk.TclError:
            pass
        win.destroy()
        on_answer(yes)

    buttons = tk.Frame(win, bg=_aero.PANEL, padx=24, pady=14)
    buttons.pack(fill="x", side="bottom")
    no_btn = tk.Button(buttons, text="No, thanks", command=lambda: _answer(False),
                       bg=_aero.PANEL_ALT, fg=_aero.FG, relief="flat",
                       activebackground=_aero.PANEL_ALT_HOVER,
                       activeforeground=_aero.FG, font=("Segoe UI", 10),
                       padx=16, pady=6, cursor="hand2")
    no_btn.pack(side="right")
    # A PRIVACY DECISION MUST EXPLAIN BOTH ANSWERS. These three controls
    # carried no tooltip at all, while every control in the main window
    # does (rule 4): the one dialog where a user is asked to make an
    # irreversible-feeling choice was the least explained surface in the
    # app. Each tip says what the button does AND what happens after, so
    # neither answer can be mistaken for "close this".
    Tooltip(no_btn,
            "Keep error reports on this PC only. Nothing is uploaded. You "
            "can change this later in Settings, and saying no will not be "
            "asked of you again.")
    _aero.skin_button(no_btn)
    yes_btn = tk.Button(buttons, text="Share error reports",
                        command=lambda: _answer(True), bg=_aero.BTN_OK,
                        fg="white", relief="flat",
                        activebackground=_aero.BTN_OK_HI,
                        activeforeground="white",
                        font=("Segoe UI", 10, "bold"), padx=18, pady=6,
                        cursor="hand2")
    yes_btn.pack(side="right", padx=(0, 10))
    Tooltip(yes_btn,
            "Send anonymous error reports so bugs can be found and fixed. "
            "Only the error type and the app's own technical details are "
            "sent - never your browsing history or any site you visited.")
    _aero.skin_button(yes_btn, "primary")

    win.protocol("WM_DELETE_WINDOW", lambda: _answer(False))
    win.bind("<Escape>", lambda _e: _answer(False))
    win.update_idletasks()
    # centre over the main window, on the SAME monitor
    try:
        px, py = parent.winfo_rootx(), parent.winfo_rooty()
        pw, ph = parent.winfo_width(), parent.winfo_height()
        w, h = win.winfo_width(), win.winfo_height()
        win.geometry(f"+{px + (pw - w) // 2}+{py + (ph - h) // 3}")
    except tk.TclError:
        pass
    yes_btn.focus_set()
    return win


def _failure_text_py(status) -> str:
    """Plain English for why the upload is not getting through.

    A FIREWALL THAT BLOCKS the reporting host is silent by nature: the
    socket just never answers. Until now the row said "sending shortly"
    forever, so a user with a blocked upload believed it was working. The
    text must name the CAUSE without jargon, promise the data is safe, and
    say what the user can do.
    """
    err = str(status.get("last_error") or "")
    low = err.lower()
    # A CLASSIFIED REASON COMES FIRST. hookip.reach turns the exception the
    # sender already caught into "<kind>: <sentence> — <action>", which is
    # strictly better than pattern-matching a raw stack string: it names
    # the cause AND what the user can do. Matching the kind before the
    # keyword branches also stops a sentence like "the connection was cut
    # ... firewall" from being re-read as a timeout.
    if ":" in err:
        _kind, _rest = err.split(":", 1)
        _k = _kind.strip().lower()
        if _k in ("offline", "refused", "blocked_local", "timeout", "reset",
                   "tls_scan", "portal", "dns_block", "tls_egress",
                   "app_blocked", "no_internet", "captive", "radio_off",
                   "no_link", "no_rule", "firewall_off"):
            _why, _, _act = _rest.partition("—")
            _why = _why.strip().rstrip(".")
            _act = _act.strip()
            if _k == "blocked_local":
                _msg = ("Windows refused the connection from HookIP itself, "
                        "so a firewall or antivirus is blocking HookIP.exe. ")
            elif _k == "app_blocked":
                # THE STRONGEST VERDICT: a rule names this exact app.
                _msg = ("Windows Firewall has an outbound BLOCK rule for "
                        "HookIP itself, so nothing this app sends can leave "
                        "this PC. ")
            elif _k == "captive":
                _msg = ("The network is behind a sign-in or filter page "
                        "(connected, but no internet). ")
            elif _k == "radio_off":
                _msg = ("The Wi-Fi radio is switched off and nothing else "
                        "is online. ")
            elif _k == "no_link":
                _msg = "This PC has no network connection. "
            elif _k == "no_internet":
                _msg = ("Windows reports no internet on this network. ")
            elif _k == "offline":
                _msg = ("This PC has no working connection right now. ")
            elif _k == "dns_block":
                _msg = ("The server's name could not be looked up even though "
                         "this PC is online, so DNS is being filtered. ")
            elif _k in ("timeout", "reset"):
                _msg = ("The connection to the reporting server was blocked "
                        "or cut and nothing came back in time, which is what "
                        "a firewall or a network filter does. ")
            elif _k == "tls_scan":
                _msg = ("A security product is scanning HTTPS, so the "
                        "secure connection could not be trusted. ")
            elif _k == "portal":
                _msg = ("A login or filter page answered instead of the "
                        "reporting server. ")
            elif _k == "refused":
                _msg = (f"The reporting server refused the connection"
                        f"{' (' + _why + ')' if _why else ''}. ")
            else:
                _msg = f"{_why.capitalize() + '. ' if _why else ''}"
            _msg += "Reports stay on this PC and are retried automatically."
            if _act:
                _msg += f" What helps: {_act}"
            return _msg
    if "timeout" in low or "timed out" in low:
        return ("Could not reach the reporting server in time. A firewall "
                "or filtered network is the usual cause. Reports stay on "
                "this PC and are retried automatically.")
    if ("getaddrinfo" in low or "name or service not known" in low
            or "nodename nor servname" in low):
        return ("The reporting server's name could not be looked up. You "
                "are probably offline. Reports stay on this PC and are "
                "sent when the connection returns.")
    # A DISCONNECTED NETWORK NEVER REACHES DNS. Unplugging the cable or
    # leaving Wi-Fi range before a send raises urllib URLError with a raw
    # OSError - 10051 / 10054 on Windows ("Network is unreachable",
    # "reset by peer"), 113 / 111 elsewhere - and none of the cases above
    # matches it, so the user got the generic sentence with no cause at
    # all. ure.error.reason is "reason: No route to host" style text.
    # "urlopen error" USED TO BE IN THIS LIST and it is a WRAPPER: urllib
    # prefixes it to EVERY transport failure, including a refused LOCAL
    # proxy (HookIP's own port, stopped or restored too late) and a TLS
    # reset by a school firewall. Measured on a machine with live Ethernet:
    # a stale 127.0.0.1 proxy produced "This PC has no working connection
    # right now" - the sentence the maintainer screenshotted while their
    # connection was perfect. Only a genuine loss of route says that.
    # WINDOWS WRITES "[WinError 10061]", NOT "errno 10061". Matching only
    # the POSIX spelling meant the branch never fired on the platform this
    # app ships for: every real refusal fell through to the generic
    # sentence. Both spellings are checked now.
    if ("no connection could be made" in low
            or "actively refused" in low
            or "errno 10061" in low or "winerror 10061" in low):
        return ("HookIP could not reach the reporting server through the "
                "proxy this PC is using (it was off or not listening). The "
                "report is kept on this PC and retried directly. If it keeps "
                "happening, stop and restart HookIP.")
    # A RESET OR A BLACKHOLED ROUTE IS NOT "NO INTERNET". 10054 (reset by
    # peer) and 10060 (timeout) are exactly what a school firewall or a
    # captive portal does to a POST while the connection is perfectly
    # usable for browsing - telling that user "this PC has no working
    # connection" sends them to restart their router over nothing.
    if ("reset by peer" in low
            or "errno 10054" in low or "winerror 10054" in low
            or "errno 10060" in low or "winerror 10060" in low
            or "connection reset" in low or "connection aborted" in low
            or "connection was forcibly closed" in low
            or "unexpected eof" in low):
        return ("The connection was cut after HookIP sent the report - a "
                "firewall or filter in the middle is the usual cause. The "
                "report is kept on this PC and retried automatically.")
    if ("network is unreachable" in low or "no route to host" in low
            or "network is down" in low
            or "errno 10051" in low or "winerror 10051" in low
            or "errno 10065" in low or "winerror 10065" in low
            or "errno 111" in low or "winerror 111" in low
            or "errno 113" in low or "winerror 113" in low):
        return ("This PC has no working connection right now, so the "
                "report could not be sent. Reports stay on this PC and "
                "are sent automatically once the connection returns.")
    if "test guard" in low:
        return ("Not sent: this is a test process, where the network is "
                "disabled on purpose. Nothing was queued.")
    if "certificate" in low or "ssl" in low:
        return ("The secure connection to the reporting server was "
                "intercepted, so HookIP refused to send. Reports stay on "
                "this PC; turning off your firewall or antivirus HTTPS "
                "scanning fixes it.")
    if "not json" in low or "intercepted" in low:
        return ("A login or filter page answered instead of the reporting "
                "server, so nothing was sent. Reports stay on this PC and "
                "are retried automatically.")
    # An unexpected JSON body (PostgREST error object, a proxy's own reply):
    # _send reports it as "unexpected JSON reply", never as "not JSON".
    if "unexpected json" in low or "json" in low:
        return ("The reporting server sent back an error instead of "
                "accepting the reports. Reports stay on this PC and are "
                "retried automatically.")
    if "401" in low or "403" in low or "permission denied" in low:
        return ("The reporting server refused HookIP. Reports stay on this "
                "PC. Turn error reports off in Settings to stop retrying.")
    if "http 404" in low or "42p01" in low or "pgrst205" in low:
        return ("The reporting server has no place to store HookIP reports "
                "(the table is missing). Reports stay on this PC.")
    # A REFUSAL IS NOT "COULD NOT SEND". When the server ANSWERS with a
    # status (HTTP 400 and friends) the connection was fine and the ROWS
    # were rejected - a different problem with a different owner, and the
    # one the user actually hit: 11 rows, "could not send" forever, on a
    # perfect connection (PGRST102, a mixed-column batch). Saying only
    # "could not send" hid that the server had answered at all.
    import re as _re
    _m = _re.search(r"http (\d{3})\s*(.*)", low)
    if _m:
        _code = _m.group(1)
        _tail = _m.group(2).strip()
        _tag = ""
        for _cand in ("PGRST102", "PGRST205", "23502", "42501", "23514"):
            if _cand.lower() in _tail:
                _tag = _cand
                break
        if _tag == "PGRST102":
            _why = ("the server refused the batch because the queued rows "
                    "disagree about which columns they carry")
        elif _tag == "42501":
            _why = "the server does not allow adding reports with this key"
        elif _tag == "23502":
            _why = "a required column was empty in the batch"
        elif _code.startswith("5"):
            # a SERVER-side fault is not a refusal of our rows
            return (f"The reporting server had a problem of its own "
                    f"(HTTP {_code}). Nothing on this PC is wrong - the "
                    "reports stay here and are retried automatically.")
        else:
            _why = "the server rejected the request"
        return (f"The reporting server answered but refused the reports "
                f"(HTTP {_code}: {_why}). Your connection is fine - nothing "
                "is lost, the reports stay on this PC and are retried "
                "automatically.")
    if err:
        return ("Could not send the reports. Reports stay on this PC and "
                "are retried automatically.")
    # a failure with no recorded detail still owes the user the promise
    return ("Could not send the reports. Reports stay on this PC and are "
            "retried automatically.")


def failure_text(status) -> str:
    try:
        err = str(status.get("last_error") or "")
    except Exception:      # noqa: BLE001
        return _failure_text_py(status)
    got = _stage3_call("diag_failure_text", err)
    if got is not None:
        return got
    return _failure_text_py(status)


def status_text(ctl) -> str:
    """One line for Settings, honest about every state."""
    if ctl is None:
        return "Unavailable this session."
    st = ctl.status()
    state = st["state"]
    if state == "unset":
        return "Not decided yet — nothing is sent."
    if state == "declined":
        return "Off — you said no, and nothing is sent."
    q = st["queued"]
    # A ROW WITH NO SENDER MUST NOT SAY "sending". state() can be "granted"
    # while the sender was never opened (start() ran before the card was
    # answered), and that read "On - 145 waiting, sending shortly" forever:
    # the stuck "still waiting after everything finished" report.
    if not st.get("active", True):
        if q:
            return (f"On — {q} waiting from the last session, but nothing is "
                    "being sent now. Restart HookIP or press Send now.")
        return "On — nothing is being sent right now. Restart HookIP."
    if st["blocked"]:
        why = failure_text(st)
        return (f"On — {q} waiting, but the server refused them. "
                + (why if why else "Nothing is lost; kept on this PC."))
    # A CEILING THE USER CANNOT SEE IS A SILENT LOSS. Past the per-session
    # limit the app keeps logging locally and uploads nothing more, so the
    # row must say WHY a new failure did not appear on the server.
    #
    # CHECKED BEFORE THE FAILURE BRANCHES: with the cap reached AND a failed
    # send, the row used to promise "retried automatically" - which the cap
    # makes false. A promise the app will not keep is worse than no line.
    if st.get("capped"):
        return (f"On — {st.get('cap', 60)} distinct failures reported this "
                "run. New ones stay in the activity log until you restart "
                "HookIP, so one broken machine cannot flood the server.")
    # A FAILING SENDER MUST SAY SO, even when it is not "blocked": a
    # timeout is exactly what a firewall produces, and the old text said
    # "sending shortly" forever.
    if st.get("failed") and q:
        return f"On — {q} waiting, could not send. {failure_text(st)}"
    if q:
        mode = st.get("mode", "now")
        when = {"now": "sending shortly",
                "hourly": "sent within 15 min",
                "manual": "press Send now"}.get(mode, "sending shortly")
        return f"On — {q} waiting, {when}."
    if st.get("failed") and not q:
        return f"On — nothing waiting. Last send failed: {failure_text(st)}"
    return "On — everything has been sent."

def show_preview(parent, rows, salt, context="", install_id=""):
    """A read-only window with the exact bytes that would be uploaded."""
    win = tk.Toplevel(parent)
    win.title("HookIP — what is sent")
    win.configure(bg=_aero.PANEL)
    win.transient(parent)
    body = tk.Frame(win, bg=_aero.PANEL, padx=18, pady=14)
    body.pack(fill="both", expand=True)
    if rows:
        head = f"{len(rows)} report(s) waiting on this PC, exactly as they "
        head += "would be sent:"
        payload = json.dumps(rows, indent=2)
    else:
        head = ("Nothing is waiting. This is a REAL example produced by the "
                "same scrubbing code:")
        payload = sample_payload(salt, context, install_id)
    if not str(payload).strip():
        # AN EMPTY WINDOW IS A DEAD END. The user reported "it shows example
        # but empty": the box must always explain itself, even if the sample
        # builder ever fails, instead of rendering a blank pane.
        head = "Nothing to show yet."
        payload = ('{"note": "No report has been saved yet, and no example '
                   'could be built. Turn error reports on and use HookIP '
                   'normally; WARN and ERROR lines appear here within '
                   'minutes."}')
    try:
        _sw = win.winfo_screenwidth()
    except tk.TclError:
        _sw = 1280
    _wrap = _wrap_for(_sw)
    tk.Label(body, text=head, bg=_aero.PANEL, fg=_aero.FG,
             font=("Segoe UI", 10), anchor="w", justify="left",
             wraplength=_wrap).pack(fill="x")
    # the Text is sized in CHARACTERS: 72 columns of Consolas 9 is ~500 px,
    # plus the 18 px padding on each side - wider than a small screen once
    # the payload lines are long, so cap it to what the screen can show.
    _cols = max(40, min(72, (_sw - 80) // 8))
    # WRAP AND SCROLL: wrap="none" meant the 88-character `msg` line ran off
    # the right edge, so the ONE field a user opens this window to read was
    # the one they could not - the report "it shows example but empty".
    # Wrapping shows every field; the vertical scrollbar covers the case
    # where the wrapped text is taller than the box.
    _txt_row = tk.Frame(body, bg=_aero.PANEL)
    _txt_row.pack(fill="both", expand=True, pady=(8, 0))
    txt = tk.Text(_txt_row, height=18, width=_cols, bg=_aero.LOG_BG,
                  fg=_aero.FG, insertbackground=_aero.FG,
                  relief="flat", font=("Consolas", 9), wrap="word",
                  padx=8, pady=6, selectbackground=_aero.SELECT_BG,
                  selectforeground=_aero.SELECT_FG,
                  highlightthickness=1, highlightbackground=_aero.BORDER_SOFT,
                  highlightcolor=_aero.FIELD_BORDER, bd=0)
    _vb = tk.Scrollbar(_txt_row, orient="vertical", command=txt.yview,
                        width=11, bg=_aero.PANEL, troughcolor=_aero.LOG_BG,
                        activebackground=_aero.PANEL_ALT_HOVER, bd=0,
                        highlightthickness=0)
    txt.configure(yscrollcommand=_vb.set)
    # a long report is read with the wheel, not by dragging this thumb
    bind_wheel(txt)
    _vb.pack(side="right", fill="y")
    txt.pack(in_=_txt_row, side="left", fill="both", expand=True)
    txt.insert("1.0", payload)
    # keep the box as tall as the content needs, up to what fits on screen,
    # so a short example is not padded with a mostly blank pane
    try:
        win.update_idletasks()
        _res = txt.count("1.0", "end", "displaylines")
        _first = _res[0] if isinstance(_res, tuple) else _res
        _lines = int(_first) if _first is not None else 0
        if _lines and 4 < _lines + 1 < 18:
            txt.configure(height=_lines + 1)
        win.geometry("")
    except (tk.TclError, TypeError, ValueError, IndexError):
        pass
    txt.configure(state="disabled")
    _close_btn = tk.Button(body, text="Close", command=win.destroy,
                           bg=_aero.PANEL_ALT, fg=_aero.FG, relief="flat",
                           activebackground=_aero.PANEL_ALT_HOVER,
                           activeforeground=_aero.FG, padx=14, pady=4,
                           cursor="hand2")
    _close_btn.pack(anchor="e", pady=(10, 0))
    # a plain "Close" says nothing about whether anything was sent; the tip
    # makes clear this box only previews and that closing sends nothing.
    Tooltip(_close_btn,
            "Close this preview. Nothing is sent from here - this box only "
            "shows what a report would contain.")
    _aero.skin_button(_close_btn)
    win.bind("<Escape>", lambda _e: win.destroy())
    return win
