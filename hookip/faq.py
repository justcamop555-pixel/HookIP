"""The FAQ the app can SHOW, not only the file the repository carries.

FAQ.txt is the single source: the GitHub copy (docs/FAQ.txt), the shipped
copy and the "FAQ" tab in the window all read this one file, so an answer
can never exist in two different versions. The file is copied beside the
exe by packaging/build_exe.bat and read at run time, which is also what
lets a user edit it or replace it with an updated one without a rebuild.

Layout of FAQ.txt (one file, no markup language):

    ==========
     HookIP - Frequently Asked Questions (FAQ)
    ==========

    WHAT IS HookIP?
      HookIP is a small Windows program ...
        - an indented bullet
        - another one

    DO I NEED ADMINISTRATOR RIGHTS?
      No. ...

A question is a bare line that ends with "?" and is not indented; every
line under it (indented, or a wrapped bullet) belongs to its answer. A
blank line, a banner line or another question ends that answer.
"""
import os
import sys

from .config import _portable_dirs     # the same folders the marker uses

APP_DIR_ENV = "HOOKIP_FAQ"       # a test/diagnostic can point at a copy

# ---- the selected-text colour, shared by every text pane ----------------
# Tk paints a drag selection as a solid `selectbackground` band UNDER the
# text, and a selected span whose background comes from a tag is painted
# in the band colour anyway: light-on-navy reads as one heavy block that
# looks like a different widget. Set as a text MARK so the marked span is
# re-painted over the band, the colour is the app's soft teal.
from .theme import SELECT_BG as SEL_BG, SELECT_FG as SEL_FG

SEL_TAG = "sel"


def mark_selection(widget):
    """Re-mark whatever the user selected, so it reads as a highlight."""
    try:
        ranges = widget.tag_ranges("sel")
        if ranges:
            widget.tag_add(SEL_TAG, ranges[0], ranges[-1])
            return True
    except Exception:           # noqa: BLE001 - marking is cosmetic
        return False
    try:
        widget.tag_remove(SEL_TAG, "1.0", "end")
    except Exception:           # noqa: BLE001
        pass
    return False


def selection_hooks(widget):
    """Bind the re-marking: painted when the selection is FINISHED."""
    widget.tag_configure(SEL_TAG, background=SEL_BG, foreground=SEL_FG)
    widget.tag_raise(SEL_TAG)   # selection band first, the mark over it

    def _clear(_e=None):
        widget.tag_remove(SEL_TAG, "1.0", "end")

    widget.bind("<Button-1>", _clear, add="+")
    widget.bind("<ButtonRelease-1>",
                lambda _e: mark_selection(widget), add="+")
    widget.bind("<KeyRelease>",
                lambda _e: mark_selection(widget), add="+")
    # UNSELECT: once a pane holds a selection nothing obvious drops it -
    # a plain click merely re-anchors the selection (Tk keeps a 1-character
    # selection), and Ctrl+A -> Ctrl+C leaves the text highlighted, so a
    # reader who wants to copy again is stuck looking at a selection that
    # "will not go away". Esc and Ctrl+Shift+A now clear it, in the pane
    # and in the mark, so the highlight disappears immediately.
    widget.bind("<Escape>", lambda _e: clear_selection(widget), add="+")
    widget.bind("<Control-Shift-A>",
                lambda _e: (clear_selection(widget), "break")[1], add="+")
    return widget


def clear_selection(widget):
    """Drop the selection AND its painted mark. Returns True if any was set.

    Both are cleared because the mark is an independent tag: removing only
    the selection would leave a teal band with nothing selected.
    """
    had = False
    for tag in ("sel", SEL_TAG):
        try:
            if widget.tag_ranges(tag if tag != "sel" else "sel"):
                had = True
            widget.tag_remove(tag, "1.0", "end")
        except Exception:       # noqa: BLE001 - clearing is cosmetic
            continue
    return had

# ORDER MATTERS: beside the exe first (portable installs carry their own
# copy), then the folder PyInstaller unpacked the bundle into.
_BUNDLED = []


def faq_candidates():
    """Every place FAQ.txt may live for THIS process, best first."""
    out = []
    env = os.environ.get(APP_DIR_ENV, "").strip()
    if env:
        out.append(env)
    try:
        for folder in _portable_dirs()[:2]:
            out.append(os.path.join(folder, "FAQ.txt"))
    except Exception:            # noqa: BLE001 - a path probe, not logic
        pass
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        out.append(os.path.join(meipass, "FAQ.txt"))
        out.append(os.path.join(meipass, "assets", "FAQ.txt"))
    if getattr(sys, "frozen", False):
        out.append(os.path.join(os.path.dirname(sys.executable or ""),
                                "FAQ.txt"))
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.dirname(here)
        out.append(os.path.join(root, "FAQ.txt"))
        # the repository keeps FAQ.txt under docs/ — a source checkout
        # (and a release zip) finds it there; the exe never needs it
        out.append(os.path.join(root, "docs", "FAQ.txt"))
    except OSError:
        pass
    seen = set()
    unique = []
    for p in out:
        if not p:
            continue
        key = os.path.normcase(os.path.abspath(p))
        if key in seen:
            continue
        seen.add(key)
        unique.append(os.path.abspath(p))
    return unique


def faq_path():
    """The FAQ.txt this process will show, or None when there is none."""
    for p in faq_candidates():
        try:
            if os.path.isfile(p) and os.path.getsize(p) > 0:
                return p
        except OSError:
            continue
    return None


def read_text(path=None):
    """The FAQ as text; '' when it cannot be read.

    NEVER raises: the tab has to say "not available" honestly, and a
    missing file must not be able to break the window."""
    path = path or faq_path()
    if not path:
        return ""
    for enc in ("utf-8-sig", "utf-8", "cp1252"):
        try:
            with open(path, encoding=enc) as fh:
                return fh.read()
        except UnicodeDecodeError:
            continue
        except OSError:
            return ""
    return ""


def _is_rule(line):
    s = line.strip()
    return len(s) >= 8 and set(s) == {"="}


def _parse_py(text):
    entries = []
    pending = ""            # unindented text that is not part of an answer
    answer_open = False     # a question asked and no blank/rule line yet
    for raw in str(text or "").splitlines():
        line = raw.rstrip()
        if not line.strip() or _is_rule(line):
            pending = ""            # a rule/blank line ends any stray text
            answer_open = False     # and closes the current answer
            continue
        stripped = line.strip()
        if line[:1] in (" ", "\t"):
            if entries and not pending and answer_open:
                entries[-1][1].append(stripped)
            continue
        pending = stripped if not pending else pending + " " + stripped
        answer_open = False
        if pending.endswith("?"):
            entries.append((pending, []))
            pending = ""            # closed: the answer lines may follow
            answer_open = True
    return [(q, a) for q, a in entries if a]


def parse(text):
    """[(question, [answer lines])] - the order of the file, never sorted.

    Rule lines (=== banners) are dropped: they frame the file, they are
    not content a reader needs in a window. A question that WRAPS over
    several unindented lines (an editor hard-wrapping a long one) is
    joined back into one question instead of being lost.
    Rust serves the parser when available; the Python implementation stays
    as the permanent fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.faq_parse(str(text or ""))
            if isinstance(got, list):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _parse_py(text)


def entries(path=None):
    """Parsed FAQ entries of the shipped file ([] when unreadable)."""
    return parse(read_text(path))


def search_hits(items, query):
    """[(question, answer)] whose text contains `query` ('' = all).

    A search matches the QUESTION and every answer line, case-insensitive:
    "teams" finds the Teams answer, "logs" finds the folder answer even
    when the word only appears in the body."""
    items = list(items or [])
    q = str(query or "").strip().lower()
    if not q:
        return [(qn, list(an)) for qn, an in items]
    hits = []
    for question, answer in items:
        hay = (str(question) + "\n" + "\n".join(
            str(a) for a in answer or ())).lower()
        if q in hay:
            hits.append((question, list(answer)))
    return hits


def blocks(items):
    """[(first_line, last_line, question, answer)] in rendered FAQ text:
    a question takes one line, then its answer lines, then a blank line."""
    out = []
    start = 1
    for question, answer in items or ():
        # question + answers + the trailing separator blank line
        end = start + 1 + len(answer or ()) + 1
        out.append((start, end - 1, question, list(answer)))
        start = end
    return out
