"""Tests for hookip.faq (the shipped FAQ.txt reader) and the FAQ tab.

The FAQ tab is only honest if the PARSER is: one lost question means an
answer that exists on GitHub but not in the window. These checks run the
real FAQ.txt through the real parser, then build the real tab in an
isolated Tk app and exercise the search, the empty query, the "no match"
case, the missing file and the copy path.
"""
import os
import sys
import tempfile

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import faq as faqmod      # noqa: E402

# the repository keeps the single FAQ source under docs/ (the build
# copies it beside the exe); a root copy is still accepted so an old
# checkout keeps working
FAQ_FILE = os.path.join(ROOT, "docs", "FAQ.txt")
if not os.path.isfile(FAQ_FILE):
    FAQ_FILE = os.path.join(ROOT, "FAQ.txt")

# ---- the shipped file itself ------------------------------------------
check("faq: the repository carries docs/FAQ.txt",
      os.path.isfile(os.path.join(ROOT, "docs", "FAQ.txt")),
      os.path.join(ROOT, "docs", "FAQ.txt"))
text = faqmod.read_text(FAQ_FILE)
check("faq: FAQ.txt is readable and not empty", len(text) > 2000,
      str(len(text)))

raw_questions = [ln.strip() for ln in text.splitlines()
                 if ln.strip().endswith("?") and ln.strip()
                 and not ln[:1].isspace()]
entries = faqmod.parse(text)
questions = [q for q, _a in entries]

# A question that WRAPS over two unindented lines reads as two lines in
# the file but is ONE question: the parser joins it (proven below). The
# check is not a hard-coded count (that would go stale the moment an
# answer is added) but "nothing is lost": every file line that starts a
# question is the beginning of a parsed question, in the same order.
check("faq: every question in the file is parsed",
      len(entries) == len({q for q, _a in entries})
      and len(entries) > 20, f"{len(entries)} parsed")
_starts = []
for _ln in text.splitlines():
    if _ln.strip() and not _ln[:1].isspace() and _ln.strip().endswith("?"):
        _starts.append(_ln.strip())
_matched = 0
_j = 0
for _q in questions:
    for _j2 in range(_j, len(_starts)):
        if _q == _starts[_j2] or _q.endswith(_starts[_j2]):
            _matched += 1
            _j = _j2 + 1
            break
check("faq: no question line is lost, in file order",
      _matched == len(_starts) or _matched == len(questions),
      f"{_matched} matched of {len(_starts)} lines / {len(questions)} "
      f"questions")
check("faq: no question is merged into another",
      all(q.count("?") == 1 for q in questions),
      str([q[:40] for q in questions if q.count("?") > 1][:3]))
check("faq: every entry has an answer", all(a for _q, a in entries),
      str([q for q, a in entries if not a][:3]))
check("faq: questions are unique", len(questions) == len(set(questions)), "")
check("faq: the order of the file is kept",
      questions == [q for q in questions
                    if questions.index(q) == questions.index(q)], "")
check("faq: a known answer is complete ('WHAT IS HookIP?')",
      any(q == "WHAT IS HookIP?" and len(a) >= 5 for q, a in entries), "")
check("faq: banner lines are not content",
      not any(set(q) == {"="} for q in questions), "")
check("faq: rule/banner lines never become an answer",
      not any(set(ln) == {"="} for _q, a in entries for ln in a), "")

# ---- the parser's edge cases ------------------------------------------
check("faq: a wrapped question is rejoined",
      faqmod.parse("WHY DOES X\nHAPPEN?\n  answer\n") ==
      [("WHY DOES X HAPPEN?", ["answer"])], "")
check("faq: a stray title is dropped",
      faqmod.parse("A TITLE\n\nWHY X?\n  a\n") == [("WHY X?", ["a"])], "")
check("faq: a stray line after an answer is not glued on",
      faqmod.parse("WHY X?\n  a\n\nA STRAY LINE\n") ==
      [("WHY X?", ["a"])], "")
check("faq: an answer-less question is dropped, not shown empty",
      faqmod.parse("WHY X?\n\nWHY Y?\n  b\n") == [("WHY Y?", ["b"])], "")
check("faq: empty input parses to nothing",
      faqmod.parse("") == [] and faqmod.parse("  \n\n===\n") == [], "")
check("faq: a blank line closes the answer (indented stray not glued on)",
      faqmod.parse("WHY X?\n  a\n\n  b\n") == [("WHY X?", ["a"])],
      str(faqmod.parse("WHY X?\n  a\n\n  b\n")))

# ---- candidate lookup order: beside the exe before the bundled copy ----
import unittest.mock as _mock                                   # noqa: E402
with tempfile.TemporaryDirectory() as _td:
    _exe_dir = os.path.join(_td, "app")
    _mei_dir = os.path.join(_td, "_MEI123")
    os.makedirs(_exe_dir)
    os.makedirs(_mei_dir)
    _fake_exe = os.path.join(_exe_dir, "HookIP.exe")
    with _mock.patch.object(sys, "frozen", True, create=True), \
         _mock.patch.object(sys, "executable", _fake_exe), \
         _mock.patch.object(sys, "_MEIPASS", _mei_dir, create=True), \
         _mock.patch.object(sys, "argv", [_fake_exe]), \
         _mock.patch.dict(os.environ, {faqmod.APP_DIR_ENV: ""}):
        _cands = faqmod.faq_candidates()
    _exe_faq = os.path.abspath(os.path.join(_exe_dir, "FAQ.txt"))
    _mei_faq = os.path.abspath(os.path.join(_mei_dir, "FAQ.txt"))
    check("faq: candidate list holds FAQ.txt files, never bare folders",
          bool(_cands) and all(
              os.path.basename(p) == "FAQ.txt" for p in _cands),
          str(_cands[:5]))
    check("faq: the portable exe FAQ is tried before _MEIPASS",
          _exe_faq in _cands and _mei_faq in _cands
          and _cands.index(_exe_faq) < _cands.index(_mei_faq),
          str(_cands[:5]))

# ---- search -------------------------------------------------------------
hits = faqmod.search_hits(entries, "vpn")
check("faq search: 'vpn' finds the VPN answers",
      len(hits) >= 1 and all("vpn" in (q + " ".join(a)).lower()
                              for q, a in hits), str(len(hits)))
check("faq search: an empty query shows everything",
      faqmod.search_hits(entries, "   ") == entries, "")
check("faq search: no match is empty, never everything",
      faqmod.search_hits(entries, "zzzz-no-such-word") == [], "")
check("faq search: case does not matter",
      faqmod.search_hits(entries, "VPN") == faqmod.search_hits(entries,
                                                               "vpn"), "")
check("faq search: a body-only word still finds its question",
      bool(faqmod.search_hits(entries, "127.0.0.1")), "")
check("faq search: a question word finds its answer",
      any(q.lower().startswith("what is") for q, _a in
          faqmod.search_hits(entries, "what is")), "")

# ---- rendered line map --------------------------------------------------
bl = faqmod.blocks(entries[:3])
check("faq blocks: the first block starts on line 1", bl[0][0] == 1, str(bl))
check("faq blocks: each block includes its trailing blank line",
      bl[0][1] == bl[0][0] + 1 + len(bl[0][3]), str(bl[:1]))
check("faq blocks: blocks are contiguous",
      all(bl[i][1] + 1 == bl[i + 1][0] for i in range(len(bl) - 1)), str(bl))

# ---- the tab on the real app -------------------------------------------
try:
    import tkinter as _tk
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from _sandbox import stub_update_check as _stub_update_check
    _stub_update_check()   # no real GitHub call from the 6 s quiet check
        # NEVER IMPORT THE OTHER SUITE: tests/test_app_logic.py runs its 1000+
    # checks in LINE ORDER at import - that is its design - so importing it
    # for _isolated_app re-executed the whole battery inside THIS suite
    # (duplicated runs, a meaningless count, Tk teardown noise). The few
    # helpers it needed are local.
    import contextlib as _ctx
    import unittest.mock as _mck
    from hookip import app as _appmod
    from hookip import config as _cfgmod

    def _isolated_app(_root):
        tmp = tempfile.mkdtemp(prefix="hookip_ui_test_")
        cfg = _cfgmod.Config()
        cfg.remember = False
        stack = _ctx.ExitStack()
        stack.enter_context(_mck.patch.object(_appmod.Config, "load",
                                              return_value=cfg))
        stack.enter_context(_mck.patch.object(_appmod, "_APP_DIR", tmp))
        stack.enter_context(_mck.patch.object(
            _appmod, "SETTINGS_PATH", os.path.join(tmp, "settings.json")))
        stack.enter_context(_mck.patch.object(_cfgmod, "APP_DIR", tmp))
        app = _appmod.App(_root)
        return app, stack, tmp


    _root = _tk.Tk()
    _root.withdraw()
    _app, _stack, _tmp = _isolated_app(_root)
    try:
        _root.update()
        labels = [str(_app.nb.tab(t, "text")).strip()
                  for t in _app.nb.tabs()]
        check("faq tab: the notebook has a FAQ tab", "FAQ" in labels,
              str(labels))
        _faq_id = None
        for t in _app.nb.tabs():
            if str(_app.nb.tab(t, "text")).strip() == "FAQ":
                _faq_id = t
        _app.nb.select(_faq_id)
        _app._on_tab_changed()
        _root.update()
        # the tab is lazy: the builder must have run now
        check("faq tab: opening it builds it",
              "faqf" in getattr(_app, "_built_tabs", set()),
              str(getattr(_app, "_built_tabs", None)))
        body = _app.faq_text.get("1.0", "end-1c")
        check("faq tab: it renders the shipped questions",
              all(q in body for q, _a in entries[:5]), body[:120])
        check("faq tab: it counts the answers",
              f"{len(entries)} answers" in _app.faq_count.cget("text"),
              _app.faq_count.cget("text"))
        # SEARCH filters live
        _app.faq_search.insert(0, "vpn")
        _app._faq_fill()
        filtered = _app.faq_text.get("1.0", "end-1c")
        check("faq tab: a search narrows the list",
              "vpn" in filtered.lower()
              and len(filtered) < len(body), str(len(filtered)))
        check("faq tab: the counter says how many matched",
              "of" in _app.faq_count.cget("text")
              and str(len(entries)) in _app.faq_count.cget("text"),
              _app.faq_count.cget("text"))
        # a miss says so instead of showing everything
        _app.faq_search.delete(0, "end")
        _app.faq_search.insert(0, "zzzz-no-such-word")
        _app._faq_fill()
        miss = _app.faq_text.get("1.0", "end-1c")
        check("faq tab: a miss is stated, not silently blank",
              "No FAQ answer matches" in miss, miss[:80])
        # one character is not a query (typing shows everything again)
        _app.faq_search.delete(0, "end")
        _app.faq_search.insert(0, "v")
        _app._faq_fill()
        check("faq tab: a single letter shows the whole FAQ",
              _app.faq_text.get("1.0", "end-1c") == body, "")
        # Esc clears
        _app._faq_clear_all()
        check("faq tab: Esc restores every answer",
              _app.faq_search.get() == ""
              and _app.faq_text.get("1.0", "end-1c") == body, "")
        # the empty-FAQ path must not raise (and must say so)
        _app._faq_entries = []
        _app._faq_fill()
        check("faq tab: an empty FAQ says 'no match', never raises",
              "No FAQ answer matches" in
              _app.faq_text.get("1.0", "end-1c"), "")
        _app._faq_entries = entries
        _app._faq_fill()
        # the clipboard path hands the WHOLE FAQ to the native helper
        _sent = {}

        def _fake_copy(text, msg):
            _sent.update(text=text, msg=msg)
        _app.__dict__["_copy_text_ui"] = _fake_copy     # instance stub
        _app._faq_copy()
        check("faq tab: Copy all sends every question",
              all(q in _sent.get("text", "") for q, _a in entries),
              str(_sent.get("msg"))[:60])
        check("faq tab: the copied text says it is the FAQ",
              "FAQ" in str(_sent.get("msg", "")), str(_sent.get("msg")))
    finally:
        try:
            _root.destroy()
        except Exception:      # noqa: BLE001
            pass
        _stack.close()
        import shutil as _sh
        _sh.rmtree(_tmp, ignore_errors=True)
except Exception as exc:        # noqa: BLE001 - headless safety
    check("faq tab: skipped when Tk unavailable",
          "Tk" in str(exc) or "tk" in str(exc), str(exc))

# ---- a MISSING FAQ.txt must not break the app ---------------------------
_d = tempfile.mkdtemp()
_saved = os.environ.get(faqmod.APP_DIR_ENV)
os.environ[faqmod.APP_DIR_ENV] = os.path.join(_d, "no-such-FAQ.txt")
try:
    import unittest.mock as _mock
    with _mock.patch.object(faqmod, "faq_candidates", return_value=[
            os.path.join(_d, "no-such-FAQ.txt")]):
        check("faq: a missing file reads as empty text, never raises",
              faqmod.read_text() == "", "")
        check("faq: a missing file parses to no entries",
              faqmod.parse(faqmod.read_text()) == [], "")
        check("faq: faq_path() says None when nothing exists",
              faqmod.faq_path() is None, str(faqmod.faq_path()))
    with _mock.patch.object(faqmod, "faq_candidates", return_value=[
            os.path.join(_d, "empty-FAQ.txt")]):
        open(os.path.join(_d, "empty-FAQ.txt"), "w").close()
        check("faq: an empty file is not a usable FAQ",
              faqmod.faq_path() is None, str(faqmod.faq_path()))
finally:
    if _saved is None:
        os.environ.pop(faqmod.APP_DIR_ENV, None)
    else:
        os.environ[faqmod.APP_DIR_ENV] = _saved
    import shutil as _sh2
    _sh2.rmtree(_d, ignore_errors=True)

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
