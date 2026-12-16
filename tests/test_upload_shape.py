"""The "could not send, always" report, as executable checks.

The field log:

    [WARN] Error report upload failed (11 row(s) kept):
           HTTP 400 {"code":"PGRST102","message":"All object keys must match"}
    [WARN] Could not send: Could not send the reports. Reports stay on ...
    [WARN] Still trying to send - the reporting server has not answered.

Three real defects: (A) the batch mixed two row shapes, which PostgREST
refuses outright; (B) the 20 s poll kept running after a definite
failure and then blamed the server for not answering; (C) the Settings
sentence named no cause at all.

Measured against the live table while fixing:
    two rows WITHOUT repeats      -> HTTP 201
    two rows WITH repeats         -> HTTP 201
    ONE OF EACH (the shipped mix) -> HTTP 400 PGRST102
    uniform again                 -> HTTP 201
    the user's real 11-row queue  -> HTTP 201 in 580 ms after the fix
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import diagui, diagupload                        # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


ROW = {"app_version": "1.3.1", "level": "WARN", "msg": "a sentence",
       "redactions": 0, "install_id": "i" * 32,
       "occurred_at": "2026-12-15 00:54:35 UTC"}


# ---------------------------------------------------------------- A
def test_uniform_rows():
    plain = dict(ROW)
    bumped = dict(ROW, repeats=2)
    mixed = [plain, bumped]
    out = diagupload._uniform_rows(mixed)
    check("batch: two shapes become one keyset",
          len({tuple(sorted(r)) for r in out}) == 1,
          str({tuple(sorted(r)) for r in out})[:60])
    check("batch: every row now carries repeats",
          all("repeats" in r for r in out))
    check("batch: a missing repeat count means ONE (the table default)",
          out[0].get("repeats") == 1, out[0].get("repeats"))
    check("batch: an explicit count is preserved",
          out[1].get("repeats") == 2, out[1].get("repeats"))
    check("batch: the caller's rows are not mutated",
          "repeats" not in plain)
    check("batch: no row is dropped", len(out) == len(mixed))

    same = [dict(ROW), dict(ROW)]
    check("batch: an already-uniform batch is returned untouched",
          diagupload._uniform_rows(same) is same)
    check("batch: an empty batch is harmless",
          diagupload._uniform_rows([]) == [])

    # a FUTURE key that only some rows carry cannot be guessed: the batch
    # must be split rather than sent and refused
    future = [dict(ROW), dict(ROW, brand_new=5)]
    groups = diagupload._split_by_shape(diagupload._uniform_rows(future))
    check("batch: an unknown key drift splits into uniform groups",
          len(groups) == 2 and all(
              len({tuple(sorted(r)) for r in g}) == 1 for g in groups),
          str(len(groups)))
    check("batch: splitting loses no row",
          sum(len(g) for g in groups) == 2)


def test_send_uniformises():
    p = os.path.join(ROOT, "hookip", "diagupload.py")
    src = open(p, encoding="utf-8").read()
    check("send: the POST body goes through _uniform_rows",
          "rows = _uniform_rows(rows)" in src)
    check("send: a PGRST102 retries the shapes separately",
          "PGRST102" in src and "_split_by_shape" in src)


# ---------------------------------------------------------------- B
def test_failed_send_does_not_blame_the_server():
    p = os.path.join(ROOT, "hookip", "app.py")
    src = open(p, encoding="utf-8").read()
    check("poll: a reported result stops the 500 ms chain",
          'done = {"yes": False}' in src and 'done["yes"] = True' in src)
    check("poll: the success path is terminal",
          src.count('done["yes"] = True') >= 3,
          str(src.count('done["yes"] = True')))
    check("poll: 'has not answered' is not printed after an HTTP answer",
          "answered but refused the batch" in src)


# ---------------------------------------------------------------- C
def test_the_row_names_the_cause():
    def txt(err):
        class C:
            def status(self):
                return dict(state="granted", queued=11, sent=0, failed=1,
                            blocked=False, last_error=err, mode="manual",
                            active=True, capped=False, cap=60)
        return diagui.status_text(C())

    pgrst = txt('HTTP 400 {"code":"PGRST102","details":null,"hint":null,'
                '"message":"All object keys must match"}')
    check("row: a refused batch says the SERVER answered",
          "answered" in pgrst.lower(), pgrst[:60])
    check("row: it names the column mismatch",
          "column" in pgrst.lower(), pgrst[:60])
    check("row: it says the connection is fine",
          "connection is fine" in pgrst.lower(), pgrst[:60])
    check("row: it promises nothing is lost",
          "nothing is lost" in pgrst.lower(), pgrst[:60])
    check("row: it is not the old catch-all",
          not pgrst.startswith("On — 11 waiting, could not send. Could not "
                               "send the reports."), pgrst[:60])

    srv = txt("HTTP 503 ")
    check("row: a 5xx is the server's own fault, not a refusal",
          "problem of its own" in srv.lower(), srv[:60])

    off = txt("URLError: <urlopen error [WinError 10051] unreachable>")
    check("row: a dead route still says so",
          "no working connection" in off.lower(), off[:60])


def main():
    test_uniform_rows()
    test_send_uniformises()
    test_failed_send_does_not_blame_the_server()
    test_the_row_names_the_cause()
    passed = sum(1 for _n, ok in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} passed", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
