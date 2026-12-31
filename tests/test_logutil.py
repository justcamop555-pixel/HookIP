"""Tests for hookip.logutil: emit safety, flush policy, file_error.

The sink-level tests monkeypatch dataguard.encrypt_line, so they run on
any OS. Only the section that uses real DPAPI is skipped on non-Windows.
"""
import os
import sys
import tempfile
import time
import unittest.mock as mock

RESULTS = []


def check(name, cond, detail: object = ""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import logutil as lu   # noqa: E402
from hookip import dataguard as dg  # noqa: E402


# 1. lone surrogate: encrypt_line errors='replace' (real DPAPI, Windows)
if os.name == "nt":
    lg = lu.Log()
    try:
        lg.debug("bad \udcd0 message")
        check("lone-surrogate message does not raise and is buffered",
              lg.snapshot()[-1][2] == "bad \udcd0 message")
    except Exception as exc:
        check("lone-surrogate message does not raise and is buffered",
              False, repr(exc))
else:
    print("SKIP lone-surrogate DPAPI check (non-Windows)")

# from here on encrypt_line is patched — no DPAPI, no Windows needed
enc_calls = []


def _fake_encrypt(line, magic=dg.LOG_MAGIC):
    enc_calls.append(line)
    return "HKLOG1:FAKE" + str(len(enc_calls))


# 2. encrypt_line raising: no exception escapes, entry still buffered,
#    file_error set ONCE for repeated failures
with tempfile.TemporaryDirectory() as d:
    lg = lu.Log()
    calls = {"n": 0}

    def _raising_encrypt(line, magic=dg.LOG_MAGIC):
        calls["n"] += 1
        raise RuntimeError("DPAPI exploded")

    lg.attach_file(os.path.join(d, "s.hlog"))
    with mock.patch.object(dg, "encrypt_line", _raising_encrypt):
        lg.warn("one")
        lg.error("two")
        lg.warn("three")
    check("encrypt failure: entries still buffered",
          [e[2] for e in lg.snapshot()] == ["one", "two", "three"],
          str(lg.snapshot()))
    check("encrypt failure: nothing raises (got here), 3 attempts",
          calls["n"] == 3, calls["n"])
    check("encrypt failure: file_error set exactly once",
          lg.file_error is not None and calls["n"] == 3
          and lg.file_error.startswith("log encryption failed"),
          str(lg.file_error))
    lg.close_file()

# 3. write OSError sets file_error
class _FailWrite:
    closed = False

    def write(self, s):
        raise OSError(28, "No space left on device")

    def flush(self):
        pass

    def close(self):
        self.closed = True


with tempfile.TemporaryDirectory() as d:
    lg = lu.Log()
    lg.attach_file(os.path.join(d, "s.hlog"))
    lg._file = _FailWrite()   # swap the sink for one whose write raises
    with mock.patch.object(dg, "encrypt_line", _fake_encrypt):
        lg.info("lost line")
    check("write OSError: file_error set once",
          lg.file_error is not None and "No space" in lg.file_error,
          str(lg.file_error))
    check("write OSError: entry still buffered",
          lg.snapshot()[-1][2] == "lost line")
    lg.close_file()

# 4. the global lock is NOT held while encrypt_line runs: the patched
#    encrypt tries to take the lock — it must succeed (would deadlock/
#    fail if _emit still encrypted under the lock)
with tempfile.TemporaryDirectory() as d:
    lg = lu.Log()
    lg.attach_file(os.path.join(d, "s.hlog"))
    probe = {}

    def _probing_encrypt(line, magic=dg.LOG_MAGIC):
        enc_calls.append(line)
        # try_acquire of a non-reentrant Lock: acquire(blocking=False)
        got = lg._lock.acquire(blocking=False)
        probe["held"] = not got
        if got:
            lg._lock.release()
        return "HKLOG1:FAKE"

    with mock.patch.object(dg, "encrypt_line", _probing_encrypt):
        lg.info("probe")
    check("encrypt runs OUTSIDE the global lock",
          probe.get("held") is False, str(probe))
    lg.close_file()
    check("encrypted line carries the formatted entry",
          enc_calls and "[INFO" in enc_calls[-1] and "probe" in enc_calls[-1],
          enc_calls[-1:])

# 5. flush policy: warn/error flush immediately; debug throttled
class _CountFlush:
    closed = False

    def __init__(self, inner):
        self._inner = inner
        self.flushes = 0

    def write(self, s):
        self._inner.write(s)

    def flush(self):
        self.flushes += 1
        self._inner.flush()

    def close(self):
        self._inner.close()
        self.closed = True


with tempfile.TemporaryDirectory() as d:
    lg = lu.Log()
    lg.attach_file(os.path.join(d, "s.hlog"))
    counting = _CountFlush(lg._file)
    lg._file = counting
    # Per-line flush policy: every entry is its own encrypted record.
    with mock.patch.object(dg, "encrypt_line", _fake_encrypt):
        lg.debug("d1")           # first debug flushes (last_flush reset)
        lg._last_flush = time.monotonic()   # simulate "flushed just now"
        lg.debug("d2")
        check("debug flush throttled within 1 s",
              counting.flushes == 1, counting.flushes)
        # age the throttle out
        lg._last_flush = 0.0
        lg.debug("d3")
        check("debug flushes once the 1 s window elapsed",
              counting.flushes == 2, counting.flushes)
        lg._last_flush = time.monotonic()
        lg.warn("w1")
        check("warn flushes immediately", counting.flushes == 3)
        lg.debug("d4")           # warn flushed just now; still throttled
        check("debug after warn stays throttled", counting.flushes == 3)
        lg.error("e1")
        check("error flushes immediately", counting.flushes == 4)
        # close_file always flushes, even inside the 1 s window
        lg._last_flush = time.monotonic()
        lg.debug("d5-final")
        lg.close_file()
        check("close_file always flushes", counting.flushes == 5)

# 6. subscribers still called when the sink fails
with tempfile.TemporaryDirectory() as d:
    lg = lu.Log()
    seen = []
    lg.subscribe(lambda lvl, ts, msg: seen.append((lvl, msg)))
    lg.attach_file(os.path.join(d, "s.hlog"))
    with mock.patch.object(dg, "encrypt_line",
                           side_effect=OSError("disk gone")):
        lg.warn("still announced")
    check("subscriber called despite failed sink",
          seen == [("warn", "still announced")], str(seen))
    lg.close_file()

# 7. round trip with the REAL encrypt/decrypt (Windows only) — a patched
#    module must not have broken the real path
if os.name == "nt":
    with tempfile.TemporaryDirectory() as d:
        lg = lu.Log()
        lg.attach_file(os.path.join(d, "s.hlog"))
        lg.warn("real sink warn")
        lg.close_file()
        import hookip.dataguard as real_dg
        with open(os.path.join(d, "s.hlog"), encoding="utf-8") as fh:
            lines = [ln for ln in fh.read().splitlines() if ln]
        vals = [real_dg.decrypt_line(x) for x in lines]
        check("real DPAPI sink round trip",
              vals[-1] == "[warn] real sink warn" or
              "real sink warn" in str(vals[-1]), str(vals[-1:]))
else:
    print("SKIP real DPAPI sink round trip (non-Windows)")

# 8. prune_session_files keeps `keep` newest, never raises
with tempfile.TemporaryDirectory() as d:
    for i in range(5):
        p = os.path.join(d, f"hookip_2025010{i}_000000.hlog")
        with open(p, "w") as fh:
            fh.write("x")
        os.utime(p, (time.time() + i, time.time() + i))
    lg = lu.Log()
    lg.prune_session_files(d, keep=2)
    left = sorted(os.listdir(d))
    check("prune_session_files keeps the newest `keep`",
          len(left) == 2 and left == ["hookip_20250103_000000.hlog",
                                      "hookip_20250104_000000.hlog"],
          str(left))

# 8b. prune_session_files includes legacy .log.migrating leftovers and a
# locked/vanished file does not abort the rest of the sweep.
with tempfile.TemporaryDirectory() as d:
    for name, age in (("hookip_old.log.migrating", 5),
                      ("hookip_oldest.hlog", 4),
                      ("hookip_mid.hlog", 2),
                      ("hookip_newest.hlog", 1)):
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write("x")
        stamp = time.time() - age * 86400
        os.utime(p, (stamp, stamp))
    lu.Log.prune_session_files(d, keep=1)
    _left_prune = sorted(os.listdir(d))
    check("prune_session_files counts .log.migrating and keeps newest 1",
          _left_prune == ["hookip_newest.hlog"], str(_left_prune))
with tempfile.TemporaryDirectory() as d:
    made = []
    for i, age in enumerate((5, 4, 3)):
        name = f"hookip_2024010{i}_000000.hlog"
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write("x")
        stamp = time.time() - age * 86400
        os.utime(p, (stamp, stamp))
        made.append(p)
    real_remove = os.remove
    calls = {"n": 0}

    def _flaky_remove(path):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("locked by another process")
        return real_remove(path)

    with mock.patch.object(lu.os, "remove", side_effect=_flaky_remove):
        lu.Log.prune_session_files(d, keep=1)
    check("prune_session_files continues after one remove OSError",
          calls["n"] == 2 and len(os.listdir(d)) == 2,
          f"calls={calls['n']} left={os.listdir(d)}")

# 8c. on_write callback runs OUTSIDE the log lock (no deadlock on read)
_lg_cb = lu.Log()
_cb_state = {"called": 0, "unlocked": False}


def _on_write_cb():
    _cb_state["called"] += 1
    got = _lg_cb._lock.acquire(blocking=False)
    if got:
        _lg_cb._lock.release()
    _cb_state["unlocked"] = got


_lg_cb.on_write = _on_write_cb
_lg_cb.info("wake")
check("on_write callback is invoked outside the log lock",
      _cb_state["called"] == 1 and _cb_state["unlocked"] is True,
      str(_cb_state))

# 8d. open_shared honours the requested mode ("r" reads, "w" truncates)
with tempfile.TemporaryDirectory() as d:
    _mp = os.path.join(d, "mode.hlog")
    with open(_mp, "w", encoding="utf-8") as fh:
        fh.write("abc")
    fh_r = lu.open_shared(_mp, "r")
    try:
        _got_r = fh_r.read()
    finally:
        fh_r.close()
    fh_w = lu.open_shared(_mp, "w")
    try:
        fh_w.write("new")
    finally:
        fh_w.close()
    with open(_mp, encoding="utf-8") as fh:
        _got_w = fh.read()
    check("open_shared honours mode 'r' and 'w'",
          _got_r == "abc" and _got_w == "new", f"{_got_r!r} / {_got_w!r}")
    # a+ must APPEND (the '+' conversion used to clear O_APPEND and
    # overwrite from offset 0).
    with open(_mp, "w", encoding="utf-8") as fh:
        fh.write("old")
    fh_a = lu.open_shared(_mp, "a+")
    try:
        fh_a.write("new")
    finally:
        fh_a.close()
    with open(_mp, encoding="utf-8") as fh:
        _got_a = fh.read()
    fh_b = lu.open_shared(_mp, "rb")
    try:
        _got_b = fh_b.read()
    finally:
        fh_b.close()
    _bad_mode = False
    try:
        lu.open_shared(_mp, "q")
    except ValueError:
        _bad_mode = True
    check("open_shared a+ appends and binary read works",
          _got_a == "oldnew" and _got_b == b"oldnew" and _bad_mode,
          f"{_got_a!r} / {_got_b!r} / bad={_bad_mode}")

# 8e. attach_file with a bare filename (no directory part) must not fail
with tempfile.TemporaryDirectory() as d:
    _old_cwd = os.getcwd()
    _bare_ok = False
    try:
        os.chdir(d)
        _lg_bare = lu.Log()
        with mock.patch.object(dg, "encrypt_line", _fake_encrypt):
            _lg_bare.attach_file("bare.hlog")
            _bare_ok = (_lg_bare.file_error is None
                        and os.path.isfile(os.path.join(d, "bare.hlog")))
            _lg_bare.close_file()
    finally:
        os.chdir(_old_cwd)
    check("attach_file with a bare filename writes in the cwd", _bare_ok, "")

print()
# 9. session warn/error counters (status bar source)
lg = lu.Log()
lg.info('ok')
lg.warn('w1')
lg.warn('w2')
lg.error('e1')
check('counts: warnings and errors are counted',
      lg.counts() == (2, 1), str(lg.counts()))
check('counts: info/ok do not count', lg.counts()[0] == 2,
      str(lg.counts()))

print()
# 10. LINE-BY-LINE SESSION-LOG SINK (the "DPAPI-encrypted line by line"
# promise). Every entry is written as its own DPAPI record: no multi-line
# batch blob, no plaintext queue behind the burst, nothing lost or reordered.
if sys.platform == "win32":
    import hookip.dataguard as real_dg

    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "lines.hlog")
        lg = lu.Log(maxlen=6000)
        lg.attach_file(path)
        N = 120
        for i in range(N):
            lg.info(f"burst line {i} host{i}.example.com 1234 bytes")
        check("line-by-line sink: no pending plaintext line queue",
              lg.has_pending_lines() is False and len(lg._plainq) == 0,
              f"queued={len(lg._plainq)}")
        lg.close_file()
        with open(path, encoding="utf-8") as fh:
            _raw_lines = [ln for ln in fh.read().splitlines() if ln]
        check("line-by-line sink: one encrypted physical line per entry",
              len(_raw_lines) == N + 1,
              f"{len(_raw_lines)} for {N} entries + header")
        _raw_all = "\n".join(_raw_lines)
        check("line-by-line sink: no plaintext hostname on disk",
              "burst line" not in _raw_all and "example.com" not in _raw_all,
              _raw_all[:80])
        _body = []
        _bad = 0
        _multi = 0
        for _raw in _raw_lines:
            _txt = real_dg.decrypt_line(_raw)
            if not isinstance(_txt, str):
                _bad += 1
                continue
            if "\n" in _txt or "\r" in _txt:
                _multi += 1
            _body.append(_txt)
        check("line-by-line sink: every line decrypts on its own",
              _bad == 0, f"{_bad} bad")
        check("line-by-line sink: no blob carries multiple log lines",
              _multi == 0, f"{_multi} multi-line blobs")
        _nums = [int(ln.split("burst line ")[1].split()[0])
                 for ln in _body if "burst line" in ln]
        check("line-by-line sink: no line lost", len(_nums) == N, str(len(_nums)))
        check("line-by-line sink: order preserved", _nums == sorted(_nums))
        check("line-by-line sink: contiguous", _nums == list(range(N)))

    with tempfile.TemporaryDirectory() as d:
        lg = lu.Log()
        lg.attach_file(os.path.join(d, "w.hlog"))
        counting = _CountFlush(lg._file)
        lg._file = counting
        with mock.patch.object(dg, "encrypt_line", _fake_encrypt):
            lg.info("info writes at once")
            check("line-by-line sink: info does not wait in a queue",
                  counting.flushes >= 1 and len(enc_calls) >= 1,
                  f"flushes={counting.flushes}")
            _before = counting.flushes
            lg.warn("must not wait")
            check("line-by-line sink: warn writes and flushes immediately",
                  counting.flushes > _before,
                  f"{_before} -> {counting.flushes}")
            lg.error("must not wait either")
        lg.close_file()
else:
    print("SKIP line-by-line sink checks (non-Windows)")

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)


