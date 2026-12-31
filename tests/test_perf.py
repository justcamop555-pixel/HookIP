"""Hardware-profile tests (perf.py): tier derivation, per-tier limits, and
tier wiring into the log buffer. Pure logic — no real hardware assumed."""
import os
import sys
import time
import threading
import types
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import perf
from hookip.perf import Profile

RESULTS = []


def check(name, cond, note=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f" {note}" if note else ""))


def tier_for(cores, ram, physical=0):
    """Build a Profile with the hardware detection patched out. By
    default physical detection reports 'unknown' (0) so the logical
    fallback applies — the same semantics the tier table documented
    before physical-core detection existed."""
    with mock.patch.object(perf, "_cpu_count", lambda: cores), \
         mock.patch.object(perf, "_ram_gb", lambda: ram), \
         mock.patch.object(perf, "_physical_cores", lambda: physical):
        return Profile()


def test_tiers():
    check("2 cores / 8 GB -> low", tier_for(2, 8.0).tier == "low")
    check("4 cores / 3 GB -> low (RAM-bound)", tier_for(4, 3.0).tier == "low")
    check("1 core / 16 GB -> low", tier_for(1, 16.0).tier == "low")
    check("8 cores / 16 GB -> high", tier_for(8, 16.0).tier == "high")
    check("16 cores / RAM unknown -> high", tier_for(16, 0.0).tier == "high")
    check("8 cores / 8 GB -> mid", tier_for(8, 8.0).tier == "mid")
    check("4 cores / 8 GB -> mid", tier_for(4, 8.0).tier == "mid")
    check("6 cores / 12 GB -> mid", tier_for(6, 12.0).tier == "mid")
    # RAM boundary: the OS reports a nominal 12 GB machine as ~11.9 GB —
    # the raw comparison used to miss the high tier on it
    check("8 cores / 11.9 GB -> high (12 GB boundary)",
          tier_for(8, 11.9).tier == "high")
    check("8 cores / 7.9 GB -> still mid",
          tier_for(8, 7.9).tier == "mid")
    check("4 cores / 3.9 GB -> still low (4 GB boundary)",
          tier_for(4, 3.9).tier == "low")


def test_physical_cores():
    """SMT mis-classification: logical thread counts overstated weak
    hardware — a 2C/4T Celeron reports 4 logical cores and used to land
    in mid; a 4C/8T ultrabook (i5-8250U) reports 8 and used to land in
    HIGH. Physical counts fix both."""
    check("2 physical/4 logical/8 GB -> low (Celeron)",
          tier_for(4, 8.0, physical=2).tier == "low")
    check("4 physical/8 logical/16 GB -> mid (ultrabook, NOT high)",
          tier_for(8, 16.0, physical=4).tier == "mid")
    check("6 physical/12 logical/16 GB -> high",
          tier_for(12, 16.0, physical=6).tier == "high")
    check("10 physical/16 logical/32 GB -> high",
          tier_for(16, 32.0, physical=10).tier == "high")
    check("2 physical/16 GB -> low (4 logical/2 physical)",
          tier_for(4, 16.0, physical=2).tier == "low")
    check("4 physical/3.5 GB -> low (RAM still binds)",
          tier_for(8, 3.5, physical=4).tier == "low")
    check("1 physical E-core alone -> low",
          tier_for(2, 32.0, physical=1).tier == "low")
    # detection failing (0) falls back to logical — old semantics
    check("physical unknown: 2 logical/8 GB -> low (fallback)",
          tier_for(2, 8.0, physical=0).tier == "low")
    check("physical unknown: 4 logical/8 GB -> mid (fallback)",
          tier_for(4, 8.0, physical=0).tier == "mid")
    check("physical unknown: 8 logical/16 GB -> high (fallback)",
          tier_for(8, 16.0, physical=0).tier == "high")
    # describe() reports both counts honestly
    p = tier_for(16, 32.0, physical=10)
    check("describe() shows physical AND logical cores",
          "10 physical/16 logical" in p.describe(), p.describe())
    p2 = tier_for(8, 8.0, physical=0)
    check("describe() falls back to logical only",
          "8 logical cores" in p2.describe() and "physical" not in p2.describe(),
          p2.describe())
    check("describe() RAM n/a phrasing", "RAM n/a" in tier_for(8, 0.0).describe())


def test_per_tier_limits():
    low = tier_for(2, 8.0)
    high = tier_for(8, 16.0)
    mid = tier_for(4, 8.0)
    check("connections scale low < mid < high",
          low.max_connections < mid.max_connections < high.max_connections,
          f"{low.max_connections}/{mid.max_connections}/{high.max_connections}")
    check("DoH pool scales", low.doh_pool_per_resolver < high.doh_pool_per_resolver,
          f"{low.doh_pool_per_resolver}/{high.doh_pool_per_resolver}")
    check("cache caps scale", low.cache_cap < high.cache_cap)
    check("accept backlog scales low < high",
          low.accept_backlog < high.accept_backlog,
          f"{low.accept_backlog}/{high.accept_backlog}")
    # HEADROOM FLOOR: a browser holds ~6 keep-alive sockets per host, so a
    # 20-host page needs ~120 slots; below that the overflow got HTTP 503
    # and pages half-loaded ("sites sometimes refuse to connect").
    check("the low tier still fits a multi-host page",
          low.max_connections >= 128 and low.accept_backlog >= 96,
          f"{low.max_connections}/{low.accept_backlog}")
    check("dashboard redraws slower on low tier",
          low.dash_interval_ms > high.dash_interval_ms,
          f"{low.dash_interval_ms}/{high.dash_interval_ms} ms")
    check("idle redraw slower than active on every tier",
          all(t.idle_dash_interval_ms > t.dash_interval_ms
              for t in (low, mid, high)))
    check("log buffer scales low < high",
          low.log_buffer < high.log_buffer,
          f"{low.log_buffer}/{high.log_buffer}")
    check("on-screen log lines scale low < high",
          low.log_screen_lines < high.log_screen_lines,
          f"{low.log_screen_lines}/{high.log_screen_lines}")
    check("screen cap stays below buffer on every tier",
          all(t.log_screen_lines < t.log_buffer for t in (low, mid, high)))
    check("describe() mentions tier and limits",
          all(s in high.describe() for s in ("high", "connections", "DoH conns")))
    check("describe() is honest about SMT (logical cores)",
          "logical cores" in high.describe(), high.describe())


def test_profile_threadsafe():
    """profile() initializes once under concurrent first calls — the
    double-checked lock must not build two different Profile objects."""
    import threading as _th
    with mock.patch.object(perf, "_PROFILE", None):
        seen = []
        barrier = _th.Barrier(8)
        def worker():
            barrier.wait()
            seen.append(perf.profile())
        ths = [_th.Thread(target=worker) for _ in range(8)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(5)
        check("concurrent profile() callers share ONE instance",
              len(seen) == 8 and all(s is seen[0] for s in seen))
    # restore a clean singleton for other tests
    with mock.patch.object(perf, "_PROFILE", None):
        perf.profile()


def test_log_uses_profile():
    # built from a REAL low-tier profile (copy + override) so adding a new
    # profile field never leaves this fake with a missing attribute
    import copy
    fake = copy.copy(tier_for(2, 8.0))
    fake.log_buffer = 1234
    fake.log_screen_lines = 1000
    with mock.patch.object(perf, "_PROFILE", fake):
        from hookip.logutil import Log
        lg = Log()
        check("Log default maxlen comes from the tier profile",
              lg._buf.maxlen == 1234, f"maxlen={lg._buf.maxlen}")
        lg2 = Log(maxlen=77)
        check("explicit maxlen still wins", lg2._buf.maxlen == 77)


def test_real_machine_smoke():
    """On THIS machine (whatever it is) the detectors must answer sanely:
    tier is one of the three, physical never exceeds logical, RAM ≥ 0.
    Catches a broken ctypes call (bad struct layout, failed prototype)
    the moment the battery runs on a new machine."""
    p = perf.profile()
    check("tier is valid", p.tier in ("low", "mid", "high"), p.tier)
    check("physical never exceeds logical",
          p.physical == 0 or p.physical <= p.cores,
          f"{p.physical}/{p.cores}")
    check("cores at least 1", p.cores >= 1, str(p.cores))
    check("ram non-negative", p.ram_gb >= 0, str(p.ram_gb))
    check("describe() parses into a full sentence",
          p.describe().startswith(p.tier) and "connections" in p.describe())


test_real_machine_smoke()


def test_tuning():
    """Runtime feedback: a process that is hot (own CPU) AND heavy (own
    RAM share) gets a slower UI cadence and smaller buffers, and the
    original values come back when it is calm again. A single spiking
    signal is not "under load" - see the CPU/RAM regression checks in
    test_app_logic.py."""
    p = tier_for(8, 16.0)
    base = (p.dash_interval_ms, p.idle_dash_interval_ms, p.log_buffer,
            p.log_screen_lines)
    check("calm process: no change", p.tune(2.0, 1.0) == ""
          and (p.dash_interval_ms, p.log_screen_lines) == (base[0], base[3]))
    check("hot CPU alone does NOT tighten", p.tune(60.0, 1.0) == ""
          and p.dash_interval_ms == base[0])
    check("hot CPU + RAM tightens the cadence",
          p.tune(60.0, 30.0) == "tighten"
          and p.dash_interval_ms > base[0]
          and p.idle_dash_interval_ms >= base[1]
          and p.log_screen_lines < base[3])
    check("still hot: idempotent (no cadence ratchet)",
          p.tune(90.0, 50.0) == "" and p.dash_interval_ms <= 2000)
    check("calm again restores the original budgets",
          p.tune(1.0, 1.0) == "restore"
          and (p.dash_interval_ms, p.idle_dash_interval_ms, p.log_buffer,
               p.log_screen_lines) == base)
    check("describe() reports the budgets it will actually use",
          "DNS cache" in p.describe() and "log" in p.describe(),
          p.describe())
    check("tuning never raises on absurd input",
          p.tune(float("inf"), float("nan")) in ("", "tighten"))


test_tuning()


def test_startup_import_diet():
    """The import chain used to pay ~60 ms for modules only rare paths
    need: urllib.request/error (http.client + email.parser — the update
    worker imports its own), tempfile (one toast script) and shutil (one
    shutil.which call). They are imported lazily inside those functions
    now; a fresh interpreter importing hookip.app must NOT load them."""
    import subprocess
    code = ("import sys; import hookip.app; "
            "print('urllib.request' in sys.modules, "
            "'tempfile' in sys.modules, 'shutil' in sys.modules)")
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        timeout=120)
    if proc.returncode != 0:
        check("startup import diet (fresh interpreter)", False,
              proc.stderr.strip()[:200])
        return
    urllib_loaded, tempfile_loaded, shutil_loaded = (
        part == "True" for part in proc.stdout.split())
    check("importing hookip.app does NOT load urllib.request",
          not urllib_loaded, proc.stdout)
    check("importing hookip.app does NOT load tempfile",
          not tempfile_loaded, proc.stdout)
    check("importing hookip.app does NOT load shutil",
          not shutil_loaded, proc.stdout)


test_startup_import_diet()


def test_adaptive_budgets():
    """The profile adapts to the process's own footprint, not only to
    the tier: a heavy working set tightens the connection budget, the
    DNS cache caps and the render batch; a calm process restores them;
    the machine-wide memory pressure is a third trigger; absurd samples
    (inf/nan/negative) are ignored; and the live consumers (proxy
    semaphore view, DNS cache override, host-table cap) follow."""
    p = tier_for(8, 16.0)       # high tier: 512 connections, cache 8192
    base = (p.max_connections, p.cache_cap, p.neg_cache_cap,
            p.domain_cap, p.log_render_batch)
    check("adaptive: calm and small working set does nothing",
          p.tune(5.0, 3.0, 60.0) == "" and p.max_connections == base[0])
    check("adaptive: a heavy WORKING SET tightens the connection budget",
          p.tune(5.0, 3.0, 400.0) == "tighten"
          and p.max_connections < base[0] and p.cache_cap < base[1],
          str((p.max_connections, p.cache_cap)))
    check("adaptive: a big working set tightens harder than a mid one",
          p.max_connections < int(base[0] * 0.8) + 1)
    check("adaptive: the tight state is idempotent",
          p.tune(5.0, 3.0, 400.0) == "" and p.max_connections < base[0])
    check("adaptive: a calm process restores every budget",
          p.tune(1.0, 1.0, 80.0) == "restore"
          and (p.max_connections, p.cache_cap, p.neg_cache_cap,
               p.domain_cap, p.log_render_batch) == base,
          str((p.max_connections, p.cache_cap, p.log_render_batch)))
    # machine-wide pressure: RAM 90 % full tightens even though HookIP
    # itself is tiny (the browser needs that memory more than we do)
    p2 = tier_for(8, 16.0)
    b2 = p2.max_connections
    check("adaptive: machine memory pressure (90 %) tightens",
          p2.tune(1.0, 1.0, 10.0, 90.0) == "tighten" and p2.max_connections < b2)
    check("adaptive: machine pressure back to 50 % restores",
          p2.tune(1.0, 1.0, 10.0, 50.0) == "restore"
          and p2.max_connections == b2)
    # absurd samples never poison the state machine
    check("adaptive: nan/inf/negative samples are ignored",
          p2.tune(float("nan"), float("inf"), float("nan"),
                  float("inf")) == ""
          and p2.tune(-50.0, -1.0, -999.0, -3.0) == ""
          and p2.max_connections == b2)
    # the absolute-RAM cap: a 64 GB machine must not open a huge budget
    p3 = tier_for(24, 64.0, physical=12)
    check("adaptive: a 64 GB machine is capped below the 512 tier value",
          p3.max_connections <= 512 and p3.max_connections >= 320,
          str(p3.max_connections))
    # --- propagation to the live consumers (sacrificial profile) ------
    from hookip import doh as _doh
    from hookip import proxy as _proxy
    old_doh, old_dom = _doh._PROFILE_CAP_OVERRIDE, _proxy._DOMAIN_CAP_OVERRIDE
    try:
        _doh._PROFILE_CAP_OVERRIDE = None
        _proxy._DOMAIN_CAP_OVERRIDE = None
        class _Srv:
            def __init__(self):
                self.limits = []
            def set_limit(self, n):
                self.limits.append(n)
                return n
        srv = _Srv()
        q = tier_for(8, 16.0)
        check("adaptive: tightening propagates the limits to the consumer",
              q.tune(5.0, 3.0, 700.0) == "tighten"
              and (q.apply_limits(srv) is None)
              and srv.limits and srv.limits[-1] == q.max_connections
              and _doh._PROFILE_CAP_OVERRIDE == (q.cache_cap,
                                                 q.neg_cache_cap)
              and _proxy._DOMAIN_CAP_OVERRIDE == q.domain_cap,
              str((srv.limits[-1:], _doh._PROFILE_CAP_OVERRIDE,
                   _proxy._DOMAIN_CAP_OVERRIDE)))
        check("adaptive: restoring clears the cache/host overrides",
              q.tune(1.0, 1.0, 10.0) == "restore"
              and _doh._PROFILE_CAP_OVERRIDE is None
              and _proxy._DOMAIN_CAP_OVERRIDE is None)
        check("adaptive: a broken consumer never raises out of apply_limits",
              q.tune(5.0, 3.0, 700.0) == "tighten"
              and _Bad.apply(q) is None)
    finally:
        _doh._PROFILE_CAP_OVERRIDE, _proxy._DOMAIN_CAP_OVERRIDE = (old_doh,
                                                                  old_dom)
    # live detectors answer sanely on this machine
    check("adaptive: own_rss_mb() is a sane number here",
          0.0 < perf.own_rss_mb() < 100000.0, str(perf.own_rss_mb()))
    check("adaptive: ram_snapshot() reports load 0..100 here",
          0.0 <= perf.ram_snapshot()[1] <= 100.0, str(perf.ram_snapshot()))


class _Bad:
    def set_limit(self, n):
        raise RuntimeError("boom")

    @staticmethod
    def apply(q):
        return q.apply_limits(_Bad())


test_adaptive_budgets()


def test_unknown_sample_fallback():
    """A sample that could not be taken (None / NaN) is NOT calm: it must
    not restore a tightened profile on the first missing sample, and a
    sampler that stays silent long enough must not leave the tight budgets
    stuck for the rest of the session - the tuner hands them back after
    _UNKNOWN_RESTORE_S and says so (`_last_verdict`)."""
    p = tier_for(8, 16.0)
    base = (p.dash_interval_ms, p.log_screen_lines, p.max_connections,
            p.cache_cap, p.log_render_batch)
    # the clock is frozen for the whole scenario so only the mock moves it
    with mock.patch.object(perf.time, "monotonic", lambda: 900.0):
        check("fallback: hot sample tightens",
              p.tune(60.0, 30.0) == "tighten", "")
    # the first unknown sample only starts the clock - nothing changes
    with mock.patch.object(perf.time, "monotonic", lambda: 1000.0):
        v1 = p.tune(None, None, 0.0, 0.0)
    check("fallback: one unknown sample does not restore",
          v1 == "" and p._tuned == "tighten"
          and p.max_connections < base[2],
          f"verdict={v1!r}")
    # still inside the window: nothing changes either
    with mock.patch.object(perf.time, "monotonic", lambda: 1010.0):
        v2 = p.tune(None, None, 0.0, 0.0)
    check("fallback: a short unknown stretch does not restore",
          v2 == "" and p._tuned == "tighten", f"verdict={v2!r}")
    # past the window: the original budgets come back
    with mock.patch.object(perf.time, "monotonic",
                           lambda: 1000.0 + perf.Profile._UNKNOWN_RESTORE_S):
        v3 = p.tune(None, None, 0.0, 0.0)
    check("fallback: a long silent stretch restores the budgets",
          v3 == "restore"
          and (p.dash_interval_ms, p.log_screen_lines, p.max_connections,
               p.cache_cap, p.log_render_batch) == base
          and p._tuned == "",
          f"verdict={v3!r} tuned={p._tuned!r}")
    check("fallback: the restore is remembered for the log",
          p._last_verdict == "restore", repr(p._last_verdict))
    # a KNOWN calm sample resets the unknown clock: a missing tick between
    # calm ones must never add up to a fallback
    p2 = tier_for(8, 16.0)
    p2.tune(60.0, 30.0)
    with mock.patch.object(perf.time, "monotonic", lambda: 2000.0):
        p2.tune(None, None, 0.0, 0.0)
    p2.tune(1.0, 1.0, 50.0, 20.0)        # known calm -> restores, clears
    p2.tune(60.0, 30.0)                  # tighten again
    with mock.patch.object(perf.time, "monotonic", lambda: 2005.0):
        v4 = p2.tune(None, None, 0.0, 0.0)
    check("fallback: the unknown clock restarts after a known sample",
          v4 == "" and p2._tuned == "tighten", f"verdict={v4!r}")
    # a calm profile with unknown samples never creates a tighten
    p3 = tier_for(8, 16.0)
    check("fallback: unknown samples on a calm profile change nothing",
          p3.tune(None, None, 0.0, 0.0) == "" and p3._tuned == "", "")
    # a non-finite value in one signal is ignored, not used as a number
    p4 = tier_for(8, 16.0)
    b4 = p4.max_connections
    check("fallback: a NaN working set is not a hot working set",
          p4.tune(5.0, 3.0, float("nan"), 50.0) == ""
          and p4.max_connections == b4, "")
    # the tighten reason names the trigger
    p5 = tier_for(8, 16.0)
    p5.tune(70.0, 40.0, 10.0, 10.0)
    check("fallback: the tighten reason names the own CPU+RAM trigger",
          "CPU" in p5._last_tighten_why, repr(p5._last_tighten_why))
    p6 = tier_for(8, 16.0)
    p6.tune(1.0, 1.0, 700.0, 10.0)
    check("fallback: the tighten reason names the working set",
          "working set" in p6._last_tighten_why,
          repr(p6._last_tighten_why))
    # the failed-write names are recorded, not swallowed silently
    q = tier_for(8, 16.0)
    q.apply_limits(_Bad())
    check("fallback: apply_limits records the failed write name",
          "proxy connection limit" in getattr(q, "_limits_failed", []),
          str(getattr(q, "_limits_failed", None)))
    # a host-wide RAM flood with NO readable own load pair (None/None: the
    # sampler's first call has no CPU baseline) still tightens through the
    # machine signal alone - and an unknown sample with low pressure does not
    p7 = tier_for(8, 16.0)
    b7 = p7.max_connections
    v7 = p7.tune(None, None, 60.0, 92.0)
    check("fallback: high machine pressure tightens without an own-CPU baseline",
          v7 == "tighten" and p7.max_connections < b7
          and "machine memory pressure" in p7._last_tighten_why,
          f"verdict={v7!r} why={p7._last_tighten_why!r}")
    p8 = tier_for(8, 16.0)
    v8 = p8.tune(None, None, 60.0, 40.0)
    check("fallback: an unknown pair with low pressure changes nothing",
          v8 == "" and p8._tuned == "", f"verdict={v8!r}")
    # the unknown clock never starts while the profile is CALM (a calm
    # profile given an unknown sample must not own a running clock)
    p9 = tier_for(8, 16.0)
    with mock.patch.object(perf.time, "monotonic", lambda: 3000.0):
        v9 = p9.tune(None, None, 0.0, 0.0)
    check("fallback: a calm profile never starts the unknown clock",
          v9 == "" and p9._unknown_since is None, repr(p9._unknown_since))
    # a KNOWN machine pressure >= 85 keeps a tightened profile tight and
    # clears the fallback clock; a known calm sample then restores it
    p10 = tier_for(8, 16.0)
    b10 = p10.max_connections
    p10.tune(60.0, 30.0)
    with mock.patch.object(perf.time, "monotonic", lambda: 4000.0):
        v10 = p10.tune(None, None, 0.0, 0.0)
        v10b = p10.tune(1.0, 1.0, 80.0, 89.0)
    check("fallback: known high machine pressure holds the tight state",
          v10 == "" and v10b == "" and p10._tuned == "tighten"
          and p10._unknown_since is None,
          f"a={v10!r} b={v10b!r} tuned={p10._tuned!r}")
    v10c = p10.tune(1.0, 1.0, 80.0, 50.0)
    check("fallback: known calm restores after that",
          v10c == "restore" and p10.max_connections == b10,
          f"verdict={v10c!r}")
    # A PARTIAL sample (CPU/RAM pair missing, working set + machine pressure
    # known and calm) must not leave the tight state stuck forever: the
    # present signals are all calm, so the budgets come back.
    p11 = tier_for(8, 16.0)
    b11 = p11.max_connections
    check("fallback: hot sample tightens before partial sample",
          p11.tune(60.0, 30.0) == "tighten" and p11._tuned == "tighten")
    v11 = p11.tune(None, None, 80.0, 50.0)
    check("fallback: partial sample with calm present signals restores",
          v11 == "restore" and p11.max_connections == b11
          and p11._tuned == "", f"verdict={v11!r} tuned={p11._tuned!r}")


test_unknown_sample_fallback()


def test_worker_pool():
    """The proxy's connection workers are REUSED from an idle pool
    instead of one fresh thread per connection, and the live count is
    bounded with the connection cap (thread stacks cost memory on a
    portable machine)."""
    from hookip import proxy as pm
    class _Srv:
        def __init__(self):
            self._idle_workers = []
            self._idle_workers_lock = threading.Lock()
            self._live_workers = 0
            self.handled = []
            class _L:
                def release(self):
                    pass
            self._conn_limit = _L()
        def _handle(self, s):
            self.handled.append(s)
        def _drop_worker(self):
            with self._idle_workers_lock:
                self._live_workers -= 1
    s = _Srv()
    s._live_workers = 1
    w = pm._Worker(s, "a")
    w.thread.start()
    for _ in range(40):
        if s.handled:
            break
        time.sleep(0.02)
    check("pool: the first socket is handled by the new worker",
          s.handled == ["a"], str(s.handled))
    parked = []
    for _ in range(40):
        parked = list(s._idle_workers)
        if parked:
            break
        time.sleep(0.02)
    check("pool: the idle worker parks itself in the pool",
          len(parked) == 1 and parked[0] is w, str(len(parked)))
    check("pool: a parked worker accepts the next socket",
          w.acquire("b") is True)
    for _ in range(40):
        if len(s.handled) >= 2:
            break
        time.sleep(0.02)
    check("pool: the reused worker handles the next socket",
          s.handled == ["a", "b"], str(s.handled))
    # WAIT until the worker has parked again after "b" (the previous
    # loop only waited for the HANDLE to finish, not for the park)
    for _ in range(60):
        if list(s._idle_workers):
            break
        time.sleep(0.02)
    w.retire()
    for _ in range(60):
        if not s._idle_workers and s._live_workers == 0:
            break
        time.sleep(0.02)
    check("pool: retiring a parked worker removes it from the pool",
          not s._idle_workers, str(len(s._idle_workers)))
    check("pool: the live count follows the worker down",
          s._live_workers == 0, str(s._live_workers))
    check("pool: a retiring worker refuses a socket",
          w.acquire("c") is False)
    # pruning surplus idle workers (unbound ProxyServer method on a tiny
    # stand-in carrying the same attributes)
    class _P(_Srv):
        _prune_workers = pm.ProxyServer._prune_workers
    s3 = _P()
    s3._live_workers = 5
    ws = []
    for i in range(5):
        ww = pm._Worker(s3, None)
        ws.append(ww)
        s3._idle_workers.append(ww)
    n = s3._prune_workers(max_idle=2)
    check("pool: prune retires the surplus idle workers",
          n == 3 and len(s3._idle_workers) == 2,
          f"{n} {len(s3._idle_workers)}")
    check("pool: prune is a no-op when the pool is small",
          s3._prune_workers(max_idle=10) == 0
          and len(s3._idle_workers) == 2)
    # the server's worker cap is bounded with the connection cap
    ps = pm.ProxyServer.__new__(pm.ProxyServer)
    ps.conn_limit = 40
    cap_small = pm.ProxyServer._worker_cap(ps)
    ps.conn_limit = 512
    cap_big = pm.ProxyServer._worker_cap(ps)
    check("pool: the worker cap follows the connection cap",
          16 <= cap_small <= cap_big <= pm.ProxyServer._WORKER_HARD_CAP,
          f"{cap_small} {cap_big}")
    # set_limit lowers the public cap and leaves the semaphore intact
    ps2 = make_real_srv()
    before = ps2._conn_limit.acquire(blocking=False)
    cap = ps2.set_limit(24)
    check("pool: set_limit clamps the public cap",
          cap == 24 and ps2.conn_limit == 24)
    check("pool: set_limit never resizes the semaphore below its max",
          ps2._conn_limit.acquire(blocking=False) is True)
    ps2.set_limit(999999)
    check("pool: set_limit cannot exceed the base budget",
          ps2.conn_limit == pm._MAX_CONNECTIONS)
    if before:
        ps2._conn_limit.release()
    ps2._conn_limit.release()
    check("pool: set_limit ignores junk input",
          ps2.set_limit("banana") == ps2.conn_limit)


def test_worker_pool_timeout_handoff():
    """A socket acquired at the idle-timeout boundary must be handled, not
    dropped: the old wait()-timeout branch set _done and returned without
    consuming _sock, leaking the accepted socket and its connection slot."""
    from hookip import proxy as pm

    class _Srv:
        def __init__(self):
            self._idle_workers = []
            self._idle_workers_lock = threading.Lock()
            self._live_workers = 0
            self.handled = []

        class _L:
            def release(self):
                pass

        def _init_limit(self):
            self._conn_limit = self._L()

        def _handle(self, s):
            self.handled.append(s)

        def _drop_worker(self):
            with self._idle_workers_lock:
                self._live_workers -= 1

    class _RaceEvent(threading.Event):
        """wait() returns False after release even if set() happened first."""

        def __init__(self):
            super().__init__()
            self.entered = threading.Event()
            self.release = threading.Event()

        def wait(self, timeout=None):
            self.entered.set()
            self.release.wait(5)
            return False

    s = _Srv()
    s._init_limit()
    s._live_workers = 1
    w = pm._Worker(s, "a")
    ev = _RaceEvent()
    w._ev = ev
    w.thread.start()
    for _ in range(100):
        if s.handled == ["a"] and list(s._idle_workers):
            break
        time.sleep(0.01)
    check("pool timeout: worker parks for the boundary test",
          s.handled == ["a"] and ev.entered.wait(2),
          str(s.handled))
    check("pool timeout: acquire at the timeout boundary accepts the socket",
          w.acquire("b") is True, "")
    ev.release.set()
    for _ in range(100):
        if "b" in s.handled:
            break
        time.sleep(0.01)
    check("pool timeout: the socket delivered at expiry is handled, not "
          "dropped", s.handled == ["a", "b"], str(s.handled))
    w.retire()
    for _ in range(100):
        if s._live_workers == 0 and not s._idle_workers:
            break
        time.sleep(0.01)
    check("pool timeout: the timing-out worker exits with accounting clean",
          s._live_workers == 0 and not s._idle_workers,
          f"live={s._live_workers} idle={len(s._idle_workers)}")

    # The normal idle-timeout path also leaves no entry and drops the count.
    s2 = _Srv()
    s2._init_limit()
    s2._live_workers = 1
    w2 = pm._Worker(s2, "x")
    w2._IDLE_WORKER_TTL = 0.02
    w2.thread.start()
    for _ in range(150):
        if s2.handled == ["x"] and list(s2._idle_workers):
            break
        time.sleep(0.01)
    for _ in range(150):
        if s2._live_workers == 0 and not s2._idle_workers:
            break
        time.sleep(0.01)
    check("pool timeout: an idle worker retires after the TTL",
          s2.handled == ["x"] and s2._live_workers == 0
          and not s2._idle_workers
          and w2.acquire("y") is False,
          f"handled={s2.handled} live={s2._live_workers}")


def make_real_srv():
    from hookip import proxy as pm
    cfg = types.SimpleNamespace(port=9401, fragment_size=2, strategy="smart",
                                excluded=[], doh_enabled=False,
                                proxy_mode="manual", upstream_proxy="")
    return pm.ProxyServer(cfg, _FakeLog2(), pm.Stats(), "tok")


class _FakeLog2:
    def __getattr__(self, name):
        return lambda *a, **k: None


test_worker_pool()
test_worker_pool_timeout_handoff()


for fn in (test_tiers, test_physical_cores, test_per_tier_limits,
           test_profile_threadsafe, test_log_uses_profile):
    fn()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
