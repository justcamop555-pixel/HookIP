"""Hardware-profile tests (perf.py): tier derivation, per-tier limits, and
tier wiring into the log buffer. Pure logic — no real hardware assumed."""
import os
import sys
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


for fn in (test_tiers, test_physical_cores, test_per_tier_limits,
           test_profile_threadsafe, test_log_uses_profile):
    fn()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
