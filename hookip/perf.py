"""Hardware-aware performance profile for HookIP.

Detects CPU count and RAM once at startup and derives safe operating
limits, so a low-end laptop behaves differently from a gaming desktop:
thread/connection budgets, DoH pool sizes and cache caps all scale.
Everything stays within stdlib — no third-party hardware libraries.
"""
import ctypes
import gc
import os
import threading
import time


def _cpu_count():
    n = os.cpu_count() or 2
    return max(1, n)


def _physical_cores():
    """Physically present CPU cores (0 when unknown).

    os.cpu_count() counts SMT THREADS: a 2-core/4-thread Celeron reports
    4 logical cores and used to escape the low tier — a genuinely weak
    machine got mid-tier budgets (256 connections, 4 DoH conns, 700 ms
    dashboard redraws it cannot afford). GetLogicalProcessorInformation
    reports one RelationProcessorCore entry per physical core, which is
    the honest count for tier decisions."""
    try:
        # mirrors SYSTEM_LOGICAL_PROCESSOR_INFORMATION: the anonymous
        # union is at most 16 bytes (ULONGLONG[2]) — ctypes aligns it
        # exactly as the C compiler does, so sizeof is right on x86/x64
        # (32 bytes x64) and on ARM64 (same ABI as x64 here)
        class _SLPI(ctypes.Structure):
            _fields_ = [("ProcessorMask", ctypes.c_size_t),
                        ("Relationship", ctypes.c_uint),
                        ("Data", ctypes.c_uint64 * 2)]
        k32 = ctypes.windll.kernel32
        # declared prototypes: without them the pointer/c_ulong arguments
        # rely on byref inference — correct today, fragile to edit
        k32.GetLogicalProcessorInformation.restype = ctypes.c_int
        k32.GetLogicalProcessorInformation.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        ret = ctypes.c_ulong(0)
        # NULL buffer = size probe (function returns FALSE with
        # ERROR_INSUFFICIENT_BUFFER and fills ReturnLength)
        k32.GetLogicalProcessorInformation(None, ctypes.byref(ret))
        n = ret.value // ctypes.sizeof(_SLPI)
        if n <= 0 or ret.value % ctypes.sizeof(_SLPI) != 0:
            return 0
        buf = (_SLPI * n)()
        if not k32.GetLogicalProcessorInformation(buf, ctypes.byref(ret)):
            return 0
        # Relationship 0 = RelationProcessorCore; one entry per physical
        # core (P and E cores both count once; SMT siblings do not)
        return sum(1 for e in buf
                   if e.Relationship == 0 and e.ProcessorMask)
    except Exception:
        return 0
    # KNOWN LIMIT (deliberate): this legacy API only reports the FIRST
    # processor group — on machines with MORE THAN 64 logical processors
    # (workstations, big VMs) the count understates the physical cores
    # and the tier errs DOWN (mid budgets on a high-tier machine). That
    # is the safe direction for a proxy: a smaller budget degrades
    # gracefully, an oversized one can exhaust a weak machine. The
    # group-aware replacement (GetLogicalProcessorInformationEx) needs a
    # variable-length union not worth the risk for this gain.


_K32 = None
_PSAPI = None
_K32_PROTOS_DONE = False
_PSAPI_PROTOS_DONE = False


def _kernel32():
    """The kernel32 handle with our prototypes declared once (cached)."""
    global _K32, _K32_PROTOS_DONE
    if _K32 is None:
        _K32 = ctypes.windll.kernel32
    if not _K32_PROTOS_DONE:
        k32 = _K32
        k32.GlobalMemoryStatusEx.restype = ctypes.c_int
        k32.GlobalMemoryStatusEx.argtypes = [
            ctypes.POINTER(_MEMORYSTATUSEX)]
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.GetCurrentProcess.argtypes = []
        k32.SetProcessWorkingSetSize.restype = ctypes.c_int
        k32.SetProcessWorkingSetSize.argtypes = [ctypes.c_void_p,
                                                 ctypes.c_size_t,
                                                 ctypes.c_size_t]
        _K32_PROTOS_DONE = True
    return _K32


def _psapi():
    """The psapi handle with GetProcessMemoryInfo prototyped once."""
    global _PSAPI, _PSAPI_PROTOS_DONE
    if _PSAPI is None:
        _PSAPI = ctypes.windll.psapi
    if not _PSAPI_PROTOS_DONE:
        _PSAPI.GetProcessMemoryInfo.restype = ctypes.c_int
        _PSAPI.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p,
                                                ctypes.c_void_p,
                                                ctypes.c_uint]
        _PSAPI_PROTOS_DONE = True
    return _PSAPI


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_uint),
                ("dwMemoryLoad", ctypes.c_uint),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64)]


def _memory_status():
    """Fill a MEMORYSTATUSEX; returns the struct or None."""
    try:
        k32 = _kernel32()
        st = _MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
            return st
    except Exception:
        pass
    return None


def _ram_gb():
    """Total physical RAM in GB (0 when unknown)."""
    st = _memory_status()
    if st is not None:
        return round(st.ullTotalPhys / (1024 ** 3), 1)
    return 0.0


def ram_snapshot():
    """Live machine memory: (available_mb, load_percent) or (0.0, 0.0).

    Read on the adaptive tick to decide whether the machine is under
    memory pressure RIGHT NOW (not at startup): a portable machine often
    starts calm and degrades as browsers/other apps grow. Never raises."""
    st = _memory_status()
    if st is None:
        return 0.0, 0.0
    try:
        return (round(st.ullAvailPhys / (1024 * 1024), 1),
                float(st.dwMemoryLoad))
    except Exception:
        return 0.0, 0.0


def own_rss_mb():
    """This process's working set in MiB (0.0 when unknown).

    Uses psapi.GetProcessMemoryInfo on the current process. Two kernel
    calls, cheap enough for a 10 s tick. Never raises."""
    try:
        class _PMC(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_uint),
                        ("PageFaultCount", ctypes.c_uint),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]

        k32 = _kernel32()
        psapi = _psapi()
        pmc = _PMC()
        pmc.cb = ctypes.sizeof(_PMC)
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(),
                                      ctypes.byref(pmc),
                                      pmc.cb):
            return round(pmc.WorkingSetSize / (1024 * 1024), 1)
    except Exception:
        pass
    return 0.0


def trim_working_set():
    """Return unused pages of our working set to the OS (best effort).

    Called under memory pressure by the adaptive watchdog. Keeps the
    process small after a burst (a large download, a big log render)
    without waiting for the OS's own trim. Returns True when the call
    reported success (not a guarantee that pages were released)."""
    try:
        k32 = _kernel32()
        return bool(k32.SetProcessWorkingSetSize(k32.GetCurrentProcess(),
                                                 ctypes.c_size_t(-1),
                                                 ctypes.c_size_t(-1)))
    except Exception:
        return False


class Profile:
    """Immutable hardware-derived limits."""

    tier: str
    max_connections: int
    doh_pool_per_resolver: int
    cache_cap: int
    neg_cache_cap: int
    domain_cap: int
    dash_interval_ms: int
    idle_dash_interval_ms: int
    log_buffer: int
    log_screen_lines: int
    log_render_batch: int
    accept_backlog: int

    _PLAN_FIELDS = (
        "max_connections", "doh_pool_per_resolver", "cache_cap",
        "neg_cache_cap", "domain_cap", "dash_interval_ms",
        "idle_dash_interval_ms", "log_buffer", "log_screen_lines",
        "log_render_batch", "accept_backlog",
    )

    def _plan_python(self):
        """Pure-Python tier/budget fallback matching the Rust planner."""
        # tier decisions use PHYSICAL cores when known — logical counts
        # overstate SMT hardware (a 2C/4T Celeron reports 4). Detection
        # failing falls back to logical, the old behavior.
        physical = self.physical if self.physical else 0
        core_low = (physical if physical else self.cores) <= 2
        core_high = ((physical if physical else self.cores) >= 6
                     if physical else self.cores >= 8)
        # RAM is rounded to the nearest GB for tier decisions: a nominal
        # 12 GB machine reports ~11.9 and used to MISS the high tier
        # (11.9 >= 12 is False) purely because of the OS's raw count;
        # unknown RAM (0) never forces low and never blocks high.
        ram_r = round(self.ram_gb) if self.ram_gb else 0
        # tier: low = ≤2 physical cores or ≤4 GB; high = ≥6 physical
        # cores and ≥12 GB; else mid
        if core_low or (0 < self.ram_gb and ram_r <= 4):
            tier = "low"
        elif core_high and (self.ram_gb == 0 or ram_r >= 12):
            tier = "high"
        else:
            tier = "mid"

        if tier == "low":
            # A BROWSER HOLDS ~6 KEEP-ALIVE SOCKETS PER HOST: a page with
            # 20 hosts needs ~120 slots before any tab does anything. The
            # old 96 sent HTTP 503 to the overflow - pages loaded half-way
            # and then "refused" on a small machine while HookIP looked
            # healthy. 160 still bounds the thread count on 4 GB.
            plan = {
                "tier": tier,
                "max_connections": 160,
                "doh_pool_per_resolver": 1,
                "cache_cap": 1024,
                "neg_cache_cap": 512,
                "domain_cap": 200,
                "dash_interval_ms": 1000,     # redraw less often
                "idle_dash_interval_ms": 3000,
                "log_buffer": 1200,           # in-memory history entries
                "log_screen_lines": 1000,     # max on-screen log lines
                "log_render_batch": 80,       # low tier floor for the tuner
                "accept_backlog": 128,        # pending accepts before refusal
            }
        elif tier == "high":
            plan = {
                "tier": tier,
                "max_connections": 512,
                "doh_pool_per_resolver": 4,
                "cache_cap": 8192,
                "neg_cache_cap": 4096,
                "domain_cap": 600,
                "dash_interval_ms": 500,
                "idle_dash_interval_ms": 2000,
                "log_buffer": 3000,
                "log_screen_lines": 1200,
                "log_render_batch": 240,
                "accept_backlog": 256,
            }
        else:  # mid
            plan = {
                "tier": tier,
                "max_connections": 320,
                "doh_pool_per_resolver": 2,
                "cache_cap": 4096,
                "neg_cache_cap": 2048,
                "domain_cap": 400,
                "dash_interval_ms": 700,
                "idle_dash_interval_ms": 2500,
                "log_buffer": 2500,
                "log_screen_lines": 900,
                "log_render_batch": 120,
                "accept_backlog": 192,
            }
        # absolute footprint cap: a big-RAM machine must not open a
        # connection budget that costs hundreds of MB of thread stacks
        try:
            gb = int(self.ram_gb or 0)
            if gb >= 4:
                plan["max_connections"] = min(plan["max_connections"],
                                              256 + 12 * gb)
        except Exception:       # noqa: BLE001 - best effort
            pass
        return plan

    def __init__(self):
        self.cores = _cpu_count()
        self.ram_gb = _ram_gb()
        self.physical = _physical_cores()
        # the state machine's snapshot (base limits before any tuning)
        # is created here so the profile exists; adapt()/tune() fill it
        # lazily for instances built before this attribute existed
        self._tuned = ""
        self._base = None
        # the adaptive state machine's inputs (for describe()/logging)
        self._last_verdict = ""
        self._last_tighten_why = ""
        self._unknown_since = None
        self._limits_failed = []
        plan = None
        try:
            from . import rustcore
            if (rustcore.available()
                    and isinstance(self.cores, int)
                    and isinstance(self.physical, int)
                    and isinstance(self.ram_gb, (int, float))):
                plan = rustcore.perf_plan(self.cores, self.ram_gb,
                                          self.physical)
        except Exception:       # noqa: BLE001 - Rust core is optional
            plan = None
        if not isinstance(plan, dict):
            plan = self._plan_python()
        self.tier = plan["tier"]
        for name in self._PLAN_FIELDS:
            setattr(self, name, plan[name])
        # the untuned snapshot the adaptive state machine restores from
        self._base = (self.dash_interval_ms, self.idle_dash_interval_ms,
                      self.log_buffer, self.log_screen_lines,
                      self.max_connections, self.cache_cap,
                      self.log_render_batch, self.neg_cache_cap,
                      self.domain_cap)

    # ---- adaptive idle-FREE helpers --------------------------------------
    def effective(self):
        """The current limits the live consumers should use (after tune)."""
        return {"max_connections": self.max_connections,
                "cache_cap": self.cache_cap,
                "neg_cache_cap": self.neg_cache_cap,
                "domain_cap": self.domain_cap,
                "accept_backlog": self.accept_backlog,
                "log_buffer": self.log_buffer,
                "log_screen_lines": self.log_screen_lines,
                "dash_interval_ms": self.dash_interval_ms,
                "idle_dash_interval_ms": self.idle_dash_interval_ms,
                "log_render_batch": getattr(self, "log_render_batch", 120)}

    # ---- RESOURCE ADAPTATION (every tier, every process) ----------------
    # The tier is the STARTING point (a 4 GB laptop opens small, a gaming
    # desktop opens larger). The app's own footprint then feeds back via
    # tune(): CPU share, working-set share AND absolute MiB. The working
    # set is the number that actually matters on a portable machine -
    # "15 % of 32 GB" is 4.8 GB, which is far too much for HookIP on a
    # shared laptop, while "15 % of 4 GB" is only 600 MB. So the absolute
    # working set alone can tighten (>= 320 MB mid / >= 640 MB high) and
    # a big machine is also capped at min(max_connections, 256 + 12*GB).
    _WS_MID_MB = 320.0       # own working set that starts to look heavy
    _WS_HIGH_MB = 640.0      # own working set that is heavy on ANY machine
    # A SAMPLE THAT COULD NOT BE TAKEN (None / NaN) IS "UNKNOWN", NOT "CALM".
    # It never enters or leaves the tight state by itself - the app retries
    # the next tick - but when the tight state was entered from a KNOWN bad
    # state and the samples stay unknown for longer than this, the tuner
    # gives the budgets back instead of staying narrowed for the whole
    # session (the "stuck narrowed after a failed sample" report). Two
    # 10 s tuner periods: one lost sample is normal, ten seconds of lost
    # samples means the sampler is not coming back.
    _UNKNOWN_RESTORE_S = 20.0

    def _apply_limits(self, connections=None):
        """Write the current limits to the live consumers; returns the
        names of the writes that FAILED (it never raises)."""
        want_max = self.max_connections
        want_cache = self.cache_cap
        want_neg = self.neg_cache_cap
        failed = []
        try:
            if connections is not None:
                connections.set_limit(want_max)
        except Exception:       # noqa: BLE001 - best effort
            failed.append("proxy connection limit")
        try:
            from . import doh as _doh
            fn = getattr(_doh, "_set_cached_profile_caps", None)
            if fn is not None:
                if getattr(self, "_tuned", "") == "tighten":
                    fn(want_cache, want_neg)
                else:
                    fn(None, None)
        except Exception:       # noqa: BLE001 - best effort
            failed.append("DNS cache caps")
        # the LEARNED host->strategy map has its own cap in the proxy
        # module; it scales with the tier and shrinks while tuned so the
        # cap is the live limit, not only the tier's opening value
        try:
            from . import proxy as _proxy
            fn = getattr(_proxy, "_set_domain_cap", None)
            if fn is not None:
                fn(getattr(self, "domain_cap", 0)
                   if getattr(self, "_tuned", "") == "tighten" else 0)
        except Exception:       # noqa: BLE001 - best effort
            failed.append("host table cap")
        return failed

    def apply_limits(self, connections=None):
        """Write the current (possibly tuned) limits to the live consumers.

        `connections` is optional: the proxy's semaphore size is set once
        at construction, so with no proxy argument only the DNS cache caps
        are propagated (they are read live by the resolver). Never raises;
        the names of the writes that failed are kept in `_limits_failed`
        for the caller's log (empty after a clean write)."""
        self._limits_failed = self._apply_limits(connections)
        return None

    def adapt(self, cpu_percent=None, ram_percent=None,
              working_set_mb=None, machine_pressure=None):
        """One adaptive step from a measured sample; returns a verdict.

        This is the PURE state machine behind `tune()`: tests and the
        adaptive watchdog call it directly with synthetic numbers.
        `ram_percent` is 0..100 of the machine's RAM (used for the
        browser/OS view), `working_set_mb` is the process's own resident
        size (the honest per-process number). Both signals agree (AND
        rule) for tightening on a weak machine, but the machine can
        ALWAYS tighten when the process's absolute footprint is heavy
        (a big machine running a 700 MB working set), and a single
        signal never flips it blindly. `machine_pressure` (0..100, the
        OS-global memory load percentage) is an OPTIONAL third trigger:
        a portable machine whose RAM is 90 % full tightens HookIP too,
        even when HookIP itself is small, so the proxy does not take the
        last free megabytes from the browser.

        All three triggers are OR-ed for ENTERING the tight state; leaving
        it needs ALL present signals calm (hysteresis per signal).

        A sample that could NOT be taken (None, NaN or an absurd value)
        is UNKNOWN, not calm: it neither tightens nor restores a profile
        on its own. But a profile that WAS tightened from a known bad
        state must not stay narrowed forever when the sampler stops
        answering: after `_UNKNOWN_RESTORE_S` seconds of unknown samples
        the original budgets come back ("restore"), and the caller says so
        in the log. Known calm / known hot samples reset that clock.
        """
        try:
            if not self._base:
                # a profile built before _base existed (or via a test
                # subclass): snapshot the current values as the base
                self._base = (self.dash_interval_ms,
                              self.idle_dash_interval_ms,
                              self.log_buffer, self.log_screen_lines,
                              self.max_connections, self.cache_cap,
                              getattr(self, "log_render_batch", 120),
                              self.neg_cache_cap,
                              getattr(self, "domain_cap", 400))
                self._tuned = ""
            base = self._base

            def _known(v, hi):
                if v is None:
                    return None
                try:
                    x = float(v)
                except (TypeError, ValueError):
                    return None
                if x != x or x in (float("inf"), float("-inf")):
                    return None
                if not (0.0 <= x <= hi):
                    return None
                return x

            # the load pair is unknown when either half could not be read
            # (None, NaN, inf or an absurd value)
            _cpu_k = _known(cpu_percent, 1000.0)
            _ram_k = _known(ram_percent, 100.0)
            _ws_k = _known(working_set_mb, 10 ** 7)
            _mp_k = _known(machine_pressure, 100.0)
            _pair_known = _cpu_k is not None and _ram_k is not None
            _ws_known = _ws_k is not None
            _mp_known = _mp_k is not None
            # NON-FINITE or absurd samples are treated as unknown (0):
            # float("inf") in an adaptive timer must never poison the
            # tuner (the test suite feeds inf/nan); a NaN compares False
            # to every bound and used to pass straight into the arithmetic
            cpu = _cpu_k if _cpu_k is not None else 0.0
            ram = _ram_k if _ram_k is not None else 0.0
            ws = _ws_k if _ws_k is not None else 0.0
            mp = _mp_k if _mp_k is not None else 0.0
            # every KNOWN signal absent -> the whole sample is unknown.
            # NOTE: the working set and machine pressure are measured by
            # the app BEFORE tune() and passed as numbers (0 = unknown, a
            # real sample is ~tens-hundreds of MB / 20-90 %); the load pair
            # is the one that can be missing (None). A working set of 0 is
            # "unknown" here, not a known value, so None/None + 0/0 counts
            # as an unknown sample.
            _any_known = (_pair_known or ws > 0.0 or mp > 0.0)
            _all_unknown = not _any_known
            # A HOST-WIDE RAM FLOOD IS NOT HOOKIP'S CPU. When the app could
            # not measure its own load pair (None/None: the sampler's first
            # call has no baseline, or the counters failed) but the machine
            # pressure IS high, the machine signal alone tightens - not the
            # pair rule (unknown CPU/RAM is not "hot HookIP"). A high
            # pressure with a KNOWN load pair follows the normal OR rule
            # below; an absent pair with a low pressure is "unknown".
            hot_pair = cpu >= 30.0 and ram >= 15.0
            hot_ws = ws >= self._WS_MID_MB
            hot_big = ws >= self._WS_HIGH_MB
            hot_machine = mp >= 85.0
            hot_machine_only = (not _pair_known and not _ws_known
                                and hot_machine)
            cold_pair = cpu <= 12.0 and ram <= 7.0
            # 0 working set means "unknown": it never holds the state open
            cold_ws = ws <= 0.0 or ws <= self._WS_MID_MB * 0.55
            cold_machine = mp <= 0.0 or mp <= 70.0
            if (hot_pair or hot_ws or hot_machine or hot_machine_only) \
                    and self._tuned != "tighten":
                self._tuned = "tighten"
                self._unknown_since = None
                self._last_verdict = "tighten"
                why = []
                if hot_pair:
                    why.append("own CPU+RAM")
                if hot_ws:
                    why.append("big working set")
                if hot_machine_only:
                    why.append("machine memory pressure alone "
                               "(own CPU/RAM not measured)")
                elif hot_machine:
                    why.append("machine memory pressure")
                self._last_tighten_why = " + ".join(why) or "load"
                self.dash_interval_ms = min(2000, int(base[0] * 1.6))
                self.idle_dash_interval_ms = min(6000,
                                                 int(base[1] * 1.5))
                self.log_screen_lines = max(base[3] // 2,
                                            min(400, base[3]))
                # the working set is the thing that shrinks: connection
                # slots, cache sizes and render batch all step down, but
                # never below the low tier's floors (a 320-connection
                # desktop drops to ~192, still well above the low tier's
                # 160; a 4 GB laptop drops from 160 to 96 so it stays
                # responsive under memory pressure)
                self.max_connections = max(96, int(base[4] * (0.55 if
                                                              hot_big else
                                                              0.8)))
                self.cache_cap = max(512, int(base[5] * 0.6))
                self.neg_cache_cap = max(256, int(base[7] * 0.6))
                self.domain_cap = max(120, int(base[8] * 0.6))
                if hasattr(self, "log_render_batch"):
                    self.log_render_batch = max(40, int(base[6] * 0.6))
                return "tighten"
            if self._tuned != "tighten":
                # ALREADY CALM: nothing to tighten, and the unknown clock
                # must not start while the tight state is not held open
                if cold_pair and cold_ws and cold_machine:
                    self._unknown_since = None
                return ""
            # A PARTIAL sample with calm PRESENT signals is calm enough to
            # restore: requiring the CPU/RAM pair to be present too left a
            # tightened profile stuck forever when that sampler stopped
            # answering while working-set and machine pressure stayed calm.
            # A sample with NO known signal at all advances the fallback
            # clock below.
            _calm_known = (bool(cold_pair and cold_ws and cold_machine)
                           and _any_known)
            if _calm_known:
                self._unknown_since = None
            elif _all_unknown:
                now = time.monotonic()
                since = getattr(self, "_unknown_since", None)
                if since is None:
                    self._unknown_since = now
                elif now - since >= self._UNKNOWN_RESTORE_S:
                    # FALLBACK: the sampler has not answered for long enough
                    self._tuned = ""
                    (self.dash_interval_ms, self.idle_dash_interval_ms,
                     self.log_buffer, self.log_screen_lines,
                     self.max_connections, self.cache_cap,
                     _render_base, self.neg_cache_cap,
                     self.domain_cap) = base
                    if hasattr(self, "log_render_batch"):
                        self.log_render_batch = _render_base
                    self._unknown_since = None
                    self._last_verdict = "restore"
                    self._last_tighten_why = ""
                    return "restore"
            else:
                # a PARTIALLY known sample is just "not unknown": it must
                # not keep a stale clock alive for the NEXT all-unknown one
                self._unknown_since = None
            if cold_pair and cold_ws and cold_machine and _calm_known:
                self._tuned = ""
                (self.dash_interval_ms, self.idle_dash_interval_ms,
                 self.log_buffer, self.log_screen_lines,
                 self.max_connections, self.cache_cap,
                 _render_base, self.neg_cache_cap,
                 self.domain_cap) = base
                if hasattr(self, "log_render_batch"):
                    self.log_render_batch = _render_base
                self._unknown_since = None
                self._last_verdict = "restore"
                self._last_tighten_why = ""
                return "restore"
        except Exception:       # noqa: BLE001 - tuning is best-effort
            return ""
        return ""

    def tune(self, cpu_percent, ram_percent, working_set_mb=None,
             machine_pressure=None):
        """Feedback from the runtime: tighten or restore the budgets.

        `cpu_percent` is HookIP's own process CPU load, `ram_percent` its
        working-set share of physical RAM, `working_set_mb` (optional) its
        absolute resident size in MiB, and `machine_pressure` (optional)
        the OS-global memory load %, all sampled by the app. A process
        that is genuinely struggling (or holding a large share of memory,
        or simply a large working set, or a machine that is nearly out of
        RAM) gets LONGER UI intervals and SMALLER buffers, and the proxy's
        connection budget and DNS cache caps shrink too (call
        apply_limits(proxy) to propagate); a calm process gets the original
        values back (the profile itself is never mutated - the original
        limits are kept), and a sampler that stops answering long enough
        also gets them back. Returns "tighten", "restore" or "" (no
        change).
        """
        try:
            # CPU and RAM must BOTH look bad to tighten on the pair rule
            # (the old OR made a CPU-only burst cut the memory budget and a
            # RAM-only spike slow the cadence for no reason). Hysteresis is
            # in adapt().
            verdict = self.adapt(cpu_percent, ram_percent, working_set_mb,
                                 machine_pressure)
            if verdict:
                self.apply_limits()
            return verdict
        except Exception:       # noqa: BLE001 - tuning is best-effort
            return ""

    def describe(self):
        # physical + logical — os.cpu_count() counts SMT threads; a
        # 4C/8T laptop reports 8 logical but has 4 physical cores, and
        # the honest label prevents the reader from assuming physical
        cores = (f"{self.physical} physical/{self.cores} logical cores"
                 if self.physical else f"{self.cores} logical cores")
        ram = f"{self.ram_gb:.0f} GB RAM" if self.ram_gb else "RAM n/a"

        return (f"{self.tier} ({cores}, {ram}) — up to "
                f"{self.max_connections} connections, "
                f"{self.doh_pool_per_resolver} DoH conns/resolver, "
                f"log {self.log_buffer} entries / "
                f"{self.log_screen_lines} lines, "
                f"DNS cache {self.cache_cap}")


# ---- THE GARBAGE COLLECTOR IS PART OF THE CPU BUDGET -------------------
# CPython's default thresholds are (700, 10, 10): the young generation is
# collected every 700 net allocations, and a FULL collection runs every
# 700 * 10 * 10 = 70 000 allocations. The full pass walks EVERY tracked
# object - the whole Tk widget graph, the log history, the config - and in
# the packaged exe that measured over 20 ms. It lands in the middle of a
# drag or a keystroke, and that is the "not responding" the user sees.
#
# Two moves, both cheap:
#   * raise the young threshold, so the eager pass runs less often;
#   * FREEZE the long-lived set once the UI is built, so the full pass
#     only ever walks the proxy's churn.
#
# A WEAK MACHINE KEEPS THE DEFAULT: its RAM is the scarce resource, so it
# wants the collector to run MORE often, not less.
_GC_THRESHOLDS = {
    "low": (700, 10, 10),
    "mid": (1500, 15, 15),
    "high": (2500, 20, 20),
}


def gc_thresholds(tier=None):
    """(gen0, gen1, gen2) collection thresholds for this tier."""
    tier = tier or (profile().tier if _PROFILE is not None else "mid")
    return _GC_THRESHOLDS.get(tier, _GC_THRESHOLDS["mid"])


def apply_gc_policy(tier=None):
    """Apply the tier's collection thresholds (never raises)."""
    try:
        if tier is None:
            # the profile is CREATED here if it does not exist yet: the
            # tier is what decides the thresholds, and the app asks for
            # the policy before anything else touched the profile.
            tier = profile().tier
        thr = tuple(gc_thresholds(tier))
        if tuple(gc.get_threshold()) != thr:
            gc.set_threshold(*thr)
        return thr
    except Exception:       # noqa: BLE001 - best effort
        return ()


def freeze_ui_heap(full=False):
    """Move the long-lived objects out of the collector's reach.

    Called once the UI exists. Everything alive right now is a widget, a
    label, a log line, a config entry or a closure over them - none of it
    is garbage, and all of it is walked by every FULL garbage collection.
    The proxy allocates hard while it runs, so a full collection lands
    every 70 000 allocations - which, mid-session, is a >20 ms pause in
    the middle of a drag.

    The freeze moves that whole set into the collector's permanent
    generation, so the full pass only walks the proxy's churn.

    THE COLLECTOR RUNS FIRST: `freeze` moves EVERY tracked object into the
    permanent generation, garbage included, and a frozen object can never
    be collected. Sweeping first means the permanent set holds live
    objects only. `full=True` sweeps all three generations (the start-up
    call, where a one-off pause costs nothing); `full=False` sweeps only
    the young two (a lazily built tab, where a full sweep would cost the
    user the tab-switch speed the freeze is meant to protect).

    SAFE TO CALL AGAIN: a lazily built tab adds thousands of long-lived
    widgets after the first freeze; a second call moves those too.

    Returns True when the freeze happened.
    """
    try:
        gc.collect(2 if full else 1)
        gc.freeze()
        return True
    except Exception:       # noqa: BLE001 - best effort
        return False


_PROFILE = None
_profile_lock = threading.Lock()


def profile():
    """Process-wide profile (detected once). Thread-safe: Resolver init
    and the proxy import both call this from different threads."""
    global _PROFILE
    if _PROFILE is None:
        with _profile_lock:
            if _PROFILE is None:      # double-checked: a second thread
                                      # may have built it while we waited
                _PROFILE = Profile()
    return _PROFILE
