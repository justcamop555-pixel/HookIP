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


def _ram_gb():
    """Total physical RAM in GB (0 when unknown)."""
    try:
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_uint),
                        ("dwMemoryLoad", ctypes.c_uint),
                        ("ullTotalPhys", ctypes.c_uint64),
                        ("ullAvailPhys", ctypes.c_uint64),
                        ("ullTotalPageFile", ctypes.c_uint64),
                        ("ullAvailPageFile", ctypes.c_uint64),
                        ("ullTotalVirtual", ctypes.c_uint64),
                        ("ullAvailVirtual", ctypes.c_uint64),
                        ("ullAvailExtendedVirtual", ctypes.c_uint64)]

        k32 = ctypes.windll.kernel32
        # declared prototype: BOOL(GlobalMemoryStatusEx*) — without it a
        # future edit passing a wrong argument type fails silently
        k32.GlobalMemoryStatusEx.restype = ctypes.c_int
        k32.GlobalMemoryStatusEx.argtypes = [
            ctypes.POINTER(MEMORYSTATUSEX)]
        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if k32.GlobalMemoryStatusEx(ctypes.byref(st)):
            return round(st.ullTotalPhys / (1024 ** 3), 1)
    except Exception:
        pass
    return 0.0


class Profile:
    """Immutable hardware-derived limits."""

    def __init__(self):
        self.cores = _cpu_count()
        self.ram_gb = _ram_gb()
        self.physical = _physical_cores()
        # tier decisions use PHYSICAL cores when known — logical counts
        # overstate SMT hardware (a 2C/4T Celeron reports 4). Detection
        # failing falls back to logical, the old behavior.
        core_low = (self.physical if self.physical else self.cores) <= 2
        core_high = ((self.physical if self.physical else self.cores) >= 6
                     if self.physical else self.cores >= 8)
        # RAM is rounded to the nearest GB for tier decisions: a nominal
        # 12 GB machine reports ~11.9 and used to MISS the high tier
        # (11.9 >= 12 is False) purely because of the OS's raw count;
        # unknown RAM (0) never forces low and never blocks high.
        ram_r = round(self.ram_gb) if self.ram_gb else 0
        # tier: low = ≤2 physical cores or ≤4 GB; high = ≥6 physical
        # cores and ≥12 GB; else mid
        if core_low or (0 < self.ram_gb and ram_r <= 4):
            self.tier = "low"
        elif core_high and (self.ram_gb == 0 or ram_r >= 12):
            self.tier = "high"
        else:
            self.tier = "mid"

        if self.tier == "low":
            # A BROWSER HOLDS ~6 KEEP-ALIVE SOCKETS PER HOST: a page with
            # 20 hosts needs ~120 slots before any tab does anything. The
            # old 96 sent HTTP 503 to the overflow - pages loaded half-way
            # and then "refused" on a small machine while HookIP looked
            # healthy. 160 still bounds the thread count on 4 GB.
            self.max_connections = 160
            self.doh_pool_per_resolver = 1
            self.cache_cap = 1024
            self.neg_cache_cap = 512
            self.domain_cap = 200
            self.dash_interval_ms = 1000     # redraw less often
            self.idle_dash_interval_ms = 3000
            self.log_buffer = 1200           # in-memory history entries
            self.log_screen_lines = 1000     # max lines in the on-screen log
            self.accept_backlog = 128        # pending accepts before refusal
        elif self.tier == "high":
            self.max_connections = 512
            self.doh_pool_per_resolver = 4
            self.cache_cap = 8192
            self.neg_cache_cap = 4096
            self.domain_cap = 600
            self.dash_interval_ms = 500
            self.idle_dash_interval_ms = 2000
            self.log_buffer = 3000
            self.log_screen_lines = 1200
            self.log_render_batch = 240
            self.accept_backlog = 256
        else:  # mid
            self.max_connections = 320
            self.doh_pool_per_resolver = 2
            self.cache_cap = 4096
            self.neg_cache_cap = 2048
            self.domain_cap = 400
            self.dash_interval_ms = 700
            self.idle_dash_interval_ms = 2500
            self.log_buffer = 2500
            self.log_screen_lines = 900
            self.log_render_batch = 120
            self.accept_backlog = 192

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


    def tune(self, cpu_percent, ram_percent):
        """Feedback from the runtime: tighten or restore the budgets.

        `cpu_percent` is HookIP's own process CPU load and
        `ram_percent` its working-set share of physical RAM, both sampled
        by the app. A process that is genuinely struggling (or holding a
        large share of memory) gets LONGER UI intervals and SMALLER
        buffers, so the UI stays responsive instead of competing with
        the proxy threads; a calm process gets the original values back
        (the profile itself is never mutated - the original limits are
        kept). Returns "tighten", "restore" or "" (no change).
        """
        try:
            if not hasattr(self, "_base"):
                self._base = (self.dash_interval_ms,
                              self.idle_dash_interval_ms,
                              self.log_buffer, self.log_screen_lines)
                self._tuned = ""
            base = self._base
            # CPU and RAM must BOTH look bad to tighten: the old OR made a
            # CPU-only burst (a big page load) cut the memory budget, and a
            # RAM-only spike (a large tree build) slow the cadence for no
            # reason. Hysteresis: enter hot at >=30/>=15, leave only at
            # <=12/<=7 — a sample hovering on the threshold used to flip the
            # whole profile back and forth twice a second.
            hot = cpu_percent >= 30.0 and ram_percent >= 15.0
            cold = cpu_percent <= 12.0 and ram_percent <= 7.0
            if hot and self._tuned != "tighten":
                self._tuned = "tighten"
                self.dash_interval_ms = min(2000, int(base[0] * 1.6))
                self.idle_dash_interval_ms = min(6000,
                                                 int(base[1] * 1.5))
                # cap by the base size: a 200-line profile cannot drop to
                # 400 lines (the old max() ROSE on small machines)
                self.log_screen_lines = max(base[3] // 2,
                                            min(400, base[3]))
                return "tighten"
            if cold and self._tuned == "tighten":
                self._tuned = ""
                (self.dash_interval_ms, self.idle_dash_interval_ms,
                 self.log_buffer, self.log_screen_lines) = base
                return "restore"
        except Exception:       # noqa: BLE001 - tuning is best-effort
            return ""
        return ""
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
