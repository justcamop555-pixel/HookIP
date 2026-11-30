"""Hardware-aware performance profile for HookIP.

Detects CPU count and RAM once at startup and derives safe operating
limits, so a low-end laptop behaves differently from a gaming desktop:
thread/connection budgets, DoH pool sizes and cache caps all scale.
Everything stays within stdlib — no third-party hardware libraries.
"""
import ctypes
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
        class _SLPI(ctypes.Structure):
            _fields_ = [("ProcessorMask", ctypes.c_size_t),
                        ("Relationship", ctypes.c_uint),
                        ("Data", ctypes.c_uint64 * 2)]
        k32 = ctypes.windll.kernel32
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

        st = MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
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
            self.max_connections = 96
            self.doh_pool_per_resolver = 1
            self.cache_cap = 1024
            self.neg_cache_cap = 512
            self.domain_cap = 200
            self.dash_interval_ms = 1000     # redraw less often
            self.idle_dash_interval_ms = 3000
            self.log_buffer = 1200           # in-memory history entries
            self.log_screen_lines = 1000     # max lines in the on-screen log
            self.accept_backlog = 64         # pending accepts before refusal
        elif self.tier == "high":
            self.max_connections = 512
            self.doh_pool_per_resolver = 4
            self.cache_cap = 8192
            self.neg_cache_cap = 4096
            self.domain_cap = 600
            self.dash_interval_ms = 500
            self.idle_dash_interval_ms = 2000
            self.log_buffer = 3000
            self.log_screen_lines = 2500
            self.accept_backlog = 256
        else:  # mid
            self.max_connections = 256
            self.doh_pool_per_resolver = 2
            self.cache_cap = 4096
            self.neg_cache_cap = 2048
            self.domain_cap = 400
            self.dash_interval_ms = 700
            self.idle_dash_interval_ms = 2500
            self.log_buffer = 2500
            self.log_screen_lines = 2000
            self.accept_backlog = 128

    def describe(self):
        # physical + logical — os.cpu_count() counts SMT threads; a
        # 4C/8T laptop reports 8 logical but has 4 physical cores, and
        # the honest label prevents the reader from assuming physical
        cores = (f"{self.physical} physical/{self.cores} logical cores"
                 if self.physical else f"{self.cores} logical cores")
        ram = f"{self.ram_gb:.0f} GB RAM" if self.ram_gb else "RAM n/a"
        return (f"{self.tier} ({cores}, {ram}) — up to "
                f"{self.max_connections} connections, "
                f"{self.doh_pool_per_resolver} DoH conns/resolver")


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
