"""The helper-identity and handler library: Rust vs C++, native vs Python.

Two implementations satisfy the native ABI - the Rust cdylib that ships and
the C++ helper it was ported from - and two handlers serve a request (the
loaded helper, and the pure-Python fallback that must always work). This
suite pins the library that names both facts:

  * ``hookip_native_impl`` is exported and reports this build's own id;
  * ``nativeinfo.probe``/``describe``/``capabilities`` name the helper that
    is loaded and list only what its export table really answers;
  * ``nativeinfo.handlers``/``route_for`` and ``nativehandlers.handler_for``
    agree about which handler serves each strategy;
  * the contract holds on BOTH helpers: the same symbol table, the same
    capability list, and a selftest that rejects a wrong implementation id.

Run: python tests/test_native_helpers.py
"""
import ctypes
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import native, nativehandlers, nativeinfo, tlsfrag   # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name
          + (" " + str(detail) if detail and not cond else ""))


def make_hello(host="www.example.com", pad=0):
    """A realistic TLS 1.3 ClientHello: record + handshake + SNI."""
    name = host.encode()
    entry = b"\x00" + struct.pack(">H", len(name)) + name
    ext = struct.pack(">H", len(entry)) + entry
    sni = b"\x00\x00" + struct.pack(">H", len(ext)) + ext
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(sni)) + sni)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    return rec + b"\x00" * pad


def test_identity_export():
    """The identity export exists and reports a known implementation."""
    dll = native._load()
    available = dll is not None
    check("identity: the helper is available", available,
          str(native.load_error()))
    if not available:
        return
    impl_fn = getattr(dll, "hookip_native_impl", None)
    check("identity: the DLL exports hookip_native_impl", impl_fn is not None)
    if impl_fn is None:
        return
    impl = int(impl_fn())
    check("identity: the id is a known implementation",
          impl in (nativeinfo.IMPL_CPP, nativeinfo.IMPL_RUST), str(impl))
    check("identity: the shipping helper is the Rust build",
          impl == nativeinfo.IMPL_RUST, str(impl))
    check("identity: a different build is reported differently",
          nativeinfo.impl_name(impl) == "rust"
          and nativeinfo.impl_name(nativeinfo.IMPL_CPP) == "cpp"
          and nativeinfo.impl_name(nativeinfo.IMPL_UNKNOWN) == "unknown")
    check("identity: an older helper reads as unknown, not as the wrong one",
          nativeinfo.impl_name(0) == "unknown"
          and nativeinfo.impl_name(99) == "unknown")


def test_cpp_helper_identity():
    """The helper library describes the C++ reference as accurately as Rust.

    The module docstring promises the same contract on BOTH helpers: same
    symbol table, same capability list, correct identity. Before this the
    suite only loaded the shipped Rust DLL; the C++ reference was checked
    through raw ctypes calls elsewhere, never through probe/describe/handlers.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cpp_path = os.path.join(root, "native", "build", "HookIPNativeCpp.dll")
    if not os.path.isfile(cpp_path):
        print("SKIP cpp helper identity (HookIPNativeCpp.dll not built)")
        return
    try:
        cpp = ctypes.CDLL(cpp_path)
    except OSError as exc:
        check("cpp identity: the reference helper loads", False, str(exc))
        return
    info = nativeinfo.probe(cpp)
    check("cpp identity: probe names the C++ implementation",
          info.get("impl_name") == "cpp" and info.get("impl") == 1
          and info.get("language") == "C++" and info.get("abi") == 1,
          str(info)[:120])
    check("cpp identity: the export set matches the capability table",
          set(info.get("exports") or ()) == set(nativeinfo.CAPABILITIES),
          str(sorted(set(nativeinfo.CAPABILITIES) - set(info.get("exports") or ()))))
    desc = nativeinfo.describe(cpp)
    check("cpp identity: describe reports a usable C++ helper",
          desc.get("usable") is True
          and "C++ helper (cpp), ABI 1" in str(desc.get("summary"))
          and all(c.get("present") for c in desc.get("capabilities") or []),
          str(desc.get("summary")))
    table = nativeinfo.handlers(cpp, usable=True, chunk_size=2)
    check("cpp identity: the handler table routes the same as Rust",
          table["native"]["available"] is True
          and table["native"]["impl"] == "cpp"
          and table["route"] == {"chunk": "python", "coarse": "python",
                                 "random": "native", "smart": "native"},
          str(table.get("route")))
    check("cpp identity: route_for applies the piece-size rule to C++",
          nativeinfo.route_for("smart", cpp, usable=True, chunk_size=2)
          == "native"
          and nativeinfo.route_for("smart", cpp, usable=True, chunk_size=64)
          == "python",
          "")


def test_probe_and_capabilities():
    """probe() names the loaded helper; capabilities() lists real exports."""
    dll = native._load()
    info = nativeinfo.probe(dll)
    check("probe: the loaded helper is named", info["impl_name"] == "rust",
          str(info["impl_name"]))
    check("probe: the language matches the implementation",
          info["language"] == "Rust" and info["source"]
          == "native/hookip_native/src/lib.rs", str(info))
    check("probe: the ABI version is reported", info["abi"] == 1,
          str(info["abi"]))
    check("probe: the export list names the identity export",
          "hookip_native_impl" in info["exports"], str(info["exports"][:6]))
    check("capabilities: every entry has an export, a sentence and a verdict",
          all(isinstance(c.get("export"), str) and c["export"]
              and isinstance(c.get("does"), str) and c["does"]
              and isinstance(c.get("present"), bool)
              for c in nativeinfo.capabilities(dll)))
    caps = nativeinfo.capabilities(dll)
    present = {c["export"] for c in caps if c["present"]}
    check("capabilities: a real export is present",
          "hookip_parse_client_hello" in present
          and "hookip_native_impl" in present)
    check("capabilities: nothing is listed present without an export",
          present <= set(info["exports"]))


def test_describe_summary():
    """describe() adds a readable summary and an honest usable flag."""
    dll = native._load()
    desc = nativeinfo.describe(dll)
    check("describe: usable is True for the loaded helper",
          desc["usable"] is True)
    check("describe: the summary names the language and the ABI",
          "Rust" in desc["summary"] and "ABI 1" in desc["summary"],
          desc["summary"])
    check("describe: the summary counts the capabilities",
          "/" in desc["summary"] and "capabilities" in desc["summary"],
          desc["summary"])
    none_desc = nativeinfo.describe(None)
    check("describe: no helper gives an empty report, not a guess",
          none_desc["usable"] is False and none_desc["summary"] == ""
          and none_desc["impl_name"] == "unknown")
    empty = nativeinfo.describe(None)
    check("describe: capabilities are still listed for no helper",
          len(empty["capabilities"]) == len(nativeinfo.CAPABILITIES)
          and not any(c["present"] for c in empty["capabilities"]))


def test_bridge_wrappers():
    """The bridge exposes the identity without loading on a mere report."""
    check("bridge: helper_kind names the helper", native.helper_kind() == "rust",
          native.helper_kind())
    info = native.helper_info()
    check("bridge: helper_info carries the implementation",
          info.get("impl_name") == "rust" and info.get("impl") == 2,
          str(info.get("impl_name")))
    report = native.api_report()
    check("bridge: api_report names the implementation",
          report.get("impl_name") == "rust"
          and report.get("language") == "Rust", str(report.get("impl_name")))
    selfcheck = native.selfcheck()
    check("bridge: selfcheck names the implementation",
          selfcheck.get("impl_name") == "rust"
          and selfcheck.get("language") == "Rust",
          str(selfcheck.get("impl_name")))


def test_handlers_table():
    """The handler library describes both handlers and their routes."""
    table = nativeinfo.handlers(native._load(), usable=True)
    native_h = table["native"]
    python_h = table["python"]
    check("handlers: the native handler is described",
          native_h["available"] is True and native_h["impl"] == "rust",
          str(native_h.get("impl")))
    check("handlers: the native handler lists the strategies it plans",
          set(native_h["strategies"]) == {"smart", "chunk", "random",
                                          "coarse"},
          str(sorted(native_h["strategies"])))
    check("handlers: the Python handler is always available",
          python_h["available"] is True)
    check("handlers: the Python handler plans every strategy",
          set(python_h["strategies"]) == {"smart", "chunk", "random",
                                          "coarse"})
    route = table["route"]
    check("handlers: only the measured-faster strategies route to native",
          route.get("smart") == "native" and route.get("random") == "native"
          and route.get("chunk") == "python"
          and route.get("coarse") == "python", str(route))
    _loaded = native._load()
    _refused = nativeinfo.handlers(_loaded, usable=True, refused="test")
    check("handlers: a refused helper routes everything to Python",
          _refused["native"]["available"] is False
          and all(v == "python" for v in _refused["route"].values())
          and nativeinfo.route_for("smart", _loaded, usable=True,
                                   refused="test") == "python"
          and nativeinfo.route_for("smart", _loaded, usable=False)
          == "python",
          str(_refused.get("route")))
    check("handlers: no helper routes everything to Python",
          all(v == "python" for v in
              nativeinfo.handlers(None)["route"].values()))


def test_route_for_and_size():
    """route_for() agrees with handlers(), including the size rule."""
    dll = native._load()
    check("route: a small piece size routes to native",
          nativeinfo.route_for("smart", dll, usable=True, chunk_size=2)
          == "native")
    check("route: a large piece size stays in Python",
          nativeinfo.route_for("smart", dll, usable=True,
                               chunk_size=nativeinfo.NATIVE_MAX_CHUNK + 1)
          == "python")
    check("route: an unknown strategy is always Python",
          nativeinfo.route_for("bogus", dll, usable=True) == "python")
    check("route: eligibility ignores availability (the router's rule)",
          nativeinfo.routes_native("smart", 2) is True
          and nativeinfo.routes_native("chunk", 2) is False)


def test_handler_library():
    """nativehandlers: the two handlers, validated and agreeing."""
    dll = native._load()
    check("handlers: handler_for names the native handler for smart",
          nativehandlers.handler_for("smart", 2) == "native",
          nativehandlers.handler_for("smart", 2))
    check("handlers: handler_for names the Python handler for chunk",
          nativehandlers.handler_for("chunk", 2) == "python")
    check("handlers: handler_for applies the piece-size rule",
          nativehandlers.handler_for("smart", 64) == "python")
    check("handlers: both_agree reports the live pair",
          nativehandlers.both_agree()["python_available"] is True
          and nativehandlers.both_agree()["impl"] == "rust",
          str(nativehandlers.both_agree()))
    check("handlers: the handler table agrees with availability",
          nativehandlers.handlers_now()["native"]["available"]
          == native.available(),
          str(nativehandlers.handlers_now()["native"]["available"]))
    check("handlers: python_handler is always available",
          nativehandlers.python_handler()["available"] is True)

    rec = make_hello()
    got = nativehandlers.plan_native(rec, "smart", 2)
    native_parts = got["parts"] if isinstance(got, dict) else None
    check("handlers: plan_native returns a validated plan",
          native_parts is not None
          and nativehandlers.is_lossless(rec, native_parts),
          str(got)[:80])
    info = tlsfrag.parse_client_hello(rec)
    py = nativehandlers.plan_python(rec, "smart", info, 2)
    check("handlers: plan_python returns a lossless plan",
          py is not None and nativehandlers.is_lossless(rec, py))
    check("handlers: both handlers obey the no-whole-hostname rule",
          native_parts is not None and py is not None
          and not _carries_hostname(native_parts, info)
          and not _carries_hostname(py, info))
    # ELIGIBILITY: plan_native must agree with handler_for about which
    # strategies the helper serves - chunk/coarse stay in Python.
    check("handlers: plan_native refuses a strategy routed to Python",
          nativehandlers.plan_native(rec, "chunk", 2) is None
          and nativehandlers.plan_native(rec, "coarse", 2) is None
          and nativehandlers.handler_for("chunk", 2) == "python")
    check("handlers: plan_native refuses a piece size above the limit",
          nativehandlers.plan_native(rec, "smart", 64) is None
          and nativehandlers.handler_for("smart", 64) == "python")
    _none_plan = nativehandlers.plan_native(
        rec, "smart", None)  # type: ignore[arg-type]
    check("handlers: handler_for and plan_native agree when size is omitted",
          nativehandlers.handler_for("smart", None) == "native"
          and isinstance(_none_plan, dict)
          and bool(_none_plan.get("parts")), str(_none_plan)[:80])


def _carries_hostname(parts, info):
    from hookip import hotpath
    return hotpath.pieces_carry_hostname([len(p) for p in parts],
                                         info["sni_start"], info["sni_end"])


def test_hardware_tier():
    """The CPU/RAM hardware tier reaches the helper and changes its work.

    Three rungs (weak/mid/strong) mirrored once at startup; the helper reads
    the tier back, answers the "this machine" shade form from it, and on a
    weak tier produces FEWER pieces with the same lossless, no-whole-hostname
    contract. Mid/strong must be untouched by the tier floor."""
    from hookip import hotpath
    native.set_tier(1)              # restore the default after the suite
    check("tier: the tier exports are present",
          hasattr(native._load(), "hookip_set_tier")
          and hasattr(native._load(), "hookip_tier"))
    check("tier: storing a tier round-trips and clamps",
          native.set_tier(0) == 0 and native.hw_tier() == 0
          and native.hw_tier_name() == "low"
          and native.set_tier(2) == 2 and native.hw_tier() == 2
          and native.hw_tier_name() == "high"
          and native.set_tier(99) == 2 and native.set_tier(-5) == 0,
          f"{native.hw_tier()} {native.hw_tier_name()}")

    # THE "THIS MACHINE" FORM answers from the stored tier, not the argument
    native.set_tier(0)
    weak_auto = native.shade_steps_tier(-1, 6)
    native.set_tier(2)
    strong_auto = native.shade_steps_tier(-1, 6)
    check("tier: the machine shade form follows the stored tier",
          weak_auto is not None and strong_auto is not None
          and weak_auto < strong_auto, f"{weak_auto}/{strong_auto}")

    # THE FALLBACK RULE MUST BE THE SAME RULE. The helper answers
    # shade_steps_tier; when it is absent (or its call raises) the wrapper
    # answers from a hand-written Python rule. They agree only while both
    # copies stay in step - so check the whole matrix the UI can produce:
    # every level (-1 = "this machine" .. 2, plus out-of-range) and every
    # base size a caller might pass (0..100).
    mismatches = []
    try:
        native.set_tier(1)
        for lvl in (-1, 0, 1, 2, 3):
            for base in (0, 1, 2, 3, 4, 6, 9, 64, 100):
                nat = native.shade_steps_tier(lvl, base)
                real_load, real_tier = native._load, native.hw_tier
                native._load = lambda: None          # force the Python path
                native.hw_tier = lambda: 1
                try:
                    py = native.shade_steps_tier(lvl, base)
                finally:
                    native._load, native.hw_tier = real_load, real_tier
                if nat != py:
                    mismatches.append((lvl, base, nat, py))
    finally:
        native.set_tier(1)
    check("tier: the helper and the Python fallback agree on every rung",
          not mismatches, str(mismatches[:4]))

    # THE WEAK TIER PRODUCES FEWER PIECES for the scatter strategies - and
    # every plan stays lossless with no whole hostname in one piece. The draw
    # is random, so each rung is measured over SEVERAL fragments and the
    # MEDIAN compared: a single sample could differ by a piece and flake.
    rec = make_hello("www.example.com", pad=600)
    info = tlsfrag.parse_client_hello(rec)

    def _median_count(tier):
        native.set_tier(tier)
        counts = []
        for _ in range(9):
            parts = tlsfrag.fragment(rec, "smart", 2)
            counts.append(len(parts))
            lengths = [len(p) for p in parts]
            if b"".join(parts) != rec:
                return None, "lossless"
            if hotpath.pieces_carry_hostname(
                    lengths, info["sni_start"], info["sni_end"]):
                return None, "whole hostname"
        counts.sort()
        return counts[len(counts) // 2], ""

    med = {}
    for tier in (0, 1, 2):
        m, why = _median_count(tier)
        check(f"tier: tier {tier} 'smart' is lossless and safe", m is not None,
              why)
        med[tier] = m if m is not None else 0
    if all(med.values()):
        check("tier: a weak machine plans fewer pieces than mid",
              med[0] < med[1], str(med))
        check("tier: mid and strong are not held to the weak floor",
              med[2] > med[0], str(med))

    # THE COST-FIRST PLAN GOES COARSER ON A WEAK MACHINE
    big = make_hello("www.example.com", pad=3000)
    info_big = tlsfrag.parse_client_hello(big)
    sni = (info_big["sni_start"], info_big["sni_end"])
    native.set_load(2)
    try:
        native.set_tier(0)
        weak_parts = native.plan_under_load(big, sni)
        native.set_tier(2)
        strong_parts = native.plan_under_load(big, sni)
    finally:
        native.set_load(0)
        native.set_tier(1)
    check("tier: the cost-first plan is lossless on both rungs",
          weak_parts is not None and strong_parts is not None
          and b"".join(weak_parts) == big
          and b"".join(strong_parts) == big)
    check("tier: a weak machine's cost-first plan is coarser (fewer pieces)",
          weak_parts is not None and strong_parts is not None
          and len(weak_parts) <= len(strong_parts),
          f"{len(weak_parts) if weak_parts else None}"
          f"/{len(strong_parts) if strong_parts else None}")
    native.set_tier(1)

    # ONE MAPPING between the perf profile's tier names and the helper's
    # numbers, so the app and the bridge cannot drift apart.
    check("tier: the name <-> number mapping is one source",
          nativeinfo.tier_level("low") == 0
          and nativeinfo.tier_level("mid") == 1
          and nativeinfo.tier_level("high") == 2
          and nativeinfo.tier_level("bogus") == 1
          and nativeinfo.tier_name(0) == "low"
          and nativeinfo.tier_name(2) == "high"
          and nativeinfo.tier_name(-1) == "unknown"
          and nativeinfo.tier_name(99) == "unknown")

    # COLD START: hw_tier() answers from the mirror set_tier() keeps, but
    # when the mirror was never set it must call _load() (like set_load()),
    # not read the bare _dll global which is None until something else
    # loads the helper. The old read returned -1 (unknown) in a fresh
    # process even though the DLL answered its default tier (mid = 1).
    _saved_cold = (native._dll, native._HW_TIER, native._REFUSED,
                   native._load)

    class _TierDll:
        @staticmethod
        def hookip_tier():
            return 2

    try:
        native._dll = None
        native._HW_TIER = -1
        native._REFUSED = ""
        native._load = lambda: _TierDll()
        _cold_tier = native.hw_tier()
    finally:
        (native._dll, native._HW_TIER, native._REFUSED,
         native._load) = _saved_cold
    check("tier: a cold hw_tier() loads the helper like set_load()",
          _cold_tier == 2, str(_cold_tier))


def test_diagnostic_report():
    """The diagnostics bundle carries the handler report, not just a flag.

    A report that says only "usable: true" cannot tell a reader whether the
    helper took 'smart' or the Python fallback did."""
    import glob
    import json
    import tempfile
    import zipfile
    from hookip import diagbundle

    class _Log:
        file_error = None

        def lines_all(self):
            return []

    class _Cfg:
        pass

    out_dir = tempfile.mkdtemp(prefix="hookip_nh_")
    try:
        diagbundle.build_bundle(_Log(), _Cfg(), out_dir)
        zips = glob.glob(os.path.join(out_dir, "*.zip"))
        check("report: a diagnostics bundle is produced", bool(zips))
        if not zips:
            return
        z = zipfile.ZipFile(zips[0])
        name = "report.txt" if "report.txt" in z.namelist() else z.namelist()[0]
        raw = z.read(name).decode("utf-8", "replace")
        # the report is a short text header followed by one JSON object
        meta = None
        j = raw.find("{")
        if j >= 0:
            try:
                meta, _end = json.JSONDecoder().raw_decode(raw[j:])
            except ValueError:
                meta = None
        block = (meta or {}).get("native") if isinstance(meta, dict) else None
        check("report: the native block names the helper",
              isinstance(block, dict) and block.get("impl")
              in ("rust", "cpp", "unknown"), str(block)[:80])
        handlers = (block or {}).get("handlers") or {}
        check("report: the handler report rides in the bundle",
              set(handlers) >= {"native_available", "python_available",
                                "route", "impl"}, str(handlers)[:80])
        check("report: the route in the bundle matches the library",
              handlers.get("route") == nativehandlers.both_agree()["route"],
              str(handlers.get("route")))
    finally:
        for f in glob.glob(os.path.join(out_dir, "*")):
            try:
                os.remove(f)
            except OSError:
                pass
        try:
            os.rmdir(out_dir)
        except OSError:
            pass


def test_robustness():
    """Bad input is None, never an exception, on the connection path."""
    check("robustness: plan_native on empty data",
          nativehandlers.plan_native(b"", "smart") is None)
    check("robustness: plan_native on unknown strategy",
          nativehandlers.plan_native(b"abc", "bogus") is None)
    check("robustness: plan_native on None data", 
          nativehandlers.plan_native(None, "smart") is None)  # type: ignore[arg-type]
    check("robustness: plan_python on a bad info", 
          nativehandlers.plan_python(b"abc", "smart", None) is None)
    check("robustness: is_lossless rejects a gap",
          nativehandlers.is_lossless(b"abcd", [b"ab", b"cd"]) is True
          and nativehandlers.is_lossless(b"abcd", [b"ab", b"ce"]) is False
          and nativehandlers.is_lossless(b"abcd", [b"ab"]) is False)
    check("robustness: is_lossless refuses junk without raising",
          nativehandlers.is_lossless(
              b"abcd", [b"ab", 3]) is False  # type: ignore[list-item]
          and nativehandlers.is_lossless(
              b"abcd", ["ab", "cd"]) is False  # type: ignore[arg-type]
          and nativehandlers.is_lossless(b"", []) is True)
    # A NON-FINITE PIECE SIZE raised OverflowError out of routes_native,
    # handlers() and plan_native (int(float("inf")) inside a try that only
    # caught TypeError/ValueError) - breaking the never-raises contract.
    try:
        _inf_ok = (
            nativeinfo.routes_native(
                "smart", float("inf")) is False  # type: ignore[arg-type]
            and nativeinfo.routes_native(
                "smart", float("nan")) is False  # type: ignore[arg-type]
            and nativeinfo.route_for(
                "smart", None,
                chunk_size=float("inf")) == "python"  # type: ignore[arg-type]
            and nativehandlers.plan_native(
                b"abc", "smart",
                float("inf")) is None  # type: ignore[arg-type]
            and nativeinfo.handlers(
                None, chunk_size=float("inf"))  # type: ignore[arg-type]
            .get("route", {}).get("smart") == "python"
            and nativeinfo.tier_name(
                float("inf")) == "unknown"  # type: ignore[arg-type]
            and nativeinfo.impl_name(
                float("inf")) == "unknown")  # type: ignore[arg-type]
        _inf_err = ""
    except Exception as _exc:      # noqa: BLE001 - raising IS the bug
        _inf_ok = False
        _inf_err = f"{type(_exc).__name__}: {_exc}"
    check("robustness: a non-finite piece size never raises", _inf_ok, _inf_err)
    try:
        _nf = tlsfrag.python_fragment_plan(
            b"x" * 20, "smart",
            {"total": 20, "sni_start": float("inf"), "sni_end": 12})
        _nf_err = ""
    except Exception as _exc:      # noqa: BLE001 - raising IS the bug
        _nf, _nf_err = "raised", f"{type(_exc).__name__}: {_exc}"
    check("robustness: a non-finite SNI range never raises in the planner",
          _nf is None, _nf_err)


def test_shared_tables():
    """tlsfrag's router tables ARE nativeinfo's (no drift)."""
    check("shared: strategy ids are the same object",
          tlsfrag._NATIVE_STRATEGIES is nativeinfo.STRATEGY_IDS)
    check("shared: the winning set is the same object",
          tlsfrag._NATIVE_WINS is nativeinfo.NATIVE_WINS)
    check("shared: the piece-size limit is the same value",
          tlsfrag._NATIVE_MAX_CHUNK == nativeinfo.NATIVE_MAX_CHUNK)
    # DRIFT GUARD: every export the bridge wraps must have a capability
    # sentence, or a new native export would be silently undescribed here.
    missing = sorted(set(native._API_MAP) - set(nativeinfo.CAPABILITIES))
    check("shared: every wrapped export has a capability description",
          not missing, str(missing))
    # and every capability the helper claims is one the header declares.
    hdr = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(
        __file__))), "native", "hookip_native.h")
    with open(hdr, encoding="utf-8", errors="replace") as fh:
        head = fh.read()
    undeclared = sorted(k for k in nativeinfo.CAPABILITIES
                        if (" " + k + "(") not in head)
    check("shared: every capability is declared in the C header",
          not undeclared, str(undeclared))
    # EXPORT SET DRIFT GUARD: the packaged DLL's export check in build_exe.bat
    # used to list only some of the wrapped symbols and its comment claimed
    # this test asserted agreement - no such test existed. All four lists
    # (now 39 symbols) must agree:
    # native._API_MAP, the build script's manifest loop, the Rust exports
    # (the shipped helper) and the C++ reference.
    import re as _re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "packaging", "build_exe.bat"),
              encoding="utf-8", errors="replace") as fh:
        bat = fh.read()
    loop = _re.search(r"for %%e in \((.*?)\) do \(", bat, _re.S)
    listed = set()
    if loop:
        listed = set(_re.findall(r"hookip_[a-z0-9_]+", loop.group(1)))
    mapped = set(native._API_MAP)
    check("shared: the build script checks EVERY wrapped export",
          listed == mapped,
          f"missing={sorted(mapped - listed)} extra={sorted(listed - mapped)}")
    # THE IMPORT-LIBRARY .def LIST IS A FIFTH COPY of the same names
    # (packaging/build_native.bat writes HookIPNative.def from a literal
    # `for %%s in (...)` block). A new export missing from it would not fail
    # this build at all - the Rust DLL would export it, build_exe's manifest
    # would pass - but the C++ test exe (which links the import library)
    # would fail to resolve it later. Guard it like the others.
    with open(os.path.join(root, "packaging", "build_native.bat"),
              encoding="utf-8", errors="replace") as fh:
        nat = fh.read()
    # the script writes the list into DEFFILE directly or into an
    # intermediate DEFLIST that is then appended to DEFFILE; both carry
    # the same export set, so accept either target variable.
    dloop = _re.search(
        r"for %%s in \((\s*\n\s*hookip_\w+.*?)\) do >> \"%"
        r"(?:DEFFILE|DEFLIST)%\"", nat, _re.S)
    defs = set(_re.findall(r"hookip_[a-z0-9_]+", dloop.group(1))) if dloop else set()
    check("shared: the import-library .def lists EVERY wrapped export",
          defs == mapped,
          f"missing={sorted(mapped - defs)} extra={sorted(defs - mapped)}")
    rs_dir = os.path.join(root, "native", "hookip_native", "src")
    rust = set()
    for name in sorted(os.listdir(rs_dir)):
        if not name.endswith(".rs"):
            continue
        with open(os.path.join(rs_dir, name), encoding="utf-8",
                  errors="replace") as fh:
            txt = fh.read()
        for m in _re.finditer(
                r"#\[(?:unsafe\()?no_mangle\)?\][\s\S]{0,200}?pub\s+"
                r"(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(hookip_\w+)", txt):
            rust.add(m.group(1))
    check("shared: Rust exports exactly the wrapped symbols",
          rust == mapped,
          f"missing={sorted(mapped - rust)} extra={sorted(rust - mapped)}")
    with open(os.path.join(root, "native", "hookip_native.cpp"),
              encoding="utf-8", errors="replace") as fh:
        cpp_txt = fh.read()
    cpp = set(_re.findall(
        r"^HOOKIP_API\s+\w+\s+(hookip_\w+)\s*\(", cpp_txt, _re.M))
    check("shared: C++ exports exactly the wrapped symbols",
          cpp == mapped,
          f"missing={sorted(mapped - cpp)} extra={sorted(cpp - mapped)}")


def test_python_plan_contract():
    """plan_python enforces the no-whole-hostname rule it documents.

    The module contract says EVERY handler function returns a plan with no
    piece carrying the whole hostname. Only the NATIVE answer was checked
    (`_validate_native_plan`); a Python plan with the hostname in one piece
    came straight back out of plan_python, so the two handlers obeyed
    different contracts for the same rule.
    """
    rec = make_hello()
    info = tlsfrag.parse_client_hello(rec)
    real = tlsfrag.python_fragment_plan
    try:
        # a "planner" that hands back the whole record as ONE piece: lossless
        # and within the piece bound, but it carries the entire hostname.
        tlsfrag.python_fragment_plan = lambda *a, **k: [rec]
        got = nativehandlers.plan_python(rec, "smart", info, 2)
    finally:
        tlsfrag.python_fragment_plan = real
    check("handlers: plan_python refuses a whole-hostname plan",
          got is None, str(got)[:60])
    # and the real planner still returns a valid plan
    good = nativehandlers.plan_python(rec, "smart", info, 2)
    check("handlers: plan_python still plans through the real planner",
          good is not None and nativehandlers.is_lossless(rec, good), "")


def test_cross_layer_contracts():
    """Every handler helper keeps its never-raises / refuse-on-doubt rule.

    Each of these is a defensive edge the module docstring promises:
      * is_lossless() answers False (never raises) for a non-sequence part
        or an object whose __len__ raises;
      * plan_python() refuses the plan when the no-whole-hostname rule
        cannot be evaluated (previously the exception was swallowed and the
        unchecked plan was returned);
      * both_agree() / native_handler() never raise even when the handler
        table itself is broken;
      * the diagnostics bundle's handler report carries the never-raises
        guarantee.
    """
    class _BadLen:
        def __len__(self):
            raise RuntimeError("len blew up")

    class _BadSeq:
        def __len__(self):
            raise RuntimeError("seq len blew up")

        def __iter__(self):
            raise RuntimeError("seq iter blew up")

    check("contract: is_lossless never raises on a hostile part/sequence",
          nativehandlers.is_lossless(b"abcd", [_BadLen()]) is False  # type: ignore[list-item]
          and nativehandlers.is_lossless(b"abcd", _BadSeq()) is False)  # type: ignore[arg-type]
    check("contract: is_lossless refuses bytes vs str without raising",
          nativehandlers.is_lossless(b"abcd", ["a", "b", "c", "d"])  # type: ignore[arg-type]
          is False)

    rec = make_hello()
    info = tlsfrag.parse_client_hello(rec)

    class _BoomHost:
        def __len__(self):
            return 1

    # hostpath.pieces_carry_hostname is imported lazily INSIDE the rule
    # check: make the module attribute broken so the check raises.
    from hookip import hotpath as _hp
    _saved_pch = _hp.pieces_carry_hostname
    _hp.pieces_carry_hostname = lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("rule check broke"))
    try:
        got = nativehandlers.plan_python(rec, "smart", info, 2)
        got_nat = nativehandlers.plan_native(rec, "smart", 2)
    finally:
        _hp.pieces_carry_hostname = _saved_pch
    check("contract: plan_python refuses when the hostname rule cannot run",
          got is None, str(got)[:40])
    check("contract: plan_native refuses when the hostname rule cannot run",
          got_nat is None, str(got_nat)[:40])

    # a broken handler table must not escape either fact-sheet helper
    _saved_hn = nativehandlers.handlers_now
    nativehandlers.handlers_now = lambda: (_ for _ in ()).throw(
        RuntimeError("table broke"))
    try:
        _ag = nativehandlers.both_agree()
        _nh = nativehandlers.native_handler()
    finally:
        nativehandlers.handlers_now = _saved_hn
    check("contract: both_agree survives a broken handler table",
          isinstance(_ag, dict) and _ag.get("python_available") is True
          and "route" in _ag, str(_ag)[:60])
    check("contract: native_handler survives a broken handler table",
          isinstance(_nh, dict) and "available" in _nh, str(_nh)[:60])
    check("contract: plan_python still plans once the rule check is back",
          (lambda p: p is not None and b"".join(p) == rec)(
              nativehandlers.plan_python(rec, "smart", info, 2)))


def test_handler_piece_contract():
    """Both handlers refuse empty/malformed answers instead of returning them.

    The module contract says every returned plan has positive pieces and that
    a rule check that cannot run refuses the plan. plan_python used to accept
    a zero-length piece (only the native validator refused one), and
    _pieces_carry_hostname answered False - "nothing to hide" - for a
    non-dict parse instead of refusing it. A malformed plan from a mocked or
    future planner could therefore be returned as valid.
    """
    rec = make_hello()
    info = tlsfrag.parse_client_hello(rec)
    mid = (info["sni_start"] + info["sni_end"]) // 2
    split = [rec[:mid], rec[mid:]]
    real = tlsfrag.python_fragment_plan
    try:
        tlsfrag.python_fragment_plan = lambda *a, **k: [b""] + split
        zero_py = nativehandlers.plan_python(rec, "smart", info, 2)
        tlsfrag.python_fragment_plan = lambda *a, **k: split
        bad_info_py = nativehandlers.plan_python(rec, "smart", None, 2)
    finally:
        tlsfrag.python_fragment_plan = real
    zero_nat = nativehandlers._validate_native_plan(
        rec, info, [b""] + split)
    empty_nat = nativehandlers._validate_native_plan(rec, info, [])
    check("handlers: both reject a plan with a zero-length piece",
          zero_py is None and zero_nat is None, f"{zero_py}/{zero_nat}")
    check("handlers: a native validator refuses an empty plan",
          empty_nat is None, str(empty_nat))
    check("handlers: plan_python refuses a non-dict parse even if planner "
          "returns a plan", bad_info_py is None, str(bad_info_py))

    class _BoomIter:
        def __iter__(self):
            raise RuntimeError("iterator exploded")

    try:
        tlsfrag.python_fragment_plan = lambda *a, **k: _BoomIter()
        py_boom = nativehandlers.plan_python(rec, "smart", info, 2)
    finally:
        tlsfrag.python_fragment_plan = real
    try:
        nat_boom = nativehandlers._validate_native_plan(
            rec, info, _BoomIter())  # type: ignore[arg-type]
    except Exception as exc:      # noqa: BLE001 - raising IS the bug
        nat_boom = f"raised {type(exc).__name__}: {exc}"
    check("handlers: hostile plan iterables return None, never raise",
          py_boom is None and nat_boom is None,
          f"{py_boom}/{nat_boom}")


def test_handler_validation_contract():
    """One contract for both handlers.

    The bridge's answer is held to the validator before it can be called a
    native plan, and the Python handler is held to the SAME validator: the
    no-whole-hostname rule is one shared helper (_pieces_carry_hostname)
    and a rule check that cannot run refuses both plans. Losslessness and
    the piece bound are checked before the hostname rule, so an oversized
    answer is refused on the bound alone."""
    from hookip import nativehandlers as nh
    from hookip import hotpath
    rec = make_hello()
    info = tlsfrag.parse_client_hello(rec)
    # a plan that carries the whole hostname (one piece): refused
    _real = native.plan_any_strategy
    try:
        native.plan_any_strategy = lambda data, sid, n: (
            {"total": len(data), "sni_start": info["sni_start"],
             "sni_end": info["sni_end"], "host": info.get("host")},
            [bytes(data)])
        got_lib = nh.plan_native(rec, "smart", 2)
    finally:
        native.plan_any_strategy = _real
    check("handlers: plan_native refuses a whole-hostname native plan",
          got_lib is None, str(got_lib)[:50])
    # too many pieces: refused on the bound (checked before the hostname
    # rule), and an oversized valid answer still passes when it is safe
    n_parts = max(2, int(hotpath.MAX_PLAN_PARTS) + 1)
    big = rec + b"\x00" * n_parts
    many = [bytes(big[i:i + 1]) for i in range(n_parts - 1)]
    many.append(bytes(big[n_parts - 1:]))
    native.plan_any_strategy = lambda data, sid, n: (
        {"total": len(big), "sni_start": None, "sni_end": None,
         "host": ""}, many)
    try:
        got_over = nh.plan_native(big, "smart", 2)
    finally:
        native.plan_any_strategy = _real
    check("handlers: plan_native refuses a native plan over the piece bound",
          got_over is None and len(many) > hotpath.MAX_PLAN_PARTS,
          str(got_over)[:50])
    # the shared hostname rule: native and Python answers go through ONE
    # helper, so a rule check that cannot run refuses BOTH plans
    _saved = hotpath.pieces_carry_hostname
    hotpath.pieces_carry_hostname = lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("rule check broke"))
    try:
        _pn = nh.plan_native(rec, "smart", 2)
        _pp = nh.plan_python(rec, "smart", info, 2)
    finally:
        hotpath.pieces_carry_hostname = _saved
    check("handlers: both handlers refuse when the shared rule cannot run",
          _pn is None and _pp is None, f"{str(_pn)[:20]} {str(_pp)[:20]}")
    # the rule is ONE helper, called by both handlers
    import inspect as _inspect
    src_n = _inspect.getsource(nh._validate_native_plan)
    src_p = _inspect.getsource(nh.plan_python)
    check("handlers: the hostname rule has one implementation",
          "_pieces_carry_hostname" in src_n and "_pieces_carry_hostname" in src_p
          and src_p.count("hotpath.pieces_carry_hostname") == 0,
          f"n={src_n.count('_pieces_carry_hostname')} "
          f"p={src_p.count('_pieces_carry_hostname')}")
    # the router passes the bridge's validated answer through (the
    # fallback accounting lives in the bridge, so the router must not
    # pre-validate or a broken answer would lose its "invalid native
    # answer" record)
    _ok = tlsfrag.native_plan_strategy(rec, "smart", 2)
    check("handlers: the router still returns a native plan",
          isinstance(_ok, tuple) and len(_ok) == 2
          and b"".join(_ok[1] or []) == rec, str(type(_ok)))
    # BYTES-LIKE PIECES ONLY: bytes(3) is three ZERO bytes, so an int piece
    # in a native answer used to pass as a (zero-filled) plan - or allocate
    # gigabytes for a large int before the lossless check ran.
    _int_info = {"total": len(rec), "sni_start": info["sni_start"],
                 "sni_end": info["sni_end"], "host": info.get("host")}
    check("handlers: the validator refuses a non-bytes piece",
          nh._validate_native_plan(
              rec, _int_info, [len(rec)]) is None, "")  # type: ignore[list-item]
    _mid = (info["sni_start"] + info["sni_end"]) // 2
    _mv = [memoryview(rec[:_mid]), memoryview(rec[_mid:])]
    _mv_val = nh._validate_native_plan(
        rec, info, _mv)  # type: ignore[arg-type]
    check("handlers: the validator accepts memoryview pieces",
          isinstance(_mv_val, dict) and _mv_val.get("parts")
          and b"".join(_mv_val["parts"]) == rec, str(_mv_val)[:60])
    _real_plan = tlsfrag.python_fragment_plan
    tlsfrag.python_fragment_plan = lambda *a, **k: _mv
    try:
        _mv_py = nh.plan_python(rec, "smart", info, 2)
    finally:
        tlsfrag.python_fragment_plan = _real_plan
    check("handlers: the Python planner accepts memoryview pieces too",
          isinstance(_mv_py, list) and bool(_mv_py)
          and all(isinstance(p, bytes) for p in _mv_py)
          and b"".join(_mv_py) == rec, str(_mv_py)[:60])


def main():
    test_identity_export()
    test_cpp_helper_identity()
    test_probe_and_capabilities()
    test_describe_summary()
    test_bridge_wrappers()
    test_handlers_table()
    test_route_for_and_size()
    test_handler_library()
    test_robustness()
    test_shared_tables()
    test_hardware_tier()
    test_diagnostic_report()
    test_python_plan_contract()
    test_cross_layer_contracts()
    test_handler_piece_contract()
    test_handler_validation_contract()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
