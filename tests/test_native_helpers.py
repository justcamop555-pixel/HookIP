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
    check("handlers: a refused helper routes everything to Python",
          nativeinfo.handlers(None, usable=False, refused="test")
          ["route"]["smart"] == "python")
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
    # listed 11 of the 24 wrapped symbols and its comment claimed this test
    # asserted agreement - no such test existed. All four lists must agree:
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
    dloop = _re.search(
        r"for %%s in \((\s*\n\s*hookip_\w+.*?)\) do >> \"%DEFFILE%\"", nat, _re.S)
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


def main():
    test_identity_export()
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
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
