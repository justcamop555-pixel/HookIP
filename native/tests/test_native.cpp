// Standalone C++ tests for the native parser. Build with:
//   cl /std:c++17 /EHsc /O2 ..\hookip_native.cpp test_native.cpp
// Exits 0 only when every assertion passes.
#include "../hookip_native.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <random>

static int failures = 0;
static void check(const char* name, bool ok, const std::string& extra = "") {
    std::fflush(stdout);      // a child process writing to a pipe block-
                              // buffers its own output, so a printf from a
                              // test would land AFTER the next PASS line
    std::printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name,
                extra.empty() ? "" : " ", extra.c_str());
    std::fflush(stdout);
    if (!ok) ++failures;
}
static void put16(std::vector<unsigned char>& v, uint16_t x) {
    v.push_back((unsigned char)(x >> 8));
    v.push_back((unsigned char)(x & 0xff));
}
static std::vector<unsigned char> hello(const std::string& host,
                                        bool zero_list = false,
                                        bool sni = true,
                                        bool zero_name = false) {
    // A ClientHello EXTENSION is type(2) + length(2) + payload. This
    // helper wrote only the 2-byte TYPE and the payload, so every fixture
    // was malformed: the parser read ext_total from whatever followed
    // (0, ln) and reported "an SNI-less hello". The suite then proved
    // that a broken record parses consistently in both languages - never
    // that a REAL hello does. (tests/test_native.py carries the same fix
    // for the Python-side fixtures.)
    std::vector<unsigned char> ext;
    if (sni) {
        std::vector<unsigned char> e;
        std::string name = zero_name ? std::string() : host;
        uint16_t listlen = (uint16_t)(zero_list ? 0 : name.size() + 3);
        put16(e, listlen);
        e.push_back(0);
        put16(e, (uint16_t)name.size());
        e.insert(e.end(), name.begin(), name.end());
        if (zero_list) {           // fake host entry outside listlen=0
            e.push_back(0);
            put16(e, 4);
            e.insert(e.end(), {'e','v','i','l'});
        }
        put16(ext, 0);
        put16(ext, (uint16_t)e.size());
        ext.insert(ext.end(), e.begin(), e.end());
    }
    put16(ext, 0x0017);
    put16(ext, 0);                     // extension type 23, empty payload
    std::vector<unsigned char> hs;
    hs.push_back(0x01);
    hs.push_back(0); hs.push_back(0); hs.push_back(0);  // patched below
    hs.push_back(3); hs.push_back(3);
    for (int i = 0; i < 32; ++i) hs.push_back(0x11);
    hs.push_back(0);                   // session id len
    put16(hs, 2); hs.push_back(0x13); hs.push_back(0x01);
    hs.push_back(1); hs.push_back(0);  // compression methods
    put16(hs, (uint16_t)ext.size());
    hs.insert(hs.end(), ext.begin(), ext.end());
    uint32_t hlen = (uint32_t)hs.size() - 4;
    hs[1] = (unsigned char)(hlen >> 16);
    hs[2] = (unsigned char)(hlen >> 8);
    hs[3] = (unsigned char)(hlen);
    std::vector<unsigned char> rec;
    rec.push_back(0x16); rec.push_back(3); rec.push_back(1);
    put16(rec, (uint16_t)hs.size());
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}
static bool slice_is(const std::vector<unsigned char>& rec,
                     const HookipHelloInfo& i, const char* s) {
    if (!i.has_sni || i.sni_end > rec.size() || i.sni_start >= i.sni_end)
        return false;
    std::string got((const char*)rec.data() + i.sni_start,
                    i.sni_end - i.sni_start);
    return got == s;
}
static std::vector<unsigned char> read_file(const char* path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(f)),
                                      std::istreambuf_iterator<char>());
}

// Cross-language bridge used by tests/test_native.py: Python feeds a
// fixture file, C++ prints parse offsets or fragment-plan offsets. Keeping
// this here means the Python and C++ test suites exercise the SAME binary,
// not two unrelated harnesses.
static int cli(int argc, char** argv) {
    if (argc < 3) return 2;
    auto data = read_file(argv[2]);
    if (std::strcmp(argv[1], "--parse") == 0 ||
        std::strcmp(argv[1], "--parse-partial") == 0) {
        int partial = std::strcmp(argv[1], "--parse-partial") == 0;
        HookipHelloInfo info{};
        int ok = hookip_parse_client_hello(
            data.data(), (uint32_t)data.size(), partial, &info);
        std::printf("%d %u %u %u %d\n", ok, info.total, info.sni_start,
                    info.sni_end, info.has_sni);
        return 0;
    }
    if (std::strcmp(argv[1], "--fragment") == 0 && argc >= 4) {
        uint32_t n = (uint32_t)std::strtoul(argv[3], nullptr, 10);
        std::vector<uint32_t> offs((size_t)data.size() + 4);
        std::vector<uint32_t> lens((size_t)data.size() + 4);
        int count = hookip_fragment_chunk(
            data.data(), (uint32_t)data.size(), n, offs.data(), lens.data(),
            (uint32_t)offs.size());
        std::printf("%d\n", count);
        for (int i = 0; i < count; ++i)
            std::printf("%u %u\n", offs[i], lens[i]);
        return 0;
    }
    if (std::strcmp(argv[1], "--plan") == 0 && argc >= 4) {
        // Combined plan bridge: strategy then chunk size, so the Python
        // suite can compare hookip_plan with its own splitter on the SAME
        // fixture (the DLL path the proxy actually uses by default).
        uint32_t strat = (uint32_t)std::strtoul(argv[3], nullptr, 10);
        uint32_t n = argc >= 5
                     ? (uint32_t)std::strtoul(argv[4], nullptr, 10) : 2u;
        std::vector<uint32_t> offs((size_t)data.size() + 4);
        std::vector<uint32_t> lens((size_t)data.size() + 4);
        HookipHelloInfo info{};
        int rc = hookip_plan(strat, data.data(), (uint32_t)data.size(),
                             0, n, &info, offs.data(), lens.data(),
                             (uint32_t)offs.size());
        std::printf("%d %u %u %u %d\n", rc, info.total, info.sni_start,
                    info.sni_end, info.has_sni);
        int count = rc > 0 ? rc - 1 : 0;
        for (int i = 0; i < count; ++i)
            std::printf("%u %u\n", offs[i], lens[i]);
        return 0;
    }
    return 2;
}

int main(int argc, char** argv) {
    if (argc > 1) return cli(argc, argv);
    // STATIC PLAN BUFFERS, not per-block stack arrays: the old function
    // had several 4096-entry pairs live at once - more than a quarter of a
    // megabyte of stack - which Visual Studio's analyzer reports as C6262
    // (a stack-usage warning /WX turns into an error). The plans are only
    // read as soon as each block is computed, so shared buffers are fine.
    static uint32_t s_offs[4096];
    static uint32_t s_lens[4096];
    static uint32_t s_offs_mirror[4096];      // plan A (hookip_plan)
    static uint32_t s_lens_mirror[4096];
    static uint32_t s_offs_strategy[4096];    // plan B (hookip_plan_strategy)
    static uint32_t s_lens_strategy[4096];
    static uint32_t s_offs_spare[4096];       // a third, independent plan
    static uint32_t s_lens_spare[4096];
    check("ABI version", hookip_native_abi() == 1);
    check("spring curve endpoints 0..1",
          hookip_spring01(0.0) == 0.0 && hookip_spring01(1.0) == 1.0);
    check("spring curve is bounded and starts fast",
          hookip_spring01(0.2) > 0.0 && hookip_spring01(0.2) < 1.0
          && hookip_spring01(0.5) > hookip_spring01(0.2));
    auto rec = hello("example.com");
    HookipHelloInfo info{};
    check("valid hello parsed", hookip_parse_client_hello(
        rec.data(), (uint32_t)rec.size(), 0, &info) == 1);
    check("SNI offsets exact", slice_is(rec, info, "example.com"));
    check("total is record length", info.total == rec.size());

    auto no_sni = hello("", false, false);
    HookipHelloInfo n{};
    check("no-SNI parsed", hookip_parse_client_hello(
        no_sni.data(), (uint32_t)no_sni.size(), 0, &n) == 1);
    check("no-SNI flag", n.has_sni == 0);

    auto fake = hello("example.com", true);
    HookipHelloInfo f{};
    check("listlen=0 parsed", hookip_parse_client_hello(
        fake.data(), (uint32_t)fake.size(), 0, &f) == 1);
    check("listlen=0 padding is NOT an SNI", f.has_sni == 0);

    // A zero-length host_name is a sentinel: has_sni must stay true with
    // start == end, and the following extension bytes must never become a
    // fabricated hostname/split point.
    auto zn = hello("ignored.example", false, true, true);
    HookipHelloInfo z{};
    check("zero-length host_name parsed", hookip_parse_client_hello(
        zn.data(), (uint32_t)zn.size(), 0, &z) == 1);
    check("zero-length host_name is an empty sentinel, not a neighbour",
          z.has_sni == 1 && z.sni_start == z.sni_end);

    auto trail = rec;
    trail.insert(trail.end(), {0x17, 3, 3, 0, 5, 'h','e','l','l','o'});
    HookipHelloInfo t{};
    check("trailing bytes ignored", hookip_parse_client_hello(
        trail.data(), (uint32_t)trail.size(), 0, &t) == 1
        && t.total == rec.size()
        && slice_is(trail, t, "example.com"));

    // Truncate after the complete SNI but before the record end.
    size_t cut = info.sni_end + 2;
    std::vector<unsigned char> part(rec.begin(), rec.begin() + cut);
    HookipHelloInfo p{};
    check("truncated rejected without allow_partial",
          hookip_parse_client_hello(part.data(), (uint32_t)part.size(),
                                    0, &p) == 0);
    check("truncated accepted with allow_partial",
          hookip_parse_client_hello(part.data(), (uint32_t)part.size(),
                                    1, &p) == 1
          && p.has_sni && slice_is(part, p, "example.com"));

    // Native chunk planner: contiguous, lossless, and never one chunk
    // carrying the whole SNI (including a chunk size larger than the host).
    for (uint32_t cs : {0u, 1u, 2u, 255u, 100000u}) {
        uint32_t* offs = s_offs;
        uint32_t* lens = s_lens;
        int count = hookip_fragment_chunk(
            rec.data(), (uint32_t)rec.size(), cs, offs, lens, 4096);
        bool ok = count > 0;
        uint32_t pos = 0;
        if (ok) {
            for (int i = 0; i < count; ++i) {
                if (offs[i] != pos || lens[i] == 0 ||
                    offs[i] + lens[i] > rec.size()) { ok = false; break; }
                if (offs[i] <= info.sni_start && info.sni_end <= offs[i] + lens[i])
                    ok = false;       // whole hostname in one chunk
                pos += lens[i];
            }
        }
        std::printf("  chunk_size=%u chunks=%d\n", cs, count);
        check("fragment plan: contiguous, lossless, SNI-safe",
              ok && pos == rec.size());
    }

    // ONE PLANNER: every entry point that can produce a chunk plan must
    // produce the SAME plan. They used to be separate copies (the old
    // chunk planner built a second std::vector), so they could disagree
    // about the shape of the first flight - and the Python side compares
    // the helper's plan with its own.
    {
        uint32_t* fo = s_offs;
        uint32_t* fl = s_lens;
        uint32_t* go = s_offs_mirror;
        uint32_t* gl = s_lens_mirror;
        uint32_t* po = s_offs_strategy;
        uint32_t* pl = s_lens_strategy;
        HookipHelloInfo fi{}, gi{}, pi{};
        const int fc = hookip_fragment_chunk(rec.data(), (uint32_t)rec.size(),
                                              2, fo, fl, 4096);
        const int gc = hookip_plan(1, rec.data(), (uint32_t)rec.size(), 0, 2,
                                   &gi, go, gl, 4096) - 1;
        const int pc = hookip_plan_strategy(1, rec.data(),
                                            (uint32_t)rec.size(), 0, 2, &pi,
                                            po, pl, 4096) - 1;
        bool same = fc == gc && gc == pc;
        for (int i = 0; same && i < fc; ++i)
            same = (fo[i] == go[i] && fo[i] == po[i] &&
                    fl[i] == gl[i] && fl[i] == pl[i]);
        check("the chunk plan is the SAME through every entry point", same);
        // and the compatibility entry point keeps the same CONTRACT. The
        // 'smart' plan draws its piece sizes at random, so two calls are
        // not byte-identical - what must hold is the shape: lossless,
        // contiguous, and no piece carrying the whole hostname.
        uint32_t* ao = s_offs_spare;
        uint32_t* al = s_lens_spare;
        HookipHelloInfo ai{};
        const int ac = hookip_plan(0, rec.data(), (uint32_t)rec.size(), 0, 2,
                                   &ai, ao, al, 4096);
        bool ok = ac >= 2;
        uint32_t pos = 0;
        for (int i = 0; ok && i < ac - 1; ++i) {
            if (al[i] == 0 || ao[i] != pos || ao[i] + al[i] > rec.size())
                ok = false;
            if (ao[i] <= ai.sni_start && ai.sni_end <= ao[i] + al[i])
                ok = false;              // whole hostname in one piece
            pos = ao[i] + al[i];
        }
        check("the compatibility planner keeps the plan contract",
              ok && pos == rec.size());
    }

    // GIL-FREE SPLIT COPY: one planned split, copied into the caller's
    // buffer without any interpreter work. Must be lossless and refuse
    // overlapping / out-of-bounds plans instead of copying garbage.
    {
        uint32_t offs[3] = {0, 10, 20};
        uint32_t lens[3] = {10, 10, (uint32_t)rec.size() - 20};
        uint32_t out_offs[3] = {0, 0, 0};
        uint32_t out_lens[3] = {0, 0, 0};
        std::vector<unsigned char> out(rec.size());
        uint32_t total = hookip_split_copy(
            rec.data(), (uint32_t)rec.size(), offs, lens, 3,
            out.data(), (uint32_t)out.size(), out_offs, out_lens);
        check("split copy is lossless",
              total == rec.size() &&
              std::memcmp(out.data(), rec.data(), rec.size()) == 0 &&
              out_offs[0] == 0 && out_offs[1] == 10 &&
              out_offs[2] == 20 && out_lens[2] == rec.size() - 20);
        uint32_t over_offs[2] = {0, 5};
        uint32_t over_lens[2] = {10, 10};
        uint32_t oob_offs[2] = {0, (uint32_t)rec.size() - 5};
        uint32_t oob_lens[2] = {10, 10};
        check("split copy refuses overlapping plans",
              hookip_split_copy(rec.data(), (uint32_t)rec.size(),
                                over_offs, over_lens, 2, out.data(),
                                (uint32_t)out.size(), out_offs,
                                out_lens) == 0);
        check("split copy refuses out-of-bounds plans",
              hookip_split_copy(rec.data(), (uint32_t)rec.size(),
                                oob_offs, oob_lens, 2, out.data(),
                                (uint32_t)out.size(), out_offs,
                                out_lens) == 0);
    }

    // PORT + PARTIAL: a combined plan must agree on the record total, and a
    // truncated hello must never claim SNI offsets past the bytes it
    // actually received.
    {
        std::vector<unsigned char> part2(rec.begin(), rec.begin() + cut);
        HookipHelloInfo pi{};
        check("partial parse reports the RECEIVED length as total",
              hookip_parse_client_hello(part2.data(), (uint32_t)part2.size(),
                                        1, &pi) == 1
              && pi.total <= part2.size() && pi.sni_end <= part2.size());
        uint32_t* po = s_offs_spare;
        uint32_t* pl = s_lens_spare;
        HookipHelloInfo ci2{};
        int c2 = hookip_plan(1u, part2.data(), (uint32_t)part2.size(), 1, 2u,
                             &ci2, po, pl, 4096u);
        uint32_t end2 = 0;
        if (c2 >= 1 && c2 - 2 < 4096) end2 = po[c2 - 2] + pl[c2 - 2];
        check("partial combined plan stays inside the received bytes",
              c2 >= 1 && ci2.total <= part2.size() && end2 == part2.size());
        // BOTH strategies must answer on the same record: one that silently
        // returned 0 would make Python fall back per connection.
        for (uint32_t strat : {0u, 1u}) {
            uint32_t* s0 = s_offs_spare;
            uint32_t* s1 = s_lens_spare;
            HookipHelloInfo ci{};
            (void)hookip_plan(strat, rec.data(), (uint32_t)rec.size(), 0,
                              2u, &ci, s0, s1, 4096u);
            check("combined plan reports the record total", ci.total == rec.size());
        }
    }

    // BOUNDS HOSTILE PLAN: offsets/lengths that overflow 32-bit math must
    // be rejected instead of wrapping into a valid-looking range.
    {
        std::vector<unsigned char> small(16, 0x41);
        uint32_t o3[2] = {0xFFFFFFF0u, 0};
        uint32_t l3[2] = {32, 32};
        uint32_t oo[2] = {0, 0}, ll[2] = {0, 0};
        check("split copy refuses an overflowing offset",
              hookip_split_copy(small.data(), (uint32_t)small.size(), o3, l3,
                                2, small.data(),
                                (uint32_t)small.size(), oo, ll) == 0);
        uint32_t o4[1] = {0};
        uint32_t l4[1] = {0};
        check("split copy refuses a zero-length chunk",
              hookip_split_copy(small.data(), (uint32_t)small.size(), o4, l4,
                                1, small.data(),
                                (uint32_t)small.size(), oo, ll) == 0);
        check("fragment planner rejects a null output buffer",
              hookip_fragment_chunk(small.data(), (uint32_t)small.size(), 2,
                                    nullptr, nullptr, 0) <= 0);
    }

    // Random malformed inputs must never crash (ASan/GS checks C++ bounds).
    std::mt19937 rng(0xC0FFEE);
    bool random_ok = true;
    for (int i = 0; i < 3000; ++i) {
        size_t blen = rng() % 260;
        std::vector<unsigned char> b(blen);
        for (auto& x : b) x = (unsigned char)(rng() & 0xff);
        HookipHelloInfo x{};
        int rc = hookip_parse_client_hello(b.data(), (uint32_t)b.size(), 1, &x);
        if (rc) {
            if (x.total > b.size()) random_ok = false;
            if (x.has_sni) {
                if (x.sni_start >= x.sni_end || x.sni_end > x.total)
                    random_ok = false;
            }
        }
    }
    check("random bytes never crash and never emit impossible offsets",
          random_ok);

    // THE UNDER-LOAD PLANNER (hookip_plan_load) was only exercised from
    // Python, and it used to emit the WHOLE hello as one segment - a plan
    // that hands DPI the complete hostname in a single write, i.e. the
    // bypass silently switched OFF exactly while the machine was busy.
    // "Cost-first" means FEWER pieces, never a piece that carries the name.
    // This test used to ASSERT that broken behaviour.
    hookip_set_load(2);
    {
        std::vector<unsigned char> big = hello("example.com", false);
        big.push_back(0xAA);
        big.push_back(0xBB);
        HookipHelloInfo li{};
        uint32_t* offs = s_offs;
        uint32_t* lens = s_lens;
        int pr = hookip_plan_load(big.data(), (uint32_t)big.size(), 2,
                                  offs, lens, 64);
        bool ok = pr >= 2 &&
            hookip_parse_client_hello(big.data(), (uint32_t)big.size(), 0,
                                      &li) == 1;
        // lossless: contiguous, ordered, exactly the record
        uint32_t pos = 0;
        for (int i = 0; ok && i < pr - 1; ++i) {
            if (lens[i] == 0 || offs[i] != pos) { ok = false; break; }
            pos += lens[i];
        }
        if (ok) ok = pos == big.size();
        // THE BYPASS RULE: no piece may carry the whole hostname
        bool split_ok = ok;
        pos = 0;
        for (int i = 0; ok && i < pr - 1; ++i) {
            const uint32_t nxt = pos + lens[i];
            if (pos <= li.sni_start && li.sni_end <= nxt) split_ok = false;
            pos = nxt;
        }
        check("under-load planner: lossless plan", ok);
        check("under-load planner: still splits the hostname "
              "(never one piece for the whole SNI)", split_ok);
        check("under-load planner: coarse segments, not a scatter",
              pr - 1 <= 4);
        check("under-load planner: level is reported back",
              hookip_load_level() == 2);
    }
    hookip_set_load(0);
    check("under-load planner: level resets for the next session",
          hookip_load_level() == 0);

    // DEFENSIVE CONTRACTS the Python bridge relies on when a caller
    // passes a bad plan: refuse, never write.
    {
        uint32_t o[2]{}, l[2]{};
        std::vector<unsigned char> h = hello("example.com");
        HookipHelloInfo hi{};
        // CONTRACT: 0 = "not a ClientHello", 1 = "parsed, NO plan".
        // Capacity 0 must never yield a truncated plan the caller would
        // send as the whole first flight.
        const int _rc0 = hookip_parse_client_hello(
            h.data(), (uint32_t)h.size(), 0, &hi) == 1
            ? hookip_plan(0, h.data(), (uint32_t)h.size(), 0, 2, &hi,
                          o, l, 0)
            : -1;
        check("plan with zero capacity yields NO plan (not a truncation)",
              _rc0 == 1);
        check("split_copy with a null destination is refused",
              hookip_split_copy(h.data(), (uint32_t)h.size(), o, l, 1,
                                nullptr, 0, o, l) == 0);
    }

    // The in-binary self-test is the contract the Python bridge relies
    // on at startup: it must pass on this build, and it must exercise the
    // parser, the planner, the GIL-free copy AND the zero-length sentinel.
    check("hookip_selftest passes on a healthy build", hookip_selftest() == 0);
    // a FAILING self-test must be reported per-stage, not as a bare 1
    check("hookip_selftest returns 0 (not just truthiness)",
          hookip_selftest() == 0);

    // ---- ROUND 2: invariants found by reading the source ---------------
    // Every block below guards a contract the Python bridge relies on but
    // the suite above never exercised. A silent violation in any of them
    // reaches the wire as a UNFRAGMENTED hello (DPI sees the hostname) or
    // as a wrong byte order, so they are asserted here, in the binary the
    // bridge links against.

    // A PARTIAL RECORD MUST NOT REPORT A DECLARED LENGTH IT NEVER GOT.
    // `total` is validated by Python against the received length; a parser
    // that answered the record header's length would be rejected there and
    // every truncated hello would silently lose its fragmentation.
    {
        bool ok = true;
        for (uint32_t cut_len = 6; cut_len <= 40; ++cut_len) {
            std::vector<unsigned char> cut_rec(rec.begin(),
                                               rec.begin() + (size_t)cut_len);
            HookipHelloInfo ci{};
            const int rc = hookip_parse_client_hello(cut_rec.data(), cut_len, 1,
                                                     &ci);
            if (rc == 1 && ci.total > cut_len) ok = false;
            if (rc == 4 - 4 + 0 && ci.total != 0) ok = false;
        }
        check("partial parse never reports bytes it did not receive", ok);
    }

    // A REJECTED RECORD LEAVES `out` ZEROED. Callers reuse one struct.
    {
        HookipHelloInfo dirt{};
        dirt.total = 999;
        dirt.sni_start = 999;
        dirt.sni_end = 999;
        dirt.has_sni = 1;
        const unsigned char garbage[6] = {0x16, 0x03, 0x01, 0x00, 0x10, 0x02};
        const int rc = hookip_parse_client_hello(garbage, 6, 0, &dirt);
        check("a rejected record zeroes the caller's struct",
              rc == 0 && dirt.total == 0 && dirt.sni_start == 0 &&
              dirt.sni_end == 0 && dirt.has_sni == 0);
    }

    // CAPACITY IS A CONTRACT, NOT A HINT. When the plan plus the extra
    // hostname-cut piece does not fit, the answer must be "no plan"
    // (Python then plans), never a plan that instead hands DPI the whole
    // hostname or quietly drops the tail of the record.
    {
        uint32_t* offs = s_offs;
        uint32_t* lens = s_lens;
        // baseline: how many pieces does each strategy really need?
        for (uint32_t strat = 0; strat <= 3; ++strat) {
            HookipHelloInfo bi{};
            const int need = hookip_plan_strategy(
                strat, rec.data(), (uint32_t)rec.size(), 0, 2, &bi, offs,
                lens, 4096) - 1;
            bool ok = need >= 2;
            for (uint32_t cap = 1; ok && cap < (uint32_t)need; ++cap) {
                HookipHelloInfo ci{};
                uint32_t* o = s_offs;
                uint32_t* l = s_lens;
                const int rc = hookip_plan_strategy(
                    strat, rec.data(), (uint32_t)rec.size(), 0, 2, &ci, o, l,
                    cap);
                // either "no plan" or a COMPLETE, SNI-safe plan that fits
                if (rc == 0) continue;
                uint32_t pos = 0;
                for (int i = 0; i < rc - 1; ++i) {
                    if (pos != o[i] || l[i] == 0 ||
                        o[i] + l[i] > rec.size()) { ok = false; break; }
                    if (i >= (int)cap) { ok = false; break; }
                    if (o[i] <= ci.sni_start && ci.sni_end <= o[i] + l[i])
                        ok = false;              // whole hostname in a piece
                    pos = o[i] + l[i];
                }
                if (pos != rec.size()) ok = false;   // bounded plan lost bytes
            }
            std::printf("  strategy=%u pieces=%d\n", strat, need);
            check("a too-small capacity yields no plan, never a partial one", ok);
        }
    }

    // GARBAGE AND NO-SNI ARE NOT "PARSED, NO PLAN" - the bridge reads
    // 0 as "declined" and falls back for the WHOLE record.
    {
        const unsigned char junk[3] = {0x16, 0x03, 0x01};
        HookipHelloInfo gi{};
        uint32_t o[8], l[8];
        check("the strategy planner declines garbage",
              hookip_plan_strategy(0, junk, 3, 0, 2, &gi, o, l, 8) == 0);
        auto no_sni2 = hello("", false, false);
        HookipHelloInfo ni{};
        check("the strategy planner declines a no-SNI hello "
              "(the Python planner owns it)",
              hookip_plan_strategy(0, no_sni2.data(), (uint32_t)no_sni2.size(),
                                    0, 2, &ni, o, l, 8) == 0);

        // THE UNDER-LOAD PLANNER follows the same rules.
        hookip_set_load(2);
        HookipHelloInfo li{};
        check("the under-load planner declines garbage",
              hookip_plan_load(junk, 3, 2, o, l, 8) == 0);
        check("the under-load planner declines a no-SNI hello",
              hookip_plan_load(no_sni2.data(), (uint32_t)no_sni2.size(), 2, o,
                               l, 8) == 0);
        hookip_set_load(0);
        check("the under-load planner declines while the machine is cold",
              hookip_plan_load(rec.data(), (uint32_t)rec.size(), 2, o, l, 8)
              == 0);
    }

    // EVERY PLANNER'S SHAPE, per strategy (not only "lossless").
    {
        uint32_t* o = s_offs;
        uint32_t* l = s_lens;

        // smart: the first piece is exactly the bytes before the hostname,
        // and the last record piece ends where the record does.
        HookipHelloInfo si{};
        const int sc = hookip_plan_strategy(0, rec.data(), (uint32_t)rec.size(),
                                            0, 2, &si, o, l, 4096) - 1;
        check("smart plan: prefix piece is exactly the pre-SNI bytes",
              sc >= 3 && o[0] == 0 && l[0] == si.sni_start,
              std::to_string(sc));
        // coarse: ~1400-byte pieces THROUGH THE RECORD; everything AFTER
        // it rides as one trailing piece by design (add_trailing), so the
        // bound applies to the pieces before `total`, not to the tail.
        HookipHelloInfo ci{};
        std::vector<unsigned char> big = rec;
        big.resize(6000, 0x41);                 // trailing application bytes
        const int cc = hookip_plan_strategy(3, big.data(), (uint32_t)big.size(),
                                            0, 2, &ci, o, l, 4096) - 1;
        bool coarse_ok = cc >= 2 && ci.total == rec.size();
        uint32_t seen = 0;
        std::printf("  coarse pieces=%d total=%u\n", cc, ci.total);
        for (int i = 0; coarse_ok && i < cc; ++i) {
            if (l[i] == 0) coarse_ok = false;
            if (seen < ci.total && l[i] > 1400) coarse_ok = false;
            seen += l[i];
        }
        check("coarse plan: every in-record piece is <= 1400 bytes",
              coarse_ok);
        check("every strategy keeps the trailing bytes (lossless tail)",
              seen == big.size());
    }

    // THE CLI BRIDGE ON EMPTY INPUT: the Python suite writes a fixture
    // file, and an empty one must print zeroed offsets, not stack garbage.
    {
        HookipHelloInfo ei{};
        const int rc = hookip_parse_client_hello(nullptr, 0, 1, &ei);
        check("an empty record is declined with a zeroed struct",
              rc == 0 && ei.total == 0 && ei.sni_start == 0 && ei.sni_end == 0
              && ei.has_sni == 0);
    }

    // A server_name extension with NO payload (type + length only) is legal
    // and must not fabricate a hostname: writing this extension is exactly
    // where the builder above used to drop the type/length header.
    {
        std::vector<unsigned char> ext;
        put16(ext, 0);                     // extension type: server_name
        put16(ext, 0);                     // ... with no payload at all
        put16(ext, 0x0017);
        put16(ext, 0);
        std::vector<unsigned char> hs;
        hs.push_back(0x01);
        hs.push_back(0); hs.push_back(0); hs.push_back(0);
        hs.push_back(3); hs.push_back(3);
        for (int i = 0; i < 32; ++i) hs.push_back(0x11);
        hs.push_back(0);
        put16(hs, 2); hs.push_back(0x13); hs.push_back(0x01);
        hs.push_back(1); hs.push_back(0);
        put16(hs, (uint16_t)ext.size());
        hs.insert(hs.end(), ext.begin(), ext.end());
        uint32_t hlen = (uint32_t)hs.size() - 4;
        hs[1] = (unsigned char)(hlen >> 16);
        hs[2] = (unsigned char)(hlen >> 8);
        hs[3] = (unsigned char)(hlen);
        std::vector<unsigned char> rec_e;
        rec_e.push_back(0x16); rec_e.push_back(3); rec_e.push_back(1);
        put16(rec_e, (uint16_t)hs.size());
        rec_e.insert(rec_e.end(), hs.begin(), hs.end());
        HookipHelloInfo e{};
        check("an empty server_name extension fabricates no hostname",
              hookip_parse_client_hello(rec_e.data(), (uint32_t)rec_e.size(),
                                        0, &e) == 1
              && e.sni_end == e.sni_start,
              std::to_string(e.sni_start) + "/" + std::to_string(e.sni_end));
    }

    // THE fixture canary for the C++ side: `hello()` must build a record
    // BOTH parsers accept AND find the hostname in. It wrote a 2-byte
    // extension header for a long time, and every plan check below then
    // exercised the "no SNI" path while printing PASS.
    {
        HookipHelloInfo ci{};
        auto good = hello("example.com");
        const int rc = hookip_parse_client_hello(good.data(),
                                                 (uint32_t)good.size(), 0, &ci);
        check("fixture canary: hello() is a real ClientHello with the SNI",
              rc == 1 && ci.has_sni && slice_is(good, ci, "example.com"),
              std::to_string(rc) + "/" + std::to_string(ci.has_sni));
    }

    std::printf("Summary: %s (%d failure(s))\n",
                failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
