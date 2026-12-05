// Standalone C++ tests for the native parser. Build with:
//   cl /std:c++17 /EHsc /O2 hookip_native.cpp test_native.cpp
// Exits 0 only when every assertion passes.
#include "hookip_native.h"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <random>

static int failures = 0;
static void check(const char* name, bool ok) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++failures;
}
static void put16(std::vector<unsigned char>& v, uint16_t x) {
    v.push_back((unsigned char)(x >> 8));
    v.push_back((unsigned char)(x & 0xff));
}
static std::vector<unsigned char> hello(const std::string& host,
                                        bool zero_list = false,
                                        bool sni = true) {
    std::vector<unsigned char> ext;
    if (sni) {
        std::vector<unsigned char> e;
        std::string name = host;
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
    put16(ext, 0);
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
int main() {
    check("ABI version", hookip_native_abi() == 1);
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

    // Random malformed inputs must never crash (ASan/GS checks C++ bounds).
    std::mt19937 rng(0xC0FFEE);
    bool crashless = true;
    for (int i = 0; i < 3000; ++i) {
        size_t blen = rng() % 260;
        std::vector<unsigned char> b(blen);
        for (auto& x : b) x = (unsigned char)(rng() & 0xff);
        HookipHelloInfo x{};
        hookip_parse_client_hello(b.data(), (uint32_t)b.size(), 1, &x);
    }
    check("random bytes never crash the parser", crashless);

    std::printf("Summary: %s (%d failure(s))\n",
                failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
