// HookIP native ClientHello parser.
// Hot-path parser shared with the Python fallback. Keep the ABI in sync with
// hookip/native.py; the Python wrapper falls back to tlsfrag.py on any
// rejection or missing DLL.
#include "hookip_native.h"
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <vector>
#include <random>

#include <atomic>
#include <cstring>

// --- GIL-free hot path -----------------------------------------------------
HOOKIP_API uint32_t hookip_split_copy(const unsigned char* data, uint32_t len,
                                      const uint32_t* offsets,
                                      const uint32_t* lengths, uint32_t count,
                                      unsigned char* out, uint32_t cap,
                                      uint32_t* out_offsets,
                                      uint32_t* out_lengths) {
    if (!data || !offsets || !lengths || !out || !out_offsets ||
        !out_lengths || count == 0 || cap == 0)
        return 0;
    // Disjoint, ordered, in-bounds - otherwise the caller keeps Python.
    uint32_t pos = 0, total = 0, prev_end = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t off = offsets[i], ln = lengths[i];
        if (ln == 0 || off < prev_end || off > len || ln > len - off)
            return 0;
        if (total > cap || ln > cap - total) return 0;
        std::memcpy(out + total, data + off, ln);
        out_offsets[i] = pos;
        out_lengths[i] = ln;
        total += ln;
        pos += ln;
        prev_end = off + ln;
    }
    return total;
}

HOOKIP_API uint32_t hookip_native_abi(void) {
    return 1;
}

HOOKIP_API double hookip_spring01(double t) {
    if (t <= 0.0) return 0.0;
    if (t >= 1.0) return 1.0;
    // Critically damped spring: no alpha overshoot (which would be
    // clipped) but a fast, smooth settle. Keep in sync with native.py.
    const double x = 8.0 * t;
    double v = 1.0 - (1.0 + x) * std::exp(-x);
    if (v < 0.0) v = 0.0;
    if (v > 1.0) v = 1.0;
    return v;
}

static inline uint16_t be16(const unsigned char* p) {
    return (uint16_t)((uint16_t)p[0] << 8 | (uint16_t)p[1]);
}

static inline bool fits(size_t p, size_t n, size_t end) {
    return p <= end && n <= end - p;
}

HOOKIP_API int hookip_parse_client_hello(
    const unsigned char* data, uint32_t len, int allow_partial,
    HookipHelloInfo* out) {
    if (!data || !out) return 0;
    out->total = 0;
    out->sni_start = 0;
    out->sni_end = 0;
    out->has_sni = 0;

    if (len < 5 || data[0] != 0x16) return 0;
    uint32_t reclen = be16(data + 3);
    if (reclen == 0) return 0;
    uint32_t total = 5u + reclen;
    if (total > len) {
        if (!allow_partial || len < 6) return 0;
        total = len;
    }
    uint32_t blen = total - 5u;
    const unsigned char* body = data + 5;
    if (blen < 1 || body[0] != 0x01) return 0;

    uint32_t p = 4;
    if (!fits(p, 2, blen)) return 0;
    p += 2;
    if (!fits(p, 32, blen)) return 0;
    p += 32;
    if (!fits(p, 1, blen)) return 0;
    uint32_t slen = body[p++];
    if (!fits(p, slen, blen)) return 0;
    p += slen;
    if (!fits(p, 2, blen)) return 0;
    uint32_t clen = be16(body + p);
    p += 2;
    if (!fits(p, clen, blen)) return 0;
    p += clen;
    if (!fits(p, 1, blen)) return 0;
    uint32_t comp = body[p++];
    if (!fits(p, comp, blen)) return 0;
    p += comp;
    if (!fits(p, 2, blen)) return 0;
    uint32_t ext_total = be16(body + p);
    p += 2;
    if (p > blen) return 0;
    uint32_t ext_end = p + ext_total;
    if (ext_end > blen) ext_end = blen;

    int has_sni = 0;
    uint32_t sni_start = 0, sni_end = 0;
    while (p + 4 <= ext_end) {
        uint16_t etype = be16(body + p);
        uint16_t elen = be16(body + p + 2);
        p += 4;
        if (p + elen > ext_end) break;  // malformed extension tail
        if (etype == 0 && !has_sni && elen >= 5) {
            uint32_t q = p + 2;                  // skip server_name_list len
            uint32_t list_len = be16(body + p);
            uint32_t list_end = q + list_len;
            if (list_end > p + elen) list_end = p + elen;
            while (q + 3 <= list_end) {
                uint8_t etype2 = body[q];
                uint32_t nlen = be16(body + q + 1);
                if (q + 3 + nlen > list_end) break;
                if (etype2 == 0) {
                    sni_start = 5u + q + 3u;
                    sni_end = sni_start + nlen;
                    has_sni = 1;
                    break;
                }
                q += 3 + nlen;
            }
        }
        p += elen;
    }
    out->total = total;
    out->sni_start = sni_start;
    out->sni_end = sni_end;
    out->has_sni = has_sni;
    return 1;
}

// Chunk-strategy planner. Kept separate from the parser so both languages
// share one bounds-checked implementation and one "no whole SNI" rule.
static int plan_chunks(const HookipHelloInfo& info, const unsigned char* data,
                       uint32_t len, uint32_t chunk_size,
                       uint32_t* offsets, uint32_t* lengths,
                       uint32_t capacity) {
    (void)data;
    (void)chunk_size;                // clamped above (1..255)
    if (!offsets || !lengths || capacity == 0) return 0;
    // The Python fallback owns the no-SNI and truncated paths (their
    // emergency splitting is subtle); only accelerate a real SNI hello.
    if (!info.has_sni || info.sni_end <= info.sni_start ||
        info.sni_end > info.total || info.total > len)
        return 0;
    uint32_t n = chunk_size;
    if (n < 1) n = 1;
    if (n > 255) n = 255;
    uint32_t total = info.total, s = info.sni_start, e = info.sni_end;
    std::vector<std::pair<uint32_t, uint32_t>> plan;
    plan.reserve((size_t)(total / n) + 4);
    auto add = [&](uint32_t off, uint32_t length) -> bool {
        if (!length) return true;
        if (off > total || length > total - off) return false;
        plan.emplace_back(off, length);
        return true;
    };
    if (total / n > 128) {                 // same post-quantum send cap
        uint32_t i = 0;
        while (i < s) {
            uint32_t part = (s - i < 1400) ? (s - i) : 1400;
            if (!add(i, part)) return 0;
            i += part;
        }
        while (i < e) {
            uint32_t part = (e - i < n) ? (e - i) : n;
            if (!add(i, part)) return 0;
            i += part;
        }
        while (i < total) {
            uint32_t part = (total - i < 1400) ? (total - i) : 1400;
            if (!add(i, part)) return 0;
            i += part;
        }
    } else {
        for (uint32_t i = 0; i < total; i += n) {
            uint32_t part = (total - i < n) ? (total - i) : n;
            if (!add(i, part)) return 0;
        }
    }
    // Guarantee no single segment carries the whole hostname. Python uses
    // random split points; the C++ path does too (fingerprint diversity).
    static thread_local std::mt19937 rng(std::random_device{}());
    std::vector<std::pair<uint32_t, uint32_t>> safe;
    safe.reserve(plan.size() + 2);
    for (const auto& p : plan) {
        uint32_t a = p.first, b = p.first + p.second;
        if (a <= s && e <= b && p.second > 0) {
            if (e - s < 2) {
                safe.push_back(p);
            } else {
                std::uniform_int_distribution<uint32_t> pick(s + 1, e - 1);
                uint32_t cut = pick(rng);
                safe.emplace_back(a, cut - a);
                safe.emplace_back(cut, b - cut);
            }
        } else {
            safe.push_back(p);
        }
    }
    // Trailing TLS/application bytes ride as one final chunk, as in Python.
    if (total < len) safe.emplace_back(total, len - total);
    if (safe.empty() || safe.size() > capacity) return 0;
    for (size_t i = 0; i < safe.size(); ++i) {
        offsets[i] = safe[i].first;
        lengths[i] = safe[i].second;
    }
    return (int)safe.size();
}

// Public chunk planner: parse, then plan (kept for compatibility).
HOOKIP_API int hookip_fragment_chunk(
    const unsigned char* data, uint32_t len, uint32_t chunk_size,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity) {
    if (!data || !offsets || !lengths || capacity == 0) return 0;
    HookipHelloInfo info{};
    if (!hookip_parse_client_hello(data, len, 0, &info)) return 0;
    // The Python fallback owns the no-SNI and truncated paths (their
    // emergency splitting is subtle); only accelerate a real SNI hello.
    if (!info.has_sni || info.sni_end <= info.sni_start ||
        info.sni_end > info.total || info.total > len)
        return 0;
    return plan_chunks(info, data, len, chunk_size, offsets, lengths,
                       capacity);
}

// ONE boundary crossing for the whole per-connection decision: parse the
// hello and plan the "smart" strategy (one hostname-free chunk for the
// DPI-visible part plus the remainder). Returns 1 and fills `out`; the
// chunk count is 0 when no plan could be produced (the caller then uses
// the parse result only).
HOOKIP_API int hookip_plan(
    uint32_t strategy, const unsigned char* data, uint32_t len,
    int allow_partial, uint32_t chunk_size, HookipHelloInfo* out,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity) {
    if (!data || !out) return 0;
    if (!hookip_parse_client_hello(data, len, allow_partial, out)) return 0;
    if (!offsets || !lengths || !capacity || !out->has_sni ||
        out->sni_end <= out->sni_start || out->sni_end > out->total ||
        out->total > len || out->total < 8)
        return 1;                       // parsed, no plan
    if (strategy == 1) {                // explicit chunk_size plan
        const int rc = plan_chunks(*out, data, len, chunk_size, offsets,
                                    lengths, capacity);
        return rc > 0 ? rc + 1 : 1;
    }
    if (strategy != 0) return 1;
    const uint32_t total = out->total, s = out->sni_start, e = out->sni_end;
    // MIRROR THE PYTHON "smart" STRATEGY: pre-SNI bytes stay together, the
    // HOSTNAME ITSELF is sent in 1..n byte pieces (never one whole piece),
    // then the rest of the record rides in coarse segments. The old
    // two-piece cut was faster but not the same strategy: a test that
    // requires a <= n byte SNI piece (and the anti-fingerprint shape)
    // failed intermittently. Same contract, one native call.
    uint32_t n = chunk_size;
    if (n < 1) n = 1;
    if (n > 255) n = 255;
    static thread_local std::mt19937 rng_s(std::random_device{}());
    uint32_t count = 0;
    auto add = [&](uint32_t off, uint32_t length) -> bool {
        if (!length) return true;
        if (off > len || length > len - off || count >= capacity) return false;
        offsets[count] = off;
        lengths[count] = length;
        ++count;
        return true;
    };
    if (!add(0, s)) return 1;
    uint32_t i = s;
    std::uniform_int_distribution<uint32_t> pick(1, n);
    while (i < e) {
        uint32_t part = pick(rng_s);
        if (part > e - i) part = e - i;
        if (!add(i, part)) return 1;
        i += part;
    }
    if (!add(e, total - e)) return 1;      // rest of the hello
    if (!add(total, len - total)) return 1; // trailing application bytes
    return (int)(count + 1);           // 1 = parsed; >1 = plan present
}

// --- adaptive load mirror -------------------------------------------------
// The app measures its own CPU/RAM share (Python owns the OS queries) and
// stores the verdict here, so the native planner and the UI agree on what
// "loaded" means without a syscall in the hot path.
static std::atomic<int> g_load_level{0};

HOOKIP_API int hookip_set_load(int level) {
    if (level < 0) level = 0;
    if (level > 2) level = 2;
    g_load_level.store(level, std::memory_order_relaxed);
    return level;
}

HOOKIP_API int hookip_load_level(void) {
    return g_load_level.load(std::memory_order_relaxed);
}

// `_Unreferenced_parameter_` is the MSVC warning C4100; without it the
// build log carried a warning for a parameter the API keeps on purpose.
HOOKIP_API int hookip_plan_load(const unsigned char* data, uint32_t len,
                                 uint32_t chunk_size, uint32_t* offsets,
                                 uint32_t* lengths, uint32_t capacity) {
    (void)chunk_size;
    if (!data || !offsets || !lengths || !capacity) return 0;
    if (g_load_level.load(std::memory_order_relaxed) < 2) return 0;
    HookipHelloInfo info{};
    if (!hookip_parse_client_hello(data, len, 0, &info)) return 0;
    if (!info.has_sni || info.sni_end <= info.sni_start ||
        info.sni_end > info.total || info.total > len)
        return 0;
    // COST-FIRST DECISION IS THE FIRST THING AFTER THE PARSE: under load
    // the app cannot afford the scatter strategy, so the record rides as
    // one (or two) segments. No uninitialised locals, no early return
    // that would hand the caller an empty plan.
    const uint32_t total = info.total;
    // cost-first: the hello rides as ONE segment (plus the trailing
    // application bytes, if any) - no scatter, no RNG, no allocation.
    uint32_t count = 1;
    offsets[0] = 0;
    lengths[0] = total;
    if (total < len) {
        if (capacity < 2) return 1;
        offsets[1] = total;
        lengths[1] = len - total;
        count = 2;
    }
    return (int)(count + 1);        // parsed + plan
}


