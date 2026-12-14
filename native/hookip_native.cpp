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
#include <chrono>
#include <thread>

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

// A FRESH, CHEAP ENTROPY SEED for a new worker thread.
// std::random_device was called once PER THREAD and is an OS CSPRNG /
// RDRAND round trip on Windows; this process runs up to 512 connection
// workers, so that was up to 512 key-establishing syscalls per session
// for split points that only need to be unpredictable to a filter.
static uint64_t hookip_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

static uint32_t hookip_thread_seed() {
    static std::atomic<uint64_t> counter{0};
    const uint64_t now = (uint64_t)std::chrono::high_resolution_clock::
                              now().time_since_epoch().count();
    const uint64_t t = (uint64_t)std::hash<std::thread::id>{}(
                              std::this_thread::get_id());
    const uint64_t tick = counter.fetch_add(1, std::memory_order_relaxed);
    return (uint32_t)hookip_splitmix64(now ^ hookip_splitmix64(
               t ^ (tick * 0x2545F4914F6CDD1Dull)));
}
// THE planner RNG: one instance per thread, seeded cheaply (see
// hookip_thread_seed). Split points must be unpredictable to a filter,
// not cryptographically strong - so no random_device / RDRAND per
// worker thread, and no per-planner duplicate of this state.
static thread_local std::mt19937 g_rng(hookip_thread_seed());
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

// ONE definition of "this parse is usable for planning". It was copied
// into plan_chunks, hookip_fragment_chunk, hookip_plan and
// hookip_plan_load (the last without the total >= 8 floor), so the copies
// could disagree about which hellos get a plan at all.
static bool plan_usable(const HookipHelloInfo& info, uint32_t len) {
    // The Python fallback owns the no-SNI and truncated paths (their
    // emergency splitting is subtle); only accelerate a real SNI hello.
    return info.has_sni != 0 && info.sni_end > info.sni_start &&
           info.sni_end <= info.total && info.total <= len &&
           info.total >= 8;
}

// The configured piece size, clamped exactly once (1..255).
static uint32_t clamp_chunk(uint32_t chunk_size) {
    if (chunk_size < 1) return 1;
    if (chunk_size > 255) return 255;
    return chunk_size;
}

// Chunk-strategy planner. Kept separate from the parser so both languages
// share one bounds-checked implementation and one "no whole SNI" rule.
static int plan_chunks(const HookipHelloInfo& info, const unsigned char* data,
                       uint32_t len, uint32_t chunk_size,
                       uint32_t* offsets, uint32_t* lengths,
                       uint32_t capacity) {
    (void)data;
    if (!offsets || !lengths || capacity == 0) return 0;
    if (!plan_usable(info, len)) return 0;
    const uint32_t n = clamp_chunk(chunk_size);
    const uint32_t total = info.total, s = info.sni_start, e = info.sni_end;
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
    std::vector<std::pair<uint32_t, uint32_t>> safe;
    safe.reserve(plan.size() + 2);
    for (const auto& p : plan) {
        uint32_t a = p.first, b = p.first + p.second;
        if (a <= s && e <= b && p.second > 0) {
            if (e - s < 2) {
                safe.push_back(p);
            } else {
                std::uniform_int_distribution<uint32_t> pick(s + 1, e - 1);
                uint32_t cut = pick(g_rng);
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
    if (!offsets || !lengths || !capacity || !plan_usable(*out, len))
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
    const uint32_t n = clamp_chunk(chunk_size);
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
        uint32_t remain = e - i;
        uint32_t part = pick(g_rng);
        if (part > remain) part = remain;
        // NEVER THE WHOLE HOSTNAME IN ONE PIECE: the comment above has
        // always promised it, but the LAST piece was "the rest of the
        // hostname", so with a configured chunk size >= the hostname
        // length (64, 255 - the compatibility knob) the FIRST piece was
        // the entire name: the plan violated the contract and the Python
        // validator (_parts_keep_sni) threw it away, silently disabling
        // the native fast path for every large chunk size. Cut at a
        // random point INSIDE the hostname instead (never at a fixed one
        // - a deterministic cut is itself a fingerprint).
        if (part == remain && i == s && remain >= 2) {
            part = 1 + (g_rng() % (remain - 1));   // 1 .. remain-1
        }
        if (!add(i, part)) return 1;
        i += part;
    }
    if (!add(e, total - e)) return 1;      // rest of the hello
    if (!add(total, len - total)) return 1; // trailing application bytes
    return (int)(count + 1);           // 1 = parsed; >1 = plan present
}

// --- ONE planner for every strategy ---------------------------------------
// The Python side offers four strategies; the native side only ever planned
// two of them, so 'random' and 'coarse' fell back to Python on EVERY
// connection even with a perfectly healthy DLL, and 'chunk' was hidden
// behind HOOKIP_NATIVE_FRAG=1. Measured cost of that fallback: 'random'
// paid ~70 randint() calls per connection where the whole native decision is
// one call.
//
// Every strategy is mirrored EXACTLY (piece sizes, the no-whole-hostname
// rule, the post-quantum send cap), so a plan from here is interchangeable
// with the Python one; the Python side re-validates it anyway. Offsets and
// lengths are absolute positions in `data`.
HOOKIP_API int hookip_plan_strategy(uint32_t strategy,
                                    const unsigned char* data, uint32_t len,
                                    int allow_partial, uint32_t chunk_size,
                                    HookipHelloInfo* out, uint32_t* offsets,
                                    uint32_t* lengths, uint32_t capacity) {
    if (!data || !out || !offsets || !lengths || capacity == 0) return 0;
    if (!hookip_parse_client_hello(data, len, allow_partial, out)) return 0;
    // ONLY a real SNI hello gets a plan - the same rule as the other
    // planners (plan_usable). The Python strategies own the no-SNI and
    // truncated records: they send a hostname-less hello as ONE piece with
    // its trailing bytes appended, which a plan here would not reproduce,
    // and the parser's "unsplit" choice must stay in one place.
    if (!plan_usable(*out, len)) return 0;
    const uint32_t n = clamp_chunk(chunk_size);
    const uint32_t total = out->total, s = out->sni_start, e = out->sni_end;
    uint32_t count = 0;
    auto add = [&](uint32_t off, uint32_t length) -> bool {
        if (!length) return true;
        if (off > len || length > len - off || count >= capacity) return false;
        offsets[count] = off;
        lengths[count] = length;
        ++count;
        return true;
    };
    // uniform 1..step pieces; inside the hostname the FIRST piece is never
    // the whole name (same rule as the Python planner - with a large
    // configured chunk size that would silently disable the bypass).
    auto add_uniform = [&](uint32_t from, uint32_t to, uint32_t step) -> bool {
        uint32_t i = from;
        while (i < to) {
            const uint32_t remain = to - i;
            uint32_t part = (remain <= step) ? remain : 1 + (g_rng() % step);
            if (i == from && from == s && to == e && part == remain &&
                remain >= 2) {
                part = 1 + (g_rng() % (remain - 1));      // 1 .. remain-1
            }
            if (!add(i, part)) return false;
            i += part;
        }
        return true;
    };
    if (strategy == 2) {                        // random: 1..n through 0..e
        if (!add_uniform(0, e, n)) return 0;
        uint32_t i = e;
        while (i < total) {
            const uint32_t part = (total - i < 1400) ? (total - i) : 1400;
            if (!add(i, part)) return 0;
            i += part;
        }
    } else if (strategy == 3) {                 // coarse: ~1400-byte pieces
        for (uint32_t i = 0; i < total; i += 1400) {
            const uint32_t part = (total - i < 1400) ? (total - i) : 1400;
            if (!add(i, part)) return 0;
        }
    } else if (strategy == 1) {                 // chunk: n pieces, with cap
        if (total / n > 128) {                  // same send cap as plan_chunks
            uint32_t i = 0;
            while (i < s) {
                const uint32_t part = (s - i < 1400) ? (s - i) : 1400;
                if (!add(i, part)) return 0;
                i += part;
            }
            while (i < e) {
                const uint32_t part = (e - i < n) ? (e - i) : n;
                if (!add(i, part)) return 0;
                i += part;
            }
            while (i < total) {
                const uint32_t part = (total - i < 1400) ? (total - i) : 1400;
                if (!add(i, part)) return 0;
                i += part;
            }
        } else {
            for (uint32_t i = 0; i < total; i += n) {
                const uint32_t part = (total - i < n) ? (total - i) : n;
                if (!add(i, part)) return 0;
            }
        }
    } else if (strategy == 0) {                 // smart: hostname in 1..n
        if (!add(0, s)) return 0;
        if (!add_uniform(s, e, n)) return 0;
        if (!add(e, total - e)) return 0;
    } else {
        return 0;
    }
    if (!add(total, len - total)) return 0;     // trailing application bytes
    // THE HARD GUARANTEE, for EVERY strategy: no piece may carry the whole
    // hostname. The loops above still can when n >= its length, so the plan
    // is cut inside the hostname exactly like Python's _ensure_sni_split
    // (random cut point - a fixed one is itself a fingerprint).
    //
    // IN PLACE, ONCE, AT MOST ONE PIECE EXTRA. This used to build a whole
    // second std::vector ("safe") on EVERY plan - a heap allocation plus a
    // copy in, a copy out - even when no piece carried the hostname, which
    // is the normal case. The plan is ordered, so at most one piece spans
    // the hostname: memmove the tail, then write the replacement pieces.
    if (e > s + 1) {
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t a = offsets[i], b = a + lengths[i];
            if (lengths[i] == 0 || !(a <= s && e <= b)) continue;
            if (count >= capacity) return 0;
            const uint32_t cut = s + 1 + (g_rng() % (e - s - 1));
            const uint32_t first_len = cut - a, second_len = b - cut;
            // shift the pieces after i right by one slot (room checked above)
            for (uint32_t j = count; j > i + 1; --j) {
                offsets[j] = offsets[j - 1];
                lengths[j] = lengths[j - 1];
            }
            offsets[i] = a;
            lengths[i] = first_len;
            offsets[i + 1] = cut;
            lengths[i + 1] = second_len;
            count += 1;
            break;                       // ordered plan: nothing else spans it
        }
    }
    return (int)count + 1;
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
    if (!plan_usable(info, len)) return 0;
    // COST-FIRST DECISION IS THE FIRST THING AFTER THE PARSE: under load
    // the app cannot afford the scatter strategy, so the record rides as
    // coarse ~1400-byte segments. No uninitialised locals, no early return
    // that would hand the caller an empty plan.
    //
    // IT MUST STILL SPLIT THE HOSTNAME. This used to emit the whole hello
    // as ONE segment - a plan that carries the complete SNI in a single
    // write, i.e. the bypass silently switched OFF exactly while the
    // machine was busy. "Cost-first" means FEWER pieces, never a piece
    // that hands DPI the name. 1400 bytes keeps that at 1-2 segments for
    // an ordinary hello instead of ~1000 tiny ones.
    const uint32_t total = info.total;
    const uint32_t s = info.sni_start, e = info.sni_end;
    uint32_t count = 0;
    auto add = [&](uint32_t off, uint32_t length) -> bool {
        if (!length) return true;
        if (off > len || length > len - off || count >= capacity) return false;
        offsets[count] = off;
        lengths[count] = length;
        ++count;
        return true;
    };
    if (e > s + 1) {
        // a hostname with at least two bytes: cut it so no single piece can
        // carry it, using the same rule as every other strategy
        const uint32_t cut = s + 1 + (g_rng() % (e - s - 1));
        if (!add(0, cut)) return 0;
        uint32_t i = cut;
        while (i < total) {
            const uint32_t part = (total - i < 1400) ? (total - i) : 1400;
            if (!add(i, part)) return 0;
            i += part;
        }
    } else {
        for (uint32_t i = 0; i < total; i += 1400) {
            const uint32_t part = (total - i < 1400) ? (total - i) : 1400;
            if (!add(i, part)) return 0;
        }
    }
    if (!add(total, len - total)) return 0;    // trailing application bytes
    return (int)count + 1;        // parsed + plan
}

// ---- SELF-TEST -----------------------------------------------------------
// A loadable DLL that is DAMAGED, or a DIFFERENT project's DLL that happens
// to expose the same ABI, passes a symbol check and then silently returns
// garbage plans. This runs the parser, the planner and the ease curve
// against a built-in ClientHello (no allocation, no I/O) so Python can
// refuse a broken helper instead of trusting it.
namespace {

// One server_name entry, or the ZERO-LENGTH sentinel when host_len == 0.
static size_t build_selftest_hello(unsigned char* out, size_t cap,
                                   size_t host_len) {
    const size_t ext_payload = 5 + host_len;   // list(2)+type(1)+len(2)+host
    const size_t body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + 4 + ext_payload;
    const size_t total = 5 + 4 + body;
    if (cap < total) return 0;
    size_t p = 0;
    out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
    out[p++] = (unsigned char)((4 + body) >> 8);
    out[p++] = (unsigned char)((4 + body) & 0xFF);
    out[p++] = 0x01;
    out[p++] = (unsigned char)(body >> 16);
    out[p++] = (unsigned char)((body >> 8) & 0xFF);
    out[p++] = (unsigned char)(body & 0xFF);
    out[p++] = 0x03; out[p++] = 0x03;
    for (int i = 0; i < 32; ++i) out[p++] = (unsigned char)(0x40 + i);
    out[p++] = 0x00;
    out[p++] = 0x00; out[p++] = 0x02;
    out[p++] = 0x13; out[p++] = 0x01;
    out[p++] = 0x01; out[p++] = 0x00;
    const size_t ext_len = 4 + ext_payload;
    out[p++] = (unsigned char)(ext_len >> 8);
    out[p++] = (unsigned char)(ext_len & 0xFF);
    out[p++] = 0x00; out[p++] = 0x00;
    out[p++] = (unsigned char)(ext_payload >> 8);
    out[p++] = (unsigned char)(ext_payload & 0xFF);
    out[p++] = 0x00; out[p++] = (unsigned char)((3 + host_len) & 0xFF);
    out[p++] = 0x00;
    out[p++] = (unsigned char)(host_len >> 8);
    out[p++] = (unsigned char)(host_len & 0xFF);
    for (size_t i = 0; i < host_len; ++i)
        out[p++] = (unsigned char)(97 + (int)(i % 26));
    return p;
}

}  // namespace

HOOKIP_API int hookip_selftest(void) {
    unsigned char buf[512];
    HookipHelloInfo info{};
    uint32_t offs[64]{};
    uint32_t lens[64]{};

    const size_t n = build_selftest_hello(buf, sizeof(buf), 16);
    if (!n) return 11;
    if (hookip_parse_client_hello(buf, (uint32_t)n, 0, &info) != 1) return 12;
    if (!info.has_sni || info.sni_end - info.sni_start != 16) return 13;
    if (info.total != n) return 14;
    for (uint32_t i = 0; i < 16; ++i)
        if (buf[info.sni_start + i] != (unsigned char)(97 + (int)(i % 26)))
            return 15;

    const int got = hookip_plan(0, buf, (uint32_t)n, 0, 2, &info,
                                offs, lens, 64);
    if (got < 2) return 16;
    uint32_t pos = 0;
    const int parts = got - 1;
    for (int i = 0; i < parts; ++i) {
        if (lens[i] == 0 || offs[i] != pos || offs[i] + lens[i] > n)
            return 18;
        if (offs[i] <= info.sni_start && offs[i] + lens[i] >= info.sni_end)
            return 19;
        pos = offs[i] + lens[i];
    }
    if (pos != n) return 20;

    const size_t z = build_selftest_hello(buf, sizeof(buf), 0);
    if (!z) return 21;
    HookipHelloInfo zinfo{};
    if (hookip_parse_client_hello(buf, (uint32_t)z, 0, &zinfo) != 1) return 22;
    if (!zinfo.has_sni || zinfo.sni_start != zinfo.sni_end) return 23;

    if (hookip_spring01(0.0) < -1e-9 || hookip_spring01(0.0) > 1e-9) return 24;
    if (hookip_spring01(1.0) < 1.0 - 1e-9 || hookip_spring01(1.0) > 1.0 + 1e-9)
        return 25;

    // GIL-FREE COPY: the one path that writes into a CALLER buffer. A
    // build where this copies the wrong bytes (or overruns) would pass
    // every check above, so the reassembled chunks are compared byte for
    // byte with the original hello.
    {
        // `buf` now holds the ZERO-length-SNI hello from the check above;
        // rebuild the 16-byte one so the plan and the bytes agree.
        if (!build_selftest_hello(buf, sizeof(buf), 16)) return 26;
        // PARSE THE REBUILT RECORD, not the previous `info`: the zero-length
        // hello from the check above left sni_start == sni_end, so this
        // guard read a STALE struct (0 != 16) and always returned 26 -
        // the whole GIL-free copy check below (31..33) never ran, and a
        // damaged hookip_split_copy went unnoticed by the self-test.
        HookipHelloInfo finfo{};
        if (hookip_parse_client_hello(buf, (uint32_t)n, 0, &finfo) != 1)
            return 26;
        if (!finfo.has_sni || (finfo.sni_end - finfo.sni_start) != 16)
            return 26;
        unsigned char out[512];
        uint32_t opos[64]{};
        uint32_t olen[64]{};
        // RE-PLAN THE REBUILT RECORD: `offs`/`lens`/`parts` above were
        // computed for the zero-length-SNI hello, so copying through them
        // would validate a plan for the wrong record (and once did).
        const int cparts = hookip_plan(1, buf, (uint32_t)n, 0, 2, &finfo,
                                       offs, lens, 64) - 1;
        if (cparts <= 0) return 26;
        const uint32_t copied = hookip_split_copy(
            buf, (uint32_t)n, offs, lens, (uint32_t)cparts, out,
            (uint32_t)sizeof(out), opos, olen);
        if (copied != n) return 26;
        uint32_t seen = 0;
        for (int i = 0; i < cparts; ++i) {
            if (opos[i] != seen || olen[i] != lens[i]) return 27;
            if (olen[i] > copied || seen > copied - olen[i]) return 28;
            // the plan is contiguous, so the copy MUST reproduce the record
            if (std::memcmp(out + opos[i], buf + offs[i], olen[i]) != 0)
                return 29;
            seen += olen[i];
        }
        if (seen != copied) return 30;
        // a plan that is out of bounds or empty is REFUSED, not attempted
        uint32_t bad_off[2] = {0u, 0u};
        uint32_t bad_len[2] = {0u, 0u};
        if (hookip_split_copy(buf, (uint32_t)n, bad_off, bad_len, 2, out,
                              (uint32_t)sizeof(out), opos, olen) != 0)
            return 31;
        bad_off[0] = (uint32_t)n;
        bad_len[0] = 8u;                      // starts at the end: refused
        if (hookip_split_copy(buf, (uint32_t)n, bad_off, bad_len, 1, out,
                              (uint32_t)sizeof(out), opos, olen) != 0)
            return 32;
        // a destination smaller than the plan must be refused too
        if (hookip_split_copy(buf, (uint32_t)n, offs, lens, (uint32_t)parts,
                              out, 4u, opos, olen) != 0)
            return 33;
    }

    // TRUNCATED INPUT: the parser must reject, not read past the buffer.
    {
        HookipHelloInfo ti{};
        if (hookip_parse_client_hello(buf, 3u, 0, &ti) != 0) return 34;
        if (hookip_parse_client_hello(buf, (uint32_t)n - 1u, 0, &ti) != 0)
            return 35;
        if (hookip_parse_client_hello(nullptr, 0u, 0, &ti) != 0) return 36;
        // an over-declared record length is not a ClientHello
        unsigned char bogus[8] = {0x16, 0x03, 0x01, 0xFF, 0xFF, 0x01, 0, 0};
        if (hookip_parse_client_hello(bogus, 8u, 0, &ti) != 0) return 37;
    }

    // EVERY STRATEGY through the combined planner: the entry point the app
    // actually uses for smart/chunk/random/coarse. The old self-test only
    // exercised hookip_plan (0 and 1), so a damaged random/coarse planner
    // would have been served to every connection while this returned 0.
    // The invariants are the ones the Python side re-checks: contiguous
    // pieces covering the record exactly, and NO piece carrying the whole
    // hostname.
    {
        if (!build_selftest_hello(buf, sizeof(buf), 16)) return 38;
        HookipHelloInfo sinfo{};
        for (uint32_t strat = 0; strat <= 3; ++strat) {
            const int rc = hookip_plan_strategy(strat, buf, (uint32_t)n, 0,
                                                2, &sinfo, offs, lens, 64);
            if (rc < 2) return 39;              // parsed + at least one piece
            uint32_t p = 0;
            for (int i = 0; i < rc - 1; ++i) {
                if (lens[i] == 0 || offs[i] != p || offs[i] + lens[i] > n)
                    return 40;                   // gap, overlap or overrun
                if (offs[i] <= sinfo.sni_start &&
                    offs[i] + lens[i] >= sinfo.sni_end)
                    return 41;                  // whole hostname in one piece
                p = offs[i] + lens[i];
            }
            if (p != n) return 42;              // lossless: exactly the record
        }
        // a strategy the API does not define must be refused, not guessed
        if (hookip_plan_strategy(9, buf, (uint32_t)n, 0, 2, &sinfo,
                                  offs, lens, 64) != 0)
            return 43;
    }
    return 0;
}
