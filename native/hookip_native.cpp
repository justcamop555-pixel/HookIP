// HookIP native ClientHello parser.
// Hot-path parser shared with the Python fallback. Keep the ABI in sync with
// hookip/native.py; the Python wrapper falls back to tlsfrag.py on any
// rejection or missing DLL.
#include "hookip_native.h"
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <random>

#include <atomic>
#include <cstring>
#include <chrono>
#include <thread>

// The resize preview uses the real Win32 / Direct2D / DirectWrite SDK types.
// <windows.h> is kept as lean as possible (WIN32_LEAN_AND_MEAN, NOMINMAX) and
// placed AFTER the C++ standard headers so the std::min / std::max macros
// never exist. Every D2D / DirectWrite function is reached through
// LoadLibrary + GetProcAddress (no d2d1.lib / dwrite.lib on the link line),
// so the reference DLL still links and loads on a machine without them.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>
// rpcndr.h (reached through the SDK headers) can define `small` as a macro
// for `char`; undefine it right AFTER the SDK headers so the self-test's
// local buffer named `small` below is never mangled by it.
#ifdef small
#undef small
#endif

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

// WHICH IMPLEMENTATION THIS DLL IS (see the header): the Rust port answers
// 2, this C++ build answers 1. The Python bridge reports it and the self-test
// checks it, so a helper from the wrong build is named rather than guessed at.
// HOOKIP_EXPECT_IMPL lets ONE source file be compiled for both sides of the
// cross-language parity build: the test exe that links the Rust DLL is
// compiled with /DHOOKIP_EXPECT_IMPL=2 so the self-test code linked from
// this file states the identity of the DLL it is linked against.
#ifndef HOOKIP_EXPECT_IMPL
#define HOOKIP_EXPECT_IMPL HOOKIP_IMPL_CPP
#endif
HOOKIP_API int hookip_native_impl(void) {
    return HOOKIP_EXPECT_IMPL;
}

HOOKIP_API double hookip_spring01(double t) {
    // NaN CLAMPS TO 0, LIKE EVERY NON-POSITIVE VALUE. `t <= 0.0` is FALSE
    // for NaN, so a NaN used to pass both guards, run through the formula
    // and come back as NaN - an out-of-range alpha on the one path that
    // feeds a colour byte. `!(t > 0.0)` is the idiom clamp01() already uses
    // and it catches NaN; the Rust build was fixed to match (the two must
    // answer bit-identically).
    if (!(t > 0.0)) return 0.0;
    if (t >= 1.0) return 1.0;
    // Critically damped spring: no alpha overshoot (which would be
    // clipped) but a fast, smooth settle. Keep in sync with native.py.
    const double x = 8.0 * t;
    double v = 1.0 - (1.0 + x) * std::exp(-x);
    if (!(v > 0.0)) v = 0.0;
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
// into every planner, so the copies could disagree about which hellos get
// a plan at all.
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

// --- hardware tier (the MACHINE's CPU/RAM profile) -------------------------
// NOT the runtime load level: the two are opposite ideas sharing the numbers
// 0..2 (a hot load = no room; a strong tier = room to spare), which is why
// they are two atomics. Set once at startup from the perf profile.
// Declared early because the planner helpers below read it.
#define HOOKIP_COARSE_PIECE 1400u
static std::atomic<int> g_hw_tier{1};   // 1 = mid, the no-scaling default

// The cost-first piece size for each tier: a weak machine writes fewer,
// larger pieces (2048 bytes); mid/strong keep the measured 1400 default.
static inline uint32_t coarse_piece_for_tier(int tier) {
    return (tier == 0) ? 2048u : (uint32_t)HOOKIP_COARSE_PIECE;
}

// THE PIECE FLOOR FOR A WEAK MACHINE: the scatter strategies draw 1..n
// pieces, one send() each. On a weak tier the draw is widened to at least 4
// so the piece count drops without changing the no-whole-hostname rule.
// MID AND STRONG ARE UNTOUCHED (the user's configured size is used exactly).
static inline uint32_t tier_chunk_floor(uint32_t n) {
    const uint32_t WEAK_MIN_CHUNK = 4u;
    if (g_hw_tier.load(std::memory_order_relaxed) == 0 && n < WEAK_MIN_CHUNK)
        return WEAK_MIN_CHUNK;
    return n;
}

// THE ONE bounds-checked append. It used to be a private lambda copied into
// every planner (hookip_plan_strategy, plan_chunk_pieces, hookip_plan_load) -
// three copies of the same three guards that could drift apart, leaving one
// planner willing to emit a piece the others reject. A zero-length piece is
// skipped (not an error); everything else is bounds- and capacity-checked
// against the ORIGINAL buffer length, never against the record length.
static bool add_piece(uint32_t off, uint32_t length, uint32_t len,
                      uint32_t* offsets, uint32_t* lengths, uint32_t& count,
                      uint32_t capacity) {
    if (!length) return true;
    if (off > len || length > len - off || count >= capacity) return false;
    offsets[count] = off;
    lengths[count] = length;
    ++count;
    return true;
}

// THE ONE "~1400-byte pieces" walk. Appears in three planners (the chunk
// planner's post-quantum branches, the coarse strategy, the under-load
// planner) with the same geometry: fixed-size pieces from `from` up to `to`,
// the last one short. `from`/`to` are absolute offsets in the record.
// (`HOOKIP_COARSE_PIECE` is defined above, with the tier helpers.)
static bool add_coarse_sized(uint32_t from, uint32_t to, uint32_t piece,
                             uint32_t len, uint32_t* offsets,
                             uint32_t* lengths, uint32_t& count,
                             uint32_t capacity) {
    const uint32_t step = piece ? piece : HOOKIP_COARSE_PIECE;
    uint32_t i = from;
    while (i < to) {
        const uint32_t remain = to - i;
        const uint32_t part = (remain < step) ? remain : step;
        if (!add_piece(i, part, len, offsets, lengths, count, capacity))
            return false;
        i += part;
    }
    return true;
}

static bool add_coarse(uint32_t from, uint32_t to, uint32_t len,
                       uint32_t* offsets, uint32_t* lengths, uint32_t& count,
                       uint32_t capacity) {
    return add_coarse_sized(from, to, (uint32_t)HOOKIP_COARSE_PIECE, len,
                            offsets, lengths, count, capacity);
}

// The trailing bytes AFTER the record ride as one final piece, as in
// Python. The COMBINED planners (hookip_plan, hookip_plan_strategy) add
// it themselves in their single `add(total, len - total)` step, and the
// chunk planner deliberately does not (it reports only what it planned -
// see hookip_fragment_chunk). There is no separate helper any more: the
// one that lived here had no caller and the build treats warnings as
// errors.

// THE HARD GUARANTEE, for EVERY strategy: no piece may carry the whole
// hostname. The plan is cut inside the hostname exactly like Python's
// _ensure_sni_split (a random cut point - a fixed one is itself a
// fingerprint).
//
// IN PLACE, ONCE, AT MOST ONE PIECE EXTRA. This used to build a whole
// second std::vector ("safe") on EVERY plan - a heap allocation plus a
// copy in, a copy out - even when no piece carried the hostname, which
// is the normal case. The plan is ordered, so at most one piece spans
// the hostname: memmove the tail, then write the replacement pieces.
static bool cut_hostname(uint32_t& count, uint32_t* offsets, uint32_t* lengths,
                         uint32_t s, uint32_t e, uint32_t capacity) {
    if (e <= s + 1) return true;      // a 1-byte hostname cannot be split
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t a = offsets[i], b = a + lengths[i];
        if (lengths[i] == 0 || !(a <= s && e <= b)) continue;
        if (count >= capacity) return false;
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
        return true;                  // ordered plan: nothing else spans it
    }
    return true;
}

// Chunk-strategy planner: uniform pieces of the configured size, or -
// for a post-quantum hello with more than 128 of them - coarse pieces
// outside the hostname and configured-size pieces inside it.
//
// ONE implementation. hookip_fragment_chunk, hookip_plan (strategy 1) and
// hookip_plan_strategy (strategy 1) all call this: they used to carry
// their own copies, so the three entry points could disagree about the
// shape of the plan, and the copy in the old chunk planner built a second
// std::vector on every call. Kept separate from the parser so both
// languages share one bounds-checked implementation and one
// "no whole SNI" rule.
static int plan_chunk_pieces(const HookipHelloInfo& info, uint32_t len,
                             uint32_t chunk_size, uint32_t* offsets,
                             uint32_t* lengths, uint32_t capacity) {
    if (!offsets || !lengths || capacity == 0) return 0;
    if (!plan_usable(info, len)) return 0;
    const uint32_t n = clamp_chunk(chunk_size);
    const uint32_t total = info.total, s = info.sni_start, e = info.sni_end;
    // CLIP THE HOSTNAME TO THE RECORD. These offsets come from the
    // extension table and are used as loop bounds below; a hello that
    // announces its record shorter than its extensions place them (or a
    // parser run against a padded buffer) could make `s` or `e` exceed
    // `total`, and the "coarse outside / fine inside" split then stops
    // short. Measured: a hello with 14 bytes after the record tiled to
    // 277 of 291 through the COMPATIBILITY entry point because its
    // trailing append was removed and this path had counted on it.
    // Clamping is safe whatever the cause: it can only make the
    // hostname range fit the bytes that exist.
    uint32_t hi_e = (e > total) ? total : e;
    uint32_t lo_s = (s > hi_e) ? hi_e : s;
    uint32_t count = 0;
    if (total / n > 128) {                 // same post-quantum send cap
        // coarse outside the hostname, configured-size pieces inside it
        if (!add_coarse(0, lo_s, len, offsets, lengths, count, capacity))
            return 0;
        uint32_t i = lo_s;
        while (i < hi_e) {
            const uint32_t part = (hi_e - i < n) ? (hi_e - i) : n;
            if (!add_piece(i, part, len, offsets, lengths, count, capacity))
                return 0;
            i += part;
        }
        if (!add_coarse(i, total, len, offsets, lengths, count, capacity))
            return 0;
    } else {
        // Advance by `part`, never by `n`: `i += n` can wrap past UINT32_MAX
        // on a record near 4 GiB (and spin forever), the Rust planner already
        // walks by `part`.
        uint32_t i = 0;
        while (i < total) {
            const uint32_t part = (total - i < n) ? (total - i) : n;
            if (!add_piece(i, part, len, offsets, lengths, count, capacity))
                return 0;
            i += part;
        }
    }
    return (int)count;
}

// Public chunk planner: parse, then plan (kept for compatibility).
HOOKIP_API int hookip_fragment_chunk(
    const unsigned char* data, uint32_t len, uint32_t chunk_size,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity) {
    if (!data || !offsets || !lengths || capacity == 0) return 0;
    HookipHelloInfo info{};
    if (!hookip_parse_client_hello(data, len, 0, &info)) return 0;
    // THE TIER FLOOR BELONGS TO EVERY CHUNK ENTRY POINT: hookip_plan(1) and
    // hookip_plan_strategy(1) widen a tiny chunk to 4 bytes on a weak
    // machine; this compatibility entry point is the same "chunk" strategy
    // and must produce the same plan.
    uint32_t count = (uint32_t)plan_chunk_pieces(
        info, len, tier_chunk_floor(clamp_chunk(chunk_size)), offsets, lengths,
        capacity);
    if (count == 0) return 0;
    // THE TRAILING BYTES ARE PART OF *THIS* ENTRY POINT'S CONTRACT ("writes
    // absolute byte offsets and lengths; returns the number of chunks" -
    // the caller sends them all). It used to append them and then report
    // the count from BEFORE that append, so the last piece was written but
    // never counted: every record lost its tail (measured, 277 of 291
    // bytes tiled). The shared planner deliberately stops at the record,
    // because the COMBINED entry points add the tail themselves and a
    // second copy there is a duplicate piece - which their own
    // losslessness check rejects. One adder each, and the count always
    // matches what was written.
    if (info.total < len) {
        if (count >= capacity) return 0;
        offsets[count] = info.total;
        lengths[count] = len - info.total;
        ++count;
    }
    if (!cut_hostname(count, offsets, lengths, info.sni_start, info.sni_end,
                      capacity))
        return 0;
    return (int)count;
}

// ONE boundary crossing for the whole per-connection decision: parse the
// hello and plan the "smart" strategy (one hostname-free chunk for the
// DPI-visible part plus the remainder). Returns 1 and fills `out`; the
// chunk count is 0 when no plan could be produced (the caller then uses
// the parse result only).
//
// THE COMPATIBILITY ENTRY POINT: it used to carry its OWN copies of the
// smart and chunk plans, so it could disagree with hookip_plan_strategy -
// the entry point the app actually uses - about the shape of the first
// flight. It now DELEGATES, and keeps only its own return convention
// (1 = "parsed, no plan", which hookip_plan_strategy answers as 0).
HOOKIP_API int hookip_plan(
    uint32_t strategy, const unsigned char* data, uint32_t len,
    int allow_partial, uint32_t chunk_size, HookipHelloInfo* out,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity) {
    if (!data || !out) return 0;
    if (!hookip_parse_client_hello(data, len, allow_partial, out)) return 0;
    if (!offsets || !lengths || !capacity || !plan_usable(*out, len))
        return 1;                       // parsed, no plan
    if (strategy != 0 && strategy != 1) return 1;
    const int rc = hookip_plan_strategy(strategy, data, len, allow_partial,
                                        chunk_size, out, offsets, lengths,
                                        capacity);
    if (rc < 2) return 1;               // parsed, no plan
    return rc;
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
    //
    // THIS IS A DECLINE, NOT A REJECTION. `out` was filled by the parse
    // above, so the caller can tell the two apart: a record the parser
    // could not read leaves `has_sni == 0` with `total == 0`, while this
    // path leaves a VALID parse behind. The Python bridge used to report
    // every 0 as "rejected the record", which is what a parse failure
    // means - so an ordinary no-SNI hello (IP-literal hosts, ECH-only
    // clients, a zero-length host_name) was counted as a broken record on
    // every connection. The bridge now reads `total` to choose its kind.
    if (!plan_usable(*out, len)) return 0;
    const uint32_t n = tier_chunk_floor(clamp_chunk(chunk_size));
    const uint32_t total = out->total, s = out->sni_start, e = out->sni_end;
    uint32_t count = 0;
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
            if (!add_piece(i, part, len, offsets, lengths, count, capacity))
                return false;
            i += part;
        }
        return true;
    };
    if (strategy == 2) {                        // random: 1..n through 0..e
        if (!add_uniform(0, e, n)) return 0;
        if (!add_coarse(e, total, len, offsets, lengths, count, capacity))
            return 0;
    } else if (strategy == 3) {                 // coarse: ~1400-byte pieces
        if (!add_coarse(0, total, len, offsets, lengths, count, capacity))
            return 0;
    } else if (strategy == 1) {                 // chunk: n pieces, with cap
        // THE SAME chunk planner the old entry point uses (one
        // implementation, one shape - they used to be two copies).
        const int rc = plan_chunk_pieces(*out, len, n, offsets, lengths,
                                         capacity);
        if (rc <= 0) return 0;
        count = (uint32_t)rc;
    } else if (strategy == 0) {                 // smart: hostname in 1..n
        if (!add_piece(0, s, len, offsets, lengths, count, capacity))
            return 0;
        if (!add_uniform(s, e, n)) return 0;
        if (!add_piece(e, total - e, len, offsets, lengths, count, capacity))
            return 0;
    } else {
        return 0;
    }
    if (!add_piece(total, len - total, len, offsets, lengths, count, capacity))
        return 0;                              // trailing application bytes
    // THE HARD GUARANTEE, for EVERY strategy: no piece may carry the whole
    // hostname. The loops above still can when n >= its length, so the plan
    // is cut inside the hostname exactly like Python's _ensure_sni_split
    // (random cut point - a fixed one is itself a fingerprint).
    if (!cut_hostname(count, offsets, lengths, s, e, capacity)) return 0;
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

// THE HARDWARE TIER EXPORTS (state and helpers are declared early, before
// the planner helpers that read them).
HOOKIP_API int hookip_set_tier(int tier) {
    if (tier < 0) tier = 0;
    if (tier > 2) tier = 2;
    g_hw_tier.store(tier, std::memory_order_relaxed);
    return tier;
}

HOOKIP_API int hookip_tier(void) {
    return g_hw_tier.load(std::memory_order_relaxed);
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
    // THE PIECE THAT CROSSES THE HOSTNAME IS SPLIT, NOT PASSED THROUGH.
    // This used to cut ONCE at a random point inside the hostname and
    // carry everything from there to the end of the record in ~1400-byte
    // pieces. On an ordinary first flight (a few hundred bytes) that is
    // ONE piece, and it contained the whole hostname - measured on the
    // app's default strategy: pieces [109, 9] with sni=(95,111), i.e. the
    // name in a single segment. "Cost-first" traded the bypass away to
    // save segments. Now the hostname rides in exactly TWO pieces (cut at
    // a random point, so no whole-name segment and no fixed fingerprint)
    // and the coarse ~1400-byte pieces cover only the parts BEFORE and
    // AFTER it, which is what cost-first was always meant to mean.
    // THE TIER DECIDES HOW COARSE: a weak machine writes fewer, larger
    // pieces (2048 bytes); mid/strong keep the measured 1400 default. The
    // hostname is still cut, so this is a cheaper plan, never a weaker one.
    const uint32_t coarse = coarse_piece_for_tier(
        g_hw_tier.load(std::memory_order_relaxed));
    if (e > s + 1) {
        const uint32_t cut = s + 1 + (g_rng() % (e - s - 1));
        if (!add_coarse_sized(0, cut, coarse, len, offsets, lengths, count,
                              capacity))
            return 0;
        if (!add_coarse_sized(cut, total, coarse, len, offsets, lengths, count,
                              capacity))
            return 0;
    } else {
        if (!add_coarse_sized(0, total, coarse, len, offsets, lengths, count,
                              capacity))
            return 0;
    }
    if (!add_piece(total, len - total, len, offsets, lengths, count, capacity))
        return 0;                              // trailing application bytes
    return (int)count + 1;        // parsed + plan
}

// --- FRAME SHADER ---------------------------------------------------------
// See the header: one curve, one rounding rule, three ways to consume it
// (a word table, a single frame, a packed RGB triple table). All three go
// through shade_rgb so they cannot drift apart.
static inline double clamp01(double t) {
    if (!(t > 0.0)) return 0.0;          // also catches NaN
    if (t >= 1.0) return 1.0;
    return t;
}

// round-half-up on a 0..255 mix: the same arithmetic as the Python
// pre-redraw path (int(a + (b - a) * t) on each component).
static inline uint32_t mix_channel(uint32_t a, uint32_t b, double t) {
    const double v = (double)a + ((double)b - (double)a) * t;
    if (!(v > 0.0)) return 0;            // NaN -> 0, never a wrap
    if (v >= 255.0) return 255;
    return (uint32_t)(v + 0.5);
}

// THE TABLE CURVE IS NOT THE SPRING. The critically damped spring is
// designed for TIME-BASED motion: at 6 evenly spaced steps it already sits at
// 99% by step 3, so the last three shades were IDENTICAL - 42 configure()
// calls per bloom, half of them repainting a colour nobody could see. A
// material ease-out reaches its end over the WHOLE table (measured: 5 of 6
// shades distinct instead of 4), which is what a fixed-step entrance needs.
static inline double ease_out01(double t) {
    const double u = 1.0 - clamp01(t);
    return 1.0 - u * u * u;
}

static inline uint32_t shade_rgb(uint32_t from_rgb, uint32_t to_rgb,
                                 double t) {
    const double k = ease_out01(t);
    const uint32_t ar = (from_rgb >> 16) & 0xFFu;
    const uint32_t ag = (from_rgb >> 8) & 0xFFu;
    const uint32_t ab = from_rgb & 0xFFu;
    const uint32_t br = (to_rgb >> 16) & 0xFFu;
    const uint32_t bg = (to_rgb >> 8) & 0xFFu;
    const uint32_t bb = to_rgb & 0xFFu;
    return (mix_channel(ar, br, k) << 16) |
           (mix_channel(ag, bg, k) << 8) | mix_channel(ab, bb, k);
}

static inline uint32_t clamp_steps(uint32_t steps) {
    if (steps < 2) return 2;
    if (steps > HOOKIP_SHADE_MAX_STEPS) return HOOKIP_SHADE_MAX_STEPS;
    return steps;
}

HOOKIP_API int hookip_shades_fill(uint32_t from_rgb, uint32_t to_rgb,
                                  uint32_t steps, uint32_t* out_rgb) {
    if (!out_rgb) return 0;
    steps = clamp_steps(steps);
    const double last = (double)(steps - 1);
    for (uint32_t k = 0; k < steps; ++k)
        out_rgb[k] = shade_rgb(from_rgb, to_rgb, (double)k / last);
    return (int)steps;
}

HOOKIP_API uint32_t hookip_shade_at(uint32_t from_rgb, uint32_t to_rgb,
                                    double t) {
    return shade_rgb(from_rgb, to_rgb, t);
}

HOOKIP_API int hookip_shades_pack(uint32_t from_rgb, uint32_t to_rgb,
                                  uint32_t steps, unsigned char* out_rgb3,
                                  uint32_t cap) {
    if (!out_rgb3) return 0;
    steps = clamp_steps(steps);
    if (cap / 3u < steps) return 0;      // never a partial table
    const double last = (double)(steps - 1);
    for (uint32_t k = 0; k < steps; ++k) {
        const uint32_t rgb = shade_rgb(from_rgb, to_rgb, (double)k / last);
        out_rgb3[k * 3u + 0u] = (unsigned char)((rgb >> 16) & 0xFFu);
        out_rgb3[k * 3u + 1u] = (unsigned char)((rgb >> 8) & 0xFFu);
        out_rgb3[k * 3u + 2u] = (unsigned char)(rgb & 0xFFu);
    }
    return (int)steps;
}

// --- WARM SHADER ---------------------------------------------------------
// See the header. A gradient the GUI draws more than once (the launch bloom,
// the graph fill) is built ONCE into a small fixed ring and then read; no
// formula, no allocation, no per-frame ctypes work beyond one lookup.
//
// THE RING IS FIXED AT COMPILE TIME (8 x 64 words): the helper must not
// allocate on the UI thread. A reader may be the Tk thread
// while a writer is the proxy thread, so each slot carries a SEQLOCK
// (`stamp`): an odd value means "being rewritten", the reader retries a
// torn read, and it is only used ONCE per lookup, so a retry never spins.
struct ShadeSlot {
    // ATOMIC PAYLOAD: the ring is shared between the Tk thread and the proxy
    // thread, so the key fields and the words are read by a reader that can
    // race a writer mid-rewrite. Plain fields under a seqlock is still a
    // data race in the C++ memory model (undefined behavior, however
    // unlikely to miscompile); the Rust crate uses atomics for exactly this
    // reason and the C++ reference must agree.
    std::atomic<uint32_t> from_rgb;
    std::atomic<uint32_t> to_rgb;
    std::atomic<uint32_t> steps;
    std::atomic<uint32_t> stamp;          // even = settled, odd = rewriting
    std::atomic<uint32_t> words[HOOKIP_SHADE_MAX_STEPS];
};
static ShadeSlot g_shade_slots[HOOKIP_SHADE_SLOTS];
static std::atomic<uint32_t> g_shade_next{2};

static void shade_build(ShadeSlot& s, uint32_t from_rgb, uint32_t to_rgb,
                        uint32_t steps) {
    // A slot holds ONLY the word table (the packed R,G,B copy was written
    // on every warm and never read by any export).
    const double last = (double)(steps - 1);
    for (uint32_t k = 0; k < steps; ++k)
        s.words[k].store(shade_rgb(from_rgb, to_rgb, (double)k / last),
                         std::memory_order_relaxed);
}

// Caller must hold the stamp rule: only call this when no writer is active.
static ShadeSlot* shade_scan(uint32_t from_rgb, uint32_t to_rgb,
                             uint32_t steps) {
    for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
        ShadeSlot& s = g_shade_slots[i];
        // A CLEARED slot keeps its old KEY: hookip_shade_clear zeroes the
        // stamp without wiping from_rgb/to_rgb/steps, so `stamp == 0` with a
        // matching key is an EMPTY slot, not a warm hit. Treating it as a hit
        // made a re-warm after a clear return early and a lookup read the
        // stale words - the self-test caught it (error 60 when a table for
        // the same gradient was already warm).
        const uint32_t st = s.stamp.load(std::memory_order_acquire);
        if (st != 0u && (st & 1u) == 0u &&
            s.from_rgb.load(std::memory_order_relaxed) == from_rgb &&
            s.to_rgb.load(std::memory_order_relaxed) == to_rgb &&
            s.steps.load(std::memory_order_relaxed) == steps &&
            s.stamp.load(std::memory_order_acquire) == st)
            return &s;
    }
    return nullptr;
}

HOOKIP_API void hookip_shade_clear(void) {
    for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
        // Bump to ODD first (fetch_or, not fetch_add: an odd mid-rewrite
        // stamp + 1 would turn EVEN and let a reader accept a half-written
        // table), then park it at 0 (empty).
        g_shade_slots[i].stamp.fetch_or(1u);
        g_shade_slots[i].stamp.store(0);
    }
    g_shade_next.store(2);
}

// A copy of the warm shade ring, taken before the self-test and restored
// afterwards. The ring is caller-visible state: a warmed table must still be
// warm after a self-test, and the self-test's own test keys must not be left
// behind in the live process.
struct ShadeRingSnapshot {
    uint32_t from_rgb[HOOKIP_SHADE_SLOTS]{};
    uint32_t to_rgb[HOOKIP_SHADE_SLOTS]{};
    uint32_t steps[HOOKIP_SHADE_SLOTS]{};
    uint32_t stamp[HOOKIP_SHADE_SLOTS]{};
    uint32_t words[HOOKIP_SHADE_SLOTS][HOOKIP_SHADE_MAX_STEPS]{};
    uint32_t next = 2;
};

static ShadeRingSnapshot shade_ring_snapshot() {
    ShadeRingSnapshot snap{};
    snap.next = g_shade_next.load(std::memory_order_acquire);
    for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
        const ShadeSlot& s = g_shade_slots[i];
        const uint32_t stamp = s.stamp.load(std::memory_order_acquire);
        if (stamp == 0u || (stamp & 1u) != 0u) continue;  // empty / mid-write
        snap.from_rgb[i] = s.from_rgb.load(std::memory_order_relaxed);
        snap.to_rgb[i] = s.to_rgb.load(std::memory_order_relaxed);
        snap.steps[i] = s.steps.load(std::memory_order_relaxed);
        for (uint32_t k = 0; k < HOOKIP_SHADE_MAX_STEPS; ++k)
            snap.words[i][k] = s.words[k].load(std::memory_order_relaxed);
        if (s.stamp.load(std::memory_order_acquire) != stamp) continue;  // torn
        snap.stamp[i] = stamp;
    }
    return snap;
}

static void shade_ring_restore(const ShadeRingSnapshot& snap) {
    for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
        ShadeSlot& s = g_shade_slots[i];
        s.stamp.fetch_or(1u);  // hide from readers while restoring
        if (snap.stamp[i] == 0u) {
            s.stamp.store(0u, std::memory_order_release);
            continue;
        }
        s.from_rgb.store(snap.from_rgb[i], std::memory_order_relaxed);
        s.to_rgb.store(snap.to_rgb[i], std::memory_order_relaxed);
        s.steps.store(snap.steps[i], std::memory_order_relaxed);
        for (uint32_t k = 0; k < HOOKIP_SHADE_MAX_STEPS; ++k)
            s.words[k].store(snap.words[i][k], std::memory_order_relaxed);
        s.stamp.store(snap.stamp[i], std::memory_order_release);
    }
    g_shade_next.store(snap.next, std::memory_order_release);
}

HOOKIP_API int hookip_shade_warm(uint32_t from_rgb, uint32_t to_rgb,
                                 uint32_t steps) {
    steps = clamp_steps(steps);
    from_rgb &= 0xFFFFFFu;
    to_rgb &= 0xFFFFFFu;
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (shade_scan(from_rgb, to_rgb, steps))
            return (int)steps;            // already warm: nothing to do
        ShadeSlot* victim = nullptr;
        uint32_t oldest = 0xFFFFFFFFu;
        for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
            ShadeSlot& s = g_shade_slots[i];
            const uint32_t st = s.stamp.load();
            if (st == 0) { victim = &s; break; }
            if ((st & 1u) == 0u && st < oldest) {
                oldest = st;
                victim = &s;
            }
        }
        if (!victim) return 0;            // every slot mid-rewrite: caller retries
        // CLAIM IT: odd stamp while the payload is written, even when done.
        uint32_t prev = victim->stamp.load();
        if (prev & 1u) continue;          // lost the race, rescan
        if (!victim->stamp.compare_exchange_strong(prev, prev | 1u))
            continue;                     // someone else claimed it
        victim->from_rgb.store(from_rgb, std::memory_order_relaxed);
        victim->to_rgb.store(to_rgb, std::memory_order_relaxed);
        victim->steps.store(steps, std::memory_order_relaxed);
        shade_build(*victim, from_rgb, to_rgb, steps);
        uint32_t done = g_shade_next.fetch_add(2);
        if (done == 0 || (done & 1u)) done = 2;   // even, non-zero
        victim->stamp.store(done, std::memory_order_release);
        return (int)steps;
    }
    return 0;
}

HOOKIP_API uint32_t hookip_shade_lookup(uint32_t from_rgb, uint32_t to_rgb,
                                        uint32_t steps, int step_mode,
                                        uint32_t index) {
    steps = clamp_steps(steps);
    from_rgb &= 0xFFFFFFu;
    to_rgb &= 0xFFFFFFu;
    if (step_mode == 0) {
        // INDEX MODE: one array read from the warm table. The scan is
        // BOUNDED: a slot that keeps changing under us (another thread
        // rebuilding it in a loop) makes us leave the cache rather than
        // spin, and the answer is still exact because it comes from the
        // same formula the table was built from.
        for (int pass = 0; pass < 2; ++pass) {
            bool tore = false;
            for (int i = 0; i < HOOKIP_SHADE_SLOTS; ++i) {
                const ShadeSlot& c = g_shade_slots[i];
                const uint32_t before =
                    c.stamp.load(std::memory_order_acquire);
                if (before == 0 || (before & 1u)) continue;
                // Read the key AND the entry, then confirm the slot did not
                // get rewritten underneath us (the seqlock rule): a torn
                // read is retried, never used.
                if (c.from_rgb.load(std::memory_order_relaxed) != from_rgb ||
                    c.to_rgb.load(std::memory_order_relaxed) != to_rgb ||
                    c.steps.load(std::memory_order_relaxed) != steps)
                    continue;
                const uint32_t idx = index >= steps ? steps - 1u : index;
                const uint32_t word = c.words[idx].load(
                    std::memory_order_relaxed);
                if (c.stamp.load(std::memory_order_acquire) == before)
                    return word;
                tore = true;
                break;                    // start the scan over, once
            }
            if (!tore) break;             // genuinely not in the cache
        }
        // Not warm (or not settled): the header's contract is the COLD
        // SENTINEL, not a colour. The caller (native.py::shade_lookup) tests
        // for exactly this value to decide between the helper's answer and
        // its Python fallback; returning a colour here would make a cold
        // lookup indistinguishable from a warm one and silently skip the
        // fallback the warm path exists to avoid. The self-test asserts the
        // sentinel (error 71).
        return HOOKIP_SHADE_LOOKUP_COLD;
    }
    if (step_mode != 1) {
        // Unknown mode: report COLD so a caller never reads a wrong colour
        // from an undefined request (same rule as the Rust DLL).
        return HOOKIP_SHADE_LOOKUP_COLD;
    }
    // FRACTION MODE: `index` is a 0..65535 weight; the curve's fill wants a
    // colour at AN ARBITRARY HEIGHT, not at a table step. Answer from the
    // same formula the table was built from so the two cannot disagree.
    const double t = (double)index / 65535.0;
    return shade_rgb(from_rgb, to_rgb, t);
}

HOOKIP_API int hookip_shade_steps_tier(int level, uint32_t base_steps) {
    // THE HARDWARE TIER (0 weak, 1 mid, 2 strong) - NOT the runtime LOAD
    // level hookip_set_load mirrors. The two share 0..2 and mean opposite
    // things; see hookip_native.h.
    //
    // THE LADDER IS MEASURED, NOT GUESSED. On the launch gradient
    // (0x141a27 -> 0x1b2130) the efficiency of a table - distinct colours
    // per repaint paid - peaks at the design size and falls as steps are
    // added: 3 steps = 3 distinct, 0 wasted; 6 = 5 distinct, 1 wasted
    // (83%, the design size); 8 = 6 distinct, 2 wasted (75%); 11 = 8
    // distinct, 3 wasted (73%). So WEAK gets the lean 3-step table (no
    // wasted repaint, the least Tk work) and MID/STRONG keep the design
    // size - a stronger machine is NOT handed a finer table that would
    // cost more repaints than it shows colour.
    //
    // MUST MATCH native/hookip_native/src/lib.rs exactly: this file stays
    // as the C++ reference the type gate compiles at /W4 /WX /analyze, and
    // a second implementation of the same ABI must not disagree with the
    // DLL that ships.
    const uint32_t base = clamp_steps(base_steps);
    // A NEGATIVE LEVEL MEANS "THIS MACHINE": answer from the hardware tier
    // stored by hookip_set_tier. Every non-negative value keeps the
    // explicit-tier contract, so an older caller is unaffected.
    const int lv = (level < 0) ? g_hw_tier.load(std::memory_order_relaxed)
                               : level;
    uint32_t n;
    switch (lv) {
        case 0: n = (base >= 4u) ? 3u : base; break;
        default: n = base; break;
    }
    if (n < 2u) n = 2u;
    if (n > HOOKIP_SHADE_MAX_STEPS) n = HOOKIP_SHADE_MAX_STEPS;
    return (int)n;
}

// --- THE THROUGHPUT GRAPH (sparkline) -------------------------------------
// The Rust crate's `hookip_spark_frame` / `hookip_spark_peak` (see
// hookip_native/src/spark.rs and the header). This is the C++ reference copy;
// it must agree with the Rust one value for value - the test suite drives BOTH
// the DLL and the C++ test binary against the same ring.
//
// Python (App._spark_series): n <= max_points returns the ring unchanged;
// otherwise bucket = n / max_points, each output point = the MAX of its
// bucket, and `line()` maps it to `4 + i * (w / max(1, len-1))` and
// `max(2, h - 4 - (v / peak) * (h - 10))`.

namespace {
const double SPARK_Y_BOTTOM_PAD = 4.0;
const double SPARK_Y_TOP_SPAN = 10.0;
const double SPARK_X_LEFT = 4.0;
const double SPARK_Y_MIN = 2.0;
}  // namespace

HOOKIP_API int hookip_spark_frame(const float* samples, uint32_t count,
                                  uint32_t max_points, float w, float h,
                                  float peak, double* out_u, double* out_d,
                                  uint32_t out_points) {
    if (!samples || !out_u || !out_d) return 0;
    if (count < 2u || out_points == 0u || max_points == 0u) return 0;
    if (!std::isfinite(w) || !std::isfinite(h) || !std::isfinite(peak))
        return 0;
    if (!(w > 0.0f) || !(h > 0.0f) || !(peak > 0.0f)) return 0;

    // The passthrough decision uses the RAW max_points (as Python does).
    // SPARK_MAX_POINTS bounds the OUTPUT CAPACITY only.
    const uint32_t cap =
        (out_points > HOOKIP_SPARK_MAX_POINTS) ? HOOKIP_SPARK_MAX_POINTS
                                               : out_points;
    const bool pass_through = (count <= max_points);
    // A decimation target above the cap is REFUSED (never clamped): Python
    // would return max_points points, which the helper cannot write (<= 512)
    // and must not silently shorten. See spark.rs.
    if (!pass_through && max_points > HOOKIP_SPARK_MAX_POINTS) return 0;
    const uint32_t n = pass_through ? count : max_points;
    if (n > cap) return 0;     // the caller's buffers cannot hold the series

    const double bucket = (double)count / (double)n;
    // LOOP INVARIANTS, COMPUTED ONCE: the x step, the scale, the plot box
    // and the y span are the same for every point of the frame (the Rust
    // crate hoists the same four values).
    const double step = (double)w / std::max(1.0, (double)n - 1.0);
    const double pk = (double)peak;
    const double hh = (double)h;
    const double y_span = hh - SPARK_Y_TOP_SPAN;
    const double base_y = hh - SPARK_Y_BOTTOM_PAD;
    uint32_t n_out = 0;
    for (uint32_t i = 0; i < n; ++i) {
        size_t lo, hi;
        if (pass_through) {
            // PASSTHROUGH FAST PATH: one sample per output point, no bucket
            // arithmetic. `n == count`, so `i` is the sample index.
            lo = (size_t)i;
            hi = (size_t)i + 1u;
        } else {
            lo = (size_t)((double)i * bucket);
            const size_t hi_raw = (size_t)((double)(i + 1u) * bucket);
            hi = (hi_raw <= lo) ? lo + 1u : hi_raw;
            if (lo > (size_t)count) lo = (size_t)count;
            if (hi > (size_t)count) hi = (size_t)count;
        }
        // A one-sample bucket needs no max loop at all - the bucket IS the
        // point (same sanitising rule the multi-sample loop applies).
        // An EMPTY bucket (hi <= lo, impossible for the accepted clamps but
        // kept explicit) is skipped, exactly as the old `any` flag did.
        if (hi <= lo) continue;
        double u, d;
        if (hi == lo + 1u) {
            const float su = samples[lo * 2u];
            const float sd = samples[lo * 2u + 1u];
            u = std::isfinite(su) ? (double)su : 0.0;
            d = std::isfinite(sd) ? (double)sd : 0.0;
        } else {
            float mu = -INFINITY, md = -INFINITY;
            for (size_t k = lo; k < hi; ++k) {
                const float su = samples[k * 2u];
                const float sd = samples[k * 2u + 1u];
                if (std::isfinite(su) && su > mu) mu = su;
                if (std::isfinite(sd) && sd > md) md = sd;
            }
            u = std::isfinite(mu) ? (double)mu : 0.0;
            d = std::isfinite(md) ? (double)md : 0.0;
        }
        const double x = SPARK_X_LEFT + (double)n_out * step;
        const double yu = base_y - (u / pk) * y_span;
        const double yd = base_y - (d / pk) * y_span;
        out_u[n_out * 2u] = x;
        out_u[n_out * 2u + 1u] = (yu > SPARK_Y_MIN) ? yu : SPARK_Y_MIN;
        out_d[n_out * 2u] = x;
        out_d[n_out * 2u + 1u] = (yd > SPARK_Y_MIN) ? yd : SPARK_Y_MIN;
        ++n_out;
    }
    if (n_out == 0u) return 0;
    return (int)n_out;
}

HOOKIP_API float hookip_spark_peak(const float* samples, uint32_t count) {
    if (!samples || count == 0u) return 0.0f;
    float m = 0.0f;
    for (uint32_t k = 0; k < count; ++k) {
        const float u = samples[k * 2u];
        const float d = samples[k * 2u + 1u];
        if (std::isfinite(u) && u > m) m = u;
        if (std::isfinite(d) && d > m) m = d;
    }
    return m;
}

// --- THE SPARKLINE RING: the 720-sample mirror kept in the helper ----------
// See the header for the contract. Rust: hookip_native/src/spark.rs. The two
// builds must give identical counts, peaks, signatures and coordinates for
// the same pushes; the C++ suite and the Python parity suite drive both.
namespace {
const uint32_t SPARK_RING = HOOKIP_SPARK_RING;
const uint64_t SPARK_FNV_OFFSET = 0xcbf29ce484222325ull;
const uint64_t SPARK_FNV_PRIME = 0x00000100000001b3ull;

struct SparkRingState {
    float data[HOOKIP_SPARK_RING * 2];
    uint32_t len;
    uint32_t rev;
};

// Static initialisation only (no dynamic-init order hazard): the lock is an
// SRWLOCK so no CRITICAL_SECTION setup or destructor is needed, and the ring
// starts empty.
SparkRingState g_spark_ring = {};
SRWLOCK g_spark_lock = SRWLOCK_INIT;

// Finite, non-negative rates only: a NaN/inf must never reach the scale or a
// Tk coordinate.
float spark_clean_rate(float v) {
    return (std::isfinite(v) && v > 0.0f) ? v : 0.0f;
}

struct SparkRingSnapshot {
    SparkRingState state;
};

void spark_ring_snapshot(SparkRingSnapshot* out) {
    AcquireSRWLockExclusive(&g_spark_lock);
    out->state = g_spark_ring;
    ReleaseSRWLockExclusive(&g_spark_lock);
}

void spark_ring_restore(const SparkRingSnapshot* snap) {
    AcquireSRWLockExclusive(&g_spark_lock);
    g_spark_ring = snap->state;
    ReleaseSRWLockExclusive(&g_spark_lock);
}
}  // namespace

HOOKIP_API int32_t hookip_spark_push(float up, float down) {
    const float u = spark_clean_rate(up);
    const float d = spark_clean_rate(down);
    AcquireSRWLockExclusive(&g_spark_lock);
    if (g_spark_ring.len >= SPARK_RING) {
        std::memmove(g_spark_ring.data, g_spark_ring.data + 2,
                     (size_t)(SPARK_RING - 1u) * 2u * sizeof(float));
        g_spark_ring.len = SPARK_RING - 1u;
    }
    const uint32_t at = g_spark_ring.len;
    g_spark_ring.data[at * 2u] = u;
    g_spark_ring.data[at * 2u + 1u] = d;
    g_spark_ring.len = at + 1u;
    ++g_spark_ring.rev;
    const int32_t n = (int32_t)g_spark_ring.len;
    ReleaseSRWLockExclusive(&g_spark_lock);
    return n;
}

HOOKIP_API uint32_t hookip_spark_clear(void) {
    AcquireSRWLockExclusive(&g_spark_lock);
    g_spark_ring.len = 0u;
    ++g_spark_ring.rev;
    const uint32_t rev = g_spark_ring.rev;
    ReleaseSRWLockExclusive(&g_spark_lock);
    return rev;
}

HOOKIP_API int32_t hookip_spark_ring_info(uint32_t* out_count,
                                          uint32_t* out_rev) {
    if (!out_count || !out_rev) return 0;
    AcquireSRWLockExclusive(&g_spark_lock);
    *out_count = g_spark_ring.len;
    *out_rev = g_spark_ring.rev;
    ReleaseSRWLockExclusive(&g_spark_lock);
    return 1;
}

HOOKIP_API float hookip_spark_ring_peak(void) {
    AcquireSRWLockExclusive(&g_spark_lock);
    float m = 0.0f;
    for (uint32_t k = 0; k < g_spark_ring.len; ++k) {
        const float u = g_spark_ring.data[k * 2u];
        const float d = g_spark_ring.data[k * 2u + 1u];
        if (std::isfinite(u) && u > m) m = u;
        if (std::isfinite(d) && d > m) m = d;
    }
    ReleaseSRWLockExclusive(&g_spark_lock);
    return m;
}

HOOKIP_API uint64_t hookip_spark_ring_sig(uint32_t window) {
    AcquireSRWLockExclusive(&g_spark_lock);
    const uint32_t n = g_spark_ring.len;
    if (n == 0u) {
        ReleaseSRWLockExclusive(&g_spark_lock);
        return 0u;
    }
    const uint32_t win = (window == 0u || window >= n) ? n : window;
    const uint32_t start = n - win;
    uint64_t h = SPARK_FNV_OFFSET;
    bool any = false;
    for (uint32_t k = start; k < n; ++k) {
        const float u = g_spark_ring.data[k * 2u];
        const float d = g_spark_ring.data[k * 2u + 1u];
        if (u == 0.0f && d == 0.0f) continue;
        any = true;
        // Bit patterns via memcpy (no strict-aliasing violation).
        uint32_t ub = 0u, db = 0u;
        std::memcpy(&ub, &u, sizeof(ub));
        std::memcpy(&db, &d, sizeof(db));
        h ^= (uint64_t)ub;
        h *= SPARK_FNV_PRIME;
        h ^= (uint64_t)db;
        h *= SPARK_FNV_PRIME;
    }
    ReleaseSRWLockExclusive(&g_spark_lock);
    if (!any) return 0u;
    return (h == 0u) ? 1u : h;
}

HOOKIP_API int32_t hookip_spark_ring_frame(uint32_t max_points, float w,
                                           float h, float peak, double* out_u,
                                           double* out_d, uint32_t out_points) {
    if (!out_u || !out_d) return 0;
    float local[HOOKIP_SPARK_RING * 2];
    AcquireSRWLockExclusive(&g_spark_lock);
    const uint32_t count = g_spark_ring.len;
    if (count >= 2u) {
        std::memcpy(local, g_spark_ring.data,
                    (size_t)count * 2u * sizeof(float));
    }
    ReleaseSRWLockExclusive(&g_spark_lock);
    if (count < 2u) return 0;
    return hookip_spark_frame(local, count, max_points, w, h, peak, out_u,
                              out_d, out_points);
}


// --- TAB LAYOUT (Diagnostics columns) -------------------------------------
// The Rust crate's hookip_layout_cols (see hookip_native/src/layout.rs and
// the header). This is the C++ reference copy; it must agree with the Rust
// one value for value - the test suite drives both against the same table.
//
//   want  = max(details_min, min(details_want, details_cap))
//   share = max(details_min, avail - check - result - slack)
//   width = max(want, share)
//   fits  = (check + result + width) <= avail
//
// The slack is the treeview's own reserved width (~2 px measured): holding
// it back is what keeps the sideways bar hidden on a table that FITS.
HOOKIP_API int hookip_layout_cols(uint32_t avail, uint32_t check,
                                  uint32_t result, uint32_t details_min,
                                  uint32_t details_want, uint32_t details_cap,
                                  uint32_t slack, uint32_t* out_widths,
                                  int32_t* out_fits) {
    if (!out_widths || !out_fits) return 0;
    if (avail == 0u || avail > HOOKIP_LAYOUT_MAX_DIM ||
        check > HOOKIP_LAYOUT_MAX_DIM || result > HOOKIP_LAYOUT_MAX_DIM ||
        details_min > HOOKIP_LAYOUT_MAX_DIM ||
        details_cap > HOOKIP_LAYOUT_MAX_DIM ||
        slack > HOOKIP_LAYOUT_MAX_DIM)
        return 0;
    const uint32_t capped =
        (details_want > details_cap) ? details_cap : details_want;
    const uint32_t want = (capped > details_min) ? capped : details_min;
    const uint32_t total = check + result;
    const uint32_t room = total + slack;
    uint32_t share = details_min;
    if (avail > room) {
        const uint32_t s = avail - room;
        if (s > share) share = s;
    }
    const uint32_t width = (want > share) ? want : share;
    const bool fits = (total + width) <= avail;
    out_widths[0] = check;
    out_widths[1] = result;
    out_widths[2] = width;
    *out_fits = fits ? 1 : 0;
    return 1;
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

// --- SMOOTH RESIZE: the Direct2D preview while the user drags the window ---
// FULL PARITY with the Rust build (hookip_native/src/resize.rs): the SAME
// Win32 window-proc subclass, the SAME Direct2D render target / stretch /
// badge and the SAME DirectWrite size label, written against the real SDK
// types instead of hand-written vtable indices (the Rust build keeps the
// hand-written indices because Cargo has no dependencies; the typed calls
// here are what those indices were verified against).
//
// Everything is LoadLibrary'd on demand (d2d1.dll: D2D1CreateFactory,
// dwrite.dll: DWriteCreateFactory): no d2d1.lib / dwrite.lib on the link
// line, so the reference DLL still builds and loads on a machine without
// them and simply reports resize_available() == 0.
//
// The gesture state machine mirrors resize.rs: idle -> armed -> preview ->
// settling -> idle. Only the window the subclass was installed for arms on
// WM_ENTERSIZEMOVE; messages for any other window are chained untouched;
// only the gesture's own window steps, ends, erases or destroys the
// gesture. A same-size step (move drag / repeated size) is swallowed with
// NO hide and NO draw (phase stays ARMED); the first different size hides
// the Tk child and draws a frame; end() shows the child again and, ONLY if
// a preview frame was drawn, replays the final geometry to Tk once.
// D2DERR_RECREATE_TARGET drops the render target + preview bitmap and
// retries the frame once.
//
// EVERY FUNCTION HERE IS INTERNAL (no export): the test exe linked against
// the Rust import library must stay free of extra undefined symbols, so the
// C++ side is proven through the PUBLIC exports (arm/step/end/phase/install/
// uninstall/available) and the Windows side effects (client rect, Tk child
// visibility, phase).
namespace {

const int kResizeIdle = 0;
const int kResizeArmed = 1;
const int kResizePreview = 2;
const int kResizeSettling = 3;

const UINT kMaxPreviewDim = 16384u;
const float kBadgeFontPx = 15.0f;
const float kBadgePadX = 12.0f;
const float kBadgePadY = 8.0f;
const float kBadgeRadius = 7.0f;
const float kBadgeMargin = 12.0f;
// Measured with the real DirectWrite layout (15 px Segoe UI SemiBold): the
// widest digit em is 0.555, U+00D7 is 0.694 and the space 0.275; a label is
// digits + two spaces + one sign, so len * 0.56 em is ALWAYS wider than the
// real advance and the label never clips.
const float kLabelEmEstimate = 0.56f;
const float kLabelLineHeightEm = 1.33f;

const HRESULT kRecreateTarget = static_cast<HRESULT>(0x8899000Cu);

const UINT kMsgSize = 0x0005u;
const UINT kMsgEraseBkgnd = 0x0014u;
const UINT kMsgWindowPosChanged = 0x0047u;
const UINT kMsgNcDestroy = 0x0082u;
const UINT kMsgEnterSizeMove = 0x0231u;
const UINT kMsgExitSizeMove = 0x0232u;

struct ResizeState {
    bool libs_tried = false;
    bool libs_ok = false;
    HMODULE d2d1 = nullptr;
    HMODULE dwrite = nullptr;
    ID2D1Factory* factory = nullptr;
    IDWriteFactory* dwrite_factory = nullptr;
    IDWriteTextFormat* text_format = nullptr;
    UINT text_format_dpi = 0;
    ID2D1HwndRenderTarget* rt = nullptr;
    ID2D1Bitmap* bitmap = nullptr;
    ID2D1SolidColorBrush* brush = nullptr;
    ID2D1SolidColorBrush* badge_brush = nullptr;
    HWND rt_top = nullptr;
    HWND top = nullptr;
    HWND child = nullptr;
    HDC memdc = nullptr;
    HBITMAP dib = nullptr;
    HGDIOBJ dib_old = nullptr;
    void* bits = nullptr;
    UINT cap_w = 0;
    UINT cap_h = 0;
    UINT rt_w = 0;
    UINT rt_h = 0;
    UINT drawn_w = 0;
    UINT drawn_h = 0;
    UINT dpi = 96;
    bool previewed = false;
    bool child_hidden = false;
    bool hook_installed = false;
    // The proc Tk installed before us and the toplevel + Tk child it was
    // installed for. PTR-typed (not WNDPROC) so the value read back from
    // SetWindowLongPtrW round-trips exactly.
    LONG_PTR hook_old_proc = 0;
    HWND hook_top = nullptr;
    HWND hook_child = nullptr;
};

// Process-wide state. Every entry point is serialised through a MONITOR
// (CRITICAL_SECTION, the same choice as Rust's std::sync::Mutex on Windows:
// it is re-entrant for the owner thread and never busy-spins). The window
// proc is the ONE re-entrant path: message dispatch during PrintWindow /
// ShowWindow / SetWindowPos inside arm / step / end re-enters it ON THE SAME
// THREAD, and TryResizeLock refuses that (t_in_resize > 0 OR an outer
// TryResizeLock on this thread) exactly like Rust's Mutex::try_lock, so the
// nested message is chained to Tk untouched without touching half-mutated
// state. The t_try_resize depth is REQUIRED: a CRITICAL_SECTION is recursive
// for its owner, so a bare TryEnterCriticalSection from inside our own
// TryResizeLock would SUCCEED and let the nested message re-enter step/arm.
std::atomic<int> g_resize_phase{0};
std::atomic<bool> g_capture_seen{false};
// THE PROC TO CHAIN TO, MIRRORED AS AN ATOMIC. The window proc must read it
// even when it cannot take the state lock (a nested message dispatched by
// arm/step/end while this thread holds it): returning DefWindowProcW there
// dropped Tk's own WM_SIZE replay in this reference build while the Rust
// helper still chained to Tk. Set on install, cleared on uninstall/NCDESTROY.
std::atomic<LONG_PTR> g_hook_chain{0};
ResizeState g_rs;
CRITICAL_SECTION g_cs;
std::once_flag g_cs_once;
thread_local int t_in_resize = 0;
thread_local int t_try_resize = 0;

void init_cs() {
    std::call_once(g_cs_once, []() { InitializeCriticalSection(&g_cs); });
}

class ResizeLock {
public:
    ResizeLock() {
        init_cs();
        EnterCriticalSection(&g_cs);
        ++t_in_resize;
    }
    ~ResizeLock() {
        --t_in_resize;
        LeaveCriticalSection(&g_cs);
    }
    ResizeLock(const ResizeLock&) = delete;
    ResizeLock& operator=(const ResizeLock&) = delete;
};

class TryResizeLock {
public:
    TryResizeLock() {
        init_cs();
        if (t_in_resize > 0 || t_try_resize > 0) {
            locked_ = false;
            return;
        }
        locked_ = TryEnterCriticalSection(&g_cs) != 0;
        if (locked_) ++t_try_resize;
    }
    ~TryResizeLock() {
        if (locked_) {
            --t_try_resize;
            LeaveCriticalSection(&g_cs);
        }
    }
    bool ok() const { return locked_; }
    TryResizeLock(const TryResizeLock&) = delete;
    TryResizeLock& operator=(const TryResizeLock&) = delete;

private:
    bool locked_ = false;
};

// --- factories + text format (caller holds the lock) -----------------------

bool load_libs() {
    if (g_rs.libs_tried) return g_rs.libs_ok;
    g_rs.libs_tried = true;
    g_rs.d2d1 = LoadLibraryW(L"d2d1.dll");
    g_rs.dwrite = LoadLibraryW(L"dwrite.dll");
    if (!g_rs.d2d1 || !g_rs.dwrite) {
        if (g_rs.d2d1) { FreeLibrary(g_rs.d2d1); g_rs.d2d1 = nullptr; }
        if (g_rs.dwrite) { FreeLibrary(g_rs.dwrite); g_rs.dwrite = nullptr; }
        g_rs.libs_ok = false;
        return false;
    }
    g_rs.libs_ok = true;
    return true;
}

// On x64 the 4th argument of D2D1CreateFactory is a POINTER TO THE POINTER
// output (ID2D1Factory**); using the x86 form (void*) crashed with an access
// violation on the first warm call (measured).
using FnD2D1CreateFactory = HRESULT(WINAPI*)(D2D1_FACTORY_TYPE, REFIID,
                                             const D2D1_FACTORY_OPTIONS*,
                                             ID2D1Factory**);
using FnDWriteCreateFactory = HRESULT(WINAPI*)(DWRITE_FACTORY_TYPE, REFIID,
                                               void**);

bool ensure_factories() {
    if (!load_libs()) return false;
    if (!g_rs.factory) {
        auto create = reinterpret_cast<FnD2D1CreateFactory>(
            reinterpret_cast<void*>(GetProcAddress(g_rs.d2d1,
                                                   "D2D1CreateFactory")));
        ID2D1Factory* f = nullptr;
        // MULTI-THREADED: the app warms the render target on a worker thread
        // (`_warm_resize_worker` -> hookip_resize_warm(top)) while the window
        // and the preview frames live on the Tk/UI thread, so the factory and
        // the render target it creates are handed between threads (serialised
        // by the state lock, never concurrent). A single-threaded factory is
        // only valid on the thread that uses it; the multi-threaded type is
        // the safe hand-off and costs nothing on the per-frame path (the
        // factory is only used for CreateHwndRenderTarget, once per process).
        if (create &&
            SUCCEEDED(create(D2D1_FACTORY_TYPE_MULTI_THREADED,
                             __uuidof(ID2D1Factory), nullptr, &f)) &&
            f) {
            g_rs.factory = f;
        }
    }
    if (!g_rs.factory) return false;
    if (!g_rs.dwrite_factory) {
        auto createw = reinterpret_cast<FnDWriteCreateFactory>(
            reinterpret_cast<void*>(GetProcAddress(g_rs.dwrite,
                                                   "DWriteCreateFactory")));
        IDWriteFactory* wf = nullptr;
        if (createw &&
            SUCCEEDED(createw(DWRITE_FACTORY_TYPE_SHARED,
                              __uuidof(IDWriteFactory),
                              reinterpret_cast<void**>(&wf))) &&
            wf) {
            g_rs.dwrite_factory = wf;
        }
    }
    if (!g_rs.dwrite_factory) return false;
    if (!g_rs.text_format || g_rs.text_format_dpi != g_rs.dpi) {
        if (g_rs.text_format) {
            g_rs.text_format->Release();
            g_rs.text_format = nullptr;
            g_rs.text_format_dpi = 0;
        }
        const float scale = (g_rs.dpi >= 48 && g_rs.dpi <= 960)
                                ? static_cast<float>(g_rs.dpi) / 96.0f
                                : 1.0f;
        IDWriteTextFormat* tf = nullptr;
        const HRESULT hr = g_rs.dwrite_factory->CreateTextFormat(
            L"Segoe UI", nullptr, DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            kBadgeFontPx * scale, L"en-us", &tf);
        if (SUCCEEDED(hr) && tf) {
            (void)tf->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
            (void)tf->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            // One line, always: the default is WRAP and a label wider than
            // the text rect would silently break inside the badge.
            (void)tf->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            g_rs.text_format = tf;
            g_rs.text_format_dpi = g_rs.dpi;
        }
    }
    return true;
}

UINT window_dpi(HWND hwnd) {
    // GetDpiForWindow is resolved at run time so an older user32 (pre-Win10
    // 1607) still loads this DLL and simply gets the 96-dpi badge.
    HMODULE user = GetModuleHandleW(L"user32.dll");
    if (!user) return 96;
    using Fn = UINT(WINAPI*)(HWND);
    auto f = reinterpret_cast<Fn>(
        reinterpret_cast<void*>(GetProcAddress(user, "GetDpiForWindow")));
    if (!f) return 96;
    const UINT d = f(hwnd);
    return (d >= 48 && d <= 960) ? d : 96;
}

// --- per-gesture resources (caller holds the lock) -------------------------

void release_bitmap() {
    if (g_rs.bitmap) {
        g_rs.bitmap->Release();
        g_rs.bitmap = nullptr;
    }
}

void drop_dib() {
    if (g_rs.memdc) {
        if (g_rs.dib_old) {
            SelectObject(g_rs.memdc, g_rs.dib_old);
            g_rs.dib_old = nullptr;
        }
        if (g_rs.dib) {
            DeleteObject(g_rs.dib);
            g_rs.dib = nullptr;
        }
        DeleteDC(g_rs.memdc);
        g_rs.memdc = nullptr;
    } else if (g_rs.dib) {
        DeleteObject(g_rs.dib);
        g_rs.dib = nullptr;
    }
    g_rs.bits = nullptr;
    g_rs.cap_w = 0;
    g_rs.cap_h = 0;
}

void drop_capture() {
    release_bitmap();
    g_rs.previewed = false;
    drop_dib();
    g_rs.drawn_w = 0;
    g_rs.drawn_h = 0;
}

void release_rt() {
    if (g_rs.rt) {
        g_rs.rt->Release();
        g_rs.rt = nullptr;
    }
    if (g_rs.brush) {
        g_rs.brush->Release();
        g_rs.brush = nullptr;
    }
    if (g_rs.badge_brush) {
        g_rs.badge_brush->Release();
        g_rs.badge_brush = nullptr;
    }
    g_rs.rt_w = 0;
    g_rs.rt_h = 0;
    g_rs.rt_top = nullptr;
}

void drop_gesture() {
    drop_capture();
    release_rt();
}

void release_all_locked() {
    // Never leave the Tk child hidden: this can be called mid-gesture.
    if (g_rs.child_hidden && g_rs.child && IsWindow(g_rs.child)) {
        ShowWindow(g_rs.child, SW_SHOW);
    }
    drop_gesture();
    if (g_rs.text_format) {
        g_rs.text_format->Release();
        g_rs.text_format = nullptr;
    }
    g_rs.text_format_dpi = 0;
    if (g_rs.dwrite_factory) {
        g_rs.dwrite_factory->Release();
        g_rs.dwrite_factory = nullptr;
    }
    if (g_rs.factory) {
        g_rs.factory->Release();
        g_rs.factory = nullptr;
    }
    g_rs.top = nullptr;
    g_rs.child = nullptr;
    g_rs.child_hidden = false;
    g_rs.previewed = false;
    g_capture_seen.store(false, std::memory_order_release);
    g_resize_phase.store(kResizeIdle, std::memory_order_release);
}

// --- client area -----------------------------------------------------------

bool client_size(HWND hwnd, UINT* w, UINT* h) {
    if (!hwnd) return false;
    RECT r{};
    if (!GetClientRect(hwnd, &r)) return false;
    const LONG cw = r.right - r.left;
    const LONG ch = r.bottom - r.top;
    if (cw <= 1 || ch <= 1) return false;   // minimized: nothing to preview
    *w = static_cast<UINT>(cw);
    *h = static_cast<UINT>(ch);
    return true;
}

bool capture(UINT w, UINT h) {
    if (!g_rs.memdc || !g_rs.dib || g_rs.cap_w != w || g_rs.cap_h != h) {
        drop_dib();
        HDC dc = CreateCompatibleDC(nullptr);
        if (!dc) return false;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = static_cast<LONG>(w);
        // negative height = top-down DIB, matching the D2D bitmap layout
        bmi.bmiHeader.biHeight = -static_cast<LONG>(h);
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HBITMAP dib = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits,
                                       nullptr, 0);
        if (!dib || !bits) {
            if (dib) DeleteObject(dib);
            DeleteDC(dc);
            return false;
        }
        g_rs.memdc = dc;
        g_rs.dib = dib;
        g_rs.bits = bits;
        g_rs.cap_w = w;
        g_rs.cap_h = h;
        // remember the previous bitmap so drop_dib can deselect it (GDI
        // refuses to delete a bitmap that is still selected into a DC)
        g_rs.dib_old = SelectObject(g_rs.memdc, g_rs.dib);
    }
    return PrintWindow(g_rs.top, g_rs.memdc,
                       PW_CLIENTONLY | PW_RENDERFULLCONTENT) != 0;
}

// --- render target (caller holds the lock) ---------------------------------

bool ensure_render_target() {
    // A D2D hwnd render target is bound to ONE window: drop a cached one
    // whose window is gone or is a different window.
    if (g_rs.rt && (g_rs.rt_top != g_rs.top || !IsWindow(g_rs.rt_top))) {
        release_rt();
    }
    if (g_rs.rt) {
        if (!g_rs.brush) {
            (void)g_rs.rt->CreateSolidColorBrush(
                D2D1::ColorF(0.93f, 0.96f, 1.0f, 1.0f), &g_rs.brush);
        }
        if (!g_rs.badge_brush) {
            (void)g_rs.rt->CreateSolidColorBrush(
                D2D1::ColorF(0.045f, 0.055f, 0.08f, 0.80f),
                &g_rs.badge_brush);
        }
        return true;
    }
    if (!g_rs.factory || !g_rs.top) return false;
    // dpi 96: one DIP = one client pixel so the pixel sizes the OS reports
    // (GetClientRect) map 1:1 into the drawing calls on EVERY display scale
    // (the old 0.0 = desktop DPI stretched the preview to 2/3 of the client
    // on a 150% laptop).
    D2D1_RENDER_TARGET_PROPERTIES rtp = D2D1::RenderTargetProperties();
    rtp.pixelFormat = D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM,
                                        D2D1_ALPHA_MODE_IGNORE);
    rtp.dpiX = 96.0f;
    rtp.dpiY = 96.0f;
    // D2D1_PRESENT_OPTIONS_IMMEDIATELY: present without waiting for the next
    // v-sync, so the preview follows the pointer instead of trailing it.
    const D2D1_HWND_RENDER_TARGET_PROPERTIES hp =
        D2D1::HwndRenderTargetProperties(g_rs.top, D2D1::SizeU(0, 0),
                                         D2D1_PRESENT_OPTIONS_IMMEDIATELY);
    ID2D1HwndRenderTarget* rt = nullptr;
    const HRESULT hr = g_rs.factory->CreateHwndRenderTarget(&rtp, &hp, &rt);
    if (FAILED(hr) || !rt) return false;
    g_rs.rt = rt;
    g_rs.rt_top = g_rs.top;
    (void)rt->CreateSolidColorBrush(D2D1::ColorF(0.93f, 0.96f, 1.0f, 1.0f),
                                    &g_rs.brush);
    (void)rt->CreateSolidColorBrush(D2D1::ColorF(0.045f, 0.055f, 0.08f, 0.80f),
                                    &g_rs.badge_brush);
    return true;
}

HRESULT rt_resize(UINT w, UINT h) {
    if (!g_rs.rt) return E_FAIL;
    if (g_rs.rt_w == w && g_rs.rt_h == h) return S_OK;
    const HRESULT hr = g_rs.rt->Resize(D2D1::SizeU(w, h));
    if (FAILED(hr)) return hr;
    // VERIFY the size took: a failed Resize otherwise leaves a zombie RT
    // that only shows up as D2DERR_RECREATE_TARGET at EndDraw.
    const D2D1_SIZE_U got = g_rs.rt->GetPixelSize();
    if (got.width != w || got.height != h) return E_FAIL;
    g_rs.rt_w = w;
    g_rs.rt_h = h;
    return S_OK;
}

bool rebuild_bitmap() {
    release_bitmap();
    if (!g_rs.rt || !g_rs.bits || g_rs.cap_w == 0 || g_rs.cap_h == 0)
        return false;
    D2D1_BITMAP_PROPERTIES bp = D2D1::BitmapProperties();
    bp.pixelFormat =
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE);
    bp.dpiX = 96.0f;
    bp.dpiY = 96.0f;
    ID2D1Bitmap* bmp = nullptr;
    const HRESULT hr = g_rs.rt->CreateBitmap(
        D2D1::SizeU(g_rs.cap_w, g_rs.cap_h), g_rs.bits, g_rs.cap_w * 4u, &bp,
        &bmp);
    if (FAILED(hr) || !bmp) return false;
    g_rs.bitmap = bmp;
    return true;
}

enum class Outcome { Ok, Recreate, Failed };

Outcome outcome_of(HRESULT hr) {
    if (hr == S_OK) return Outcome::Ok;
    if (hr == kRecreateTarget) return Outcome::Recreate;
    return Outcome::Failed;
}

size_t format_size_label(UINT w, UINT h, wchar_t* buf, size_t cap) {
    // "W x H" with U+00D7, no allocation, UTF-16 (stack buffer [32]).
    size_t n = 0;
    auto push_u32 = [&](UINT v) {
        wchar_t tmp[10];
        size_t k = 0;
        if (v == 0) {
            if (n < cap) buf[n++] = L'0';
            return;
        }
        while (v > 0 && k < 10) {
            tmp[k++] = static_cast<wchar_t>(L'0' + (v % 10u));
            v /= 10u;
        }
        while (k > 0) {
            if (n < cap) buf[n++] = tmp[--k];
        }
    };
    push_u32(w);
    if (n < cap) buf[n++] = L' ';
    if (n < cap) buf[n++] = static_cast<wchar_t>(0x00D7);
    if (n < cap) buf[n++] = L' ';
    push_u32(h);
    return n;
}

Outcome draw_frame(UINT w, UINT h) {
    if (!g_rs.rt || !g_rs.bitmap || w <= 1 || h <= 1) return Outcome::Failed;
    const HRESULT rh = rt_resize(w, h);
    if (rh != S_OK) return outcome_of(rh);
    g_rs.rt->BeginDraw();
    g_rs.rt->Clear(D2D1::ColorF(0.07f, 0.08f, 0.11f, 1.0f));
    const D2D1_RECT_F dst = D2D1::RectF(0.0f, 0.0f, static_cast<FLOAT>(w),
                                        static_cast<FLOAT>(h));
    // D2D1_INTERPOLATION_MODE_LINEAR = D2D1_BITMAP_INTERPOLATION_MODE_LINEAR
    // (the d2d1.h enum value, 1): the stretched preview stays soft instead
    // of nearest-neighbour jagged.
    g_rs.rt->DrawBitmap(g_rs.bitmap, &dst, 1.0f,
                        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, nullptr);
    if (!g_rs.text_format || !g_rs.brush) {
        return outcome_of(g_rs.rt->EndDraw());
    }
    wchar_t buf[32];
    const size_t n = format_size_label(w, h, buf, 32);
    const float scale = (g_rs.dpi >= 48 && g_rs.dpi <= 960)
                            ? static_cast<float>(g_rs.dpi) / 96.0f
                            : 1.0f;
    const float font_px = kBadgeFontPx * scale;
    const float text_w = static_cast<float>(n) * font_px * kLabelEmEstimate;
    const float text_h = font_px * kLabelLineHeightEm;
    const float pad_x = kBadgePadX * scale;
    const float pad_y = kBadgePadY * scale;
    const float margin = kBadgeMargin * scale;
    const float bw = text_w + pad_x * 2.0f;
    const float bh = text_h + pad_y * 2.0f;
    const float bx = margin;
    const float by = (static_cast<float>(h) - margin - bh) > 0.0f
                         ? (static_cast<float>(h) - margin - bh)
                         : 0.0f;
    const D2D1_ROUNDED_RECT badge = D2D1::RoundedRect(
        D2D1::RectF(bx, by, bx + bw, by + bh), kBadgeRadius * scale,
        kBadgeRadius * scale);
    if (g_rs.badge_brush) {
        g_rs.rt->FillRoundedRectangle(badge, g_rs.badge_brush);
    }
    const D2D1_RECT_F text_rect = D2D1::RectF(
        bx + pad_x * 0.5f, by, bx + bw - pad_x * 0.5f, by + bh);
    g_rs.rt->DrawText(buf, static_cast<UINT32>(n), g_rs.text_format,
                      &text_rect, g_rs.brush, D2D1_DRAW_TEXT_OPTIONS_NONE,
                      DWRITE_MEASURING_MODE_NATURAL);
    return outcome_of(g_rs.rt->EndDraw());
}

// True when a size message for `w` x `h` needs NO new frame because the
// surface already shows exactly that size: before the first preview frame
// the window shows Tk's live content at the captured size (a move drag
// matches the capture -> no-op), afterwards the last drawn frame.
bool onscreen_matches(bool previewed, UINT drawn_w, UINT drawn_h, UINT cap_w,
                      UINT cap_h, UINT w, UINT h) {
    if (previewed) {
        return drawn_w != 0 && drawn_h != 0 && drawn_w == w && drawn_h == h;
    }
    return cap_w != 0 && cap_h != 0 && cap_w == w && cap_h == h;
}

int arm_locked(HWND top_hwnd, HWND child_hwnd) {
    // A REFUSED ARM MUST LEAVE THE HELPER IDLE (see resize.rs): every refusal
    // answers 0 = idle, and a previous gesture's hidden child is put back
    // FIRST.
    g_resize_phase.store(kResizeIdle, std::memory_order_release);
    if (g_rs.child_hidden) {
        if (g_rs.child && IsWindow(g_rs.child)) ShowWindow(g_rs.child, SW_SHOW);
        g_rs.child_hidden = false;
    }
    g_rs.previewed = false;
    if (!top_hwnd || !IsWindow(top_hwnd)) return 0;
    // Read the dpi FIRST: ensure_factories creates the badge font at the
    // current dpi (a window dragged to a 150% monitor gets a 1.5x badge).
    g_rs.dpi = window_dpi(top_hwnd);
    if (!ensure_factories()) return 0;
    drop_capture();
    g_rs.top = top_hwnd;
    g_rs.child = child_hwnd;
    g_rs.child_hidden = false;
    // A real modal loop holds the mouse capture on the toplevel for the whole
    // drag; a synthetic PostMessage gesture never holds it.
    g_capture_seen.store(GetCapture() == top_hwnd, std::memory_order_release);
    UINT w = 0, h = 0;
    if (!client_size(top_hwnd, &w, &h)) return 0;
    if (w > kMaxPreviewDim || h > kMaxPreviewDim) return 0;
    if (!ensure_render_target()) return 0;
    if (!capture(w, h)) {
        drop_capture();
        return 0;
    }
    if (!rebuild_bitmap()) {
        drop_capture();
        return 0;
    }
    // THE TK CHILD IS NOT HIDDEN YET (hidden at the first drawn frame).
    g_resize_phase.store(kResizeArmed, std::memory_order_release);
    return 1;
}

int step_locked(int w_in, int h_in) {
    if (w_in <= 1 || h_in <= 1) return 0;
    const UINT w = static_cast<UINT>(w_in);
    const UINT h = static_cast<UINT>(h_in);
    if (w > kMaxPreviewDim || h > kMaxPreviewDim) return 0;
    if (!g_rs.rt || !g_rs.bitmap) return 0;
    if (onscreen_matches(g_rs.previewed, g_rs.drawn_w, g_rs.drawn_h,
                         g_rs.cap_w, g_rs.cap_h, w, h)) {
        // SAME SIZE = SAME FRAME: swallow, no draw, no hide. Before the
        // first frame the phase stays ARMED (a move drag is not a preview).
        if (g_rs.previewed) {
            g_resize_phase.store(kResizePreview, std::memory_order_release);
        }
        return 1;
    }
    const bool first_frame = !g_rs.previewed;
    if (first_frame && !g_rs.child_hidden && g_rs.child && IsWindow(g_rs.child)) {
        ShowWindow(g_rs.child, SW_HIDE);
        g_rs.child_hidden = true;
    }
    Outcome outcome = draw_frame(w, h);
    if (outcome == Outcome::Recreate) {
        // Device lost (GPU reset, RDP reconnect, session lock): drop the RT
        // and the device-dependent bitmap, rebuild both from the captured
        // DIB, and retry this frame ONCE.
        release_rt();
        release_bitmap();
        outcome = (ensure_render_target() && rebuild_bitmap())
                      ? draw_frame(w, h)
                      : Outcome::Failed;
    }
    if (outcome != Outcome::Ok) {
        // Restore the Tk child on ANY failed frame, not only the first: a
        // later failure (device lost twice, D2D refusal) used to leave the
        // child hidden while the returned 0 let Tk relayout it invisibly.
        // Forget the preview state too so the next good frame starts as a
        // first frame and end_locked knows Tk already got this size.
        if (g_rs.child_hidden) {
            if (g_rs.child && IsWindow(g_rs.child)) ShowWindow(g_rs.child, SW_SHOW);
            g_rs.child_hidden = false;
        }
        if (g_rs.previewed) {
            g_rs.previewed = false;
            g_rs.drawn_w = 0;
            g_rs.drawn_h = 0;
        }
        return 0;
    }
    g_rs.previewed = true;
    g_rs.drawn_w = w;
    g_rs.drawn_h = h;
    g_resize_phase.store(kResizePreview, std::memory_order_release);
    return 1;
}

int end_locked() {
    if (g_resize_phase.load(std::memory_order_acquire) == kResizeIdle) return 0;
    g_resize_phase.store(kResizeSettling, std::memory_order_release);
    // `previewed` (not child_hidden) decides: the child handle may be null or
    // already gone while the preview frames were drawn, and Tk must STILL get
    // the final geometry.
    const bool was_previewing = g_rs.previewed;
    if (g_rs.child_hidden && g_rs.child && IsWindow(g_rs.child)) {
        ShowWindow(g_rs.child, SW_SHOW);
    }
    g_rs.child_hidden = false;
    g_rs.previewed = false;
    if (g_rs.top && IsWindow(g_rs.top) && was_previewing) {
        RECT r{};
        if (GetWindowRect(g_rs.top, &r)) {
            SetWindowPos(g_rs.top, nullptr, r.left, r.top, r.right - r.left,
                         r.bottom - r.top,
                         SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE |
                             SWP_FRAMECHANGED);
        }
        UINT w = 0, h = 0;
        if (client_size(g_rs.top, &w, &h)) (void)rt_resize(w, h);
        RedrawWindow(g_rs.top, nullptr, nullptr,
                     RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW |
                         RDW_ERASE);
    }
    drop_capture();
    g_capture_seen.store(false, std::memory_order_release);
    g_resize_phase.store(kResizeIdle, std::memory_order_release);
    return 1;
}

// --- the window-proc subclass ---------------------------------------------
//
// WHY THE SUBCLASS IS HERE AND NOT A PYTHON ctypes CALLBACK. A ctypes
// WNDPROC puts a Python callback on the stack while Windows dispatches; the
// work below (PrintWindow, ShowWindow, SetWindowPos) makes Tk run its own
// event handling which can invoke Python `after` callbacks, and on CPython
// 3.12+ a Python callback nested inside a ctypes callback aborts the process
// (measured in resize.rs). Here there is no Python on the stack.

LRESULT CALLBACK resize_wndproc(HWND hwnd, UINT msg, WPARAM wparam,
                                LPARAM lparam) {
    // THE PROC TO CHAIN TO, READ BEFORE THE MATCH (WM_NCDESTROY clears it)
    // from the atomic mirror, NOT from g_rs under the lock: a nested message
    // dispatched while this thread holds the state lock (PrintWindow /
    // ShowWindow / SetWindowPos inside arm / step / end) must still reach
    // Tk's own proc - the final geometry replay depends on it. The earlier
    // early return of DefWindowProcW here dropped Tk's replay in this C++
    // reference build while the Rust helper chained through, so the two
    // implementations disagreed on the live gesture. Every case below still
    // refuses the state lock while it is held (TryResizeLock), so a nested
    // message only chains through and never touches half-mutated state.
    const LONG_PTR chain = g_hook_chain.load(std::memory_order_acquire);
    // LOST-EXIT SAFETY NET: capture was seen during this gesture and is gone
    // now without WM_EXITSIZEMOVE (session lock, desktop switch, modal dialog
    // taking the loop). Settle the gesture on the next message instead of
    // leaving the child hidden and the phase armed forever.
    const int phase = g_resize_phase.load(std::memory_order_acquire);
    if ((phase == kResizeArmed || phase == kResizePreview) &&
        msg != kMsgExitSizeMove && msg != kMsgNcDestroy) {
        TryResizeLock lk;
        if (lk.ok() && g_rs.top == hwnd) {
            if (GetCapture() == hwnd) {
                g_capture_seen.store(true, std::memory_order_release);
            } else if (g_capture_seen.load(std::memory_order_acquire)) {
                (void)end_locked();
            }
        }
    }
    bool swallow = false;
    bool swallow_erase = false;
    switch (msg) {
        case kMsgEnterSizeMove: {
            // Only the window the subclass was installed for may arm (the Tk
            // child handle belongs to that toplevel).
            TryResizeLock lk;
            if (lk.ok() && g_rs.hook_top == hwnd && g_rs.hook_installed) {
                const HWND child = g_rs.hook_child;
                (void)arm_locked(hwnd, child);
            }
            break;
        }
        case kMsgWindowPosChanged:
        case kMsgSize: {
            // Only while a gesture is armed for THIS window: the preview owns
            // the frame and the message is swallowed from Tk.
            const int p = g_resize_phase.load(std::memory_order_acquire);
            if (p == kResizeArmed || p == kResizePreview) {
                TryResizeLock lk;
                if (lk.ok() && g_rs.top == hwnd) {
                    UINT w = 0, h = 0;
                    if (client_size(hwnd, &w, &h)) {
                        if (step_locked(static_cast<int>(w),
                                        static_cast<int>(h)) == 1) {
                            swallow = true;
                        }
                    }
                }
            }
            break;
        }
        case kMsgExitSizeMove: {
            TryResizeLock lk;
            if (lk.ok() && g_rs.top == hwnd) (void)end_locked();
            break;
        }
        case kMsgEraseBkgnd: {
            // While the preview frame covers the whole client, a GDI
            // background erase would paint over the D2D swapchain frame.
            // Claim "erased" without painting - only while the frame is
            // really up for THIS window.
            if (g_resize_phase.load(std::memory_order_acquire) ==
                kResizePreview) {
                TryResizeLock lk;
                if (lk.ok() && g_rs.top == hwnd && g_rs.child_hidden) {
                    swallow_erase = true;
                }
            }
            break;
        }
        case kMsgNcDestroy: {
            // The window is being destroyed: forget the subclass and drop any
            // gesture so the phase can never stay armed for a window that no
            // longer exists. OWNERSHIP: only the gesture's window drops the
            // gesture, and only the subclassed window forgets the subclass.
            TryResizeLock lk;
            if (lk.ok()) {
                if (g_rs.top == hwnd) {
                    g_rs.top = nullptr;
                    g_rs.child = nullptr;
                    g_rs.child_hidden = false;
                    drop_gesture();
                    g_resize_phase.store(kResizeIdle, std::memory_order_release);
                    g_capture_seen.store(false, std::memory_order_release);
                }
                if (g_rs.hook_top == hwnd) {
                    g_rs.hook_installed = false;
                    g_rs.hook_old_proc = 0;
                    g_rs.hook_top = nullptr;
                    g_rs.hook_child = nullptr;
                    g_hook_chain.store(0, std::memory_order_release);
                }
            } else {
                g_resize_phase.store(kResizeIdle, std::memory_order_release);
                g_capture_seen.store(false, std::memory_order_release);
            }
            break;
        }
        default:
            break;
    }
    if (swallow) return 0;
    if (swallow_erase) return 1;
    if (chain != 0) {
        // THE CHAIN MUST GO THROUGH CallWindowProcW, NEVER A DIRECT
        // FUNCTION-POINTER CAST. SetWindowLongPtrW(GWLP_WNDPROC) returns an
        // opaque proc value (on x64 a thunk-style handle, not a plain code
        // pointer); calling it as a function pointer skipped Tk's own window
        // bookkeeping: measured - the toplevel resized to its OUTER frame
        // size (720x560 client -> 736x599) right after WM_ENTERSIZEMOVE, the
        // phase jumped straight to 2, and WM_PAINT never validated the
        // client (a >100-paints-per-update storm, then a stall of the Tk
        // thread after WM_EXITSIZEMOVE). CallWindowProcW routes through the
        // same indirection the message dispatch uses.
        return CallWindowProcW(reinterpret_cast<WNDPROC>(chain), hwnd, msg,
                               wparam, lparam);
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

// True when a live window subclass is installed or a gesture is in flight.
// The in-DLL self-test must not tear down either to exercise the refusal
// contract: it runs those destructive checks only when this is false.
bool resize_selftest_live_state() {
    ResizeLock lk;
    (void)lk;
    return g_resize_phase.load(std::memory_order_acquire) != kResizeIdle ||
           g_rs.hook_installed || g_rs.hook_old_proc != 0;
}

}  // namespace

HOOKIP_API int hookip_resize_available(void) {
    ResizeLock lk;
    (void)lk;
    return load_libs() ? 1 : 0;
}

HOOKIP_API int hookip_resize_install(void* top_hwnd, void* child_hwnd) {
    HWND top = static_cast<HWND>(top_hwnd);
    if (!top) return 0;
    ResizeLock lk;
    (void)lk;
    if (!IsWindow(top)) return 0;
    // A recorded subclass whose window is already gone must not block a NEW
    // window from ever installing.
    if (g_rs.hook_installed &&
        (!g_rs.hook_top || !IsWindow(g_rs.hook_top))) {
        g_rs.hook_installed = false;
        g_rs.hook_old_proc = 0;
        g_rs.hook_top = nullptr;
        g_rs.hook_child = nullptr;
        g_hook_chain.store(0, std::memory_order_release);
    }
    if (g_rs.hook_installed) {
        return g_rs.hook_top == top ? 1 : 0;
    }
    SetLastError(0);
    const LONG_PTR old = SetWindowLongPtrW(
        top, GWLP_WNDPROC,
        reinterpret_cast<LONG_PTR>(&resize_wndproc));
    if (old == 0 && GetLastError() != 0) return 0;
    g_rs.hook_old_proc = old;
    g_rs.hook_top = top;
    g_rs.hook_child = static_cast<HWND>(child_hwnd);
    g_rs.hook_installed = true;
    g_hook_chain.store(old, std::memory_order_release);
    return 1;
}

HOOKIP_API int hookip_resize_uninstall(void) {
    ResizeLock lk;
    (void)lk;
    (void)end_locked();
    if (!g_rs.hook_installed) return 0;
    const LONG_PTR old = g_rs.hook_old_proc;
    const HWND top = g_rs.hook_top;
    g_rs.hook_installed = false;
    g_rs.hook_old_proc = 0;
    g_rs.hook_top = nullptr;
    g_rs.hook_child = nullptr;
    if (top && IsWindow(top)) {
        SetWindowLongPtrW(top, GWLP_WNDPROC, old);
    }
    // Clear the chain mirror only AFTER Tk's proc is back: a message that
    // slipped in while the restore was running still chains to Tk.
    g_hook_chain.store(0, std::memory_order_release);
    return 1;
}

HOOKIP_API int hookip_resize_warm(void* top_hwnd) {
    HWND top = static_cast<HWND>(top_hwnd);
    ResizeLock lk;
    (void)lk;
    if (!ensure_factories()) return 0;
    // NEVER retarget an in-flight gesture: `top` is the window whose preview
    // is live and the RT is bound to it.
    if (top && IsWindow(top) &&
        g_resize_phase.load(std::memory_order_acquire) == kResizeIdle) {
        g_rs.top = top;
        (void)ensure_render_target();
    }
    return 1;
}

HOOKIP_API int hookip_resize_arm(void* top_hwnd, void* child_hwnd) {
    ResizeLock lk;
    (void)lk;
    return arm_locked(static_cast<HWND>(top_hwnd),
                      static_cast<HWND>(child_hwnd));
}

HOOKIP_API int hookip_resize_step(int32_t w, int32_t h) {
    ResizeLock lk;
    (void)lk;
    return step_locked(w, h);
}

HOOKIP_API int hookip_resize_end(void) {
    ResizeLock lk;
    (void)lk;
    return end_locked();
}

HOOKIP_API int hookip_resize_phase(void) {
    return g_resize_phase.load(std::memory_order_acquire);
}

HOOKIP_API void hookip_resize_release(void) {
    ResizeLock lk;
    (void)lk;
    release_all_locked();
}

HOOKIP_API int hookip_selftest(void) {
    unsigned char buf[512];
    HookipHelloInfo info{};
    uint32_t offs[64]{};
    uint32_t lens[64]{};

    // The app calls selfcheck() AGAIN from Diagnostics while it is LIVE: its
    // hardware tier is set and its resize subclass is installed. Caller-
    // visible state must survive the self-test unchanged, so save the tier
    // and the warm shade ring before any check mutates them and restore them
    // at the end.
    const int saved_tier = hookip_tier();
    const ShadeRingSnapshot shade_snap = shade_ring_snapshot();
    SparkRingSnapshot spark_snap = {};
    spark_ring_snapshot(&spark_snap);

    // THE IMPLEMENTATION ID MUST BE THIS BUILD'S OWN VALUE: a DLL built
    // from the other implementation (or a stitched-together one) reports
    // the wrong id, and the bridge would name the helper wrongly.
    // HOOKIP_EXPECT_IMPL is the identity of the DLL this translation unit is
    // LINKED AGAINST (the C++ reference: HOOKIP_IMPL_CPP; the parity test
    // exe linked to the Rust DLL: 2 via /DHOOKIP_EXPECT_IMPL=2).
    if (hookip_native_impl() != HOOKIP_EXPECT_IMPL) return 79;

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

    // FRAME SHADER: the pre-redraw table, the per-frame shade and the packed
    // buffer must describe the SAME colours, and the endpoints must be exact
    // (a fade that does not start or end on its own colours is a visible
    // jump). A wrong channel order or a shifted curve would still "animate".
    {
        const uint32_t from = 0x141a27u, to = 0x1b2130u;
        uint32_t table[HOOKIP_SHADE_MAX_STEPS] = {};
        unsigned char packed[HOOKIP_SHADE_MAX_STEPS * 3] = {};
        const uint32_t steps = 6;
        if (hookip_shades_fill(from, to, steps, table) != (int)steps)
            return 44;
        if (table[0] != from) return 45;             // starts on `from`
        if (table[steps - 1] != to) return 46;       // ends on `to`
        if (hookip_shades_pack(from, to, steps, packed, sizeof(packed)) !=
            (int)steps)
            return 47;
        for (uint32_t k = 0; k < steps; ++k) {
            const uint32_t rgb = ((uint32_t)packed[k * 3] << 16) |
                                 ((uint32_t)packed[k * 3 + 1] << 8) |
                                 (uint32_t)packed[k * 3 + 2];
            if (rgb != table[k]) return 48;          // table == packed
            const double t = (double)k / (double)(steps - 1);
            if (hookip_shade_at(from, to, t) != table[k])
                return 49;                           // frame == table
        }
        // the curve is MONOTONE per channel: never a backward step
        for (uint32_t k = 1; k < steps; ++k)
            if ((table[k] & 0xFFu) < (table[k - 1] & 0xFFu)) return 50;
        // t outside 0..1 (and NaN) clamps instead of wrapping a channel
        if (hookip_shade_at(from, to, -5.0) != from) return 51;
        if (hookip_shade_at(from, to, 5.0) != to) return 52;
        const double nan_t = std::nan("");   // a listener may pass a bad t
        if (hookip_shade_at(from, to, nan_t) != from) return 53;
        // a short buffer is REFUSED, never partially written
        if (hookip_shades_pack(from, to, steps, packed, steps * 3u - 1u) != 0)
            return 54;
        // null outputs are refused, not dereferenced
        if (hookip_shades_fill(from, to, steps, nullptr) != 0) return 55;
        if (hookip_shades_pack(from, to, steps, nullptr, 64) != 0) return 56;
        // steps are clamped into the documented 2..MAX range
        uint32_t small[2] = {};
        if (hookip_shades_fill(from, to, 0, small) != 2) return 57;
        if (small[0] != from || small[1] != to) return 58;

        // WARM SHADER: a warmed table must answer the SAME words the
        // formula does, at every index, and a COLD lookup must report the
        // sentinel rather than a wrong colour.
        hookip_shade_clear();
        if (hookip_shade_lookup(from, to, steps, 0, 0) == HOOKIP_SHADE_LOOKUP_COLD)
            { /* cold is the DOCUMENTED answer here, not a failure */ }
        if (hookip_shade_warm(from, to, steps) != (int)steps) return 59;
        for (uint32_t k = 0; k < steps; ++k)
            if (hookip_shade_lookup(from, to, steps, 0, k) != table[k])
                return 60;                    // warm table == formula table
        // an out-of-range index clamps to the last step instead of reading
        // past the table
        if (hookip_shade_lookup(from, to, steps, 0, 99u) != table[steps - 1])
            return 61;
        // warm twice is idempotent (no duplicate slot, same answer)
        if (hookip_shade_warm(from, to, steps) != (int)steps) return 62;
        if (hookip_shade_lookup(from, to, steps, 0, 1) != table[1])
            return 63;
        // a DIFFERENT key must not read the first table: warm a second one
        if (hookip_shade_warm(to, from, steps) != (int)steps) return 64;
        uint32_t rev[HOOKIP_SHADE_MAX_STEPS] = {};
        if (hookip_shades_fill(to, from, steps, rev) != (int)steps) return 65;
        if (hookip_shade_lookup(to, from, steps, 0, 2) != rev[2]) return 66;
        if (hookip_shade_lookup(from, to, steps, 0, 2) != table[2]) return 67;
        // FRACTION mode is the formula at the same t (the table's curve)
        const uint32_t mid = hookip_shade_lookup(from, to, steps, 1, 32768u);
        if (mid != hookip_shade_at(from, to, 32768.0 / 65535.0)) return 68;
        // 0 and 65535 are exactly the table's ends
        if (hookip_shade_lookup(from, to, steps, 1, 0u) != from) return 69;
        if (hookip_shade_lookup(from, to, steps, 1, 65535u) != to) return 70;
        // COLD after a clear: the sentinel, never a stale colour
        hookip_shade_clear();
        if (hookip_shade_lookup(from, to, steps, 0, 1) != HOOKIP_SHADE_LOOKUP_COLD)
            return 71;
        // THE RING IS BOUNDED: nine different keys never corrupt a lookup
        for (uint32_t j = 0; j < 9u; ++j) {
            const uint32_t a = 0x101010u * (j + 1u);
            if (hookip_shade_warm(a, to, steps) != (int)steps) return 72;
        }
        uint32_t last_tab[HOOKIP_SHADE_MAX_STEPS] = {};
        if (hookip_shades_fill(0x101010u * 9u, to, steps, last_tab) !=
            (int)steps) return 73;
        if (hookip_shade_lookup(0x101010u * 9u, to, steps, 0, 3) !=
            last_tab[3]) return 74;
        // TIER SCALING: a weak machine gets FEWER steps, and a strong one is
        // never handed MORE than the design size (measured: past 6 steps each
        // extra step is a repaint that shows one colour level or none).
        const int t0 = hookip_shade_steps_tier(0, 6);
        const int t1 = hookip_shade_steps_tier(1, 6);
        const int t2 = hookip_shade_steps_tier(2, 6);
        // NON-DECREASING, NOT STRICTLY INCREASING: for a base below 4 the
        // weak rung keeps the caller's own size (3 -> 3), so t0 == t1 is the
        // documented answer, exactly as the Rust self-test asserts
        // (`t0 <= t1 && t1 <= t2`). A strict `<` here would fail on a small
        // base and disagree with the Rust build.
        if (!(t0 <= t1 && t1 <= t2)) return 75;
        if (t0 < 2 || t2 > HOOKIP_SHADE_MAX_STEPS) return 76;
        // THE WEAK TABLE MUST NOT WASTE A REPAINT: every step a NEW colour
        {
            const uint32_t n0 = (uint32_t)t0;
            uint32_t prev = 0xFFFFFFFFu;
            for (uint32_t k = 0; k < n0; ++k) {
                const uint32_t rgb =
                    shade_rgb(0x141a27u, 0x1b2130u, (double)k / (double)(n0 - 1u));
                if (rgb == prev) return 79;
                prev = rgb;
            }
        }
        // an absurd base still clamps into the documented range
        if (hookip_shade_steps_tier(2, 10000u) != HOOKIP_SHADE_MAX_STEPS)
            return 77;
        if (hookip_shade_steps_tier(0, 0u) < 2) return 78;
        // THE HARDWARE TIER: storing it clamps and reads back; the "ask
        // this machine" form (-1) answers what the stored tier affords.
        if (hookip_set_tier(0) != 0 || hookip_tier() != 0) return 80;
        if (hookip_shade_steps_tier(-1, 6) != hookip_shade_steps_tier(0, 6))
            return 81;
        if (hookip_set_tier(2) != 2 || hookip_tier() != 2) return 82;
        if (hookip_shade_steps_tier(-1, 6) != hookip_shade_steps_tier(2, 6))
            return 83;
        if (hookip_set_tier(99) != 2 || hookip_set_tier(-5) != 0) return 84;
        // THE TAB-LAYOUT FIT: a pane that exactly holds the three columns
        // must still FIT (the Details share leaves the treeview's slack
        // back), and a pane too narrow must say it needs the sideways bar.
        {
            uint32_t lw[3] = {0, 0, 0};
            int32_t lf = 0;
            if (hookip_layout_cols(792u, 298u, 152u, 230u, 0u, 720u, 4u,
                                   lw, &lf) != 1 ||
                lw[0] != 298u || lw[1] != 152u || lw[2] != 338u || lf != 1)
                return 85;
            if (hookip_layout_cols(520u, 298u, 152u, 230u, 0u, 720u, 4u,
                                   lw, &lf) != 1 ||
                lw[2] != 230u || lf != 0)
                return 86;
        }
    }
    // THE RESIZE PREVIEW: both builds must REFUSE the same bad asks (a null
    // window, a 1x1 client) without touching any resource, and the phase
    // must start idle. BOTH builds implement the full preview (the Rust
    // caller and the C++ reference are the same contract), so the
    // availability bit is only required to be a bool answer here.
    //
    // THE LIVE HOOK: the app installs its REAL window subclass after startup
    // and Diagnostics can run this self-test at any later moment. The
    // destructive refusal contract below calls hookip_resize_uninstall(),
    // which would remove that live subclass and answer 1 - a healthy helper
    // then returned code 94, the bridge retired it for the session, and the
    // native resize preview was lost. Run the destructive checks only on a
    // pristine helper; with a live subclass or gesture, verify only the
    // read-only availability contract and leave the app's hook/phase alone.
    const bool resize_live = resize_selftest_live_state();
    if (!resize_live) {
        if (hookip_resize_phase() != HOOKIP_RESIZE_IDLE) return 87;
        if (hookip_resize_arm(nullptr, nullptr) != 0) return 88;
        if (hookip_resize_step(0, 0) != 0) return 89;
        if (hookip_resize_step(-1, 10) != 0) return 90;
        hookip_resize_release();
        if (hookip_resize_phase() != HOOKIP_RESIZE_IDLE) return 91;
        if (hookip_resize_install(nullptr, nullptr) != 0) return 92;
        if (hookip_resize_install(reinterpret_cast<void*>(static_cast<uintptr_t>(0x1234)),
                                  nullptr) != 0) return 93;
        if (hookip_resize_uninstall() != 0) return 94;
        if (hookip_resize_phase() != HOOKIP_RESIZE_IDLE) return 95;
    }
    {
        const int avail = hookip_resize_available();
        if (avail != 0 && avail != 1) return 96;
        // the answer is constant for the life of the process
        if (hookip_resize_available() != avail) return 97;
    }
    if (!resize_live) {
        if (hookip_resize_end() != 0 ||
            hookip_resize_phase() != HOOKIP_RESIZE_IDLE)
            return 98;
    }
    // THE SPARKLINE RING: push/clear/info/peak/sig/frame must agree with the
    // flat entry point for the same pushes, keep finite samples only, and
    // stop at the 720 cap. Codes 99..114 match the Rust self-test exactly
    // (parity). The snapshot restores the live app's ring at the end.
    {
        hookip_spark_clear();
        if (hookip_spark_push(1.0f, 0.5f) != 1) return 99;
        if (hookip_spark_push(2.0f, 4.0f) != 2) return 100;
        uint32_t rc = 0u, rrev = 0u;
        if (hookip_spark_ring_info(&rc, &rrev) != 1 || rc != 2u || rrev == 0u)
            return 101;
        if (hookip_spark_ring_peak() != 4.0f) return 102;
        if (hookip_spark_ring_sig(4u) == 0u) return 103;
        const float flat2[4] = {1.0f, 0.5f, 2.0f, 4.0f};
        double fu[8] = {}, fd[8] = {}, ru[8] = {}, rd[8] = {};
        const int a = hookip_spark_frame(flat2, 2u, 2u, 100.0f, 50.0f, 4.0f,
                                         fu, fd, 4u);
        const int b = hookip_spark_ring_frame(2u, 100.0f, 50.0f, 4.0f,
                                              ru, rd, 4u);
        if (a != 2 || b != a) return 104;
        for (int i = 0; i < 4; ++i)
            if (fu[i] != ru[i] || fd[i] != rd[i]) return 105;
        if (hookip_spark_ring_info(nullptr, &rrev) != 0) return 106;
        if (hookip_spark_ring_frame(2u, 100.0f, 50.0f, 4.0f, nullptr, rd, 4u)
            != 0)
            return 107;
        if (hookip_spark_clear() == rrev) return 108;
        if (hookip_spark_push(0.0f, 0.0f) != 1) return 109;
        if (hookip_spark_ring_sig(8u) != 0u) return 110;
        if (hookip_spark_ring_frame(2u, 100.0f, 50.0f, 4.0f, ru, rd, 4u) != 0)
            return 111;
        hookip_spark_push(std::nanf(""), -5.0f);
        if (hookip_spark_ring_peak() != 0.0f) return 112;
        hookip_spark_clear();
        for (int i = 0; i < 720; ++i) hookip_spark_push(0.0f, 0.0f);
        if (hookip_spark_push(9.0f, 9.0f) != 720) return 113;
        if (hookip_spark_ring_peak() != 9.0f) return 114;
    }
    // The caller's tier and warm shade ring are restored, not reset to
    // hard-coded defaults (see the saved values at the top).
    hookip_set_tier(saved_tier);
    shade_ring_restore(shade_snap);
    spark_ring_restore(&spark_snap);
    return 0;
}
