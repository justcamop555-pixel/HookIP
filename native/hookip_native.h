#pragma once
#include <cstdint>
#include <cstddef>
#if defined(_WIN32)
#define HOOKIP_API extern "C" __declspec(dllexport)
#else
#define HOOKIP_API extern "C" __attribute__((visibility("default")))
#endif
struct HookipHelloInfo {
    uint32_t total;
    uint32_t sni_start;
    uint32_t sni_end;
    int32_t has_sni;
};
static_assert(sizeof(HookipHelloInfo) == 16,
              "HookipHelloInfo must match native.py _Info");
static_assert(offsetof(HookipHelloInfo, total) == 0, "ABI total offset");
static_assert(offsetof(HookipHelloInfo, sni_start) == 4, "ABI sni_start offset");
static_assert(offsetof(HookipHelloInfo, sni_end) == 8, "ABI sni_end offset");
static_assert(offsetof(HookipHelloInfo, has_sni) == 12, "ABI has_sni offset");
HOOKIP_API uint32_t hookip_native_abi(void);
HOOKIP_API int hookip_parse_client_hello(
    const unsigned char* data, uint32_t len, int allow_partial,
    HookipHelloInfo* out);

// Deterministic "chunk" strategy planner. Writes absolute byte offsets and
// lengths; returns the number of chunks, or 0 when the native plan cannot be
// used (caller must fall back to Python). Never emits a segment that carries
// the whole SNI hostname.
HOOKIP_API int hookip_fragment_chunk(
    const unsigned char* data, uint32_t len, uint32_t chunk_size,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity);

// Normalized spring/ease curve, 0 at t=0 and 1 at t=1. Used by the GUI
// launch animation so its motion stays time-based instead of stretching
// under a slow paint. Python has an identical fallback formula.
HOOKIP_API double hookip_spring01(double t);

// ADAPTIVE TUNING SEAM (no OS calls in C++): the app measures its own
// CPU/RAM share and mirrors the verdict here, so the native helper and the
// Python UI agree on what "loaded" means. level: 0 cold, 1 warm, 2 hot.
// Returns the level that was stored.
HOOKIP_API int hookip_set_load(int level);
HOOKIP_API int hookip_load_level(void);

// --- GIL-free hot path (Python bridge only) --------------------------------
// When Python has handed us a pre-rendered plan (see native.py), the
// per-connection work is pure memory copying: no parsing, no RNG. These
// stay in C++ so a script can drive them without the interpreter lock.
//
// Copy `count` DISJOINT chunks of one immutable buffer into `out` (cap
// bytes total) and report where each landed. Returns the bytes copied
// (0 on any overlap/overflow = caller must fall back to Python).
HOOKIP_API uint32_t hookip_split_copy(const unsigned char* data, uint32_t len,
                                      const uint32_t* offsets,
                                      const uint32_t* lengths, uint32_t count,
                                      unsigned char* out, uint32_t cap,
                                      uint32_t* out_offsets,
                                      uint32_t* out_lengths);

// Under load the planner OPTIMIZES FOR COST: when the hello fits one
// chunk it is returned whole (one send, one allocation) instead of the
// random SNI split - the split only matters when the record is actually
// fragmented. Zero when there is nothing to plan (caller keeps its own
// strategy), exactly like hookip_fragment_chunk.
HOOKIP_API int hookip_plan_load(const unsigned char* data, uint32_t len,
                                 uint32_t chunk_size, uint32_t* offsets,
                                 uint32_t* lengths, uint32_t capacity);
// One combined plan: parse the ClientHello AND plan the fragment offsets in
// a single boundary crossing. Same total/SNI contract as
// hookip_parse_client_hello (returns 1 and fills `out`), plus the chunk
// count and offsets/lengths when `capacity` allows. A count of 0 with a
// valid `out` means "parsed, but no plan" - the caller then parses only.
HOOKIP_API int hookip_plan(uint32_t strategy,     // 0 = smart (GCM + one
                                                  // hostname-free chunk),
                                                  // 1 = deterministic chunks
                            const unsigned char* data, uint32_t len,
                            int allow_partial, uint32_t chunk_size,
                            HookipHelloInfo* out, uint32_t* offsets,
                            uint32_t* lengths, uint32_t capacity);

// ONE planner for EVERY strategy the Python side offers, in ONE boundary
// crossing: parse + split for smart(0), chunk(1), random(2), coarse(3).
// The separate per-strategy entry points above only ever served smart and
// chunk, so 'random' (the slowest: ~70 randint calls per connection) and
// 'coarse' planned entirely in Python even with a healthy DLL. Chunk sizes
// are drawn from the same distribution as Python's (uniform 1..n inside the
// hostname, never the whole hostname, 1..n through it for 'random'), so a
// plan produced here is interchangeable with the Python one. Returns
// 1 + number of pieces, or 0 when the record cannot be planned (the caller
// then plans in Python). Same parsing/validation contract as hookip_plan.
HOOKIP_API int hookip_plan_strategy(uint32_t strategy,
                                    const unsigned char* data, uint32_t len,
                                    int allow_partial, uint32_t chunk_size,
                                    HookipHelloInfo* out, uint32_t* offsets,
                                    uint32_t* lengths, uint32_t capacity);

// In-binary verification: 0 = the helper really works. Called by
// native.selfcheck() at startup so a damaged/foreign DLL is named
// instead of trusted.
HOOKIP_API int hookip_selftest(void);
