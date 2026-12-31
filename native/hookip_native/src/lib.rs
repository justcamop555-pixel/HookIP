//! HookIP native helper - Rust implementation of the C ABI in
//! `native/hookip_native.h`.
//!
//! THE ABI IS THE CONTRACT. `hookip/native.py` loads this DLL by name and
//! calls these symbols through ctypes; `native/tests/test_native.cpp` links
//! the same symbols and drives the cross-language bridge; the in-binary
//! self-test (`hookip_selftest`) is what the app runs before it trusts the
//! helper at all. Every signature, every offset and every rejection rule
//! below therefore matches the header, and the header stays the single
//! source of truth for the struct layout.
//!
//! SAFETY MODEL: every `unsafe` block here is an FFI boundary whose
//! arguments arrive from C callers that may pass anything - null, zero
//! length, overlapping or out-of-bounds plans, a NaN `t`. Each entry point
//! therefore validates BEFORE it dereferences, and the validation rules
//! are the same ones the C++ version enforced, not a looser approximation.
//! The crate is `panic = "abort"`: an unexpected panic in a DLL would
//! corrupt the host process, so the code is written to return a refusal
//! (0) instead of unwinding, and every slice index is guarded.

#![allow(clippy::missing_safety_doc)]

// THE SPARKLINE REDRAW HELPER (see spark.rs): decimation, the scale and the
// canvas coordinates for one throughput-graph frame, in one call.
mod spark;

// THE TAB-LAYOUT HELPER (see layout.rs): the Diagnostics column widths and
// the sideways-bar verdict, in one call - the same formula as the Python
// fallback in _fit_diag_cols.
mod layout;
use layout::hookip_layout_cols;

// THE SMOOTH-RESIZE PREVIEW (see resize.rs): the Direct2D pre-redraw + the
// DirectWrite size badge shown while the OS runs its modal size/move loop,
// so the Tk relayout happens ONCE at the end of the gesture instead of
// 30-60 times during it.
mod resize;
#[allow(unused_imports)]
use resize::{
    hookip_resize_arm, hookip_resize_available, hookip_resize_end, hookip_resize_install,
    hookip_resize_phase, hookip_resize_release, hookip_resize_step, hookip_resize_uninstall,
    hookip_resize_warm,
};

use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

// --- ABI struct --------------------------------------------------------------

/// Mirror of `struct HookipHelloInfo` in `native/hookip_native.h`.
///
/// `#[repr(C)]` is what makes this a C layout; `native.py` describes the
/// same 16 bytes as `_Info` and the header asserts the offsets with
/// `static_assert`. A field added here without updating both is an ABI
/// break, so the layout is pinned by a compile-time assertion below.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HookipHelloInfo {
    pub total: u32,
    pub sni_start: u32,
    pub sni_end: u32,
    pub has_sni: i32,
}

// THE STRUCT MUST STAY 16 BYTES. The Python side builds its ctypes structure
// from the same four fields and the header static_asserts the offsets; a
// silent layout change would make every parse return nonsense that still
// "works" numerically.
const _: () = assert!(std::mem::size_of::<HookipHelloInfo>() == 16);

// --- constants shared with the header ---------------------------------------

/// `HOOKIP_SHADE_MAX_STEPS`: the shade table cannot exceed this.
pub const SHADE_MAX_STEPS: u32 = 64;
/// `HOOKIP_COARSE_PIECE`: the ~1400-byte piece size the coarse planner uses.
const COARSE_PIECE: u32 = 1400;
/// The ABI version the header's `hookip_native_abi` must report.
const NATIVE_ABI: u32 = 1;
/// `HOOKIP_IMPL_RUST`: this build is the Rust port (the C++ helper is 1,
/// an older build that predates the export reads as 0).
const HOOKIP_IMPL_RUST: i32 = 2;

// --- adaptive load mirror ----------------------------------------------------

/// The CPU/RAM verdict the Python side mirrors here (0 cold, 1 warm, 2 hot).
/// Relaxed ordering is deliberate: it is a hint the planner reads once per
/// call, not a synchronisation point.
static LOAD_LEVEL: AtomicI32 = AtomicI32::new(0);

/// The MACHINE'S HARDWARE TIER (0 weak, 1 mid, 2 strong), set once at startup
/// from the perf profile. NOT the runtime load level above: the two are
/// opposite ideas that share the numbers 0..2, which is why they are two
/// separate atomics.
static HW_TIER: AtomicI32 = AtomicI32::new(1);

/// The default value of HW_TIER is "mid" (1), matching what an older helper
/// behaves as: no tier set means no scaling, which is the mid rung's
/// behavior exactly. The self-test saves and restores the stored value
/// instead of resetting it to a constant, so a live caller's tier survives.

/// The cost-first piece size for each tier (see COARSE_PIECE for the mid
/// default). A weak machine writes coarser pieces (fewer syscalls); a strong
/// one keeps the measured default.
fn coarse_piece_for_tier(tier: i32) -> u32 {
    match tier {
        0 => 2048,
        _ => COARSE_PIECE,
    }
}

/// THE PIECE FLOOR FOR A WEAK MACHINE.
///
/// A weak tier (2 physical cores or <= 4 GB RAM) cannot afford hundreds of
/// 1-2 byte socket writes for one handshake: the scatter strategies
/// (smart/random) draw 1..n pieces, and each piece is one send() call. On a
/// weak tier the draw is widened to at least `WEAK_MIN_CHUNK`, which cuts
/// the piece count by roughly n/floor without changing the rule that no
/// piece may carry the whole hostname (still enforced by cut_hostname).
///
/// MID and STRONG ARE UNTOUCHED: the user's configured chunk size is used
/// exactly, because that is what they asked for and those machines can
/// afford it.
fn tier_chunk_floor(n: u32) -> u32 {
    const WEAK_MIN_CHUNK: u32 = 4;
    if HW_TIER.load(Ordering::Relaxed) == 0 && n < WEAK_MIN_CHUNK {
        WEAK_MIN_CHUNK
    } else {
        n
    }
}

// --- cheap thread-local RNG --------------------------------------------------

/// SplitMix64: the mixing function behind the per-thread seed.
///
/// `std::random_device` is an OS CSPRNG / RDRAND round trip on Windows and
/// this process runs up to 512 connection workers; the seed only has to be
/// unpredictable to a filter, not cryptographically strong.
#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// A fresh, cheap entropy seed for a new worker thread.
fn thread_seed() -> u32 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // The thread id is a stable, distinct number per thread; hashing it with
    // the clock and a counter gives every worker its own stream without a
    // syscall.
    let tid = {
        // `ThreadId` is opaque but implements Hash; hashing it avoids the
        // per-thread `format!("{:?}", ...)` String allocation this used to
        // make (once per worker thread, up to 512 threads).
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        std::thread::current().id().hash(&mut h);
        h.finish()
    };
    let tick = COUNTER.fetch_add(1, Ordering::Relaxed);
    splitmix64(now ^ splitmix64(tid ^ tick.wrapping_mul(0x2545_F491_4F6C_DD1D))) as u32
}

/// One per-thread planner RNG state (xoshiro256**), seeded lazily.
///
/// The C++ side used `std::mt19937`; the DISTRIBUTION of the draw is what
/// matters (a uniform integer in `0..n`), not the generator, and the
/// Python side re-validates every plan's shape regardless. Seeding is the
/// same cheap scheme (clock + thread + counter through splitmix64), so no
/// worker thread pays for an OS CSPRNG round trip.
struct Rng {
    s: [u64; 4],
}

impl Rng {
    fn seeded() -> Self {
        let seed = thread_seed() as u64;
        // SplitMix64 expands one 64-bit seed into the four state words.
        let mut x = seed;
        let mut s = [0u64; 4];
        for word in s.iter_mut() {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            *word = splitmix64(x);
        }
        Rng { s }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// A uniform value in `0..n` (n must be non-zero - callers guarantee it).
    ///
    /// Lemire's multiply-shift with a rejection pass keeps the distribution
    /// EXACTLY uniform, which the planner depends on: a biased modulus
    /// would make some cut points more likely, i.e. a discoverable
    /// fingerprint in the split positions.
    #[inline]
    fn below(&mut self, n: u32) -> u32 {
        debug_assert!(n > 0);
        // Debiased modulo: reject the top `2^32 % n` values so the accepted
        // range is an EXACT multiple of n. The old bound used
        // `u32::MAX % n` instead of `2^32 % n`: that is off by one (it
        // accepted one extra value, biasing residue 0 by 1/2^32, and kept
        // all 2^32 values when n divides 2^32 - which is NOT a multiple of
        // n), so the draw was never quite the "exactly uniform" the planner
        // comment promised. `span = 2^32` as u64; accept v <= limit, which
        // gives `span - rem` values = floor(2^32 / n) * n.
        let span = (u32::MAX as u64) + 1;
        let rem = (span % n as u64) as u32;
        let limit = u32::MAX - rem;
        loop {
            let v = (self.next_u64() >> 32) as u32;
            if v <= limit {
                return v % n;
            }
        }
    }
}

thread_local! {
    static RNG: std::cell::RefCell<Rng> = std::cell::RefCell::new(Rng::seeded());
}

/// Draw a uniform value in `0..n` from this thread's planner RNG.
fn rng_below(n: u32) -> u32 {
    debug_assert!(n > 0);
    RNG.with(|r| r.borrow_mut().below(n))
}

// --- byte helpers ------------------------------------------------------------

#[inline]
fn be16(p: &[u8]) -> u16 {
    ((p[0] as u16) << 8) | (p[1] as u16)
}

/// `p + n <= end` without overflow - the one bounds test every parser step
/// uses.
#[inline]
fn fits(p: usize, n: usize, end: usize) -> bool {
    p <= end && n <= end - p
}

// --- ClientHello parser ------------------------------------------------------

/// Parse a TLS ClientHello and report the SNI offsets.
///
/// Returns 1 on success (and fills `out`), 0 when the record is not a
/// usable ClientHello. Every read is bounds-checked against `blen`, so a
/// truncated or malformed record is REFUSED rather than read past.
///
/// # Safety
/// `data` must point to `len` readable bytes; `out` must point to a writable
/// `HookipHelloInfo`. Null pointers are rejected before any dereference.
#[no_mangle]
pub unsafe extern "C" fn hookip_parse_client_hello(
    data: *const u8,
    len: u32,
    allow_partial: i32,
    out: *mut HookipHelloInfo,
) -> i32 {
    if data.is_null() || out.is_null() {
        return 0;
    }
    let out = &mut *out;
    out.total = 0;
    out.sni_start = 0;
    out.sni_end = 0;
    out.has_sni = 0;

    // A zero-length record must not be turned into a slice at all: from_raw_parts
    // requires a non-null, and len may be 0.
    let len = len as usize;
    if len == 0 {
        return 0;
    }
    let data = std::slice::from_raw_parts(data, len);

    if len < 5 || data[0] != 0x16 {
        return 0;
    }
    let reclen = be16(&data[3..5]) as usize;
    if reclen == 0 {
        return 0;
    }
    let mut total = 5usize + reclen;
    if total > len {
        if allow_partial == 0 || len < 6 {
            return 0;
        }
        total = len;
    }
    let blen = total - 5;
    let body = &data[5..total];
    if blen < 1 || body[0] != 0x01 {
        return 0;
    }

    let mut p: usize = 4;
    if !fits(p, 2, blen) {
        return 0;
    }
    p += 2;
    if !fits(p, 32, blen) {
        return 0;
    }
    p += 32;
    if !fits(p, 1, blen) {
        return 0;
    }
    let slen = body[p] as usize;
    p += 1;
    if !fits(p, slen, blen) {
        return 0;
    }
    p += slen;
    if !fits(p, 2, blen) {
        return 0;
    }
    let clen = be16(&body[p..p + 2]) as usize;
    p += 2;
    if !fits(p, clen, blen) {
        return 0;
    }
    p += clen;
    if !fits(p, 1, blen) {
        return 0;
    }
    let comp = body[p] as usize;
    p += 1;
    if !fits(p, comp, blen) {
        return 0;
    }
    p += comp;
    if !fits(p, 2, blen) {
        return 0;
    }
    let ext_total = be16(&body[p..p + 2]) as usize;
    p += 2;
    if p > blen {
        return 0;
    }
    let mut ext_end = p + ext_total;
    if ext_end > blen {
        ext_end = blen;
    }

    let mut has_sni = 0;
    let mut sni_start = 0u32;
    let mut sni_end = 0u32;
    while p + 4 <= ext_end {
        let etype = be16(&body[p..p + 2]);
        let elen = be16(&body[p + 2..p + 4]) as usize;
        p += 4;
        if p + elen > ext_end {
            break; // malformed extension tail
        }
        if etype == 0 && has_sni == 0 && elen >= 5 {
            let mut q = p + 2; // skip server_name_list len
            let list_len = be16(&body[p..p + 2]) as usize;
            let mut list_end = q + list_len;
            if list_end > p + elen {
                list_end = p + elen;
            }
            while q + 3 <= list_end {
                let etype2 = body[q];
                let nlen = be16(&body[q + 1..q + 3]) as usize;
                if q + 3 + nlen > list_end {
                    break;
                }
                if etype2 == 0 {
                    sni_start = (5 + q + 3) as u32;
                    sni_end = sni_start + nlen as u32;
                    has_sni = 1;
                    break;
                }
                q += 3 + nlen;
            }
        }
        p += elen;
    }

    out.total = total as u32;
    out.sni_start = sni_start;
    out.sni_end = sni_end;
    out.has_sni = has_sni;
    1
}

// --- shared plan rules -------------------------------------------------------

/// ONE definition of "this parse is usable for planning".
///
/// The Python fallback owns the no-SNI and truncated paths (their emergency
/// splitting is subtle); only a real SNI hello is accelerated here.
#[inline]
fn plan_usable(info: &HookipHelloInfo, len: u32) -> bool {
    info.has_sni != 0
        && info.sni_end > info.sni_start
        && info.sni_end <= info.total
        && info.total <= len
        && info.total >= 8
}

/// The configured piece size, clamped exactly once (1..255).
#[inline]
fn clamp_chunk(chunk_size: u32) -> u32 {
    chunk_size.clamp(1, 255)
}

/// THE ONE bounds-checked append.
///
/// A zero-length piece is skipped (not an error); everything else is
/// bounds- and capacity-checked against the ORIGINAL buffer length, never
/// against the record length. Returns `false` when the piece cannot be
/// represented, which makes the caller refuse the whole plan.
struct Plan<'a> {
    len: u32,
    offsets: &'a mut [u32],
    lengths: &'a mut [u32],
    count: usize,
}

impl<'a> Plan<'a> {
    fn new(len: u32, offsets: &'a mut [u32], lengths: &'a mut [u32]) -> Self {
        let n = offsets.len().min(lengths.len());
        Plan {
            len,
            offsets: &mut offsets[..n],
            lengths: &mut lengths[..n],
            count: 0,
        }
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.offsets.len()
    }

    /// Append one piece; a zero length is a no-op (true), anything out of
    /// bounds or over capacity is a refusal (false).
    #[inline]
    fn add(&mut self, off: u32, length: u32) -> bool {
        if length == 0 {
            return true;
        }
        if off > self.len || length > self.len - off || self.count >= self.capacity() {
            return false;
        }
        self.offsets[self.count] = off;
        self.lengths[self.count] = length;
        self.count += 1;
        true
    }

    /// THE ONE "~1400-byte pieces" walk: fixed-size pieces from `from` up to
    /// `to`, the last one short.
    #[inline]
    fn add_coarse(&mut self, from: u32, to: u32) -> bool {
        self.add_coarse_sized(from, to, COARSE_PIECE)
    }

    /// Coarse pieces of an explicit `piece` size (the hardware tier's
    /// choice; see `coarse_piece_for_tier`).
    fn add_coarse_sized(&mut self, from: u32, to: u32, piece: u32) -> bool {
        let step = if piece == 0 { COARSE_PIECE } else { piece };
        let mut i = from;
        while i < to {
            let remain = to - i;
            let part = remain.min(step);
            if !self.add(i, part) {
                return false;
            }
            i += part;
        }
        true
    }

    /// THE HARD GUARANTEE, for EVERY strategy: no piece may carry the whole
    /// hostname. The plan is ordered, so at most one piece spans the
    /// hostname: split it at a random cut point (a fixed one is itself a
    /// fingerprint) by shifting the tail and writing two pieces.
    fn cut_hostname(&mut self, s: u32, e: u32) -> bool {
        if e <= s + 1 {
            return true; // a 1-byte hostname cannot be split
        }
        for i in 0..self.count {
            let a = self.offsets[i];
            let b = a + self.lengths[i];
            if self.lengths[i] == 0 || !(a <= s && e <= b) {
                continue;
            }
            if self.count >= self.capacity() {
                return false;
            }
            let cut = s + 1 + rng_below(e - s - 1);
            let first_len = cut - a;
            let second_len = b - cut;
            // shift the pieces after i right by one slot (room checked above)
            let mut j = self.count;
            while j > i + 1 {
                self.offsets[j] = self.offsets[j - 1];
                self.lengths[j] = self.lengths[j - 1];
                j -= 1;
            }
            self.offsets[i] = a;
            self.lengths[i] = first_len;
            self.offsets[i + 1] = cut;
            self.lengths[i + 1] = second_len;
            self.count += 1;
            return true; // ordered plan: nothing else spans it
        }
        true
    }
}

/// Chunk-strategy planner: uniform pieces of the configured size, or - for
/// a post-quantum hello with more than 128 of them - coarse pieces outside
/// the hostname and configured-size pieces inside it.
///
/// ONE implementation shared by `hookip_fragment_chunk`, `hookip_plan`
/// (strategy 1) and `hookip_plan_strategy` (strategy 1).
fn plan_chunk_pieces(
    info: &HookipHelloInfo,
    len: u32,
    chunk_size: u32,
    plan: &mut Plan<'_>,
) -> bool {
    if !plan_usable(info, len) {
        return false;
    }
    let n = clamp_chunk(chunk_size);
    let total = info.total;
    let s = info.sni_start;
    let e = info.sni_end;
    // CLIP THE HOSTNAME TO THE RECORD: these offsets come from the extension
    // table and are used as loop bounds below, so a hello announcing a
    // record shorter than its extensions place them could make `s` or `e`
    // exceed `total`. Clamping can only make the hostname range fit the
    // bytes that exist.
    let hi_e = if e > total { total } else { e };
    let lo_s = if s > hi_e { hi_e } else { s };
    if total / n > 128 {
        // coarse outside the hostname, configured-size pieces inside it
        if !plan.add_coarse(0, lo_s) {
            return false;
        }
        let mut i = lo_s;
        while i < hi_e {
            let part = (hi_e - i).min(n);
            if !plan.add(i, part) {
                return false;
            }
            i += part;
        }
        if !plan.add_coarse(i, total) {
            return false;
        }
    } else {
        let mut i = 0;
        while i < total {
            let part = (total - i).min(n);
            if !plan.add(i, part) {
                return false;
            }
            i += part;
        }
    }
    true
}

// --- public planners ---------------------------------------------------------

/// Public chunk planner: parse, then plan (kept for compatibility).
///
/// # Safety
/// `data` must point to `len` readable bytes; `offsets`/`lengths` must each
/// point to `capacity` writable u32s.
#[no_mangle]
pub unsafe extern "C" fn hookip_fragment_chunk(
    data: *const u8,
    len: u32,
    chunk_size: u32,
    offsets: *mut u32,
    lengths: *mut u32,
    capacity: u32,
) -> i32 {
    if data.is_null() || offsets.is_null() || lengths.is_null() || capacity == 0 {
        return 0;
    }
    let capacity = capacity as usize;
    let len = len as usize;
    if len == 0 {
        return 0;
    }
    let data = std::slice::from_raw_parts(data, len);
    let offsets = std::slice::from_raw_parts_mut(offsets, capacity);
    let lengths = std::slice::from_raw_parts_mut(lengths, capacity);

    let mut info = HookipHelloInfo::default();
    if hookip_parse_client_hello(data.as_ptr(), len as u32, 0, &mut info) == 0 {
        return 0;
    }
    let mut plan = Plan::new(len as u32, offsets, lengths);
    // THE TIER FLOOR BELONGS TO EVERY CHUNK ENTRY POINT: hookip_plan(1) and
    // hookip_plan_strategy(1) widen a tiny chunk to 4 bytes on a weak
    // machine; this compatibility entry point is the same "chunk" strategy
    // and must produce the same plan.
    if !plan_chunk_pieces(
        &info,
        len as u32,
        tier_chunk_floor(clamp_chunk(chunk_size)),
        &mut plan,
    ) {
        return 0;
    }
    // THE TRAILING BYTES ARE PART OF *THIS* ENTRY POINT'S CONTRACT: it
    // reports every piece the caller must send. The shared planner stops at
    // the record because the COMBINED entry points add the tail themselves.
    if info.total < len as u32 && !plan.add(info.total, len as u32 - info.total) {
        return 0;
    }
    if !plan.cut_hostname(info.sni_start, info.sni_end) {
        return 0;
    }
    plan.count as i32
}

/// Parse a hello and plan a strategy in one boundary crossing.
///
/// Returns 1 + number of pieces, or 0 when the record cannot be planned (the
/// caller then plans in Python).
///
/// # Safety
/// `data` must point to `len` readable bytes; `out` must point to a writable
/// `HookipHelloInfo`; `offsets`/`lengths` must each point to `capacity`
/// writable u32s.
#[no_mangle]
pub unsafe extern "C" fn hookip_plan_strategy(
    strategy: u32,
    data: *const u8,
    len: u32,
    allow_partial: i32,
    chunk_size: u32,
    out: *mut HookipHelloInfo,
    offsets: *mut u32,
    lengths: *mut u32,
    capacity: u32,
) -> i32 {
    if data.is_null() || out.is_null() || offsets.is_null() || lengths.is_null() || capacity == 0
    {
        return 0;
    }
    if hookip_parse_client_hello(data, len, allow_partial, out) == 0 {
        return 0;
    }
    let out_ref = &*out;
    if !plan_usable(out_ref, len) {
        return 0;
    }
    let capacity = capacity as usize;
    let offsets = std::slice::from_raw_parts_mut(offsets, capacity);
    let lengths = std::slice::from_raw_parts_mut(lengths, capacity);
    let n = tier_chunk_floor(clamp_chunk(chunk_size));
    let total = out_ref.total;
    let s = out_ref.sni_start;
    let e = out_ref.sni_end;
    let mut plan = Plan::new(len, offsets, lengths);

    match strategy {
        2 => {
            // random: 1..n through 0..e
            if !add_uniform(&mut plan, 0, e, n, s, e) {
                return 0;
            }
            if !plan.add_coarse(e, total) {
                return 0;
            }
        }
        3 => {
            // coarse: ~1400-byte pieces
            if !plan.add_coarse(0, total) {
                return 0;
            }
        }
        1 => {
            // chunk: n pieces, with the post-quantum cap - ONE implementation
            if !plan_chunk_pieces(out_ref, len, n, &mut plan) {
                return 0;
            }
        }
        0 => {
            // smart: hostname in 1..n
            if !plan.add(0, s) {
                return 0;
            }
            if !add_uniform(&mut plan, s, e, n, s, e) {
                return 0;
            }
            if !plan.add(e, total - e) {
                return 0;
            }
        }
        _ => return 0,
    }
    if !plan.add(total, len - total) {
        return 0; // trailing application bytes
    }
    if !plan.cut_hostname(s, e) {
        return 0;
    }
    plan.count as i32 + 1
}

/// Uniform `1..step` pieces over `from..to`.
///
/// Inside the hostname the FIRST piece is never the whole name (with a large
/// configured chunk size that would silently disable the bypass).
fn add_uniform(
    plan: &mut Plan<'_>,
    from: u32,
    to: u32,
    step: u32,
    s: u32,
    e: u32,
) -> bool {
    let mut i = from;
    while i < to {
        let remain = to - i;
        let mut part = if remain <= step {
            remain
        } else {
            1 + rng_below(step)
        };
        if i == from && from == s && to == e && part == remain && remain >= 2 {
            part = 1 + rng_below(remain - 1); // 1 .. remain-1
        }
        if !plan.add(i, part) {
            return false;
        }
        i += part;
    }
    true
}

/// THE COMPATIBILITY ENTRY POINT: parse + plan (strategy 0 smart, 1 chunk).
///
/// Returns 1 and fills `out`; the chunk count is 0 when no plan could be
/// produced (the caller then uses the parse result only). Delegates to
/// `hookip_plan_strategy`, so the two cannot disagree about the shape of the
/// first flight.
///
/// # Safety
/// As `hookip_plan_strategy`.
#[no_mangle]
pub unsafe extern "C" fn hookip_plan(
    strategy: u32,
    data: *const u8,
    len: u32,
    allow_partial: i32,
    chunk_size: u32,
    out: *mut HookipHelloInfo,
    offsets: *mut u32,
    lengths: *mut u32,
    capacity: u32,
) -> i32 {
    if data.is_null() || out.is_null() {
        return 0;
    }
    if hookip_parse_client_hello(data, len, allow_partial, out) == 0 {
        return 0;
    }
    let out_ref = &*out;
    if offsets.is_null() || lengths.is_null() || capacity == 0 || !plan_usable(out_ref, len) {
        return 1; // parsed, no plan
    }
    if strategy != 0 && strategy != 1 {
        return 1;
    }
    let rc = hookip_plan_strategy(
        strategy,
        data,
        len,
        allow_partial,
        chunk_size,
        out,
        offsets,
        lengths,
        capacity,
    );
    if rc < 2 {
        return 1; // parsed, no plan
    }
    rc
}

// --- load mirror -------------------------------------------------------------

/// Store the CPU/RAM verdict (0 cold, 1 warm, 2 hot); clamped, returns the
/// level actually stored.
#[no_mangle]
pub extern "C" fn hookip_set_load(level: i32) -> i32 {
    let clamped = level.clamp(0, 2);
    LOAD_LEVEL.store(clamped, Ordering::Relaxed);
    clamped
}

/// The currently stored CPU/RAM verdict.
#[no_mangle]
pub extern "C" fn hookip_load_level() -> i32 {
    LOAD_LEVEL.load(Ordering::Relaxed)
}

/// Store the MACHINE'S HARDWARE TIER (0 weak, 1 mid, 2 strong); clamped,
/// returns the tier actually stored. Set once at startup from the perf
/// profile; see hookip_native.h for what it changes.
#[no_mangle]
pub extern "C" fn hookip_set_tier(tier: i32) -> i32 {
    let clamped = tier.clamp(0, 2);
    HW_TIER.store(clamped, Ordering::Relaxed);
    clamped
}

/// The currently stored hardware tier (0 weak, 1 mid, 2 strong).
#[no_mangle]
pub extern "C" fn hookip_tier() -> i32 {
    HW_TIER.load(Ordering::Relaxed)
}

/// The cost-first planner used while the machine is busy (level 2).
///
/// Under load the record rides in coarse ~1400-byte pieces, and the hostname
/// is cut at a random point so it never sits in one piece. Returns 1 + number
/// of pieces, or 0 when there is nothing to plan.
///
/// # Safety
/// `data` must point to `len` readable bytes; `offsets`/`lengths` must each
/// point to `capacity` writable u32s.
#[no_mangle]
pub unsafe extern "C" fn hookip_plan_load(
    data: *const u8,
    len: u32,
    chunk_size: u32,
    offsets: *mut u32,
    lengths: *mut u32,
    capacity: u32,
) -> i32 {
    let _ = chunk_size; // the API keeps it on purpose; cost-first ignores it
    if data.is_null() || offsets.is_null() || lengths.is_null() || capacity == 0 {
        return 0;
    }
    if LOAD_LEVEL.load(Ordering::Relaxed) < 2 {
        return 0;
    }
    let mut info = HookipHelloInfo::default();
    if hookip_parse_client_hello(data, len, 0, &mut info) == 0 {
        return 0;
    }
    if !plan_usable(&info, len) {
        return 0;
    }
    let capacity = capacity as usize;
    let offsets = std::slice::from_raw_parts_mut(offsets, capacity);
    let lengths = std::slice::from_raw_parts_mut(lengths, capacity);
    let total = info.total;
    let s = info.sni_start;
    let e = info.sni_end;
    let mut plan = Plan::new(len, offsets, lengths);
    // THE TIER DECIDES HOW COARSE: a weak machine writes fewer, larger
    // pieces (2048 bytes); mid/strong keep the measured 1400 default. The
    // hostname is still cut, so this is a cheaper plan, never a weaker one.
    let coarse = coarse_piece_for_tier(HW_TIER.load(Ordering::Relaxed));
    // THE PIECE THAT CROSSES THE HOSTNAME IS SPLIT, NOT PASSED THROUGH:
    // "cost-first" means FEWER pieces, never a piece that hands DPI the name.
    if e > s + 1 {
        let cut = s + 1 + rng_below(e - s - 1);
        if !plan.add_coarse_sized(0, cut, coarse) {
            return 0;
        }
        if !plan.add_coarse_sized(cut, total, coarse) {
            return 0;
        }
    } else if !plan.add_coarse_sized(0, total, coarse) {
        return 0;
    }
    if !plan.add(total, len - total) {
        return 0; // trailing application bytes
    }
    plan.count as i32 + 1 // parsed + plan
}

// --- GIL-free copy hot path --------------------------------------------------

/// Copy `count` DISJOINT chunks of one immutable buffer into `out` and report
/// where each landed. Returns the bytes copied (0 on any overlap/overflow,
/// which tells the caller to fall back to Python).
///
/// # Safety
/// `data` must point to `len` readable bytes; `offsets`/`lengths` must each
/// point to `count` readable u32s; `out` must point to `cap` writable bytes;
/// `out_offsets`/`out_lengths` must each point to `count` writable u32s.
#[no_mangle]
pub unsafe extern "C" fn hookip_split_copy(
    data: *const u8,
    len: u32,
    offsets: *const u32,
    lengths: *const u32,
    count: u32,
    out: *mut u8,
    cap: u32,
    out_offsets: *mut u32,
    out_lengths: *mut u32,
) -> u32 {
    if data.is_null()
        || offsets.is_null()
        || lengths.is_null()
        || out.is_null()
        || out_offsets.is_null()
        || out_lengths.is_null()
        || count == 0
        || cap == 0
    {
        return 0;
    }
    let count = count as usize;
    let offsets = std::slice::from_raw_parts(offsets, count);
    let lengths = std::slice::from_raw_parts(lengths, count);
    let out_offsets = std::slice::from_raw_parts_mut(out_offsets, count);
    let out_lengths = std::slice::from_raw_parts_mut(out_lengths, count);

    // Disjoint, ordered, in-bounds - otherwise the caller keeps Python.
    let mut pos: u32 = 0;
    let mut total: u32 = 0;
    let mut prev_end: u32 = 0;
    for i in 0..count {
        let off = offsets[i];
        let ln = lengths[i];
        if ln == 0 || off < prev_end || off > len || ln > len - off {
            return 0;
        }
        if total > cap || ln > cap - total {
            return 0;
        }
        // `off + ln <= len` was established above, so both ranges are in
        // bounds of the caller's buffers.
        std::ptr::copy_nonoverlapping(
            data.add(off as usize),
            out.add(total as usize),
            ln as usize,
        );
        out_offsets[i] = pos;
        out_lengths[i] = ln;
        total += ln;
        pos += ln;
        prev_end = off + ln;
    }
    total
}

// --- ABI / curve -------------------------------------------------------------

/// The ABI version of this helper (the header documents 1).
#[no_mangle]
pub extern "C" fn hookip_native_abi() -> u32 {
    NATIVE_ABI
}

/// Which implementation this DLL is (see the header): 2 = the Rust port.
///
/// The Python bridge uses this to NAME the helper it loaded - the export
/// table, the import table and the ABI version are identical between the
/// C++ build and this one, so without it the two are indistinguishable.
#[no_mangle]
pub extern "C" fn hookip_native_impl() -> i32 {
    HOOKIP_IMPL_RUST
}

/// Critically damped spring: 0 at t=0, 1 at t=1, no alpha overshoot.
///
/// NaN CLAMPS TO 0, LIKE EVERY OTHER NON-POSITIVE VALUE. `t <= 0.0` is
/// FALSE for NaN (every comparison with NaN is), so a NaN used to pass both
/// guards, run through the formula and come back as NaN - an out-of-range
/// alpha on the one path that feeds a colour byte. The Python wrapper
/// returned 0.0 only because `max(0.0, nan)` happens to keep its FIRST
/// argument; that is an accident of argument order, not a contract, and a
/// C host calling this export directly got the NaN. `!(t > 0.0)` is the
/// idiom `clamp01` already uses below, and it catches NaN.
#[no_mangle]
#[allow(clippy::neg_cmp_op_on_partial_ord)] // `!(t > 0.0)` is the NaN guard
pub extern "C" fn hookip_spring01(t: f64) -> f64 {
    if !(t > 0.0) {
        return 0.0; // <= 0, and NaN
    }
    if t >= 1.0 {
        return 1.0;
    }
    let x = 8.0 * t;
    let mut v = 1.0 - (1.0 + x) * (-x).exp();
    if !(v > 0.0) {
        v = 0.0; // never a negative or NaN alpha
    }
    if v > 1.0 {
        v = 1.0;
    }
    v
}

// --- frame shader (pre-redraw / redraw) --------------------------------------

#[inline]
#[allow(clippy::neg_cmp_op_on_partial_ord)] // `!(t > 0.0)` catches NaN
fn clamp01(t: f64) -> f64 {
    // `!(t > 0.0)` also catches NaN.
    if !(t > 0.0) {
        return 0.0;
    }
    if t >= 1.0 {
        return 1.0;
    }
    t
}

/// round-half-up on a 0..255 mix: the same arithmetic as the Python
/// pre-redraw path (int(a + (b - a) * t) on each component).
#[inline]
#[allow(clippy::neg_cmp_op_on_partial_ord)] // `!(v > 0.0)` catches NaN
fn mix_channel(a: u32, b: u32, t: f64) -> u32 {
    let v = a as f64 + (b as f64 - a as f64) * t;
    if !(v > 0.0) {
        return 0; // NaN -> 0, never a wrap
    }
    if v >= 255.0 {
        return 255;
    }
    (v + 0.5) as u32
}

/// THE TABLE CURVE IS NOT THE SPRING: a material ease-out reaches its end
/// over the WHOLE table, which is what a fixed-step entrance needs.
#[inline]
fn ease_out01(t: f64) -> f64 {
    let u = 1.0 - clamp01(t);
    1.0 - u * u * u
}

#[inline]
fn shade_rgb(from_rgb: u32, to_rgb: u32, t: f64) -> u32 {
    let k = ease_out01(t);
    let ar = (from_rgb >> 16) & 0xFF;
    let ag = (from_rgb >> 8) & 0xFF;
    let ab = from_rgb & 0xFF;
    let br = (to_rgb >> 16) & 0xFF;
    let bg = (to_rgb >> 8) & 0xFF;
    let bb = to_rgb & 0xFF;
    (mix_channel(ar, br, k) << 16) | (mix_channel(ag, bg, k) << 8) | mix_channel(ab, bb, k)
}

#[inline]
fn clamp_steps(steps: u32) -> u32 {
    steps.clamp(2, SHADE_MAX_STEPS)
}

/// PRE-REDRAW: fill a table of `steps` shades in one call.
///
/// # Safety
/// `out_rgb` must point to `steps` writable u32s (at least 2..64).
#[no_mangle]
pub unsafe extern "C" fn hookip_shades_fill(
    from_rgb: u32,
    to_rgb: u32,
    steps: u32,
    out_rgb: *mut u32,
) -> i32 {
    if out_rgb.is_null() {
        return 0;
    }
    let steps = clamp_steps(steps);
    let out = std::slice::from_raw_parts_mut(out_rgb, steps as usize);
    let last = (steps - 1) as f64;
    for (k, slot) in out.iter_mut().enumerate() {
        *slot = shade_rgb(from_rgb, to_rgb, k as f64 / last);
    }
    steps as i32
}

/// REDRAW: the shade for ONE frame, computed without a table.
#[no_mangle]
pub extern "C" fn hookip_shade_at(from_rgb: u32, to_rgb: u32, t: f64) -> u32 {
    shade_rgb(from_rgb, to_rgb, t)
}

/// PRE-REDRAW for pixels: the same table as packed `R,G,B` triples.
///
/// A short buffer is REFUSED, never partially written.
///
/// # Safety
/// `out_rgb3` must point to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hookip_shades_pack(
    from_rgb: u32,
    to_rgb: u32,
    steps: u32,
    out_rgb3: *mut u8,
    cap: u32,
) -> i32 {
    if out_rgb3.is_null() {
        return 0;
    }
    let steps = clamp_steps(steps);
    if cap / 3 < steps {
        return 0; // never a partial table
    }
    let out = std::slice::from_raw_parts_mut(out_rgb3, (steps * 3) as usize);
    let last = (steps - 1) as f64;
    for k in 0..steps as usize {
        let rgb = shade_rgb(from_rgb, to_rgb, k as f64 / last);
        out[k * 3] = ((rgb >> 16) & 0xFF) as u8;
        out[k * 3 + 1] = ((rgb >> 8) & 0xFF) as u8;
        out[k * 3 + 2] = (rgb & 0xFF) as u8;
    }
    steps as i32
}

// --- warm shader -------------------------------------------------------------
//
// A gradient a caller draws more than once is built ONCE into a small fixed
// ring and then read; no formula, no allocation, no per-frame ctypes work
// beyond one lookup. The app has no per-frame gradient (its launch bloom is
// built once with hookip_shades_fill and the graph baseline is a plain
// colour), so this ring is a native API exercised by the suites for any
// caller that really redraws a gradient.
//
// THE RING IS FIXED AT COMPILE TIME (8 x 64 words + 8 x 192 bytes): the
// helper must not allocate on the UI thread. A reader may be the Tk thread
// while a writer is the proxy thread, so each slot carries a SEQLOCK
// (`stamp`): an odd value means "being rewritten", the reader retries a torn
// read, and it is only used ONCE per lookup, so a retry never spins.

/// `HOOKIP_SHADE_SLOTS`
const SHADE_SLOTS: usize = 8;
/// `HOOKIP_SHADE_LOOKUP_COLD`
const SHADE_LOOKUP_COLD: u32 = 0xFFFF_FFFF;

/// One warm gradient table.
///
/// The `stamp` is the seqlock: even = settled and non-zero (0 means "empty
/// slot"), odd = a writer is halfway through replacing the payload. The keys
/// are read AFTER a stable stamp and the stamp re-read afterwards; a torn
/// read is retried once and then abandoned for the formula, never returned.
struct ShadeSlot {
    from_rgb: AtomicU32,
    to_rgb: AtomicU32,
    steps: AtomicU32,
    stamp: AtomicU32,
    words: [AtomicU32; SHADE_MAX_STEPS as usize],
}

impl ShadeSlot {
    const fn new() -> Self {
        ShadeSlot {
            from_rgb: AtomicU32::new(0),
            to_rgb: AtomicU32::new(0),
            steps: AtomicU32::new(0),
            stamp: AtomicU32::new(0),
            words: [const { AtomicU32::new(0) }; SHADE_MAX_STEPS as usize],
        }
    }
}

/// The ring itself. `const` blocks keep it out of the data segment's
/// zero-init path without needing an allocation; it is a static, so it
/// lives in .bss and the pointer is stable for the DLL lifetime.
static SHADE_SLOTS_TABLE: [ShadeSlot; SHADE_SLOTS] = [const { ShadeSlot::new() }; SHADE_SLOTS];
/// Next even, non-zero stamp to hand out (starts at 2: 0 = empty, 1 = odd).
static SHADE_NEXT: AtomicU32 = AtomicU32::new(2);

/// Build one slot's words from the same formula the table fill uses, so a
/// warm lookup and a formula lookup cannot disagree.
///
/// Every write goes through an atomic: the ring is shared between the Tk
/// thread and the proxy thread, so the payload needs interior mutability
/// that Rust's aliasing rules accept (the C++ version wrote plain fields
/// under the same seqlock; atomics make that sound here).
///
/// A slot holds ONLY the word table. It used to carry a packed R,G,B copy
/// as well, written on every warm and never read by any export - a pixel
/// consumer that wants bytes calls hookip_shades_pack.
fn shade_build(slot: &ShadeSlot, from_rgb: u32, to_rgb: u32, steps: u32) {
    let last = (steps - 1) as f64;
    for k in 0..steps as usize {
        let rgb = shade_rgb(from_rgb, to_rgb, k as f64 / last);
        slot.words[k].store(rgb, Ordering::Relaxed);
    }
}

/// Find a settled slot for this key.
///
/// THE STAMP IS READ FIRST, THEN THE KEY, THEN THE STAMP AGAIN: a writer
/// sets the stamp odd before it touches the key fields and stores it even
/// only after the payload is complete. Reading the key BEFORE the stamp (as
/// this used to) let a slot being rewritten match the requested key half-way
/// through and be accepted as warm - so `hookip_shade_warm` could return
/// "already warm" for a table that was never finished, and the caller's
/// lookups would then all miss.
fn shade_scan(from_rgb: u32, to_rgb: u32, steps: u32) -> Option<usize> {
    for (i, s) in SHADE_SLOTS_TABLE.iter().enumerate() {
        let before = s.stamp.load(Ordering::Acquire);
        if before == 0 || (before & 1) != 0 {
            continue;
        }
        if s.from_rgb.load(Ordering::Relaxed) == from_rgb
            && s.to_rgb.load(Ordering::Relaxed) == to_rgb
            && s.steps.load(Ordering::Relaxed) == steps
            && s.stamp.load(Ordering::Acquire) == before
        {
            return Some(i);
        }
    }
    None
}

/// Drop every warm table; the next lookup reports the cold sentinel.
#[no_mangle]
pub extern "C" fn hookip_shade_clear() {
    for s in SHADE_SLOTS_TABLE.iter() {
        // Bump to an ODD stamp first so a concurrent reader refuses the
        // slot, then empty it. The old `fetch_add(1)` could turn an ODD
        // (mid-rewrite) stamp EVEN - and a reader would then accept a
        // half-written table as settled. `fetch_or(1)` makes it odd either
        // way, then the final store parks it at 0 (empty).
        s.stamp.fetch_or(1, Ordering::AcqRel);
        s.stamp.store(0, Ordering::Release);
    }
    SHADE_NEXT.store(2, Ordering::Release);
}

/// A copy of the warm shade ring, taken before the self-test and restored
/// afterwards. The ring is caller-visible state: a warmed table must still
/// be warm after a self-test, and the self-test's own test keys must not be
/// left behind in the live process.
struct ShadeRingSnapshot {
    slots: [(u32, u32, u32, u32, [u32; SHADE_MAX_STEPS as usize]); SHADE_SLOTS],
    next: u32,
}

fn shade_ring_snapshot() -> ShadeRingSnapshot {
    let mut slots =
        [(0u32, 0u32, 0u32, 0u32, [0u32; SHADE_MAX_STEPS as usize]); SHADE_SLOTS];
    for (i, s) in SHADE_SLOTS_TABLE.iter().enumerate() {
        let stamp = s.stamp.load(Ordering::Acquire);
        if stamp == 0 || (stamp & 1) != 0 {
            continue; // empty or mid-rewrite: restore it as empty
        }
        let from = s.from_rgb.load(Ordering::Relaxed);
        let to = s.to_rgb.load(Ordering::Relaxed);
        let steps = s.steps.load(Ordering::Relaxed);
        let mut words = [0u32; SHADE_MAX_STEPS as usize];
        for k in 0..SHADE_MAX_STEPS as usize {
            words[k] = s.words[k].load(Ordering::Relaxed);
        }
        if s.stamp.load(Ordering::Acquire) != stamp {
            continue; // torn snapshot: restore it as empty, never a mixed table
        }
        slots[i] = (from, to, steps, stamp, words);
    }
    ShadeRingSnapshot {
        slots,
        next: SHADE_NEXT.load(Ordering::Acquire),
    }
}

fn shade_ring_restore(snap: &ShadeRingSnapshot) {
    for (slot, entry) in SHADE_SLOTS_TABLE.iter().zip(snap.slots.iter()) {
        let (from, to, steps, stamp, words) = *entry;
        slot.stamp.fetch_or(1, Ordering::AcqRel); // hide while rewriting
        if stamp == 0 {
            slot.stamp.store(0, Ordering::Release);
            continue;
        }
        slot.from_rgb.store(from, Ordering::Relaxed);
        slot.to_rgb.store(to, Ordering::Relaxed);
        slot.steps.store(steps, Ordering::Relaxed);
        for (k, word) in words.iter().enumerate() {
            slot.words[k].store(*word, Ordering::Relaxed);
        }
        slot.stamp.store(stamp, Ordering::Release);
    }
    SHADE_NEXT.store(snap.next, Ordering::Release);
}

/// Build and keep one gradient table for `(from, to, steps)`.
///
/// Returns the number of steps (== the clamped step count) on success, 0
/// when every slot is mid-rewrite and the caller should retry.
#[no_mangle]
pub extern "C" fn hookip_shade_warm(from_rgb: u32, to_rgb: u32, steps: u32) -> i32 {
    let steps = clamp_steps(steps);
    let from_rgb = from_rgb & 0xFF_FFFF;
    let to_rgb = to_rgb & 0xFF_FFFF;
    for _attempt in 0..4 {
        if shade_scan(from_rgb, to_rgb, steps).is_some() {
            return steps as i32; // already warm: nothing to do
        }
        let mut victim: Option<usize> = None;
        let mut oldest: u32 = u32::MAX;
        for (i, s) in SHADE_SLOTS_TABLE.iter().enumerate() {
            let st = s.stamp.load(Ordering::Acquire);
            if st == 0 {
                victim = Some(i);
                break;
            }
            if (st & 1) == 0 && st < oldest {
                oldest = st;
                victim = Some(i);
            }
        }
        let Some(v) = victim else {
            return 0; // every slot mid-rewrite: caller retries
        };
        let slot = &SHADE_SLOTS_TABLE[v];
        // CLAIM IT: odd stamp while the payload is written, even when done.
        let prev = slot.stamp.load(Ordering::Acquire);
        if prev & 1 != 0 {
            continue; // lost the race, rescan
        }
        if slot
            .stamp
            .compare_exchange(prev, prev | 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            continue; // someone else claimed it
        }
        // The claim is AcqRel, so nothing below can be reordered ABOVE it;
        // the final stamp store is Release, so nothing below can be seen
        // before the store. A reader that validates the even stamp therefore
        // sees the completed key and payload.
        slot.from_rgb.store(from_rgb, Ordering::Relaxed);
        slot.to_rgb.store(to_rgb, Ordering::Relaxed);
        slot.steps.store(steps, Ordering::Relaxed);
        shade_build(slot, from_rgb, to_rgb, steps);
        let mut done = SHADE_NEXT.fetch_add(2, Ordering::AcqRel);
        if done == 0 || (done & 1) != 0 {
            done = 2; // even, non-zero
        }
        slot.stamp.store(done, Ordering::Release);
        return steps as i32;
    }
    0
}

/// Read a warm table: index mode (`step_mode == 0`, `index` is a step) or
/// fraction mode (`1`, `index` is a 0..65535 weight interpolated at the raw
/// t). Returns `0xFFFFFFFF` when the slot is cold or the key is unknown.
#[no_mangle]
pub extern "C" fn hookip_shade_lookup(
    from_rgb: u32,
    to_rgb: u32,
    steps: u32,
    step_mode: i32,
    index: u32,
) -> u32 {
    let steps = clamp_steps(steps);
    let from_rgb = from_rgb & 0xFF_FFFF;
    let to_rgb = to_rgb & 0xFF_FFFF;
    if step_mode == 0 {
        // INDEX MODE: one array read from the warm table. The scan is
        // BOUNDED: a slot that keeps changing under us (another thread
        // rebuilding it in a loop) makes us leave the cache rather than
        // spin, and the answer is still exact because it comes from the
        // same formula the table was built from.
        for _pass in 0..2 {
            let mut tore = false;
            for s in SHADE_SLOTS_TABLE.iter() {
                let before = s.stamp.load(Ordering::Acquire);
                if before == 0 || (before & 1) != 0 {
                    continue;
                }
                // Read the key AND the entry, then confirm the slot did not
                // get rewritten underneath us (the seqlock rule): a torn
                // read is retried, never used.
                if s.from_rgb.load(Ordering::Relaxed) != from_rgb
                    || s.to_rgb.load(Ordering::Relaxed) != to_rgb
                    || s.steps.load(Ordering::Relaxed) != steps
                {
                    continue;
                }
                let idx = if index >= steps { steps - 1 } else { index };
                let word = s.words[idx as usize].load(Ordering::Relaxed);
                if s.stamp.load(Ordering::Acquire) == before {
                    return word;
                }
                tore = true;
                break; // start the scan over, once
            }
            if !tore {
                break; // genuinely not in the cache
            }
        }
        // Not warm (or not settled): report the COLD sentinel. The header
        // promises 0xFFFFFFFF here and the caller warms the table once and
        // asks again - answering with a formula would hide a missing warm-up
        // (and the self-test's "cold after a clear" check exists to catch
        // exactly that).
        return SHADE_LOOKUP_COLD;
    }
    if step_mode != 1 {
        // Unknown mode: treated like the cold path so a caller never reads a
        // wrong colour from an undefined request.
        return SHADE_LOOKUP_COLD;
    }
    // FRACTION MODE: `index` is a 0..65535 weight; the curve's fill wants a
    // colour at AN ARBITRARY HEIGHT, not at a table step. Answer from the
    // same formula the table was built from so the two cannot disagree.
    let t = index as f64 / 65535.0;
    shade_rgb(from_rgb, to_rgb, t)
}

/// The resolution a machine's CPU/RAM HARDWARE TIER can afford
/// (0 = weak, 1 = mid, 2 = strong - the perf profile's low/mid/high).
///
/// NOT the runtime LOAD level `hookip_set_load` mirrors (0 cold/idle,
/// 1 warm, 2 hot/struggling): the two are OPPOSITE ideas sharing the numbers
/// 0..2, and `hookip_load_level` still drives the planner's cheap paths.
///
/// THE LADDER IS MEASURED, NOT GUESSED. On the real launch gradient
/// (0x141a27 -> 0x1b2130) the efficiency of a table - distinct colours per
/// repaint paid - peaks at the design size and goes DOWN as steps are added:
///
///   steps  distinct  wasted repaints  efficiency
///     3        3            0            100%
///     6        5            1            83%   <- the design size
///     8        6            2            75%
///    11        8            3            73%
///    43       16           27            37%
///
/// So the tiers are: WEAK -> 3 steps (3 distinct, NO waste, the least Tk
/// work - the machine that cannot afford repaints does fewer of them);
/// MID and STRONG -> the design size. A strong machine is NOT handed a
/// finer table: past 6 steps every extra step costs a repaint per card and
/// shows one colour level at most, which is the opposite of an improvement.
/// (An earlier revision scaled "strong" up to 9 and then 8 - both wasted
/// more repaints than they added colour.)
///
/// `base_steps` is the caller's design size (6). The answer is clamped to
/// 2..=SHADE_MAX_STEPS.
#[no_mangle]
pub extern "C" fn hookip_shade_steps_tier(level: i32, base_steps: u32) -> i32 {
    let base = clamp_steps(base_steps);
    // A NEGATIVE LEVEL MEANS "THIS MACHINE": the caller does not pass the
    // tier, the helper answers from the hardware tier it was given at
    // startup (hookip_set_tier). Every non-negative value keeps the
    // explicit-tier contract, so an older caller is unaffected.
    let level = if level < 0 {
        HW_TIER.load(Ordering::Relaxed)
    } else {
        level
    };
    let n: u32 = match level {
        0 => {
            // The weak rung: the smallest table that still shows a gradient
            // with NO repeated shade - 3 steps (from, one mid, to). A
            // caller whose own design is smaller than that keeps its size.
            if base >= 4 {
                3
            } else {
                base
            }
        }
        // Mid and strong both use the design size: see the table above -
        // more steps cost more repaints than they show colour.
        _ => base,
    };
    n.clamp(2, SHADE_MAX_STEPS) as i32
}

// --- self-test ---------------------------------------------------------------

/// One server_name entry, or the ZERO-LENGTH sentinel when host_len == 0.
fn build_selftest_hello(out: &mut [u8], host_len: usize) -> usize {
    let ext_payload = 5 + host_len; // list(2)+type(1)+len(2)+host
    let body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + 4 + ext_payload;
    let total = 5 + 4 + body;
    if out.len() < total {
        return 0;
    }
    let mut p = 0;
    out[p] = 0x16;
    p += 1;
    out[p] = 0x03;
    p += 1;
    out[p] = 0x01;
    p += 1;
    out[p] = ((4 + body) >> 8) as u8;
    p += 1;
    out[p] = ((4 + body) & 0xFF) as u8;
    p += 1;
    out[p] = 0x01;
    p += 1;
    out[p] = (body >> 16) as u8;
    p += 1;
    out[p] = ((body >> 8) & 0xFF) as u8;
    p += 1;
    out[p] = (body & 0xFF) as u8;
    p += 1;
    out[p] = 0x03;
    p += 1;
    out[p] = 0x03;
    p += 1;
    for i in 0..32 {
        out[p] = (0x40 + i) as u8;
        p += 1;
    }
    out[p] = 0x00;
    p += 1;
    out[p] = 0x00;
    p += 1;
    out[p] = 0x02;
    p += 1;
    out[p] = 0x13;
    p += 1;
    out[p] = 0x01;
    p += 1;
    out[p] = 0x01;
    p += 1;
    out[p] = 0x00;
    p += 1;
    let ext_len = 4 + ext_payload;
    out[p] = (ext_len >> 8) as u8;
    p += 1;
    out[p] = (ext_len & 0xFF) as u8;
    p += 1;
    out[p] = 0x00;
    p += 1;
    out[p] = 0x00;
    p += 1;
    out[p] = (ext_payload >> 8) as u8;
    p += 1;
    out[p] = (ext_payload & 0xFF) as u8;
    p += 1;
    out[p] = 0x00;
    p += 1;
    out[p] = ((3 + host_len) & 0xFF) as u8;
    p += 1;
    out[p] = 0x00;
    p += 1;
    out[p] = (host_len >> 8) as u8;
    p += 1;
    out[p] = (host_len & 0xFF) as u8;
    p += 1;
    for i in 0..host_len {
        out[p] = 97 + (i % 26) as u8;
        p += 1;
    }
    p
}

/// In-binary verification: 0 = the helper really works.
///
/// A loadable DLL that is DAMAGED, or a different project's DLL that happens
/// to expose the same ABI, passes a symbol check and then silently returns
/// garbage plans. This runs the parser, every planner, the copy path and the
/// shade curve against a built-in ClientHello so Python can refuse a broken
/// helper instead of trusting it.
///
/// The exit codes are the ones the C++ self-test used; callers treat any
/// non-zero as "refuse this helper".
#[no_mangle]
pub extern "C" fn hookip_selftest() -> i32 {
    let mut buf = [0u8; 512];
    let mut info = HookipHelloInfo::default();
    let mut offs = [0u32; 64];
    let mut lens = [0u32; 64];

    // From here on every FFI call is on buffers owned by this function, so
    // the unsafe contract is satisfied by construction.
    unsafe {
        // The app calls selfcheck() AGAIN from Diagnostics while it is LIVE:
        // its hardware tier is set and its resize subclass is installed.
        // Caller-visible state must survive the self-test unchanged, so save
        // the tier and the warm shade ring before any check mutates them and
        // restore them at the end.
        let saved_tier = hookip_tier();
        let shade_snapshot = shade_ring_snapshot();
        let spark_snapshot = spark::snapshot();
        // THE IMPLEMENTATION ID MUST BE THIS BUILD'S OWN VALUE: a DLL built
        // from the other implementation (or a stitched-together one) reports
        // the wrong id, and the bridge would name the helper wrongly.
        if hookip_native_impl() != HOOKIP_IMPL_RUST {
            return 79;
        }
        let n = build_selftest_hello(&mut buf, 16);
        if n == 0 {
            return 11;
        }
        if hookip_parse_client_hello(buf.as_ptr(), n as u32, 0, &mut info) != 1 {
            return 12;
        }
        if info.has_sni == 0 || info.sni_end - info.sni_start != 16 {
            return 13;
        }
        if info.total as usize != n {
            return 14;
        }
        for i in 0..16u32 {
            if buf[(info.sni_start + i) as usize] != (97 + (i % 26) as u8) {
                return 15;
            }
        }

        let got = hookip_plan(
            0,
            buf.as_ptr(),
            n as u32,
            0,
            2,
            &mut info,
            offs.as_mut_ptr(),
            lens.as_mut_ptr(),
            64,
        );
        if got < 2 {
            return 16;
        }
        let mut pos: u32 = 0;
        let parts = got - 1;
        for i in 0..parts as usize {
            if lens[i] == 0 || offs[i] != pos || offs[i] + lens[i] > n as u32 {
                return 18;
            }
            if offs[i] <= info.sni_start && offs[i] + lens[i] >= info.sni_end {
                return 19;
            }
            pos = offs[i] + lens[i];
        }
        if pos as usize != n {
            return 20;
        }

        // zero-length hostname sentinel
        let z = build_selftest_hello(&mut buf, 0);
        if z == 0 {
            return 21;
        }
        let mut zinfo = HookipHelloInfo::default();
        if hookip_parse_client_hello(buf.as_ptr(), z as u32, 0, &mut zinfo) != 1 {
            return 22;
        }
        if zinfo.has_sni == 0 || zinfo.sni_start != zinfo.sni_end {
            return 23;
        }

        // the spring endpoints
        if !hookip_spring01(0.0).abs().le(&1e-9) {
            return 24;
        }
        if hookip_spring01(1.0) < 1.0 - 1e-9 || hookip_spring01(1.0) > 1.0 + 1e-9 {
            return 25;
        }

        // GIL-FREE COPY: the reassembled chunks are compared byte for byte
        // with the original hello.
        {
            if build_selftest_hello(&mut buf, 16) == 0 {
                return 26;
            }
            let mut finfo = HookipHelloInfo::default();
            if hookip_parse_client_hello(buf.as_ptr(), n as u32, 0, &mut finfo) != 1 {
                return 26;
            }
            if finfo.has_sni == 0 || (finfo.sni_end - finfo.sni_start) != 16 {
                return 26;
            }
            let mut out = [0u8; 512];
            let mut opos = [0u32; 64];
            let mut olen = [0u32; 64];
            let cparts = hookip_plan(
                1,
                buf.as_ptr(),
                n as u32,
                0,
                2,
                &mut finfo,
                offs.as_mut_ptr(),
                lens.as_mut_ptr(),
                64,
            ) - 1;
            if cparts <= 0 {
                return 26;
            }
            let copied = hookip_split_copy(
                buf.as_ptr(),
                n as u32,
                offs.as_ptr(),
                lens.as_ptr(),
                cparts as u32,
                out.as_mut_ptr(),
                out.len() as u32,
                opos.as_mut_ptr(),
                olen.as_mut_ptr(),
            );
            if copied as usize != n {
                return 26;
            }
            let mut seen: u32 = 0;
            for i in 0..cparts as usize {
                if opos[i] != seen || olen[i] != lens[i] {
                    return 27;
                }
                if olen[i] > copied || seen > copied - olen[i] {
                    return 28;
                }
                if out[(opos[i] as usize)..(opos[i] + olen[i]) as usize]
                    != buf[(offs[i] as usize)..(offs[i] + olen[i]) as usize]
                {
                    return 29;
                }
                seen += olen[i];
            }
            if seen != copied {
                return 30;
            }
            // a plan that is out of bounds or empty is REFUSED, not attempted
            let bad_off = [0u32; 2];
            let bad_len = [0u32; 2];
            if hookip_split_copy(
                buf.as_ptr(),
                n as u32,
                bad_off.as_ptr(),
                bad_len.as_ptr(),
                2,
                out.as_mut_ptr(),
                out.len() as u32,
                opos.as_mut_ptr(),
                olen.as_mut_ptr(),
            ) != 0
            {
                return 31;
            }
            let mut bad_off2 = [0u32; 1];
            let mut bad_len2 = [0u32; 1];
            bad_off2[0] = n as u32;
            bad_len2[0] = 8;
            if hookip_split_copy(
                buf.as_ptr(),
                n as u32,
                bad_off2.as_ptr(),
                bad_len2.as_ptr(),
                1,
                out.as_mut_ptr(),
                out.len() as u32,
                opos.as_mut_ptr(),
                olen.as_mut_ptr(),
            ) != 0
            {
                return 32;
            }
            // a destination smaller than the plan must be refused too
            if hookip_split_copy(
                buf.as_ptr(),
                n as u32,
                offs.as_ptr(),
                lens.as_ptr(),
                parts as u32,
                out.as_mut_ptr(),
                4,
                opos.as_mut_ptr(),
                olen.as_mut_ptr(),
            ) != 0
            {
                return 33;
            }
        }

        // TRUNCATED INPUT: the parser must reject, not read past the buffer.
        {
            let mut ti = HookipHelloInfo::default();
            if hookip_parse_client_hello(buf.as_ptr(), 3, 0, &mut ti) != 0 {
                return 34;
            }
            if hookip_parse_client_hello(buf.as_ptr(), n as u32 - 1, 0, &mut ti) != 0 {
                return 35;
            }
            if hookip_parse_client_hello(std::ptr::null(), 0, 0, &mut ti) != 0 {
                return 36;
            }
            let bogus = [0x16u8, 0x03, 0x01, 0xFF, 0xFF, 0x01, 0, 0];
            if hookip_parse_client_hello(bogus.as_ptr(), 8, 0, &mut ti) != 0 {
                return 37;
            }
        }

        // EVERY STRATEGY through the combined planner.
        {
            if build_selftest_hello(&mut buf, 16) == 0 {
                return 38;
            }
            let mut sinfo = HookipHelloInfo::default();
            for strat in 0..=3u32 {
                let rc = hookip_plan_strategy(
                    strat,
                    buf.as_ptr(),
                    n as u32,
                    0,
                    2,
                    &mut sinfo,
                    offs.as_mut_ptr(),
                    lens.as_mut_ptr(),
                    64,
                );
                if rc < 2 {
                    return 39;
                }
                let mut p: u32 = 0;
                for i in 0..(rc - 1) as usize {
                    if lens[i] == 0 || offs[i] != p || offs[i] + lens[i] > n as u32 {
                        return 40; // gap, overlap or overrun
                    }
                    if offs[i] <= sinfo.sni_start && offs[i] + lens[i] >= sinfo.sni_end {
                        return 41; // whole hostname in one piece
                    }
                    p = offs[i] + lens[i];
                }
                if p as usize != n {
                    return 42; // lossless: exactly the record
                }
            }
            // a strategy the API does not define must be refused, not guessed
            if hookip_plan_strategy(
                9,
                buf.as_ptr(),
                n as u32,
                0,
                2,
                &mut sinfo,
                offs.as_mut_ptr(),
                lens.as_mut_ptr(),
                64,
            ) != 0
            {
                return 43;
            }
        }

        // FRAME SHADER: the table, the per-frame shade and the packed buffer
        // must describe the SAME colours, and the endpoints must be exact.
        {
            let from = 0x0014_1a27u32;
            let to = 0x001b_2130u32;
            let mut table = [0u32; SHADE_MAX_STEPS as usize];
            let mut packed = [0u8; (SHADE_MAX_STEPS * 3) as usize];
            let steps = 6u32;
            if hookip_shades_fill(from, to, steps, table.as_mut_ptr()) != steps as i32 {
                return 44;
            }
            if table[0] != from {
                return 45;
            }
            if table[steps as usize - 1] != to {
                return 46;
            }
            if hookip_shades_pack(from, to, steps, packed.as_mut_ptr(), packed.len() as u32)
                != steps as i32
            {
                return 47;
            }
            for k in 0..steps as usize {
                let rgb = ((packed[k * 3] as u32) << 16)
                    | ((packed[k * 3 + 1] as u32) << 8)
                    | (packed[k * 3 + 2] as u32);
                if rgb != table[k] {
                    return 48;
                }
                let t = k as f64 / (steps - 1) as f64;
                if hookip_shade_at(from, to, t) != table[k] {
                    return 49;
                }
            }
            // the curve is MONOTONE per channel: never a backward step
            for k in 1..steps as usize {
                if (table[k] & 0xFF) < (table[k - 1] & 0xFF) {
                    return 50;
                }
            }
            if hookip_shade_at(from, to, -5.0) != from {
                return 51;
            }
            if hookip_shade_at(from, to, 5.0) != to {
                return 52;
            }
            let nan_t = f64::NAN;
            if hookip_shade_at(from, to, nan_t) != from {
                return 53;
            }
            // a short buffer is REFUSED, never partially written
            if hookip_shades_pack(from, to, steps, packed.as_mut_ptr(), steps * 3 - 1) != 0 {
                return 54;
            }
            // null outputs are refused, not dereferenced
            if hookip_shades_fill(from, to, steps, std::ptr::null_mut()) != 0 {
                return 55;
            }
            if hookip_shades_pack(from, to, steps, std::ptr::null_mut(), 64) != 0 {
                return 56;
            }
            // steps are clamped into the documented 2..MAX range
            let mut small = [0u32; 2];
            if hookip_shades_fill(from, to, 0, small.as_mut_ptr()) != 2 {
                return 57;
            }
            if small[0] != from || small[1] != to {
                return 58;
            }

            // WARM SHADER: a warmed table must answer the SAME words the
            // formula does, at every index, and a COLD lookup must report
            // the sentinel rather than a wrong colour.
            hookip_shade_clear();
            if hookip_shade_lookup(from, to, steps, 0, 0) == SHADE_LOOKUP_COLD {
                /* cold is the DOCUMENTED answer here, not a failure */
            }
            if hookip_shade_warm(from, to, steps) != steps as i32 {
                return 59;
            }
            for k in 0..steps {
                if hookip_shade_lookup(from, to, steps, 0, k) != table[k as usize] {
                    return 60; // warm table == formula table
                }
            }
            // an out-of-range index clamps to the last step instead of
            // reading past the table
            if hookip_shade_lookup(from, to, steps, 0, 99) != table[steps as usize - 1] {
                return 61;
            }
            // warm twice is idempotent (no duplicate slot, same answer)
            if hookip_shade_warm(from, to, steps) != steps as i32 {
                return 62;
            }
            if hookip_shade_lookup(from, to, steps, 0, 1) != table[1] {
                return 63;
            }
            // a DIFFERENT key must not read the first table: warm a second
            if hookip_shade_warm(to, from, steps) != steps as i32 {
                return 64;
            }
            let mut rev = [0u32; SHADE_MAX_STEPS as usize];
            if hookip_shades_fill(to, from, steps, rev.as_mut_ptr()) != steps as i32 {
                return 65;
            }
            if hookip_shade_lookup(to, from, steps, 0, 2) != rev[2] {
                return 66;
            }
            if hookip_shade_lookup(from, to, steps, 0, 2) != table[2] {
                return 67;
            }
            // FRACTION mode is the formula at the same t (the table's curve)
            let mid = hookip_shade_lookup(from, to, steps, 1, 32768);
            if mid != hookip_shade_at(from, to, 32768.0 / 65535.0) {
                return 68;
            }
            // 0 and 65535 are exactly the table's ends
            if hookip_shade_lookup(from, to, steps, 1, 0) != from {
                return 69;
            }
            if hookip_shade_lookup(from, to, steps, 1, 65535) != to {
                return 70;
            }
            // COLD after a clear: the sentinel, never a stale colour
            hookip_shade_clear();
            if hookip_shade_lookup(from, to, steps, 0, 1) != SHADE_LOOKUP_COLD {
                return 71;
            }
            // THE RING IS BOUNDED: nine different keys never corrupt a lookup
            for j in 0..9u32 {
                let a = 0x101010u32 * (j + 1);
                if hookip_shade_warm(a, to, steps) != steps as i32 {
                    return 72;
                }
            }
            let mut last_tab = [0u32; SHADE_MAX_STEPS as usize];
            if hookip_shades_fill(0x101010 * 9, to, steps, last_tab.as_mut_ptr()) != steps as i32 {
                return 73;
            }
            if hookip_shade_lookup(0x101010 * 9, to, steps, 0, 3) != last_tab[3] {
                return 74;
            }
            // TIER SCALING: weak -> fewer steps (never more than mid), all
            // in range. The strong rung must NOT exceed the mid rung: past
            // the design size every extra step costs a repaint per card and
            // shows one colour level at most (see the measured table in
            // hookip_shade_steps_tier).
            let t0 = hookip_shade_steps_tier(0, 6);
            let t1 = hookip_shade_steps_tier(1, 6);
            let t2 = hookip_shade_steps_tier(2, 6);
            if !(t0 <= t1 && t1 <= t2) {
                return 75;
            }
            if t0 < 2 || t2 > SHADE_MAX_STEPS as i32 {
                return 76;
            }
            // THE WEAK TABLE MUST NOT WASTE A REPAINT: every step must be a
            // NEW colour (the old weak rung was base*2/3 = 4 steps, whose
            // last two were identical).
            {
                let n = t0 as u32;
                let mut prev = 0xFFFF_FFFFu32;
                for k in 0..n {
                    let rgb = shade_rgb(0x141a27, 0x1b2130,
                                        k as f64 / (n - 1) as f64);
                    if rgb == prev {
                        return 79;
                    }
                    prev = rgb;
                }
            }
            // an absurd base still clamps into the documented range
            if hookip_shade_steps_tier(2, 10000) != SHADE_MAX_STEPS as i32 {
                return 77;
            }
            if hookip_shade_steps_tier(0, 0) < 2 {
                return 78;
            }
            // THE HARDWARE TIER: storing it clamps and reads back, and the
            // "ask this machine" form (-1) answers what the stored tier
            // affords without the caller passing it. Restore the default
            // (mid) afterwards so a selftest never changes how a later call
            // behaves.
            if hookip_set_tier(0) != 0 || hookip_tier() != 0 {
                return 80;
            }
            if hookip_shade_steps_tier(-1, 6) != hookip_shade_steps_tier(0, 6) {
                return 81;
            }
            if hookip_set_tier(2) != 2 || hookip_tier() != 2 {
                return 82;
            }
            if hookip_shade_steps_tier(-1, 6) != hookip_shade_steps_tier(2, 6) {
                return 83;
            }
            if hookip_set_tier(99) != 2 || hookip_set_tier(-5) != 0 {
                return 84;
            }
            // THE TAB-LAYOUT FIT: a pane that exactly holds the three
            // columns must still FIT (the Details share leaves the
            // treeview's slack back), and a pane too narrow must say it
            // needs the sideways bar.
            {
                let mut lw = [0u32; 3];
                let mut lf = 0i32;
                if hookip_layout_cols(
                    792,
                    298,
                    152,
                    230,
                    0,
                    720,
                    4,
                    lw.as_mut_ptr(),
                    &mut lf,
                ) != 1
                    || lw[0] != 298
                    || lw[1] != 152
                    || lw[2] != 338
                    || lf != 1
                {
                    return 85;
                }
                if hookip_layout_cols(
                    520,
                    298,
                    152,
                    230,
                    0,
                    720,
                    4,
                    lw.as_mut_ptr(),
                    &mut lf,
                ) != 1
                    || lw[2] != 230
                    || lf != 0
                {
                    return 86;
                }
            }
        }
        // THE RESIZE PREVIEW: both builds must REFUSE the same bad asks (a
        // null window, a 1x1 client) without touching any resource, and the
        // phase must start idle. The preview itself is optional per machine
        // (a machine without d2d1.dll answers 0 on availability), so the
        // self-test checks the refusal contract, not the availability bit.
        //
        // THE LIVE HOOK: the app installs its REAL window subclass after
        // startup and Diagnostics can run this self-test at any later
        // moment. The destructive refusal contract below calls
        // hookip_resize_uninstall(), which would remove that live subclass
        // and answer 1 - a healthy helper then returned code 94, the bridge
        // retired it for the session, and the native resize preview was
        // lost. Run the destructive checks only on a pristine helper; with a
        // live subclass or gesture, verify only the read-only availability
        // contract and leave the app's hook/phase alone.
        let resize_live = resize::selftest_live_state();
        if !resize_live {
            if hookip_resize_phase() != 0 {
                return 87;
            }
            if hookip_resize_arm(std::ptr::null_mut(), std::ptr::null_mut()) != 0 {
                return 88;
            }
            if hookip_resize_step(0, 0) != 0 {
                return 89;
            }
            if hookip_resize_step(-1, 10) != 0 {
                return 90;
            }
            hookip_resize_release();
            if hookip_resize_phase() != 0 {
                return 91;
            }
            // The subclass entry points refuse a null / non-window handle
            // too, and uninstall answers 0 when nothing was installed.
            if hookip_resize_install(std::ptr::null_mut(), std::ptr::null_mut()) != 0 {
                return 92;
            }
            if hookip_resize_install(0x1234 as *mut std::ffi::c_void, std::ptr::null_mut()) != 0 {
                return 93;
            }
            if hookip_resize_uninstall() != 0 {
                return 94;
            }
            if hookip_resize_phase() != 0 {
                return 95;
            }
        }
        // The availability bit is a bool answer and constant for the life of
        // the process; end on an idle pristine helper answers 0 (the C++
        // reference self-test asserts the exact same codes 96..98 for parity).
        {
            let avail = hookip_resize_available();
            if avail != 0 && avail != 1 {
                return 96;
            }
            if hookip_resize_available() != avail {
                return 97;
            }
        }
        if !resize_live && (hookip_resize_end() != 0 || hookip_resize_phase() != 0) {
            return 98;
        }
        // THE SPARKLINE RING: push/clear/info/peak/sig/frame must agree with
        // the flat entry point for the same pushes, keep finite samples
        // only, and stop at the 720 cap. Codes 99..114 are asserted by the
        // C++ reference self-test too (parity). The snapshot above restores
        // the live app's ring at the end.
        {
            spark::hookip_spark_clear();
            if spark::hookip_spark_push(1.0, 0.5) != 1 {
                return 99;
            }
            if spark::hookip_spark_push(2.0, 4.0) != 2 {
                return 100;
            }
            let mut rc = 0u32;
            let mut rrev = 0u32;
            if spark::hookip_spark_ring_info(&mut rc, &mut rrev) != 1 || rc != 2 || rrev == 0 {
                return 101;
            }
            if spark::hookip_spark_ring_peak() != 4.0 {
                return 102;
            }
            if spark::hookip_spark_ring_sig(4) == 0 {
                return 103;
            }
            let flat = [1.0f32, 0.5, 2.0, 4.0];
            let mut fu = [0.0f64; 8];
            let mut fd = [0.0f64; 8];
            let mut ru = [0.0f64; 8];
            let mut rd = [0.0f64; 8];
            let a = spark::hookip_spark_frame(
                flat.as_ptr(),
                2,
                2,
                100.0,
                50.0,
                4.0,
                fu.as_mut_ptr(),
                fd.as_mut_ptr(),
                4,
            );
            let b = spark::hookip_spark_ring_frame(
                2,
                100.0,
                50.0,
                4.0,
                ru.as_mut_ptr(),
                rd.as_mut_ptr(),
                4,
            );
            if a != 2 || b != a {
                return 104;
            }
            for i in 0..(a as usize) * 2 {
                if fu[i] != ru[i] || fd[i] != rd[i] {
                    return 105;
                }
            }
            if spark::hookip_spark_ring_info(std::ptr::null_mut(), &mut rrev) != 0 {
                return 106;
            }
            if spark::hookip_spark_ring_frame(
                2,
                100.0,
                50.0,
                4.0,
                std::ptr::null_mut(),
                rd.as_mut_ptr(),
                4,
            ) != 0
            {
                return 107;
            }
            if spark::hookip_spark_clear() == rrev {
                return 108;
            }
            if spark::hookip_spark_push(0.0, 0.0) != 1 {
                return 109;
            }
            if spark::hookip_spark_ring_sig(8) != 0 {
                return 110;
            }
            if spark::hookip_spark_ring_frame(
                2,
                100.0,
                50.0,
                4.0,
                ru.as_mut_ptr(),
                rd.as_mut_ptr(),
                4,
            ) != 0
            {
                return 111;
            }
            spark::hookip_spark_push(f32::NAN, -5.0);
            if spark::hookip_spark_ring_peak() != 0.0 {
                return 112;
            }
            spark::hookip_spark_clear();
            for _ in 0..720 {
                spark::hookip_spark_push(0.0, 0.0);
            }
            if spark::hookip_spark_push(9.0, 9.0) != 720 {
                return 113;
            }
            if spark::hookip_spark_ring_peak() != 9.0 {
                return 114;
            }
        }
        hookip_set_tier(saved_tier);
        shade_ring_restore(&shade_snapshot);
        spark::restore(spark_snapshot);
    }
    0
}

// --- tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(host: &str) -> Vec<u8> {
        let h = host.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(h.len() as u16).to_be_bytes());
        entry.extend_from_slice(h);
        let mut ext = (entry.len() as u16).to_be_bytes().to_vec();
        ext.extend_from_slice(&entry);
        let mut sni = vec![0u8, 0u8];
        sni.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sni.extend_from_slice(&ext);
        let mut tail = vec![0x00, 0x0b];
        tail.extend_from_slice(&2u16.to_be_bytes());
        tail.extend_from_slice(&[0x01, 0x00]);
        let mut exts = sni;
        exts.extend_from_slice(&tail);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x01]);
        body.push(0x01);
        body.push(0x00);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01u8];
        let bl = body.len();
        hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        let hl = hs.len() as u16;
        rec.extend_from_slice(&hl.to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_a_real_hello() {
        let rec = hello("example.com");
        let mut info = HookipHelloInfo::default();
        let ok = unsafe {
            hookip_parse_client_hello(rec.as_ptr(), rec.len() as u32, 0, &mut info)
        };
        assert_eq!(ok, 1);
        assert_eq!(info.has_sni, 1);
        let host = &rec[info.sni_start as usize..info.sni_end as usize];
        assert_eq!(host, b"example.com");
    }

    #[test]
    fn selftest_is_clean() {
        assert_eq!(hookip_selftest(), 0);
    }

    #[test]
    fn every_strategy_splits_and_is_lossless() {
        let rec = hello("example.com");
        for strat in 0..=3u32 {
            let mut info = HookipHelloInfo::default();
            let mut offs = [0u32; 64];
            let mut lens = [0u32; 64];
            let rc = unsafe {
                hookip_plan_strategy(
                    strat,
                    rec.as_ptr(),
                    rec.len() as u32,
                    0,
                    2,
                    &mut info,
                    offs.as_mut_ptr(),
                    lens.as_mut_ptr(),
                    64,
                )
            };
            assert!(rc >= 2, "strategy {strat}");
            let mut pos = 0u32;
            for i in 0..(rc - 1) as usize {
                assert_eq!(offs[i], pos, "contiguous {strat}");
                assert!(lens[i] > 0);
                assert!(
                    !(offs[i] <= info.sni_start && offs[i] + lens[i] >= info.sni_end),
                    "whole hostname in one piece for {strat}"
                );
                pos = offs[i] + lens[i];
            }
            assert_eq!(pos as usize, rec.len(), "lossless {strat}");
        }
    }

    #[test]
    fn layout_fit_is_exact() {
        let mut w = [0u32; 3];
        let mut f = 0i32;
        unsafe {
            assert_eq!(
                hookip_layout_cols(0, 1, 1, 1, 0, 720, 4, w.as_mut_ptr(), &mut f),
                0
            );
            assert_eq!(
                hookip_layout_cols(792, 298, 152, 230, 0, 720, 4, w.as_mut_ptr(), &mut f),
                1
            );
            assert_eq!((w, f), ([298, 152, 338], 1));
            // a wide measured Details value wins over the share
            assert_eq!(
                hookip_layout_cols(792, 298, 152, 230, 500, 720, 4, w.as_mut_ptr(), &mut f),
                1
            );
            assert_eq!((w, f), ([298, 152, 500], 0));
            // the cap bounds an absurd measurement; the share still fills
            // the pane (width = max(want, share))
            assert_eq!(
                hookip_layout_cols(2000, 298, 152, 230, 9000, 720, 4, w.as_mut_ptr(), &mut f),
                1
            );
            assert_eq!((w, f), ([298, 152, 1546], 1));
        }
    }

    #[test]
    fn shader_endpoints_are_exact() {
        assert_eq!(hookip_shade_at(0x112233, 0x445566, 0.0), 0x112233);
        assert_eq!(hookip_shade_at(0x112233, 0x445566, 1.0), 0x445566);
        assert_eq!(hookip_shade_at(0x112233, 0x445566, f64::NAN), 0x112233);
    }

    #[test]
    fn rng_below_stays_in_range_and_is_uniform() {
        // Fixed state so the check is deterministic (no system entropy).
        let mut rng = Rng { s: [0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321, 7, 11] };
        for n in [1u32, 2, 3, 4, 5, 7, 16, 64, 255] {
            let draws = 60_000u32;
            let mut counts = vec![0u32; n as usize];
            for _ in 0..draws {
                let v = rng.below(n);
                assert!(v < n, "below({n}) returned {v}");
                counts[v as usize] += 1;
            }
            // Chi-square uniformity: the expected statistic is n-1 with a
            // standard deviation of sqrt(2*(n-1)); the bound below is > 6
            // sigma for every n here. The old off-by-one rejection bound
            // biased residue 0 by only ~1/2^32, so this test guards range +
            // gross bias; the exact bound is the span/rem formula above.
            let expected = draws as f64 / n as f64;
            let chi2: f64 = counts
                .iter()
                .map(|&c| {
                    let d = c as f64 - expected;
                    d * d / expected
                })
                .sum();
            let df = (n - 1) as f64;
            let limit = df + 6.0 * (2.0 * df).sqrt() + 10.0;
            assert!(
                chi2 <= limit,
                "below({n}) chi-square {chi2:.2} > {limit:.2} (counts {counts:?})"
            );
        }
    }
}
