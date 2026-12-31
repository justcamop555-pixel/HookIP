//! Tab-layout arithmetic: the Diagnostics column widths and the sideways-bar
//! verdict, computed in ONE call so the Rust helper, the C++ reference copy
//! and the Python fallback all agree to the pixel.
//!
//! WHY THIS IS NATIVE: the Diagnostics table re-fits its three columns on
//! every <Configure> of the tree and on every batch of rows a check streams
//! in, on the Tk thread. The fit is a few integer ops, but the RULE it
//! encodes is the part that used to drift:
//!
//!   * the treeview reserves ~2 px beyond its columns (measured: a column
//!     sum equal to the tree width reports xview() 0.9976), so the Details
//!     share must hold `slack` back or a table that FITS reads as scrollable
//!     and the sideways bar pops in a moment after the tab opens;
//!   * Details is as wide as its longest value, clamped to the caller's cap
//!     (3690 px of text would give a bar nobody wants to drag);
//!   * Details never shrinks below its floor, whatever the pane;
//!   * "fits" is decided from the SAME widths that are returned, so the bar
//!     and the columns can never disagree.
//!
//! `hookip_layout_cols(avail, check, result, details_min, details_want,
//! details_cap, slack, out_widths, out_fits)`:
//!
//!   want  = max(details_min, min(details_want, details_cap))
//!   share = max(details_min, avail - check - result - slack)
//!   width = max(want, share)
//!   fits  = (check + result + width) <= avail
//!
//! `out_widths` receives [check, result, width] and `out_fits` 1 when the
//! columns fit the pane. Returns 1, or 0 when refused (a null pointer, a
//! zero/absurd `avail`, or any argument EXCEPT `details_want` above
//! HOOKIP_LAYOUT_MAX_DIM - a negative Python int arrives as a huge u32
//! through ctypes). `details_want` is a measured text width with NO upper
//! bound: `details_cap` clips it inside the formula, so a huge value is
//! capped, not refused. The caller then keeps its Python widths
//! (`native._layout_args` applies the same domain to the helper and to the
//! Python fallback). Never allocates, never panics.

/// Mirror of `HOOKIP_LAYOUT_MAX_DIM` in `native/hookip_native.h`: the largest
/// pane/column dimension the fit accepts (1 048 576 px - far beyond any
/// screen, so a real call always passes and an overflowed one is refused).
const HOOKIP_LAYOUT_MAX_DIM: u32 = 1 << 20;

#[no_mangle]
pub unsafe extern "C" fn hookip_layout_cols(
    avail: u32,
    check: u32,
    result: u32,
    details_min: u32,
    details_want: u32,
    details_cap: u32,
    slack: u32,
    out_widths: *mut u32,
    out_fits: *mut i32,
) -> i32 {
    if out_widths.is_null() || out_fits.is_null() {
        return 0;
    }
    // REFUSE AN IMPOSSIBLE ASK instead of wrapping: the Python caller's ints
    // reach ctypes as u32, so a negative value is a huge number here, and an
    // overflowed sum would report a bogus "fits".
    if avail == 0
        || avail > HOOKIP_LAYOUT_MAX_DIM
        || check > HOOKIP_LAYOUT_MAX_DIM
        || result > HOOKIP_LAYOUT_MAX_DIM
        || details_min > HOOKIP_LAYOUT_MAX_DIM
        || details_cap > HOOKIP_LAYOUT_MAX_DIM
        || slack > HOOKIP_LAYOUT_MAX_DIM
    {
        return 0;
    }
    // `details_want` is a measured width and may be anything; the CAP bounds
    // it and the FLOOR raises it - the same min/max order as Python's
    // `max(details_min, min(details_want, details_cap))`.
    let capped = if details_want > details_cap {
        details_cap
    } else {
        details_want
    };
    let want = if capped > details_min {
        capped
    } else {
        details_min
    };
    let total = check + result; // <= 2 * HOOKIP_LAYOUT_MAX_DIM: no overflow
    let room = total + slack; // <= 3 * HOOKIP_LAYOUT_MAX_DIM: no overflow
    let share = if avail > room {
        let s = avail - room;
        if s > details_min {
            s
        } else {
            details_min
        }
    } else {
        details_min
    };
    let width = if want > share { want } else { share };
    let fits = total + width <= avail; // <= 5 * HOOKIP_LAYOUT_MAX_DIM
    *out_widths = check;
    *out_widths.add(1) = result;
    *out_widths.add(2) = width;
    *out_fits = if fits { 1 } else { 0 };
    1
}
