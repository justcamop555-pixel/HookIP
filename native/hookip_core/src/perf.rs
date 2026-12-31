//! Port of the pure hardware-tier and budget planner in `hookip/perf.py`.
//!
//! The Python module still performs the Win32 probes (logical/physical
//! cores, RAM); this file owns the tier derivation, the per-tier limits and
//! the RAM-based connection cap so the budget table has one source of truth.

use crate::write_out;

pub struct PerfPlan {
    pub tier: &'static str,
    pub max_connections: i32,
    pub doh_pool_per_resolver: i32,
    pub cache_cap: i32,
    pub neg_cache_cap: i32,
    pub domain_cap: i32,
    pub dash_interval_ms: i32,
    pub idle_dash_interval_ms: i32,
    pub log_buffer: i32,
    pub log_screen_lines: i32,
    pub log_render_batch: i32,
    pub accept_backlog: i32,
}

/// Python `round()` on a finite non-negative f64 (ties to even).
fn py_round(x: f64) -> f64 {
    x.round_ties_even()
}

pub fn plan(cores: i32, ram_gb: f64, physical: i32) -> PerfPlan {
    let use_physical = physical != 0;
    let core_low = if use_physical { physical <= 2 } else { cores <= 2 };
    let core_high = if use_physical { physical >= 6 } else { cores >= 8 };
    let ram_r = if ram_gb != 0.0 { py_round(ram_gb) } else { 0.0 };
    let tier = if core_low || (ram_gb > 0.0 && ram_r <= 4.0) {
        "low"
    } else if core_high && (ram_gb == 0.0 || ram_r >= 12.0) {
        "high"
    } else {
        "mid"
    };

    let mut p = if tier == "low" {
        PerfPlan {
            tier,
            max_connections: 160,
            doh_pool_per_resolver: 1,
            cache_cap: 1024,
            neg_cache_cap: 512,
            domain_cap: 200,
            dash_interval_ms: 1000,
            idle_dash_interval_ms: 3000,
            log_buffer: 1200,
            log_screen_lines: 1000,
            log_render_batch: 80,
            accept_backlog: 128,
        }
    } else if tier == "high" {
        PerfPlan {
            tier,
            max_connections: 512,
            doh_pool_per_resolver: 4,
            cache_cap: 8192,
            neg_cache_cap: 4096,
            domain_cap: 600,
            dash_interval_ms: 500,
            idle_dash_interval_ms: 2000,
            log_buffer: 3000,
            log_screen_lines: 1200,
            log_render_batch: 240,
            accept_backlog: 256,
        }
    } else {
        PerfPlan {
            tier,
            max_connections: 320,
            doh_pool_per_resolver: 2,
            cache_cap: 4096,
            neg_cache_cap: 2048,
            domain_cap: 400,
            dash_interval_ms: 700,
            idle_dash_interval_ms: 2500,
            log_buffer: 2500,
            log_screen_lines: 900,
            log_render_batch: 120,
            accept_backlog: 192,
        }
    };

    // Absolute footprint cap: int(ram_gb or 0) >= 4 caps connections.
    // Saturating arithmetic keeps absurd finite RAM values (the cast
    // saturates at i64::MAX) from wrapping the cap negative in release.
    let gb = ram_gb.trunc() as i64;
    if gb >= 4 {
        let cap = 256i64.saturating_add(12i64.saturating_mul(gb));
        if cap < p.max_connections as i64 {
            p.max_connections = cap as i32;
        }
    }
    p
}

pub fn plan_json(cores: i32, ram_gb: f64, physical: i32) -> String {
    let p = plan(cores, ram_gb, physical);
    format!(
        "{{\"tier\":\"{}\",\"max_connections\":{},\
         \"doh_pool_per_resolver\":{},\"cache_cap\":{},\
         \"neg_cache_cap\":{},\"domain_cap\":{},\
         \"dash_interval_ms\":{},\"idle_dash_interval_ms\":{},\
         \"log_buffer\":{},\"log_screen_lines\":{},\
         \"log_render_batch\":{},\"accept_backlog\":{}}}",
        p.tier,
        p.max_connections,
        p.doh_pool_per_resolver,
        p.cache_cap,
        p.neg_cache_cap,
        p.domain_cap,
        p.dash_interval_ms,
        p.idle_dash_interval_ms,
        p.log_buffer,
        p.log_screen_lines,
        p.log_render_batch,
        p.accept_backlog
    )
}

/// JSON budget plan via the crate buffer protocol; -1 for invalid input.
#[no_mangle]
pub extern "C" fn hookip_core_perf_plan(
    cores: i32,
    ram_gb: f64,
    physical: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if !ram_gb.is_finite() || cores < 0 || physical < 0 {
        return -1;
    }
    let payload = plan_json(cores, ram_gb, physical);
    unsafe { write_out(out, cap, payload.as_bytes()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_boundaries_match_python_contract() {
        assert_eq!(plan(2, 8.0, 0).tier, "low");
        assert_eq!(plan(4, 3.0, 0).tier, "low");
        assert_eq!(plan(1, 16.0, 0).tier, "low");
        assert_eq!(plan(8, 16.0, 0).tier, "high");
        assert_eq!(plan(16, 0.0, 0).tier, "high");
        assert_eq!(plan(8, 8.0, 0).tier, "mid");
        assert_eq!(plan(4, 8.0, 0).tier, "mid");
        assert_eq!(plan(6, 12.0, 0).tier, "mid");
        assert_eq!(plan(8, 11.9, 0).tier, "high");
        assert_eq!(plan(8, 7.9, 0).tier, "mid");
        assert_eq!(plan(4, 3.9, 0).tier, "low");
        assert_eq!(plan(4, 8.0, 2).tier, "low");
        assert_eq!(plan(8, 16.0, 4).tier, "mid");
        assert_eq!(plan(12, 16.0, 6).tier, "high");
        assert_eq!(plan(2, 8.0, 1).tier, "low");
    }

    #[test]
    fn limits_and_caps_match_python_contract() {
        let low = plan(2, 8.0, 0);
        assert_eq!(low.max_connections, 160);
        assert_eq!(low.log_render_batch, 80);
        let mid = plan(4, 8.0, 0);
        assert_eq!(mid.max_connections, 320);
        let high = plan(8, 16.0, 0);
        assert_eq!(high.max_connections, 448);
        assert_eq!(high.cache_cap, 8192);
        assert_eq!(plan(24, 64.0, 12).max_connections, 512);
        // High tier at 11.9 GB: int(11.9)=11 -> cap 388.
        assert_eq!(plan(8, 11.9, 0).max_connections, 388);
        let high_ram = plan(16, 100.0, 16);
        assert_eq!(high_ram.max_connections, 512);
        // Mid tier at 5 GB: int(5.0)=5 -> cap 316.
        assert_eq!(plan(4, 5.0, 0).max_connections, 316);
        // Low tier stays 160 even when the RAM cap is higher.
        assert_eq!(plan(4, 4.0, 0).max_connections, 160);
        // Absurd finite RAM must not wrap the cap negative.
        assert_eq!(plan(8, 1e300, 0).max_connections, 512);
    }

    #[test]
    fn ffi_rejects_non_finite_and_sizes() {
        let need = hookip_core_perf_plan(8, 16.0, 0, std::ptr::null_mut(), 0);
        assert!(need > 0);
        assert_eq!(
            hookip_core_perf_plan(8, f64::NAN, 0, std::ptr::null_mut(), 0),
            -1
        );
    }
}
