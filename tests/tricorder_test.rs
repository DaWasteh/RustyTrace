//! Integration & invariant tests for the pure-Rust System Tricorder port.
//!
//! Verifies all properties specified in System Tricorder v2.7.9's Lean 4 proofs:
//! - `Config.lean`: total sanitization, `min_row_h` bounds, `max_row_h >= min_row_h`,
//!   color normalization (`#rgb` -> `#rrggbb`, rejection of alpha/invalid), ID length guard
//! - `Layout.lean`: canonical row-break normalization, transactional `move_tile_to_new_row`,
//!   two-pass idempotent additive `merge_layout_tiles`, disjoint complete partition,
//!   orphan anchor recovery, `preserve_dormant_layout` round-trip, sentinel/unknown guards
//! - `Power.lean`: 8-tier exclusive package aggregation, `#N` duplicate-instance dedup,
//!   never double-counting PP0/DRAM/core subdomains, AMD per-core RAPL fallback,
//!   Linux RAPL microjoule wrap-around arithmetic
//! - Autostart command formatting (Windows MSVC quoting, Freedesktop `.desktop`, macOS plist)
//! - Startup CLI flag last-wins semantics & updater URL/version validation
//! - Live `TricorderEngine` smoke test verifying non-blocking frame publication

use rustytrace::tricorder::autostart::{
    autostart_command, build_linux_autostart_desktop, build_macos_launch_agent_plist,
    format_desktop_exec, format_windows_cmdline, parse_startup_mode_arg, StartupMode,
};
use rustytrace::tricorder::config::{
    clock_display_mode, fmt_mbps, fmt_ranges, normalize_color_hex, normalize_min_row_h,
    parse_hex_color, sanitize_config, short_gpu_name, themed_hex, AutostartMode, ClockDisplayMode,
    TricorderConfig, DEFAULT_MAX_ROW_H, DEFAULT_MIN_ROW_H, MIN_ROW_H_CEIL, MIN_ROW_H_FLOOR,
};
use rustytrace::tricorder::layout::{
    cleanup_rowbreaks, drop_tile_to_row, flatten_tile_rows, has_rowbreak_before, hide_tile,
    layout_anchor, merge_layout_tiles, move_tile, move_tile_to_new_row, preserve_dormant_layout,
    reset_to_default, show_tile, tile_rows, toggle_rowbreak,
};
use rustytrace::tricorder::power::{
    cpu_package_power_from_pdh, linux_rapl_energy_delta, normalize_pdh_power_name,
};
use rustytrace::tricorder::updater::{parse_version_tuple, validate_update_url};
use rustytrace::tricorder::ROW_BREAK;
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

macro_rules! svec {
    ($($x:expr),* $(,)?) => {
        vec![$($x.to_string()),*]
    };
}

fn is_canonical_order(order: &[String]) -> bool {
    if order.first().is_some_and(|s| s == ROW_BREAK) {
        return false;
    }
    if order.last().is_some_and(|s| s == ROW_BREAK) {
        return false;
    }
    for pair in order.windows(2) {
        if pair[0] == ROW_BREAK && pair[1] == ROW_BREAK {
            return false;
        }
    }
    let mut seen = HashSet::new();
    for item in order {
        if item != ROW_BREAK && !seen.insert(item) {
            return false;
        }
    }
    true
}

// ── Config Sanitization Invariants ──────────────────────────────────────────

#[test]
fn config_color_hex_normalization() {
    assert_eq!(normalize_color_hex("#0f8"), Some("#00ff88".to_string()));
    assert_eq!(normalize_color_hex("  #AbC  "), Some("#aabbcc".to_string()));
    assert_eq!(normalize_color_hex("#8A5CFF"), Some("#8a5cff".to_string()));
    assert_eq!(normalize_color_hex("#12345678"), None); // no alpha
    assert_eq!(normalize_color_hex("00ff88"), None); // missing #
    assert_eq!(normalize_color_hex("#12345g"), None); // invalid hex
    assert_eq!(normalize_color_hex(""), None);
}

#[test]
fn config_min_row_h_total_sanitizer() {
    let norm = |v| normalize_min_row_h(Some(&v), DEFAULT_MIN_ROW_H, MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL);
    assert_eq!(normalize_min_row_h(None, 75, 50, 400), 75);
    assert_eq!(norm(json!(true)), 75);
    assert_eq!(norm(json!(false)), 75);
    assert_eq!(norm(json!(null)), 75);
    assert_eq!(norm(json!([120])), 75);
    assert_eq!(norm(json!({"h": 120})), 75);
    assert_eq!(norm(json!("abc")), 75);
    assert_eq!(norm(json!("12.5")), 75);
    assert_eq!(norm(json!("  +120  ")), 120);
    assert_eq!(norm(json!("-99999999999999999999999999")), 50);
    assert_eq!(norm(json!("99999999999999999999999999")), 400);
    assert_eq!(norm(json!(10)), 50);
    assert_eq!(norm(json!(999)), 400);
    assert_eq!(norm(json!(135.9)), 135);
}

#[test]
fn config_sanitize_arbitrary_json_and_idempotence() {
    let long_id = "x".repeat(257);
    let max_id = "y".repeat(256);
    let raw = json!({
        "theme": "  LiGhT ",
        "minimize_to_tray": "yes", // must be strict bool true
        "close_to_tray": true,
        "autostart": 1, // must be strict bool true
        "autostart_mode": "MAXIMIZED",
        "min_row_h": 350,
        "tile_colors": {
            "cpu_total": "#F0A",
            "": "#ffffff",
            "bad": "#zzzzzz",
            long_id: "#00ff88",
            max_id.clone(): "#112233",
            "num": 42
        },
        "custom_extra": "keep-me"
    });
    let cfg = sanitize_config(&raw);
    assert_eq!(cfg.theme, "light");
    assert!(!cfg.minimize_to_tray);
    assert!(cfg.close_to_tray);
    assert!(!cfg.autostart);
    assert_eq!(cfg.autostart_mode, AutostartMode::Maximized);
    assert_eq!(cfg.min_row_h, 350);
    assert_eq!(cfg.max_row_h, 350); // max(180, 350)
    assert!(cfg.max_row_h >= DEFAULT_MAX_ROW_H);
    assert!(cfg.max_row_h >= cfg.min_row_h);
    assert_eq!(cfg.tile_colors.len(), 2);
    assert_eq!(cfg.tile_colors.get("cpu_total").map(String::as_str), Some("#ff00aa"));
    assert_eq!(cfg.tile_colors.get(&max_id).map(String::as_str), Some("#112233"));

    // Idempotence: sanitizing serialized output reproduces same core fields
    let again = sanitize_config(&cfg.to_json_value());
    assert_eq!(again.theme, cfg.theme);
    assert_eq!(again.min_row_h, cfg.min_row_h);
    assert_eq!(again.max_row_h, cfg.max_row_h);
    assert_eq!(again.tile_colors, cfg.tile_colors);
    assert_eq!(again.extra.get("custom_extra"), Some(&json!("keep-me")));

    // Non-object JSON never panics
    let from_arr = sanitize_config(&json!([1, 2, 3]));
    assert_eq!(from_arr.theme, "dark");
    assert_eq!(from_arr.min_row_h, DEFAULT_MIN_ROW_H);
}

#[test]
fn config_lightmode_protects_custom_colors() {
    // Factory #00ff88 adapts to darker readable green in light mode
    let factory_light = themed_hex("#00ff88", true, false);
    assert_eq!(factory_light, parse_hex_color("#008f4d"));
    // User-selected #00ff88 stays verbatim even in light mode!
    let custom_light = themed_hex("#00ff88", true, true);
    assert_eq!(custom_light, parse_hex_color("#00ff88"));
}

#[test]
fn config_atomic_save_and_legacy_export_preserves_unknown_keys() {
    let dir = std::env::temp_dir().join(format!("rt_tc_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let legacy = dir.join(".tricorder_layout.json");
    std::fs::write(
        &legacy,
        r#"{"version":"1.0","window":{"geometry":"BASE64_QT","placement":"maximized"}}"#,
    )
    .unwrap();

    let mut cfg = TricorderConfig::default();
    cfg.min_row_h = 105;
    cfg.tile_order = Some(svec!["cpu_total", ROW_BREAK, "ram"]);
    cfg.tile_colors.insert("cpu_total".to_string(), "#8a5cff".to_string());
    cfg.export_layout_to_legacy(&legacy).unwrap();

    let loaded: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&legacy).unwrap()).unwrap();
    assert_eq!(loaded["window"]["geometry"], "BASE64_QT");
    assert_eq!(loaded["min_row_h"], 105);
    assert_eq!(loaded["tile_colors"]["cpu_total"], "#8a5cff");
    let _ = std::fs::remove_dir_all(&dir);
}

// ── Layout Engine Invariants ────────────────────────────────────────────────

#[test]
fn layout_rows_flatten_roundtrip_and_cleanup() {
    let messy = svec![ROW_BREAK, ROW_BREAK, "a", "b", ROW_BREAK, ROW_BREAK, "c", ROW_BREAK];
    let clean = cleanup_rowbreaks(&messy);
    assert_eq!(clean, svec!["a", "b", ROW_BREAK, "c"]);
    assert!(is_canonical_order(&clean));
    assert_eq!(flatten_tile_rows(&tile_rows(&messy)), clean);
}

#[test]
fn layout_move_tile_to_new_row_preserves_multiset_and_boundaries() {
    // Moving the sole tile in row 0 after row 1 collapses row 0 & adjusts boundary cleanly
    let order = svec!["a", ROW_BREAK, "b", "c", ROW_BREAK, "d"];
    let moved = move_tile_to_new_row(&order, "a", 1);
    assert_eq!(moved, svec!["b", "c", ROW_BREAK, "a", ROW_BREAK, "d"]);
    assert!(is_canonical_order(&moved));

    // Prepend before row 0 (`after_row_idx = -1`)
    let top = move_tile_to_new_row(&order, "c", -1);
    assert_eq!(top, svec!["c", ROW_BREAK, "a", ROW_BREAK, "b", ROW_BREAK, "d"]);
    assert!(is_canonical_order(&top));

    // Sentinel & unknown tile are no-ops
    assert_eq!(move_tile_to_new_row(&order, ROW_BREAK, 0), order);
    assert_eq!(move_tile_to_new_row(&order, "missing", 0), order);
}

#[test]
fn layout_merge_two_pass_anchoring_and_idempotence() {
    let tile_ids = svec![
        "cpu_power", // deliberately before anchor cpu_total!
        "gpu_0_total",
        "gpu_0_power",
        "cpu_total",
        "ram",
        "gpu_0_3d",
        "gpu_0_vram",
        "extra_non_default"
    ];
    let default_order = svec![
        "cpu_total",
        "ram",
        "cpu_power",
        ROW_BREAK,
        "gpu_0_total",
        "gpu_0_3d",
        "gpu_0_vram",
        "gpu_0_power"
    ];

    // Saved layout from older version lacking cpu_power, gpu_0_total, gpu_0_power,
    // with duplicates, unknown tile, and hidden gpu_0_vram
    let saved_order = svec![
        ROW_BREAK,
        "cpu_total",
        "cpu_total",
        "ghost_tile",
        ROW_BREAK,
        "gpu_0_3d",
        "ram",
        ROW_BREAK
    ];
    let saved_hidden = svec!["gpu_0_vram", "gpu_0_vram", "cpu_total", "ghost_hidden"];

    let (ord, hid, changed) =
        merge_layout_tiles(&saved_order, &saved_hidden, &tile_ids, &default_order);
    assert!(changed);
    assert!(is_canonical_order(&ord));

    // cpu_power anchored right after cpu_total
    let cpu_i = ord.iter().position(|x| x == "cpu_total").unwrap();
    assert_eq!(ord[cpu_i + 1], "cpu_power");
    // gpu_0_total anchored right before gpu_0_3d
    let g3d_i = ord.iter().position(|x| x == "gpu_0_3d").unwrap();
    assert_eq!(ord[g3d_i - 1], "gpu_0_total");
    // gpu_0_power inherits hidden state of its hidden anchor gpu_0_vram!
    assert!(hid.contains(&"gpu_0_vram".to_string()));
    assert!(hid.contains(&"gpu_0_power".to_string()));
    // extra_non_default placed into hidden
    assert!(hid.contains(&"extra_non_default".to_string()));

    // Disjoint complete partition of tile_ids
    let vis_set: HashSet<_> = ord.iter().filter(|x| x.as_str() != ROW_BREAK).cloned().collect();
    let hid_set: HashSet<_> = hid.iter().cloned().collect();
    let all_set: HashSet<_> = tile_ids.iter().cloned().collect();
    assert!(vis_set.is_disjoint(&hid_set));
    assert_eq!(vis_set.union(&hid_set).cloned().collect::<HashSet<_>>(), all_set);

    // Idempotence: second merge makes zero changes!
    let (ord2, hid2, changed2) = merge_layout_tiles(&ord, &hid, &tile_ids, &default_order);
    assert!(!changed2);
    assert_eq!(ord2, ord);
    assert_eq!(hid2, hid);
}

#[test]
fn layout_merge_recovers_missing_anchor_next_to_visible_dependent() {
    assert_eq!(layout_anchor("cpu_power"), Some(("cpu_total".to_string(), false)));
    assert_eq!(layout_anchor("gpu_2_total"), Some(("gpu_2_3d".to_string(), true)));
    assert_eq!(layout_anchor("gpu_2_power"), Some(("gpu_2_vram".to_string(), false)));
    assert_eq!(layout_anchor("gpu_x_total"), None);

    let tile_ids = svec!["gpu_0_3d", "gpu_0_total", "ram"];
    let default_order = svec!["gpu_0_total", "gpu_0_3d", ROW_BREAK, "ram"];
    let saved_order = svec!["gpu_0_total", ROW_BREAK, "ram"];
    let (ord, hid, changed) = merge_layout_tiles(&saved_order, &[], &tile_ids, &default_order);
    assert!(changed);
    assert!(hid.is_empty());
    // gpu_0_3d restored directly after its dependent gpu_0_total (since gpu_0_total inserts_before gpu_0_3d)
    assert_eq!(ord, svec!["gpu_0_total", "gpu_0_3d", ROW_BREAK, "ram"]);
}

#[test]
fn layout_preserve_dormant_tiles_across_disconnect() {
    let active_ids: HashSet<String> = svec!["cpu_total", "ram", "drive_0"].into_iter().collect();
    let stored_order = svec![
        "cpu_total",
        "ram",
        ROW_BREAK,
        "gpu_1_3d",
        "gpu_1_vram",
        ROW_BREAK,
        "drive_0",
        "drive_usb"
    ];
    let stored_hidden = svec!["gpu_1_codec"];
    let active_order = svec!["ram", "cpu_total", ROW_BREAK, "drive_0"];
    let active_hidden = svec![];

    let (po, ph) = preserve_dormant_layout(
        &active_order,
        &active_hidden,
        &stored_order,
        &stored_hidden,
        &active_ids,
    );
    assert!(is_canonical_order(&po));
    // drive_usb follows its nearest visible left neighbor drive_0
    let d0 = po.iter().position(|x| x == "drive_0").unwrap();
    assert_eq!(po[d0 + 1], "drive_usb");
    // fully dormant GPU 1 row stays grouped as an orphan row at the end
    let rows = tile_rows(&po);
    assert_eq!(rows.last().unwrap(), &svec!["gpu_1_3d", "gpu_1_vram"]);
    // hidden dormant tile remains hidden
    assert_eq!(ph, svec!["gpu_1_codec"]);
}

#[test]
fn layout_edit_operations_guard_sentinels() {
    let base = svec!["a", "b", ROW_BREAK, "c"];
    assert!(has_rowbreak_before(&base, "c"));
    assert!(!has_rowbreak_before(&base, "a"));
    assert_eq!(toggle_rowbreak(&base, "a"), base);
    assert_eq!(toggle_rowbreak(&base, "c"), svec!["a", "b", "c"]);
    assert_eq!(toggle_rowbreak(&base, "b"), svec!["a", ROW_BREAK, "b", ROW_BREAK, "c"]);
    assert_eq!(move_tile(&base, "c", "a", true), svec!["c", "a", "b"]);
    assert_eq!(drop_tile_to_row(&base, "a", 1), svec!["b", ROW_BREAK, "c", "a"]);

    let (o, h, ch) = hide_tile(&base, &[], "c");
    assert!(ch);
    assert_eq!(o, svec!["a", "b"]);
    assert_eq!(h, svec!["c"]);
    let valid: HashSet<String> = svec!["a", "b", "c"].into_iter().collect();
    let (_, _, bad_ch) = show_tile(&o, &h, &valid, ROW_BREAK);
    assert!(!bad_ch);
    let (_, _, unk_ch) = show_tile(&o, &h, &valid, "unknown");
    assert!(!unk_ch);
    let (o2, h2, ok_ch) = show_tile(&o, &h, &valid, "c");
    assert!(ok_ch);
    assert_eq!(o2, svec!["a", "b", "c"]);
    assert!(h2.is_empty());

    let (ro, rh) = reset_to_default(&svec!["a", "b", "c", "d"], &svec!["a", ROW_BREAK, "b"]);
    assert_eq!(ro, svec!["a", ROW_BREAK, "b"]);
    assert_eq!(rh, svec!["c", "d"]);
}

// ── Power Aggregation & RAPL Invariants ─────────────────────────────────────

#[test]
fn power_pdh_priority_tiers_and_dedup() {
    assert_eq!(normalize_pdh_power_name("RAPL_Package0_PKG#1"), "rapl_package0_pkg");
    assert_eq!(normalize_pdh_power_name("  CPU-Power#2 "), "cpu_power");

    // Tier 0 (RAPL PKG) sums multiple sockets, deduplicates #1 alias, ignores lower tiers & PP0/DRAM
    let rows = vec![
        ("RAPL_Package0_PKG".to_string(), 65_000.0),
        ("RAPL_Package0_PKG#1".to_string(), 99_000.0), // duplicate alias ignored
        ("RAPL_Package1_PKG".to_string(), 45_000.0),
        ("RAPL_Package0_PP0".to_string(), 50_000.0),
        ("RAPL_Package0_DRAM".to_string(), 12_000.0),
        ("CPU Power".to_string(), 70_000.0),
        ("RAPL_Package0_Core0_CORE".to_string(), 10_000.0),
    ];
    let watts = cpu_package_power_from_pdh(&rows).unwrap();
    assert!((watts - 110.0).abs() < 1e-6);

    // Lower tier selected when higher tier missing; non-finite / <= 0 dropped
    let amd_rows = vec![
        ("Socket Power".to_string(), -5.0),
        ("CPU Power".to_string(), f64::NAN),
        ("APU Power".to_string(), 42_500.0),
        ("RAPL_Package0_Core0_CORE".to_string(), 20_000.0),
    ];
    let w2 = cpu_package_power_from_pdh(&amd_rows).unwrap();
    assert!((w2 - 42.5).abs() < 1e-6);

    // AMD per-core RAPL fallback when no whole-package tier exists
    let core_only = vec![
        ("RAPL_Package0_Core0_CORE".to_string(), 8_000.0),
        ("RAPL_Package0_Core1_CORE".to_string(), 7_500.0),
        ("RAPL_Package0_Core1_CORE#1".to_string(), 7_500.0), // deduped!
        ("RAPL_Package0_DRAM".to_string(), 5_000.0),
    ];
    let w3 = cpu_package_power_from_pdh(&core_only).unwrap();
    assert!((w3 - 15.5).abs() < 1e-6);

    assert_eq!(cpu_package_power_from_pdh(&[]), None);
}

#[test]
fn power_linux_rapl_wrap_around() {
    assert_eq!(linux_rapl_energy_delta(100, 350, Some(1000)), Some(250));
    assert_eq!(linux_rapl_energy_delta(900, 100, Some(1000)), Some(200));
    assert_eq!(linux_rapl_energy_delta(900, 100, None), None);
    assert_eq!(linux_rapl_energy_delta(900, 100, Some(0)), None);
    assert_eq!(linux_rapl_energy_delta(900, 100, Some(500)), None); // still negative
    assert_eq!(linux_rapl_energy_delta(-1, 100, Some(1000)), None);
    assert_eq!(linux_rapl_energy_delta(100, -1, Some(1000)), None);
}

// ── Autostart, Formatting, Updater Helpers ──────────────────────────────────

#[test]
fn autostart_cli_and_escaping() {
    let args = svec!["--start-maximized", "--minimized", "--start-tray"];
    assert_eq!(parse_startup_mode_arg(&args), Some(StartupMode::Tray));
    assert_eq!(
        parse_startup_mode_arg(&svec!["--start-tray", "--start-normal"]),
        Some(StartupMode::Normal)
    );
    assert_eq!(parse_startup_mode_arg(&svec!["--foo"]), None);

    let cmd = autostart_command(Path::new(r"C:\Program Files\RustyTrace\rustytrace.exe"), AutostartMode::Minimized, true);
    assert_eq!(
        format_windows_cmdline(&cmd),
        "\"C:\\Program Files\\RustyTrace\\rustytrace.exe\" --view tricorder --start-minimized"
    );

    let exec = format_desktop_exec(&svec!["/opt/My App/rustytrace", "100%$ok"]);
    assert_eq!(exec, "\"/opt/My App/rustytrace\" \"100%%\\$ok\"");

    let desktop = build_linux_autostart_desktop(&svec!["/usr/bin/rustytrace", "--start-maximized"]);
    assert!(desktop.contains("Exec=/usr/bin/rustytrace --start-maximized"));
    assert!(desktop.contains("X-GNOME-Autostart-enabled=true"));

    let plist = build_macos_launch_agent_plist(&svec!["/Applications/A&B/rustytrace"]);
    assert!(plist.contains("<string>/Applications/A&amp;B/rustytrace</string>"));
}

#[test]
fn formatting_and_updater_helpers() {
    assert_eq!(fmt_mbps(0.0), "0.0 MB/s");
    assert_eq!(fmt_mbps(88.5), "88.5 MB/s");
    assert_eq!(fmt_mbps(984.0), "984 MB/s");
    assert_eq!(fmt_mbps(1250.0), "1.25 GB/s");
    assert_eq!(fmt_ranges(&[0, 1, 10, 11, 12, 13, 22, 23]), "0-1,10-13,22-23");
    assert_eq!(fmt_ranges(&[]), "");
    assert_eq!(short_gpu_name("AMD Radeon RX 9070 XT"), "RX 9070 XT");
    assert_eq!(short_gpu_name("NVIDIA GeForce RTX 4090"), "RTX 4090");
    assert_eq!(clock_display_mode(800.0), ClockDisplayMode::TimeOnly);
    assert_eq!(clock_display_mode(1100.0), ClockDisplayMode::Stacked);
    assert_eq!(clock_display_mode(1400.0), ClockDisplayMode::Inline);

    assert_eq!(parse_version_tuple("v2.7.9"), Some((2, 7, 9)));
    assert_eq!(parse_version_tuple("1.0.0-rc1"), Some((1, 0, 0)));
    assert_eq!(parse_version_tuple("1.2"), None);
    assert!(validate_update_url("https://github.com/org/repo").is_ok());
    assert!(validate_update_url("http://github.com/org/repo").is_err());
    assert!(validate_update_url("https://evil.example.com/a").is_err());
    assert!(validate_update_url("https://user@github.com/a").is_err());
}

#[test]
fn tricorder_engine_live_smoke() {
    let engine = rustytrace::tricorder::telemetry::TricorderEngine::start();
    engine.set_fast_mode(true);
    let hw = engine.hardware().clone();
    assert!(hw.topology.logical_cores >= 1);
    assert!(hw.topology.physical_cores >= 1);
    assert!(!hw.drives.is_empty());

    let mut sample = None;
    for _ in 0..40 {
        if let Some(s) = engine.take_latest() {
            if s.seq >= 2 {
                sample = Some(s);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let s = sample.expect("TricorderEngine should publish live frames within 2s");
    assert!(s.cpu_total_percent.is_finite());
    assert!(s.ram_total_gb > 0.0);
    assert_eq!(s.drives.len(), hw.drives.len());
}

// ── Graph Display Styles & Multi-Window Time Config ─────────────────────────

#[test]
fn graph_styles_and_time_windows_roundtrip_and_defaults() {
    use rustytrace::config::AppConfig;
    use rustytrace::types::{GraphStyle, TricorderTimeWindow};

    assert_eq!(GraphStyle::ALL.len(), 10);
    let mut seen = HashSet::new();
    for &st in GraphStyle::ALL {
        assert!(seen.insert(st.as_str()), "duplicate as_str for {st:?}");
        assert_eq!(
            GraphStyle::from_str_lossy(st.as_str(), GraphStyle::LineOnly),
            st
        );
        assert!(!st.label().is_empty());
        assert!(!st.short_label().is_empty());
        assert!(!st.description().is_empty());
    }
    // Corrupt value preserves caller's default
    assert_eq!(
        GraphStyle::from_str_lossy("not_a_real_style", GraphStyle::TricorderClassic),
        GraphStyle::TricorderClassic
    );
    assert_eq!(
        GraphStyle::from_str_lossy("???", GraphStyle::TmogOscilloscope),
        GraphStyle::TmogOscilloscope
    );
    // next() cycles cleanly through all 10 variants back to start
    let mut cur = GraphStyle::ALL[0];
    for _ in 0..GraphStyle::ALL.len() {
        cur = cur.next();
    }
    assert_eq!(cur, GraphStyle::ALL[0]);

    // Time windows round-trip & corrupt fallback -> Live3s (includes TMOG LogAll!)
    assert_eq!(TricorderTimeWindow::ALL.len(), 5);
    for &tw in TricorderTimeWindow::ALL {
        assert_eq!(TricorderTimeWindow::from_str_lossy(tw.as_str()), tw);
        assert!(tw.total_seconds() >= 3.0);
    }
    assert!(TricorderTimeWindow::LogAll.is_logarithmic());
    assert!(!TricorderTimeWindow::Live3s.is_logarithmic());
    assert_eq!(
        TricorderTimeWindow::from_str_lossy("invalid"),
        TricorderTimeWindow::Live3s
    );
    use rustytrace::types::TimeAxisMode;
    assert_eq!(TimeAxisMode::default(), TimeAxisMode::Logarithmic);
    assert_eq!(
        TimeAxisMode::from_str_lossy("linear", TimeAxisMode::Logarithmic),
        TimeAxisMode::Linear
    );
    assert_eq!(
        TimeAxisMode::from_str_lossy("garbage", TimeAxisMode::Logarithmic),
        TimeAxisMode::Logarithmic
    );

    // Per-view defaults stay on their authentic original styles!
    let app_def = AppConfig::default();
    assert_eq!(app_def.dashboard_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.performance_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.flight_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.traffic_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.processes_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.mini_graph_style, GraphStyle::TmogOscilloscope);
    assert_eq!(app_def.sidebar_graph_style, GraphStyle::TmogOscilloscope);

    let tc_def = TricorderConfig::default();
    assert_eq!(tc_def.graph_style, GraphStyle::TricorderClassic);
    assert_eq!(tc_def.time_window, TricorderTimeWindow::Live3s);

    // sanitize_config round-trips valid values and repairs garbage without panicking
    let raw_valid = serde_json::json!({
        "graph_style": "neon_glow",
        "time_window": "120s"
    });
    let san = sanitize_config(&raw_valid);
    assert_eq!(san.graph_style, GraphStyle::NeonGlow);
    assert_eq!(san.time_window, TricorderTimeWindow::Long120s);

    let raw_json = san.to_json_value();
    assert_eq!(raw_json["graph_style"], "neon_glow");
    assert_eq!(raw_json["time_window"], "120s");

    let raw_bad = serde_json::json!({
        "graph_style": 12345,
        "time_window": "999h"
    });
    let san_bad = sanitize_config(&raw_bad);
    assert_eq!(san_bad.graph_style, GraphStyle::TricorderClassic);
    assert_eq!(san_bad.time_window, TricorderTimeWindow::Live3s);

    // TMOG AppConfig defaults (authentic logarithmic axis, kernel overlay off, unpinned)
    assert_eq!(app_def.time_axis_mode, TimeAxisMode::Logarithmic);
    assert!(!app_def.show_kernel_times);
    assert!(!app_def.always_on_top);

    // LogAll round-trip through TricorderConfig sanitizer
    let san_log = sanitize_config(&serde_json::json!({ "time_window": "log" }));
    assert_eq!(san_log.time_window, TricorderTimeWindow::LogAll);
    assert_eq!(san_log.to_json_value()["time_window"], "log");
}

#[test]
fn disk_analyzer_cancel_aborts_and_blocks_stale_overwrite() {
    use rustytrace::telemetry::disk_analyzer::DiskAnalyzer;
    let dir = std::env::temp_dir().join(format!("rt_disk_cancel_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..80 {
        let sub = dir.join(format!("d{i}"));
        let _ = std::fs::create_dir(&sub);
        let _ = std::fs::write(sub.join("f.bin"), vec![7u8; 512]);
    }
    let analyzer = DiskAnalyzer::new();
    analyzer.start_scan(dir.clone());
    analyzer.cancel();
    let p1 = analyzer.snapshot();
    assert!(!p1.running);
    std::thread::sleep(Duration::from_millis(120));
    let p2 = analyzer.snapshot();
    assert!(!p2.running);
    // Starting a clean new scan completes cleanly with positive bytes
    analyzer.start_scan(dir.clone());
    for _ in 0..50 {
        if !analyzer.snapshot().running {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let done = analyzer.snapshot();
    assert!(!done.running);
    assert!(done.error.is_none(), "unexpected error: {:?}", done.error);
    assert!(done.result.as_ref().is_some_and(|r| r.size_bytes >= 80 * 512));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wcag_contrast_guarantees_custom_drive_colors_and_themes() {
    use eframe::egui::Color32;
    use rustytrace::types::ThemeKind;
    use rustytrace::ui::theme::{best_text_on, contrast_ratio, ensure_contrast, ThemePalette};

    // Invisible #ffffff custom drive color on Tricorder Lightmode #ffffff card becomes legible
    let white_fixed = ensure_contrast(Color32::WHITE, Color32::WHITE, 4.6);
    assert!(contrast_ratio(white_fixed, Color32::WHITE) >= 4.6);
    // Faint GPU amber #ffaa00 on #ffffff card becomes readable ochre
    let amber_fixed = ensure_contrast(parse_hex_color("#ffaa00"), Color32::WHITE, 4.6);
    assert!(contrast_ratio(amber_fixed, Color32::WHITE) >= 4.6);
    // best_text_on hits >= 4.5:1 on every theme's accent, red, green, amber
    for kind in [
        ThemeKind::ObsidianDark,
        ThemeKind::PhosphorGreen,
        ThemeKind::AmberCrt,
        ThemeKind::BlueprintBlue,
        ThemeKind::DaylightLight,
    ] {
        let p = ThemePalette::from_kind(kind);
        for bg in [p.accent, p.red, p.green, p.amber, p.orange, p.purple] {
            let ink = best_text_on(bg);
            assert!(
                contrast_ratio(ink, bg) >= 4.5,
                "{kind:?}: best_text_on({bg:?}) = {ink:?} ratio {:.2}",
                contrast_ratio(ink, bg)
            );
        }
    }
}
