//! Unit & live integration tests for:
//! - Hardware-accurate CPU topology SMT/HT affinity bitmasks & physical-cores-only helpers
//! - Persistent per-process CPU affinity rules (`AffinityRuleStore`)
//! - Ordered, delayed autostart sequence scheduling, adoption, persistence & async runner
//! - Login autostart `--delay` and `--run-startup-queue` CLI/config helpers

use rustytrace::core::affinity_rules::{AffinityPreset, AffinityRuleStore};
use rustytrace::core::startup_queue::{
    format_delay_secs, DelayMode, StartupItemRunStatus, StartupQueueConfig, StartupQueueItem,
    StartupQueueRunner, MAX_INITIAL_DELAY_SECS, MAX_ITEM_DELAY_SECS,
};
use rustytrace::platform::{split_command_and_args, StartupEntry};
use rustytrace::tricorder::autostart::{
    autostart_command_ex, has_run_startup_queue_arg, parse_startup_delay_arg,
    MAX_AUTOSTART_DELAY_SECS,
};
use rustytrace::tricorder::config::{sanitize_config, AutostartMode};
use rustytrace::tricorder::telemetry::{build_cpu_topology, detect_host_cpu_topology};
use serde_json::json;
use std::path::Path;
use std::time::{Duration, Instant};

fn temp_file(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rustytrace_test_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir.join(name)
}

#[test]
fn amd_ryzen_interleaved_smt_masks_are_exact() {
    // 8C/16T Ryzen with interleaved SMT pairs [0,1], [2,3], ..., [14,15]
    let raw = (0..8).map(|c| (0u8, vec![c * 2, c * 2 + 1])).collect();
    let topo = build_cpu_topology(true, 1, raw, 16);
    assert!(topo.is_amd);
    assert!(topo.has_ht);
    assert!(topo.has_smt_in_group0());
    assert!(!topo.is_hybrid);
    assert_eq!(topo.smt_label(), "SMT");
    assert_eq!(topo.all_logical_mask(), 0xFFFF);
    assert_eq!(topo.physical_primary_mask(), 0x5555);
    assert_eq!(topo.smt_sibling_mask(), 0xAAAA);
    assert!(!topo.is_smt_sibling(0));
    assert!(topo.is_smt_sibling(1));
    assert_eq!(
        topo.describe_affinity_mask(0x5555, 0xFFFF),
        "Physical · No SMT (8/16)"
    );
    assert_eq!(
        AffinityPreset::from_mask(0x5555, 0xFFFF, &topo),
        AffinityPreset::PhysicalOnly
    );
    assert_eq!(
        AffinityPreset::PhysicalOnly.resolve_mask(&topo, 0xFFFF),
        Some(0x5555)
    );
}

#[test]
fn amd_ryzen_split_sibling_numbering_never_uses_naive_even_bits() {
    // Some Linux/NUMA/CCD topologies expose siblings as [0,8], [1,9], ..., [7,15]
    let raw = (0..8).map(|c| (0u8, vec![c, c + 8])).collect();
    let topo = build_cpu_topology(true, 1, raw, 16);
    assert_eq!(topo.physical_primary_mask(), 0x00FF);
    assert_eq!(topo.smt_sibling_mask(), 0xFF00);
    assert_eq!(topo.count_selected_physical_cores(0x0101), 1); // CPU 0 & sibling CPU 8 = 1 physical core
    assert_eq!(topo.count_selected_physical_cores(0x000F), 4);
}

#[test]
fn intel_hybrid_ht_preserves_all_e_cores_when_disabling_ht() {
    // 13900K/14900K style: 8P (HT pairs 0..15) + 16E (solo 16..31)
    let mut raw: Vec<(u8, Vec<usize>)> = (0..8).map(|c| (1u8, vec![c * 2, c * 2 + 1])).collect();
    raw.extend((16..32).map(|e| (0u8, vec![e])));
    let topo = build_cpu_topology(false, 1, raw, 32);
    assert!(topo.is_hybrid);
    assert!(topo.has_ht);
    assert_eq!(topo.smt_label(), "HT");
    assert_eq!(topo.p_core_all_mask(), 0x0000_FFFF);
    assert_eq!(topo.p_core_physical_mask(), 0x0000_5555);
    assert_eq!(topo.e_core_mask(), 0xFFFF_0000);
    // PhysicalOnly keeps primary thread of all 8 P-cores + ALL 16 E-cores (24 real cores)
    assert_eq!(topo.physical_primary_mask(), 0xFFFF_5555);
    assert_eq!(topo.physical_primary_mask().count_ones(), 24);
    assert_eq!(topo.smt_sibling_mask(), 0x0000_AAAA);
    assert_eq!(
        AffinityPreset::from_mask(0x0000_5555, 0xFFFF_FFFF, &topo),
        AffinityPreset::PCoresPhysicalOnly
    );
    assert_eq!(
        topo.describe_affinity_mask(0x0000_5555, 0xFFFF_FFFF),
        "P-Cores · No HT (8/32)"
    );
}

#[test]
fn intel_arrow_lake_non_ht_keeps_all_physical_cores() {
    // Core Ultra 9 285K style: 8P solo + 16E solo = 24C / 24T (no HT)
    let mut raw: Vec<(u8, Vec<usize>)> = (0..8).map(|p| (1u8, vec![p])).collect();
    raw.extend((8..24).map(|e| (0u8, vec![e])));
    let topo = build_cpu_topology(false, 1, raw, 24);
    assert!(topo.is_hybrid);
    assert!(!topo.has_ht);
    assert!(!topo.has_smt_in_group0());
    assert_eq!(topo.smt_sibling_mask(), 0);
    assert_eq!(topo.physical_primary_mask(), 0x00FF_FFFF);
    assert_eq!(topo.physical_primary_mask().count_ones(), 24);
    assert_eq!(
        topo.describe_affinity_mask(0x0000_00FF, 0x00FF_FFFF),
        "P-Cores (8/24)"
    );
    assert_eq!(
        topo.describe_affinity_mask(0x00FF_FF00, 0x00FF_FFFF),
        "E-Cores (16/24)"
    );
}

#[test]
fn strip_smt_siblings_promotes_sibling_only_selection_to_primary() {
    let raw = (0..4).map(|c| (0u8, vec![c * 2, c * 2 + 1])).collect();
    let topo = build_cpu_topology(true, 1, raw, 8);
    // User checked only CPU 1 (sibling of core 0) and CPU 5 (sibling of core 2)
    let stripped = topo.strip_smt_siblings((1 << 1) | (1 << 5), 0xFF);
    assert_eq!(stripped, (1 << 0) | (1 << 4));
    // If primary CPU 0 is disallowed by sys_mask, fall back cleanly to valid physical bits
    let restricted = topo.strip_smt_siblings(1 << 1, 0b1111_1110);
    assert_ne!(restricted, 0);
    assert_eq!(restricted & 1, 0);
}

#[test]
fn live_host_topology_produces_valid_non_zero_masks() {
    let topo = detect_host_cpu_topology("Host CPU");
    assert_ne!(topo.all_logical_mask(), 0);
    assert_ne!(topo.physical_primary_mask(), 0);
    assert_eq!(
        topo.physical_primary_mask() & topo.smt_sibling_mask(),
        0,
        "Primary and sibling masks must be strictly disjoint"
    );
    assert_eq!(
        topo.physical_primary_mask() | topo.smt_sibling_mask(),
        topo.all_logical_mask()
    );
}

#[test]
fn affinity_rule_store_roundtrip_and_case_insensitivity() {
    let path = temp_file("affinity_rules.json");
    let mut store = AffinityRuleStore::load_from(path.clone());
    assert!(store.all().is_empty());

    store
        .upsert("CS2.exe", AffinityPreset::PhysicalOnly)
        .expect("upsert failed");
    store
        .upsert("obs64.exe", AffinityPreset::Custom { mask: 0x0F })
        .expect("upsert failed");
    assert!(store.upsert("bad.exe", AffinityPreset::Custom { mask: 0 }).is_err());

    let reloaded = AffinityRuleStore::load_from(path.clone());
    assert_eq!(reloaded.all().len(), 2);
    assert_eq!(
        reloaded.get("cs2.EXE").map(|r| r.preset),
        Some(AffinityPreset::PhysicalOnly)
    );
    assert_eq!(
        reloaded.get("OBS64.EXE").map(|r| r.preset),
        Some(AffinityPreset::Custom { mask: 0x0F })
    );

    let mut store2 = reloaded;
    assert!(store2.remove("cs2.exe").expect("remove failed"));
    assert!(!store2.remove("cs2.exe").expect("remove second failed"));
    assert_eq!(AffinityRuleStore::load_from(path.clone()).all().len(), 1);

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn startup_queue_sequential_and_absolute_schedules() {
    let mut cfg = StartupQueueConfig {
        schema_version: 1,
        auto_run_on_login: true,
        initial_delay_secs: 5,
        delay_mode: DelayMode::Sequential,
        items: vec![
            StartupQueueItem::new("Discord", "discord.exe", 0),
            StartupQueueItem::new("OBS", "obs64.exe", 10),
            {
                let mut disabled = StartupQueueItem::new("DisabledApp", "skip.exe", 99);
                disabled.enabled = false;
                disabled
            },
            StartupQueueItem::new("Spotify", "spotify.exe", 15),
        ],
    };

    let seq: Vec<u32> = cfg.schedule_offsets().into_iter().map(|(_, o)| o).collect();
    assert_eq!(seq, vec![5, 15, 30]);
    assert_eq!(cfg.total_duration_secs(), 30);

    // Move Spotify (idx 3) above OBS (swap 3->2, 2->1)
    assert!(cfg.move_up(3));
    assert!(cfg.move_up(2));
    assert_eq!(cfg.items[1].name, "Spotify");
    let seq_after: Vec<(String, u32)> = cfg
        .execution_plan()
        .into_iter()
        .map(|(i, o)| (cfg.items[i].name.clone(), o))
        .collect();
    assert_eq!(
        seq_after,
        vec![
            ("Discord".to_string(), 5),
            ("Spotify".to_string(), 20),
            ("OBS".to_string(), 30),
        ]
    );

    // Absolute mode sorts by (initial + delay, list_index)
    cfg.delay_mode = DelayMode::Absolute;
    let abs_order: Vec<(String, u32)> = cfg
        .execution_plan()
        .into_iter()
        .map(|(i, o)| (cfg.items[i].name.clone(), o))
        .collect();
    assert_eq!(
        abs_order,
        vec![
            ("Discord".to_string(), 5),
            ("OBS".to_string(), 15),
            ("Spotify".to_string(), 20),
        ]
    );
    assert_eq!(cfg.total_duration_secs(), 20);
}

#[test]
fn startup_queue_adoption_split_and_persistence_sanitize() {
    let (exe1, args1) =
        split_command_and_args(r#""C:\Program Files\Discord\Update.exe" --processStart Discord.exe"#);
    assert_eq!(exe1, r"C:\Program Files\Discord\Update.exe");
    assert_eq!(args1, "--processStart Discord.exe");

    let (exe2, args2) = split_command_and_args(r"C:\Program Files\My Tool\helper.exe /minimized");
    assert_eq!(exe2, r"C:\Program Files\My Tool\helper.exe");
    assert_eq!(args2, "/minimized");

    let entry = StartupEntry {
        id: "HKCU|Run|Discord".to_string(),
        name: "Discord".to_string(),
        command: r#""C:\Apps\Discord\Update.exe" --minimized"#.to_string(),
        location: r"HKCU\Run".to_string(),
        scope: "Current User".to_string(),
        enabled: true,
        can_toggle: true,
    };
    let mut item = StartupQueueItem::from_startup_entry(&entry, 99_999);
    item.id = "dup-id".to_string();
    let mut item2 = item.clone();
    item2.name = "Second".to_string();
    item2.affinity = AffinityPreset::PhysicalOnly;

    let path = temp_file("startup_queue.json");
    let cfg = StartupQueueConfig {
        schema_version: 1,
        auto_run_on_login: true,
        initial_delay_secs: 99_999,
        delay_mode: DelayMode::Sequential,
        items: vec![item, item2],
    };
    cfg.save_to(&path).expect("save startup queue failed");

    let loaded = StartupQueueConfig::load_from(&path);
    assert_eq!(loaded.initial_delay_secs, MAX_INITIAL_DELAY_SECS);
    assert_eq!(loaded.items.len(), 2);
    assert_eq!(loaded.items[0].delay_secs, MAX_ITEM_DELAY_SECS);
    assert_eq!(loaded.items[0].command, r"C:\Apps\Discord\Update.exe");
    assert_eq!(loaded.items[0].args, "--minimized");
    assert_ne!(loaded.items[0].id, loaded.items[1].id, "duplicate UUIDs must be fixed");
    assert_eq!(loaded.items[1].affinity, AffinityPreset::PhysicalOnly);
    assert!(loaded.contains_source_id("HKCU|Run|Discord"));
    assert_eq!(format_delay_secs(0), "0s");
    assert_eq!(format_delay_secs(60), "1m");
    assert_eq!(format_delay_secs(95), "1m 35s");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn startup_queue_runner_executes_skips_and_cancels_cleanly() {
    let topo = detect_host_cpu_topology("Test CPU");
    let runner = StartupQueueRunner::new();

    #[cfg(windows)]
    let (cmd, args) = ("cmd.exe", "/C exit 0");
    #[cfg(not(windows))]
    let (cmd, args) = ("true", "");

    // 1. Run 2 steps with skip_current_wait() advancing a 30s delay quickly
    let mut a = StartupQueueItem::new("First", cmd, 0);
    a.args = args.to_string();
    let mut b = StartupQueueItem::new("Second", cmd, 30);
    b.args = args.to_string();
    let id_a = a.id.clone();
    let id_b = b.id.clone();

    let cfg = StartupQueueConfig {
        schema_version: 1,
        auto_run_on_login: false,
        initial_delay_secs: 0,
        delay_mode: DelayMode::Sequential,
        items: vec![a, b],
    };
    assert_eq!(runner.start_sequence(cfg, topo.clone()).unwrap(), 2);

    // Wait until step 2 enters Waiting state, then skip wait
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let s = runner.snapshot();
        if matches!(s.statuses.get(&id_b), Some(StartupItemRunStatus::Waiting { .. })) {
            runner.skip_current_wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    while runner.is_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(40));
    }
    let fin = runner.snapshot();
    assert!(!fin.running);
    assert!(fin.finished);
    assert!(!fin.cancelled);
    assert_eq!(fin.launched_ok, 2);
    assert!(matches!(
        fin.statuses.get(&id_a),
        Some(StartupItemRunStatus::Launched { .. })
    ));
    assert!(matches!(
        fin.statuses.get(&id_b),
        Some(StartupItemRunStatus::Launched { .. })
    ));

    // 2. Cancel interrupts a long wait immediately and marks step Cancelled
    let mut c = StartupQueueItem::new("LongWait", cmd, 60);
    c.args = args.to_string();
    let id_c = c.id.clone();
    let cfg_cancel = StartupQueueConfig {
        schema_version: 1,
        auto_run_on_login: false,
        initial_delay_secs: 0,
        delay_mode: DelayMode::Sequential,
        items: vec![c],
    };
    runner.start_sequence(cfg_cancel, topo).unwrap();
    std::thread::sleep(Duration::from_millis(120));
    let t0 = Instant::now();
    runner.cancel();
    while runner.is_running() && t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(t0.elapsed() < Duration::from_secs(2));
    let cs = runner.snapshot();
    assert!(cs.cancelled);
    assert_eq!(cs.statuses.get(&id_c), Some(&StartupItemRunStatus::Cancelled));
}

#[test]
fn autostart_delay_and_queue_cli_helpers() {
    let args: Vec<String> = vec![
        "--delay".into(),
        "15".into(),
        "--run-startup-queue".into(),
        "--start-minimized".into(),
    ];
    assert_eq!(parse_startup_delay_arg(&args), 15);
    assert!(has_run_startup_queue_arg(&args));

    let clamped: Vec<String> = vec!["--delay=9999".into()];
    assert_eq!(parse_startup_delay_arg(&clamped), MAX_AUTOSTART_DELAY_SECS);
    assert!(!has_run_startup_queue_arg(&clamped));

    let cmd = autostart_command_ex(
        Path::new(r"C:\RustyTrace\rustytrace.exe"),
        AutostartMode::Minimized,
        true,
        20,
        true,
    );
    assert_eq!(
        cmd,
        vec![
            r"C:\RustyTrace\rustytrace.exe",
            "--delay",
            "20",
            "--view",
            "tricorder",
            "--start-minimized",
            "--run-startup-queue",
        ]
    );

    // TricorderConfig JSON sanitize preserves & clamps autostart_delay_secs
    let raw = json!({
        "autostart": true,
        "autostart_delay_secs": 42
    });
    let cfg = sanitize_config(&raw);
    assert_eq!(cfg.autostart_delay_secs, 42);
    let roundtrip = sanitize_config(&cfg.to_json_value());
    assert_eq!(roundtrip.autostart_delay_secs, 42);

    let clamped_cfg = sanitize_config(&json!({ "autostart_delay_secs": 99999 }));
    assert_eq!(clamped_cfg.autostart_delay_secs, MAX_AUTOSTART_DELAY_SECS);
    assert!(!clamped_cfg.autostart_elevated);

    // autostart_elevated round-trip & clearing when false
    let elev_cfg = sanitize_config(&json!({
        "autostart": true,
        "autostart_elevated": true
    }));
    assert!(elev_cfg.autostart_elevated);
    let elev_val = elev_cfg.to_json_value();
    assert_eq!(elev_val.get("autostart_elevated").and_then(|v| v.as_bool()), Some(true));
    assert!(sanitize_config(&elev_val).autostart_elevated);

    let mut cleared = elev_cfg;
    cleared.autostart_elevated = false;
    let cleared_val = cleared.to_json_value();
    assert!(cleared_val.get("autostart_elevated").is_none());
    assert!(!sanitize_config(&cleared_val).autostart_elevated);
}

#[test]
fn windows_elevated_task_xml_and_helpers_are_valid_and_safe() {
    use rustytrace::tricorder::autostart::{
        autostart_admin_cli_args, build_windows_task_xml, encode_utf16le_bom, format_sid_bytes,
        is_path_in_protected_windows_dir, is_valid_windows_user_id,
    };

    // Binary SID formatting (S-1-5-18 and S-1-5-21-...)
    let local_system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    assert_eq!(format_sid_bytes(&local_system).as_deref(), Some("S-1-5-18"));
    let mut user_sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 3203257152, 2331887101, 834181571, 1001] {
        user_sid.extend_from_slice(&sub.to_le_bytes());
    }
    assert_eq!(
        format_sid_bytes(&user_sid).as_deref(),
        Some("S-1-5-21-3203257152-2331887101-834181571-1001")
    );
    assert_eq!(format_sid_bytes(&[1, 1, 0]), None);
    assert_eq!(format_sid_bytes(&[1, 16, 0, 0, 0, 0, 0, 5]), None);

    // User ID validation
    assert!(is_valid_windows_user_id("S-1-5-21-100-200-300-1001"));
    assert!(is_valid_windows_user_id(r"WORKSTATION\Admin"));
    assert!(!is_valid_windows_user_id(""));
    assert!(!is_valid_windows_user_id("S-1-abc"));
    assert!(!is_valid_windows_user_id("bad<xml>"));
    assert!(!is_valid_windows_user_id("bad\nuser"));

    // Protected Windows directory detection
    assert!(is_path_in_protected_windows_dir(Path::new(
        r"C:\Program Files\RustyTrace\RustyTrace.exe"
    )));
    assert!(is_path_in_protected_windows_dir(Path::new(
        r"\\?\C:\Program Files (x86)\RustyTrace\RustyTrace.exe"
    )));
    assert!(is_path_in_protected_windows_dir(Path::new(
        r"c:/program files/rustytrace/rustytrace.exe"
    )));
    assert!(!is_path_in_protected_windows_dir(Path::new(
        r"L:\GitHub\RustyTrace\target\release\rustytrace.exe"
    )));
    assert!(!is_path_in_protected_windows_dir(Path::new(
        r"C:\Users\Alice\Downloads\RustyTrace.exe"
    )));

    // Task XML generation with XML special characters & German umlauts
    let xml = build_windows_task_xml(
        "S-1-5-21-100-200-300-1001",
        Path::new(r"C:\Program Files\R&D Tools\Übung\RustyTrace.exe"),
        &[
            "--elevated".into(),
            "--delay".into(),
            "10".into(),
            "--start-minimized".into(),
            "--run-startup-queue".into(),
        ],
        Some(Path::new(r"C:\Program Files\R&D Tools\Übung")),
    )
    .expect("valid task xml");
    assert!(xml.contains("encoding=\"UTF-16\""));
    assert!(xml.contains("<LogonTrigger>"));
    assert!(xml.contains("<UserId>S-1-5-21-100-200-300-1001</UserId>"));
    assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
    assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
    assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(xml.contains("<Priority>5</Priority>"));
    assert!(xml.contains(r"<Command>C:\Program Files\R&amp;D Tools\Übung\RustyTrace.exe</Command>"));
    assert!(xml.contains(
        "<Arguments>--elevated --delay 10 --start-minimized --run-startup-queue</Arguments>"
    ));
    assert!(xml.contains(r"<WorkingDirectory>C:\Program Files\R&amp;D Tools\Übung</WorkingDirectory>"));

    // Control characters / empty path rejected
    assert!(build_windows_task_xml("bad\0id", Path::new("a.exe"), &[], None).is_err());
    assert!(build_windows_task_xml("S-1-5-18", Path::new(""), &[], None).is_err());
    assert!(
        build_windows_task_xml("S-1-5-18", Path::new("a.exe"), &["ok\nbad".into()], None).is_err()
    );

    // UTF-16LE BOM encoding round-trip
    let encoded = encode_utf16le_bom(&xml);
    assert_eq!(&encoded[0..2], &[0xFF, 0xFE]);
    let units: Vec<u16> = encoded[2..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(String::from_utf16(&units).unwrap(), xml);

    // Delegated elevated CLI args helper
    let cli = autostart_admin_cli_args(
        AutostartMode::Minimized,
        true,
        15,
        true,
        Some("S-1-5-21-100-200-300-1001"),
    );
    assert_eq!(
        cli,
        vec![
            "--install-autostart-admin",
            "--delay",
            "15",
            "--view",
            "tricorder",
            "--start-minimized",
            "--run-startup-queue",
            "--user",
            "S-1-5-21-100-200-300-1001",
        ]
    );
}
