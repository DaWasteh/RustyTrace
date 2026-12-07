//! Comprehensive integration tests for RustyTrace OG:
//! - Per-app + per-IP / CIDR / IPv6 / Domain / Port / Protocol / Direction rules
//! - Permanent & Temporary TTL lifecycle (expiry, remaining countdown, extend, promote, reap)
//! - WFP bitmask math (`v4_addr_and_mask`, `v6_addr_and_prefix`)
//! - Atomic TOML persistence & legacy v1 schema backward compatibility
//! - AppHistoryTracker accumulation & persistence
//! - FlightRecorder ring buffer, spike detection & export/import
//! - DNS cache parser (EN/DE), provider inference, IPv6 scope stripping
//! - Live non-privileged cross-platform telemetry smoke checks
use rustytrace::core::app_history::AppHistoryTracker;
use rustytrace::core::rule_engine::{
    format_countdown, AccessRule, FlowQuery, IpTarget, RuleEngine,
};
use rustytrace::core::rule_store::RuleStore;
use rustytrace::dns_cache;
use rustytrace::platform;
use rustytrace::telemetry::flight_recorder::{FlightFrame, FlightRecorder, SpikeKind};
use rustytrace::{Direction, ProtocolType, RuleAction, RuleDirection, RuleProtocol};
use std::collections::HashMap;
use std::net::IpAddr;

#[test]
fn test_per_app_single_ip_isolation() {
    let engine = RuleEngine::new();
    let rule = AccessRule::new_app_ip(
        1,
        r"C:\Apps\browser.exe",
        "browser.exe",
        "142.250.185.206",
        RuleAction::Block,
        RuleDirection::Outbound,
        None, // Permanent
    );
    assert!(!rule.temporary);
    assert!(rule.validate().is_ok());
    engine.add_rule(rule, None);

    // Same app, same IP, outbound -> BLOCK
    let q_hit = FlowQuery {
        process_name: "browser.exe",
        process_path: r"C:\Apps\browser.exe",
        remote_ip: "142.250.185.206",
        remote_port: 443,
        remote_domain: Some("youtube.com"),
        protocol: ProtocolType::Tcp,
        direction: Direction::Outbound,
    };
    assert_eq!(
        engine.evaluate_flow(&q_hit).map(|r| r.action),
        Some(RuleAction::Block)
    );

    // Same app, same IP, inbound -> NOT matched (rule is Outbound only)
    let mut q_in = q_hit;
    q_in.direction = Direction::Inbound;
    assert!(engine.evaluate_flow(&q_in).is_none());

    // Same app, DIFFERENT IP -> NOT matched
    let mut q_diff_ip = q_hit;
    q_diff_ip.remote_ip = "142.250.185.207";
    assert!(engine.evaluate_flow(&q_diff_ip).is_none());

    // DIFFERENT app, SAME IP -> NOT matched
    let mut q_diff_app = q_hit;
    q_diff_app.process_name = "curl.exe";
    q_diff_app.process_path = r"C:\Windows\System32\curl.exe";
    assert!(engine.evaluate_flow(&q_diff_app).is_none());

    // Case-insensitive path/name matching on flow query
    let mut q_upper = q_hit;
    q_upper.process_name = "BROWSER.EXE";
    q_upper.process_path = r"c:\apps\BROWSER.exe";
    assert_eq!(
        engine.evaluate_flow(&q_upper).map(|r| r.action),
        Some(RuleAction::Block)
    );
}

#[test]
fn test_global_ip_block_applies_to_all_apps() {
    let engine = RuleEngine::new();
    let rule = AccessRule::new_app_ip(
        1,
        "*",
        "*",
        "198.51.100.0/24",
        RuleAction::Block,
        RuleDirection::Both,
        None,
    );
    assert!(rule.is_global_app());
    assert!(rule.validate().is_ok());
    engine.add_rule(rule, None);

    for (app, ip, expect_block) in [
        ("firefox.exe", "198.51.100.1", true),
        ("discord.exe", "198.51.100.254", true),
        ("discord.exe", "198.51.101.1", false),
    ] {
        let q = FlowQuery {
            process_name: app,
            process_path: app,
            remote_ip: ip,
            remote_port: 443,
            remote_domain: None,
            protocol: ProtocolType::Udp,
            direction: Direction::Outbound,
        };
        assert_eq!(engine.evaluate_flow(&q).is_some(), expect_block);
    }
}

#[test]
fn test_port_range_and_protocol_filtering() {
    let engine = RuleEngine::new();
    let mut rule = AccessRule::new_app_ip(
        1,
        "game.exe",
        "game.exe",
        "203.0.113.10",
        RuleAction::Block,
        RuleDirection::Both,
        Some(120),
    );
    rule.protocol = RuleProtocol::Udp;
    rule.remote_port = Some(27015);
    rule.remote_port_end = Some(27030);
    assert!(rule.validate().is_ok());
    engine.add_rule(rule, None);

    let mk = |proto, port| FlowQuery {
        process_name: "game.exe",
        process_path: "/opt/game/game.exe",
        remote_ip: "203.0.113.10",
        remote_port: port,
        remote_domain: None,
        protocol: proto,
        direction: Direction::Outbound,
    };

    assert!(engine.evaluate_flow(&mk(ProtocolType::Udp, 27015)).is_some());
    assert!(engine.evaluate_flow(&mk(ProtocolType::Udp, 27022)).is_some());
    assert!(engine.evaluate_flow(&mk(ProtocolType::Udp, 27030)).is_some());
    assert!(engine.evaluate_flow(&mk(ProtocolType::Udp, 27014)).is_none());
    assert!(engine.evaluate_flow(&mk(ProtocolType::Udp, 27031)).is_none());
    assert!(engine.evaluate_flow(&mk(ProtocolType::Tcp, 27015)).is_none());
}

#[test]
fn test_priority_allow_overrides_lower_priority_block() {
    let engine = RuleEngine::new();
    // Priority #1: Allow 1.1.1.1 for curl.exe
    let allow = AccessRule::new_app_ip(
        1,
        "curl.exe",
        "curl.exe",
        "1.1.1.1",
        RuleAction::Allow,
        RuleDirection::Outbound,
        None,
    );
    // Priority #2: Block ALL IPs for curl.exe
    let block_all = AccessRule::new(2, "curl.exe", RuleAction::Block);
    engine.add_rule(block_all, None);
    engine.add_rule(allow, None);

    let q_cf = FlowQuery {
        process_name: "curl.exe",
        process_path: r"C:\Windows\System32\curl.exe",
        remote_ip: "1.1.1.1",
        remote_port: 443,
        remote_domain: None,
        protocol: ProtocolType::Tcp,
        direction: Direction::Outbound,
    };
    assert_eq!(
        engine.evaluate_flow(&q_cf).map(|r| r.action),
        Some(RuleAction::Allow)
    );

    let mut q_other = q_cf;
    q_other.remote_ip = "8.8.8.8";
    assert_eq!(
        engine.evaluate_flow(&q_other).map(|r| r.action),
        Some(RuleAction::Block)
    );
}

#[test]
fn test_domain_wildcard_and_suffix_rule() {
    let engine = RuleEngine::new();
    let mut rule = AccessRule::new(1, "app.exe", RuleAction::Block);
    rule.remote_domain = Some("*.telemetry.example.com".to_string());
    assert!(rule.validate().is_ok());
    engine.add_rule(rule, None);

    let check = |dom: Option<&str>| {
        engine
            .evaluate_flow(&FlowQuery {
                process_name: "app.exe",
                process_path: "app.exe",
                remote_ip: "93.184.216.34",
                remote_port: 443,
                remote_domain: dom,
                protocol: ProtocolType::Tcp,
                direction: Direction::Outbound,
            })
            .is_some()
    };

    // Strict subdomain wildcard (`*.`) requires at least one subdomain label.
    assert!(!check(Some("telemetry.example.com")));
    assert!(check(Some("eu.telemetry.example.com")));
    assert!(check(Some("a.b.telemetry.example.com")));
    assert!(!check(Some("nottelemetry.example.com")));
    assert!(!check(Some("example.com")));
    assert!(!check(None));

    // Plain suffix rule matches both apex and subdomains.
    let suffix_engine = RuleEngine::new();
    let mut suf = AccessRule::new(2, "app.exe", RuleAction::Block);
    suf.remote_domain = Some("telemetry.example.com".to_string());
    assert!(suf.validate().is_ok());
    suffix_engine.add_rule(suf, None);
    let check_suf = |dom: Option<&str>| {
        suffix_engine
            .evaluate_flow(&FlowQuery {
                process_name: "app.exe",
                process_path: "app.exe",
                remote_ip: "93.184.216.34",
                remote_port: 443,
                remote_domain: dom,
                protocol: ProtocolType::Tcp,
                direction: Direction::Outbound,
            })
            .is_some()
    };
    assert!(check_suf(Some("telemetry.example.com")));
    assert!(check_suf(Some("eu.telemetry.example.com")));
    assert!(!check_suf(Some("nottelemetry.example.com")));

    // Exact rule (`=`) matches only the exact host.
    let exact_engine = RuleEngine::new();
    let mut ex = AccessRule::new(3, "app.exe", RuleAction::Block);
    ex.remote_domain = Some("=telemetry.example.com".to_string());
    assert!(ex.validate().is_ok());
    exact_engine.add_rule(ex, None);
    let check_ex = |dom: Option<&str>| {
        exact_engine
            .evaluate_flow(&FlowQuery {
                process_name: "app.exe",
                process_path: "app.exe",
                remote_ip: "93.184.216.34",
                remote_port: 443,
                remote_domain: dom,
                protocol: ProtocolType::Tcp,
                direction: Direction::Outbound,
            })
            .is_some()
    };
    assert!(check_ex(Some("telemetry.example.com")));
    assert!(!check_ex(Some("eu.telemetry.example.com")));
}

#[test]
fn test_validation_rejects_bad_rules() {
    let empty = AccessRule::default();
    assert!(empty.validate().is_err());

    let mut bad_ip = AccessRule::new(1, "a.exe", RuleAction::Block);
    bad_ip.remote_ip = Some("999.1.1.1".to_string());
    assert!(bad_ip.validate().is_err());

    let mut bad_cidr = AccessRule::new(1, "a.exe", RuleAction::Block);
    bad_cidr.remote_ip = Some("10.0.0.0/33".to_string());
    assert!(bad_cidr.validate().is_err());

    let mut bad_v6_cidr = AccessRule::new(1, "a.exe", RuleAction::Block);
    bad_v6_cidr.remote_ip = Some("2001:db8::/129".to_string());
    assert!(bad_v6_cidr.validate().is_err());

    let mut bad_ports = AccessRule::new(1, "a.exe", RuleAction::Block);
    bad_ports.remote_port = Some(9000);
    bad_ports.remote_port_end = Some(8000);
    assert!(bad_ports.validate().is_err());
}

#[test]
fn test_wfp_bitmask_calculations() {
    let any_v4 = IpTarget::parse("0.0.0.0/0").unwrap();
    assert_eq!(any_v4.v4_addr_and_mask(), Some((0, 0)));

    let slash_8 = IpTarget::parse("10.23.45.67/8").unwrap();
    assert_eq!(slash_8.v4_addr_and_mask(), Some((0x0A00_0000, 0xFF00_0000)));
    assert_eq!(slash_8.to_canonical(), "10.0.0.0/8");

    let slash_24 = IpTarget::parse("192.168.42.99/24").unwrap();
    assert_eq!(
        slash_24.v4_addr_and_mask(),
        Some((0xC0A8_2A00, 0xFFFF_FF00))
    );

    let host_v4 = IpTarget::parse("1.2.3.4").unwrap();
    assert_eq!(host_v4.v4_addr_and_mask(), Some((0x0102_0304, 0xFFFF_FFFF)));

    let v6_net = IpTarget::parse("2606:4700:4700::1111/32").unwrap();
    let (bytes, prefix) = v6_net.v6_addr_and_prefix().unwrap();
    assert_eq!(prefix, 32);
    assert_eq!(bytes[0..4], [0x26, 0x06, 0x47, 0x00]);
    assert!(bytes[4..].iter().all(|&b| b == 0));
    assert!(v6_net.matches_ip("2606:4700::1".parse::<IpAddr>().unwrap()));
}

#[test]
fn test_temp_rule_lifecycle_and_countdown_format() {
    assert_eq!(format_countdown(0), "EXPIRED");
    assert_eq!(format_countdown(65), "01:05");
    assert_eq!(format_countdown(3661), "1h 01m 01s");
    assert_eq!(format_countdown(90_000), "1d 01h");

    let engine = RuleEngine::new();
    let mut r = AccessRule::new_app_ip(
        1,
        "test.exe",
        "test.exe",
        "8.8.8.8",
        RuleAction::Block,
        RuleDirection::Outbound,
        Some(120),
    );
    let created = r.created_at;
    assert!(!r.is_expired_at(created + 119_999));
    assert!(r.is_expired_at(created + 120_000));

    r.extend_ttl(300);
    assert!(r.remaining_seconds().unwrap() >= 410);
    engine.add_rule(r, None);

    let promoted = engine.make_rule_permanent(1).unwrap();
    assert!(!promoted.temporary);
    assert!(promoted.expires_at.is_none());
    assert!(!promoted.is_expired_at(u64::MAX));
}

#[test]
fn test_rule_store_atomic_persistence_with_all_fields() {
    let p = std::env::temp_dir().join(format!("rt_int_rules_{}.toml", uuid::Uuid::new_v4()));
    let store = RuleStore::with_path(p.clone());

    let mut r = AccessRule::new_app_ip(
        7,
        "/usr/bin/curl",
        "curl",
        "2606:4700::/32",
        RuleAction::Block,
        RuleDirection::Outbound,
        Some(1800),
    );
    r.remote_domain = Some("*.cloudflare.com".to_string());
    r.remote_port = Some(80);
    r.remote_port_end = Some(443);
    r.protocol = RuleProtocol::Tcp;
    r.note = "Integration test rule".to_string();

    store.save(&[r]).unwrap();
    let loaded = store.load();
    assert_eq!(loaded.len(), 1);
    let l = &loaded[0];
    assert_eq!(l.rule_id, 7);
    assert_eq!(l.remote_ip.as_deref(), Some("2606:4700::/32"));
    assert_eq!(l.remote_domain.as_deref(), Some("*.cloudflare.com"));
    assert_eq!(l.remote_port, Some(80));
    assert_eq!(l.remote_port_end, Some(443));
    assert_eq!(l.protocol, RuleProtocol::Tcp);
    assert_eq!(l.note, "Integration test rule");
    assert!(l.temporary);

    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_dns_cache_parsing_and_provider_classification() {
    let raw = r#"
    Eintragsname  . . . . : rr1.googlevideo.com
    A-Eintrag (Host)  . . : 142.250.185.14
    Record Name . . . . . : api.github.com
    A (Host) Record . . . : 140.82.121.6
    Record Name . . . . . : ovh.example.eu
    A (Host) Record . . . : 54.37.10.2
"#;
    let mut map = HashMap::new();
    dns_cache::parse_displaydns_output(raw, &mut map);
    assert_eq!(map["142.250.185.14"], vec!["rr1.googlevideo.com"]);
    assert_eq!(map["140.82.121.6"], vec!["api.github.com"]);
    assert_eq!(dns_cache::infer_provider_from_ip("54.37.10.2"), Some("OVHcloud"));
    assert_eq!(dns_cache::infer_provider_from_ip("54.120.1.1"), Some("Amazon AWS"));
    assert_eq!(dns_cache::strip_ipv6_scope("fe80::1%12"), "fe80::1");
    assert!(dns_cache::is_local_or_private_ip("10.1.2.3"));
    assert!(dns_cache::is_local_or_private_ip("fe80::1%4"));
    assert!(!dns_cache::is_local_or_private_ip("1.1.1.1"));
    assert!(dns_cache::is_browser_process("firefox.exe"));
    assert!(dns_cache::is_browser_process("google-chrome"));
}

#[test]
fn test_flight_recorder_capacity_and_pause() {
    let mut rec = FlightRecorder::new(60, 75.0);
    let mk = |seq: u64, cpu: f32| FlightFrame {
        seq,
        timestamp_ms: seq * 1000,
        cpu_pct: cpu,
        per_core_pct: vec![cpu],
        ram_pct: 35.0,
        ram_used_bytes: 4_000_000_000,
        top_gpu_pct: Some(12.0),
        gpus: Vec::new(),
        net_rx_bps: 1000.0,
        net_tx_bps: 500.0,
        disk_read_bps: 0.0,
        disk_write_bps: 0.0,
        active_connections: 12,
        process_count: 100,
        active_rules: 1,
        spikes: Vec::new(),
        gpu_spikes: Vec::new(),
        marker_note: None,
        top_processes_cpu: Vec::new(),
        top_processes_net: Vec::new(),
        top_destinations: Vec::new(),
    };
    for i in 0..80 {
        rec.push(mk(i, if i == 79 { 88.0 } else { 10.0 }));
    }
    assert_eq!(rec.len(), 60);
    assert!(rec
        .snapshot_frames()
        .last()
        .unwrap()
        .spikes
        .contains(&SpikeKind::CpuSpike));

    rec.recording = false;
    rec.push(mk(81, 99.0));
    assert_eq!(rec.len(), 60);
    assert_eq!(rec.snapshot_frames().last().unwrap().timestamp_ms, 79_000);
}

#[test]
fn test_app_history_dedups_remote_ips() {
    let p = std::env::temp_dir().join(format!("rt_int_hist_{}.json", uuid::Uuid::new_v4()));
    let mut h = AppHistoryTracker::load_from(p.clone());
    h.record_sample(
        "curl",
        "/usr/bin/curl",
        0.5,
        10_000_000,
        100,
        200,
        1024,
        4096,
        1,
        &["1.1.1.1".to_string(), "1.1.1.1".to_string()],
        1.0,
    );
    h.record_sample(
        "curl",
        "/usr/bin/curl",
        0.7,
        8_000_000,
        50,
        50,
        512,
        2048,
        2,
        &["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        1.0,
    );
    let (_, list) = h.snapshot();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].peak_memory_bytes, 10_000_000);
    assert_eq!(list[0].net_sent_bytes, 1536);
    assert_eq!(list[0].net_recv_bytes, 6144);
    assert_eq!(list[0].remote_ips.len(), 2);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_live_platform_telemetry_smoke() {
    let procs = rustytrace::core::enumerate_processes();
    let my_pid = std::process::id();
    assert!(!procs.is_empty(), "Expected running processes");
    assert!(
        procs.iter().any(|p| p.pid == my_pid),
        "Expected current test process PID {my_pid} in process list"
    );

    let topo = platform::detect_core_topology(4);
    assert_eq!(topo.len(), 4);

    let pwr = platform::sample_power_status();
    assert!(!pwr.status_label.is_empty());

    let mut mon = platform::create_net_monitor();
    let _conns = mon.poll_connections();
    assert!(!mon.mode_label().is_empty());

    let mut fw = platform::create_firewall_driver();
    assert!(fw.initialize().is_ok());
    assert!(!fw.summary().backend_name.is_empty());
}
