//! Live end-to-end OS verification tests for NetWatch-Map, PyGuardDNS & TMOG features.
//! Exercises real OS sockets, DNS cache, performance counters, GPU/disk telemetry,
//! thread/handle snapshots, Flight Recorder bookmarks/spikes/import, .rtrace save/load,
//! and rule conflict/priority/blocklist workflows.

use rustytrace::core::rule_engine::{
    detect_rule_conflicts, AccessRule, FlowQuery, RuleEngine,
};
use rustytrace::dns_cache;
use rustytrace::platform;
use rustytrace::suffix_trie::{parse_blocklist_text, BlocklistEntry, DomainSuffixTrieSet, RegexIndex};
use rustytrace::telemetry::flight_recorder::{FlightFrame, FlightRecorder, SpikeKind};
use rustytrace::trace_file::TraceFile;
use rustytrace::types::{Direction, ProtocolType, RuleAction};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

#[test]
fn test_live_listener_direction_classification_real_sockets() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let srv_port = listener.local_addr().unwrap().port();
    assert!(
        srv_port >= 1024,
        "ephemeral listener port expected >= 1024, got {srv_port}"
    );

    let client = TcpStream::connect(("127.0.0.1", srv_port)).expect("connect to listener");
    let (_server_conn, cli_addr) = listener.accept().expect("accept client");
    let cli_port = cli_addr.port();

    let mut mon = platform::create_net_monitor();
    let mut raw = mon.poll_connections();
    platform::resolve_listener_directions(&mut raw);

    let srv_side = raw.iter().find(|c| {
        c.local_ip == "127.0.0.1"
            && c.local_port == srv_port
            && c.remote_ip == "127.0.0.1"
            && c.remote_port == cli_port
    });
    let cli_side = raw.iter().find(|c| {
        c.local_ip == "127.0.0.1"
            && c.local_port == cli_port
            && c.remote_ip == "127.0.0.1"
            && c.remote_port == srv_port
    });

    if let Some(s) = srv_side {
        assert_eq!(
            s.direction,
            Direction::Inbound,
            "server-side socket on ephemeral LISTEN port {srv_port} must be classified Inbound"
        );
    }
    if let Some(c) = cli_side {
        assert_eq!(
            c.direction,
            Direction::Outbound,
            "client-side socket connecting to {srv_port} must be classified Outbound"
        );
    }
    #[cfg(windows)]
    {
        assert!(srv_side.is_some(), "expected server socket in OS TCP table");
        assert!(cli_side.is_some(), "expected client socket in OS TCP table");
    }
    drop(client);
}

#[test]
fn test_live_os_telemetry_perf_disks_gpus_threads_handles() {
    let perf = platform::sample_system_perf_counters();
    #[cfg(windows)]
    {
        assert!(perf.commit_limit_bytes > 0, "commit limit should be > 0");
        assert!(perf.thread_count > 0, "system thread count should be > 0");
        assert!(perf.handle_count > 0, "system handle count should be > 0");
        // PDH memory composition (Standby + Modified + Free)
        assert!(
            perf.standby_bytes + perf.modified_bytes + perf.free_bytes > 0,
            "memory composition PDH bytes should be non-zero on Windows"
        );
    }

    // Physical disks need 2 samples for rate delta
    let _ = platform::sample_physical_disks();
    std::thread::sleep(Duration::from_millis(120));
    let disks = platform::sample_physical_disks();
    #[cfg(windows)]
    assert!(
        !disks.is_empty(),
        "Windows PDH \\PhysicalDisk should return at least one drive"
    );

    let gpus = platform::sample_gpus();
    println!(
        "Live GPUs: {} (shared VRAM entries: {})",
        gpus.len(),
        gpus.iter().filter(|g| g.shared_total_bytes > 0).count()
    );

    let parked = platform::sample_parked_cores(num_cpus_hint());
    assert_eq!(parked.len(), num_cpus_hint());

    let th = platform::sample_process_thread_handle_counts();
    #[cfg(any(windows, target_os = "linux"))]
    {
        let my_pid = std::process::id();
        let (threads, handles) = th.get(&my_pid).copied().unwrap_or((0, 0));
        assert!(threads >= 1, "own PID {my_pid} must have >= 1 thread");
        assert!(handles >= 1, "own PID {my_pid} must have >= 1 handle/fd");
    }
}

fn num_cpus_hint() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[test]
fn test_live_blocklist_rules_flight_and_rtrace_roundtrip() {
    // 1. Offline blocklist parser + Trie + RegexIndex
    let sample_bl = "\
# Comment line
! Adblock comment
0.0.0.0 ads.badhost.invalid
127.0.0.1 tracker.badhost.invalid # inline comment
||telemetry.badhost.invalid^
@@||safe.telemetry.badhost.invalid^
*.subonly.badhost.invalid
=exactonly.badhost.invalid
/^metrics-\\d+\\.badhost\\.invalid$/i
198.51.100.0/24
";
    let entries = parse_blocklist_text(sample_bl);
    assert!(entries.contains(&BlocklistEntry::BlockDomain("ads.badhost.invalid".into())));
    assert!(entries.contains(&BlocklistEntry::AllowDomain("safe.telemetry.badhost.invalid".into())));
    assert!(entries.contains(&BlocklistEntry::BlockIp("198.51.100.0/24".into())));

    let mut trie = DomainSuffixTrieSet::new();
    let mut re_idx = RegexIndex::new();
    trie.add_exact("=exactonly.badhost.invalid");
    trie.add_wildcard("*.subonly.badhost.invalid");
    trie.add_allow("safe.telemetry.badhost.invalid");
    assert!(re_idx.try_add("/^metrics-\\d+\\.badhost\\.invalid$/i").is_ok());
    assert!(re_idx.try_add("/[unclosed/").is_err());
    assert!(trie.check_block("exactonly.badhost.invalid").is_some());
    assert!(trie.check_block("x.exactonly.badhost.invalid").is_none());
    assert!(trie.check_block("subonly.badhost.invalid").is_none());
    assert!(trie.check_block("a.subonly.badhost.invalid").is_some());
    assert!(trie.check_allow("safe.telemetry.badhost.invalid").is_some());
    assert!(re_idx.matches("metrics-99.badhost.invalid").is_some());

    // 2. Rule conflict detection + swap_rule_priority
    let engine = RuleEngine::new();
    let mut broad = AccessRule::default();
    broad.rule_id = 1;
    broad.process_path = "*".into();
    broad.remote_domain = Some("telemetry.badhost.invalid".into());
    broad.action = RuleAction::Block;

    let mut specific = AccessRule::default();
    specific.rule_id = 2;
    specific.process_path = "app.exe".into();
    specific.remote_domain = Some("=safe.telemetry.badhost.invalid".into());
    specific.action = RuleAction::Allow;
    engine.add_rule(broad, None);
    engine.add_rule(specific, None);
    assert!(detect_rule_conflicts(&engine.get_rules()).contains_key(&2));
    assert!(engine.swap_rule_priority(1, 2));
    assert!(detect_rule_conflicts(&engine.get_rules()).is_empty());
    let q = FlowQuery {
        process_name: "app.exe",
        process_path: "app.exe",
        remote_ip: "198.51.100.5",
        remote_port: 443,
        remote_domain: Some("safe.telemetry.badhost.invalid"),
        protocol: ProtocolType::Tcp,
        direction: Direction::Outbound,
    };
    assert_eq!(engine.evaluate_flow(&q).unwrap().action, RuleAction::Allow);

    // 3. Flight Recorder: DiskBurst + GpuSpike + drop_marker + JSON export/import roundtrip
    let tmp = std::env::temp_dir();
    let fl_path = tmp.join(format!("rt_e2e_flight_{}.rtflight.json", std::process::id()));
    let mut rec = FlightRecorder::new(60, 80.0);
    for i in 0..7u64 {
        rec.push(FlightFrame {
            seq: 0,
            timestamp_ms: 1_700_000_000_000 + i * 1000,
            cpu_pct: 15.0,
            per_core_pct: vec![15.0],
            ram_pct: 40.0,
            ram_used_bytes: 8_000_000_000,
            top_gpu_pct: if i == 6 { Some(96.0) } else { Some(12.0) },
            gpus: Vec::new(),
            net_rx_bps: 1000.0,
            net_tx_bps: 500.0,
            disk_read_bps: if i == 6 { 120_000_000.0 } else { 1_000_000.0 },
            disk_write_bps: 0.0,
            active_connections: 20,
            process_count: 100,
            active_rules: 2,
            spikes: Vec::new(),
            gpu_spikes: Vec::new(),
            marker_note: None,
            top_processes_cpu: Vec::new(),
            top_processes_net: Vec::new(),
            top_destinations: Vec::new(),
        });
    }
    let (marked_seq, _) = rec.drop_marker("E2E Live Bookmark".into()).unwrap();
    let frames = rec.snapshot_frames();
    let last = frames.last().unwrap();
    assert_eq!(last.seq, marked_seq);
    assert_eq!(last.marker_note.as_deref(), Some("E2E Live Bookmark"));
    assert!(last.spikes.contains(&SpikeKind::DiskBurst));
    assert!(last.spikes.contains(&SpikeKind::GpuSpike));

    FlightRecorder::export_to_file(&frames, &fl_path, "test-host").unwrap();
    let loaded_fl = FlightRecorder::import_from_file(&fl_path).unwrap();
    assert_eq!(loaded_fl.frames.len(), 7);
    assert_eq!(
        loaded_fl.frames.last().unwrap().marker_note.as_deref(),
        Some("E2E Live Bookmark")
    );
    let _ = std::fs::remove_file(&fl_path);

    // 4. .rtrace save/load roundtrip
    let rt_path = tmp.join(format!("rt_e2e_trace_{}.rtrace", std::process::id()));
    let tf = TraceFile::new("E2E roundtrip");
    tf.save(&rt_path).unwrap();
    let loaded_tf = TraceFile::load(&rt_path).unwrap();
    assert_eq!(loaded_tf.metadata.description, "E2E roundtrip");
    let _ = std::fs::remove_file(&rt_path);

    // 5. Real OS DNS cache refresh + observation log
    dns_cache::refresh_dns_cache();
    let _entries = dns_cache::snapshot_cache_entries();
    let _obs = dns_cache::snapshot_observations();
    assert_eq!(platform::port_service_name(443, ProtocolType::Tcp), Some("HTTPS"));
    assert_eq!(platform::port_service_name(853, ProtocolType::Tcp), Some("DoT"));
    assert!(dns_cache::is_known_doh_resolver("1.1.1.1", None));
}

#[test]
#[ignore = "Requires live network access; run explicitly with --ignored --nocapture"]
fn test_live_native_traceroute_real_exec() {
    let runner = rustytrace::traceroute::TracerouteRunner::new();
    runner.start("1.1.1.1");
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let mut hops_seen = 0usize;
    while std::time::Instant::now() < deadline {
        let st = runner.snapshot();
        hops_seen = st.hops.len();
        if hops_seen >= 2 || st.completed {
            println!(
                "Live traceroute to 1.1.1.1: completed={} hops={} err={:?}",
                st.completed, hops_seen, st.error
            );
            for h in &st.hops {
                println!(
                    "  hop {:>2}: {} ({:?} ms) [{}]",
                    h.hop,
                    h.ip.as_deref().unwrap_or("*"),
                    h.rtt_ms,
                    h.provider
                );
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    runner.cancel();
    assert!(hops_seen >= 1, "Expected at least 1 real traceroute hop from native tracert");
}
