/// Windows Live Network Monitor Driver
///
/// Combines THREE native kernel telemetry sources with graceful privilege degradation:
/// 1. `GetExtendedTcpTable` + `GetExtendedUdpTable` (IPv4 & IPv6) — works even WITHOUT Admin!
/// 2. `SetPerTcp[6]ConnectionEStats` + `GetPerTcp[6]ConnectionEStats` (when Admin) —
///    exact per-connection cumulative `DataBytesOut` / `DataBytesIn` AND `SmoothedRtt` (ms)!
/// 3. Real-time ETW trace session on `Microsoft-Windows-Kernel-Network`
///    (`{7dd42a49-5329-4832-8dfd-43d979153a88}`) (when Admin) —
///    captures live TCP **AND UDP** (QUIC/HTTP3, Discord, Gaming, DNS) per-PID, per-IP
///    byte counters and short-lived connections without conflicting with `NT Kernel Logger`!
use crate::platform::{infer_direction, NetMonitorDriver, RawConnection, SocketState};
use crate::types::{current_timestamp_ms, ProtocolType};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::Etw::*;

/// `Microsoft-Windows-Kernel-Network` ETW Provider GUID.
const KERNEL_NETWORK_PROVIDER_GUID: GUID =
    GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

const ETW_SESSION_NAME: &str = "RustyTraceKernelNetSession";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EtwFlowKey {
    pid: u32,
    proto: ProtocolType,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

#[derive(Debug, Clone, Default)]
struct EtwCounters {
    bytes_sent: u64,
    bytes_recv: u64,
    last_seen_ms: u64,
}

struct EtwSharedState {
    flows: Mutex<HashMap<EtwFlowKey, EtwCounters>>,
    events_captured: AtomicU64,
    active: AtomicBool,
    stop_requested: AtomicBool,
}

static ETW_STATE: OnceLock<Arc<EtwSharedState>> = OnceLock::new();

fn shared_etw_state() -> &'static Arc<EtwSharedState> {
    ETW_STATE.get_or_init(|| {
        Arc::new(EtwSharedState {
            flows: Mutex::new(HashMap::new()),
            events_captured: AtomicU64::new(0),
            active: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
        })
    })
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Build an 8-byte-aligned `EVENT_TRACE_PROPERTIES` buffer including room for session name.
fn alloc_trace_properties(session_name: &str) -> Vec<u64> {
    let header_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_wide = to_wide_null(session_name);
    let name_bytes = name_wide.len() * 2;
    let total = header_size + name_bytes + 64;
    let words = total.div_ceil(std::mem::size_of::<u64>());
    let total_bytes = words * std::mem::size_of::<u64>();
    let mut buf = vec![0u64; words];
    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_bytes as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.BufferSize = 64; // 64 KB buffers
    props.MinimumBuffers = 4;
    props.MaximumBuffers = 16;
    props.FlushTimer = 1;
    props.LoggerNameOffset = header_size as u32;
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_wide.as_ptr() as *const u8,
            (buf.as_mut_ptr() as *mut u8).add(header_size),
            name_bytes,
        );
    }
    buf
}

fn fetch_tcp_table(af: u32) -> Option<Vec<u64>> {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let st = unsafe {
            GetExtendedTcpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if st == 0 {
            return (!buf.is_empty()).then_some(buf);
        }
        if st == ERROR_INSUFFICIENT_BUFFER && size > 0 {
            let words = (size as usize + 1024).div_ceil(std::mem::size_of::<u64>());
            buf.resize(words, 0);
            size = (buf.len() * std::mem::size_of::<u64>()) as u32;
            continue;
        }
        return None;
    }
    None
}

fn fetch_udp_table(af: u32) -> Option<Vec<u64>> {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        let st = unsafe {
            GetExtendedUdpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr() as *mut _)
                },
                &mut size,
                false,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if st == 0 {
            return (!buf.is_empty()).then_some(buf);
        }
        if st == ERROR_INSUFFICIENT_BUFFER && size > 0 {
            let words = (size as usize + 512).div_ceil(std::mem::size_of::<u64>());
            buf.resize(words, 0);
            size = (buf.len() * std::mem::size_of::<u64>()) as u32;
            continue;
        }
        return None;
    }
    None
}

unsafe fn table_rows<Row>(buf: &[u64], row_offset: usize) -> &[Row] {
    let byte_len = buf.len() * std::mem::size_of::<u64>();
    if byte_len < 4 || row_offset > byte_len {
        return &[];
    }
    let raw = buf.as_ptr() as *const u8;
    let count = u32::from_ne_bytes(*(raw as *const [u8; 4])) as usize;
    let row_sz = std::mem::size_of::<Row>();
    let max_rows = byte_len.saturating_sub(row_offset) / row_sz.max(1);
    std::slice::from_raw_parts(raw.add(row_offset) as *const Row, count.min(max_rows))
}

fn stop_etw_session_by_name() {
    let mut buf = alloc_trace_properties(ETW_SESSION_NAME);
    let name_w = to_wide_null(ETW_SESSION_NAME);
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

unsafe extern "system" fn etw_event_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.EventHeader.ProviderId != KERNEL_NETWORK_PROVIDER_GUID {
        return;
    }
    if rec.UserData.is_null() || rec.UserDataLength < 20 {
        return;
    }
    let data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
    let event_id = rec.EventHeader.EventDescriptor.Id;

    // Microsoft-Windows-Kernel-Network layout:
    // IPv4 (20+ bytes): PID(u32), size(u32), daddr([u8;4]), saddr([u8;4]), dport(u16 BE), sport(u16 BE)
    // IPv6 (44+ bytes): PID(u32), size(u32), daddr([u8;16]), saddr([u8;16]), dport(u16 BE), sport(u16 BE)
    let (proto, is_send, is_v6) = match event_id {
        10 => (ProtocolType::Tcp, true, false),  // TcpSendIpv4
        11 => (ProtocolType::Tcp, false, false), // TcpRecvIpv4
        26 => (ProtocolType::Tcp, true, true),   // TcpSendIpv6
        27 => (ProtocolType::Tcp, false, true),  // TcpRecvIpv6
        42 => (ProtocolType::Udp, true, false),  // UdpSendIpv4
        43 => (ProtocolType::Udp, false, false), // UdpRecvIpv4
        58 => (ProtocolType::Udp, true, true),   // UdpSendIpv6
        59 => (ProtocolType::Udp, false, true),  // UdpRecvIpv6
        _ => return,
    };

    let pid = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    let size = u32::from_ne_bytes([data[4], data[5], data[6], data[7]]) as u64;

    let (daddr, saddr, dport, sport) = if !is_v6 {
        if data.len() < 20 {
            return;
        }
        let d = IpAddr::V4(Ipv4Addr::new(data[8], data[9], data[10], data[11]));
        let s = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
        let dp = u16::from_be_bytes([data[16], data[17]]);
        let sp = u16::from_be_bytes([data[18], data[19]]);
        (d, s, dp, sp)
    } else {
        if data.len() < 44 {
            return;
        }
        let mut db = [0u8; 16];
        let mut sb = [0u8; 16];
        db.copy_from_slice(&data[8..24]);
        sb.copy_from_slice(&data[24..40]);
        let dp = u16::from_be_bytes([data[40], data[41]]);
        let sp = u16::from_be_bytes([data[42], data[43]]);
        (IpAddr::V6(Ipv6Addr::from(db)), IpAddr::V6(Ipv6Addr::from(sb)), dp, sp)
    };

    // Normalize (local, remote) directionally:
    // On Send: saddr=local, daddr=remote.
    // On Recv: daddr=local, saddr=remote.
    let (local_ip, local_port, remote_ip, remote_port) = if is_send {
        (saddr, sport, daddr, dport)
    } else {
        (daddr, dport, saddr, sport)
    };

    let state = shared_etw_state();
    state.events_captured.fetch_add(1, Ordering::Relaxed);
    let now = current_timestamp_ms();
    if let Ok(mut map) = state.flows.try_lock() {
        const SOFT_CAP: usize = 16_384;
        const HARD_CAP: usize = 32_768;
        static LAST_PRUNE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if map.len() > SOFT_CAP {
            let last = LAST_PRUNE_MS.load(Ordering::Relaxed);
            if now.saturating_sub(last) >= 5_000 {
                LAST_PRUNE_MS.store(now, Ordering::Relaxed);
                map.retain(|_, v| now.saturating_sub(v.last_seen_ms) < 30_000);
            }
        }
        let key = EtwFlowKey {
            pid,
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        };
        if map.len() >= HARD_CAP && !map.contains_key(&key) {
            return;
        }
        let entry = map.entry(key).or_default();
        if is_send {
            entry.bytes_sent = entry.bytes_sent.saturating_add(size);
        } else {
            entry.bytes_recv = entry.bytes_recv.saturating_add(size);
        }
        entry.last_seen_ms = now;
    }
}

fn start_etw_background_thread() -> bool {
    let state = shared_etw_state();
    if state.active.load(Ordering::SeqCst) {
        return true;
    }
    state.stop_requested.store(false, Ordering::SeqCst);

    // Stop any lingering session from a previous crash
    stop_etw_session_by_name();

    let mut props_buf = alloc_trace_properties(ETW_SESSION_NAME);
    let name_w = to_wide_null(ETW_SESSION_NAME);
    let mut session_handle = CONTROLTRACE_HANDLE::default();
    let st = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(name_w.as_ptr()),
            props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
        )
    };
    if st.0 != 0 {
        tracing::warn!("[ETW] StartTraceW failed with Win32 error {}", st.0);
        return false;
    }

    let est = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_NETWORK_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            u64::MAX,
            0,
            0,
            None,
        )
    };
    if est.0 != 0 {
        tracing::warn!("[ETW] EnableTraceEx2 failed with Win32 error {}", est.0);
        stop_etw_session_by_name();
        return false;
    }

    state.active.store(true, Ordering::SeqCst);
    let spawn_res = std::thread::Builder::new()
        .name("rt-etw-net".to_string())
        .spawn(move || {
            let mut lname = to_wide_null(ETW_SESSION_NAME);
            let mut log_file = EVENT_TRACE_LOGFILEW::default();
            log_file.LoggerName = PWSTR(lname.as_mut_ptr());
            log_file.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log_file.Anonymous2.EventRecordCallback = Some(etw_event_callback);

            let trace_handle = unsafe { OpenTraceW(&mut log_file) };
            if trace_handle.Value == u64::MAX {
                tracing::warn!("[ETW] OpenTraceW returned INVALID_PROCESSTRACE_HANDLE");
                stop_etw_session_by_name();
                shared_etw_state().active.store(false, Ordering::SeqCst);
                return;
            }
            tracing::info!("[ETW] Real-time Microsoft-Windows-Kernel-Network trace active");
            let handles = [trace_handle];
            unsafe {
                let _ = ProcessTrace(&handles, None, None);
                let _ = CloseTrace(trace_handle);
            }
            shared_etw_state().active.store(false, Ordering::SeqCst);
        });
    if let Err(e) = spawn_res {
        tracing::warn!("[ETW] Failed to spawn consumer thread: {e}");
        stop_etw_session_by_name();
        state.active.store(false, Ordering::SeqCst);
        return false;
    }
    true
}

pub struct WindowsNetMonitor {
    elevated: bool,
    etw_started: bool,
    estats_v4_enabled: HashSet<String>,
    estats_v6_enabled: HashSet<String>,
}

impl WindowsNetMonitor {
    pub fn new() -> Self {
        let elevated = crate::winmanifest::is_elevated();
        let etw_started = if elevated {
            start_etw_background_thread()
        } else {
            false
        };
        Self {
            elevated,
            etw_started,
            estats_v4_enabled: HashSet::new(),
            estats_v6_enabled: HashSet::new(),
        }
    }

    fn query_estats_v4(&mut self, key: &str, row: &MIB_TCPROW_OWNER_PID) -> (u64, u64, Option<f32>, bool) {
        if !self.elevated || row.dwState != MIB_TCP_STATE_ESTAB.0 as u32 {
            return (0, 0, None, false);
        }
        let lh = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: row.dwState,
            },
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
            dwRemoteAddr: row.dwRemoteAddr,
            dwRemotePort: row.dwRemotePort,
        };

        if !self.estats_v4_enabled.contains(key) {
            let data_rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true.into(),
            };
            let path_rw = TCP_ESTATS_PATH_RW_v0 {
                EnableCollection: true.into(),
            };
            unsafe {
                let d_slice = std::slice::from_raw_parts(
                    &data_rw as *const _ as *const u8,
                    std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>(),
                );
                let _ = SetPerTcpConnectionEStats(&lh, TcpConnectionEstatsData, d_slice, 0, 0);
                let p_slice = std::slice::from_raw_parts(
                    &path_rw as *const _ as *const u8,
                    std::mem::size_of::<TCP_ESTATS_PATH_RW_v0>(),
                );
                let _ = SetPerTcpConnectionEStats(&lh, TcpConnectionEstatsPath, p_slice, 0, 0);
            }
            self.estats_v4_enabled.insert(key.to_string());
        }

        let mut data_rw_out = TCP_ESTATS_DATA_RW_v0::default();
        let mut data_rod = TCP_ESTATS_DATA_ROD_v0::default();
        let mut got_bytes = false;
        unsafe {
            let rw_buf = std::slice::from_raw_parts_mut(
                &mut data_rw_out as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>(),
            );
            let rod_buf = std::slice::from_raw_parts_mut(
                &mut data_rod as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>(),
            );
            if GetPerTcpConnectionEStats(
                &lh,
                TcpConnectionEstatsData,
                Some(rw_buf),
                0,
                None,
                0,
                Some(rod_buf),
                0,
            ) == 0
                && data_rw_out.EnableCollection
            {
                got_bytes = true;
            }
        }

        let mut path_rw_out = TCP_ESTATS_PATH_RW_v0::default();
        let mut path_rod = TCP_ESTATS_PATH_ROD_v0::default();
        let mut rtt = None;
        unsafe {
            let rw_buf = std::slice::from_raw_parts_mut(
                &mut path_rw_out as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_PATH_RW_v0>(),
            );
            let rod_buf = std::slice::from_raw_parts_mut(
                &mut path_rod as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_PATH_ROD_v0>(),
            );
            if GetPerTcpConnectionEStats(
                &lh,
                TcpConnectionEstatsPath,
                Some(rw_buf),
                0,
                None,
                0,
                Some(rod_buf),
                0,
            ) == 0
                && path_rw_out.EnableCollection
                && path_rod.SmoothedRtt != u32::MAX
                && path_rod.SmoothedRtt < 60_000
                && path_rod.SampleRtt != u32::MAX
            {
                rtt = Some(path_rod.SmoothedRtt as f32);
            }
        }

        if got_bytes {
            (data_rod.DataBytesOut, data_rod.DataBytesIn, rtt, true)
        } else {
            (0, 0, rtt, false)
        }
    }

    fn query_estats_v6(&mut self, key: &str, row: &MIB_TCP6ROW_OWNER_PID) -> (u64, u64, Option<f32>, bool) {
        if !self.elevated || row.dwState != MIB_TCP_STATE_ESTAB.0 as u32 {
            return (0, 0, None, false);
        }
        use windows::Win32::Networking::WinSock::{IN6_ADDR, IN6_ADDR_0};
        let t6 = MIB_TCP6ROW {
            State: MIB_TCP_STATE(row.dwState as i32),
            LocalAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucLocalAddr,
                },
            },
            dwLocalScopeId: row.dwLocalScopeId,
            dwLocalPort: row.dwLocalPort,
            RemoteAddr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: row.ucRemoteAddr,
                },
            },
            dwRemoteScopeId: row.dwRemoteScopeId,
            dwRemotePort: row.dwRemotePort,
        };

        if !self.estats_v6_enabled.contains(key) {
            let data_rw = TCP_ESTATS_DATA_RW_v0 {
                EnableCollection: true.into(),
            };
            let path_rw = TCP_ESTATS_PATH_RW_v0 {
                EnableCollection: true.into(),
            };
            unsafe {
                let d_slice = std::slice::from_raw_parts(
                    &data_rw as *const _ as *const u8,
                    std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>(),
                );
                let _ = SetPerTcp6ConnectionEStats(&t6, TcpConnectionEstatsData, d_slice, 0, 0);
                let p_slice = std::slice::from_raw_parts(
                    &path_rw as *const _ as *const u8,
                    std::mem::size_of::<TCP_ESTATS_PATH_RW_v0>(),
                );
                let _ = SetPerTcp6ConnectionEStats(&t6, TcpConnectionEstatsPath, p_slice, 0, 0);
            }
            self.estats_v6_enabled.insert(key.to_string());
        }

        let mut data_rw_out = TCP_ESTATS_DATA_RW_v0::default();
        let mut data_rod = TCP_ESTATS_DATA_ROD_v0::default();
        let mut got_bytes = false;
        unsafe {
            let rw_buf = std::slice::from_raw_parts_mut(
                &mut data_rw_out as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>(),
            );
            let rod_buf = std::slice::from_raw_parts_mut(
                &mut data_rod as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>(),
            );
            if GetPerTcp6ConnectionEStats(
                &t6,
                TcpConnectionEstatsData,
                Some(rw_buf),
                0,
                None,
                0,
                Some(rod_buf),
                0,
            ) == 0
                && data_rw_out.EnableCollection
            {
                got_bytes = true;
            }
        }

        let mut path_rw_out = TCP_ESTATS_PATH_RW_v0::default();
        let mut path_rod = TCP_ESTATS_PATH_ROD_v0::default();
        let mut rtt = None;
        unsafe {
            let rw_buf = std::slice::from_raw_parts_mut(
                &mut path_rw_out as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_PATH_RW_v0>(),
            );
            let rod_buf = std::slice::from_raw_parts_mut(
                &mut path_rod as *mut _ as *mut u8,
                std::mem::size_of::<TCP_ESTATS_PATH_ROD_v0>(),
            );
            if GetPerTcp6ConnectionEStats(
                &t6,
                TcpConnectionEstatsPath,
                Some(rw_buf),
                0,
                None,
                0,
                Some(rod_buf),
                0,
            ) == 0
                && path_rw_out.EnableCollection
                && path_rod.SmoothedRtt != u32::MAX
                && path_rod.SmoothedRtt < 60_000
                && path_rod.SampleRtt != u32::MAX
            {
                rtt = Some(path_rod.SmoothedRtt as f32);
            }
        }

        if got_bytes {
            (data_rod.DataBytesOut, data_rod.DataBytesIn, rtt, true)
        } else {
            (0, 0, rtt, false)
        }
    }
}

impl Default for WindowsNetMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WindowsNetMonitor {
    fn drop(&mut self) {
        if self.etw_started {
            shared_etw_state()
                .stop_requested
                .store(true, Ordering::SeqCst);
            stop_etw_session_by_name();
        }
    }
}

impl NetMonitorDriver for WindowsNetMonitor {
    fn mode_label(&self) -> String {
        if self.elevated && shared_etw_state().active.load(Ordering::Relaxed) {
            "ETW Kernel-Network + TCP EStats + IP Helper".to_string()
        } else if self.elevated {
            "TCP EStats + IP Helper (Admin)".to_string()
        } else {
            "IP Helper Sockets (Elevate for per-socket ETW/EStats bytes & RTT)".to_string()
        }
    }

    fn etw_events_captured(&self) -> u64 {
        shared_etw_state().events_captured.load(Ordering::Relaxed)
    }

    fn poll_connections(&mut self) -> Vec<RawConnection> {
        let now = current_timestamp_ms();
        let etw_snapshot: HashMap<EtwFlowKey, EtwCounters> = shared_etw_state()
            .flows
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();

        let mut consumed_etw: HashSet<EtwFlowKey> = HashSet::new();
        let mut results: Vec<RawConnection> = Vec::with_capacity(256);
        let mut live_v4_keys = HashSet::new();
        let mut live_v6_keys = HashSet::new();

        // 1. TCP IPv4
        if let Some(buf) = fetch_tcp_table(AF_INET.0 as u32) {
            let rows: &[MIB_TCPROW_OWNER_PID] =
                unsafe { table_rows(&buf, std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table)) };
            if true {
                for row in rows {
                    let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    let r_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                    let l_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let r_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let state = map_tcp_state(row.dwState);
                    let key = format!(
                        "TCP4|{}|{}:{}|{}:{}",
                        row.dwOwningPid, l_ip, l_port, r_ip, r_port
                    );
                    live_v4_keys.insert(key.clone());

                    let (mut tx, mut rx, rtt, mut has_tel) = self.query_estats_v4(&key, row);

                    let ekey = EtwFlowKey {
                        pid: row.dwOwningPid,
                        proto: ProtocolType::Tcp,
                        local_ip: IpAddr::V4(l_ip),
                        local_port: l_port,
                        remote_ip: IpAddr::V4(r_ip),
                        remote_port: r_port,
                    };
                    if let Some(ec) = etw_snapshot.get(&ekey) {
                        tx = tx.max(ec.bytes_sent);
                        rx = rx.max(ec.bytes_recv);
                        has_tel = true;
                        consumed_etw.insert(ekey);
                    }

                    results.push(RawConnection {
                        key,
                        pid: row.dwOwningPid,
                        protocol: ProtocolType::Tcp,
                        ip_version: 4,
                        local_ip: l_ip.to_string(),
                        local_port: l_port,
                        remote_ip: r_ip.to_string(),
                        remote_port: r_port,
                        state,
                        direction: infer_direction(l_port, r_port),
                        bytes_sent: tx,
                        bytes_recv: rx,
                        rtt_ms: rtt,
                        has_byte_telemetry: has_tel,
                        last_seen_ms: now,
                    });
                }
            }
        }

        // 2. TCP IPv6
        if let Some(buf) = fetch_tcp_table(AF_INET6.0 as u32) {
            let rows: &[MIB_TCP6ROW_OWNER_PID] =
                unsafe { table_rows(&buf, std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table)) };
            if true {
                for row in rows {
                    let l_ip = Ipv6Addr::from(row.ucLocalAddr);
                    let r_ip = Ipv6Addr::from(row.ucRemoteAddr);
                    let l_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let r_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                    let state = map_tcp_state(row.dwState);
                    let key = format!(
                        "TCP6|{}|[{}]:{}|[{}]:{}",
                        row.dwOwningPid, l_ip, l_port, r_ip, r_port
                    );
                    live_v6_keys.insert(key.clone());

                    let (mut tx, mut rx, rtt, mut has_tel) = self.query_estats_v6(&key, row);

                    let ekey = EtwFlowKey {
                        pid: row.dwOwningPid,
                        proto: ProtocolType::Tcp,
                        local_ip: IpAddr::V6(l_ip),
                        local_port: l_port,
                        remote_ip: IpAddr::V6(r_ip),
                        remote_port: r_port,
                    };
                    if let Some(ec) = etw_snapshot.get(&ekey) {
                        tx = tx.max(ec.bytes_sent);
                        rx = rx.max(ec.bytes_recv);
                        has_tel = true;
                        consumed_etw.insert(ekey);
                    }

                    results.push(RawConnection {
                        key,
                        pid: row.dwOwningPid,
                        protocol: ProtocolType::Tcp,
                        ip_version: 6,
                        local_ip: l_ip.to_string(),
                        local_port: l_port,
                        remote_ip: r_ip.to_string(),
                        remote_port: r_port,
                        state,
                        direction: infer_direction(l_port, r_port),
                        bytes_sent: tx,
                        bytes_recv: rx,
                        rtt_ms: rtt,
                        has_byte_telemetry: has_tel,
                        last_seen_ms: now,
                    });
                }
            }
        }

        // Prune EStats enabled sets for closed sockets
        self.estats_v4_enabled.retain(|k| live_v4_keys.contains(k));
        self.estats_v6_enabled.retain(|k| live_v6_keys.contains(k));

        // 3. UDP IPv4 bound endpoints (listening/local sockets)
        if let Some(buf) = fetch_udp_table(AF_INET.0 as u32) {
            let rows: &[MIB_UDPROW_OWNER_PID] =
                unsafe { table_rows(&buf, std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table)) };
            if true {
                for row in rows {
                    let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    let l_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let key = format!("UDP4L|{}|{}:{}", row.dwOwningPid, l_ip, l_port);
                    results.push(RawConnection {
                        key,
                        pid: row.dwOwningPid,
                        protocol: ProtocolType::Udp,
                        ip_version: 4,
                        local_ip: l_ip.to_string(),
                        local_port: l_port,
                        remote_ip: "0.0.0.0".to_string(),
                        remote_port: 0,
                        state: SocketState::UdpBound,
                        direction: crate::types::Direction::Inbound,
                        bytes_sent: 0,
                        bytes_recv: 0,
                        rtt_ms: None,
                        has_byte_telemetry: false,
                        last_seen_ms: now,
                    });
                }
            }
        }

        // 4. UDP IPv6 bound endpoints
        if let Some(buf) = fetch_udp_table(AF_INET6.0 as u32) {
            let rows: &[MIB_UDP6ROW_OWNER_PID] =
                unsafe { table_rows(&buf, std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table)) };
            if true {
                for row in rows {
                    let l_ip = Ipv6Addr::from(row.ucLocalAddr);
                    let l_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let key = format!("UDP6L|{}|[{}]:{}", row.dwOwningPid, l_ip, l_port);
                    results.push(RawConnection {
                        key,
                        pid: row.dwOwningPid,
                        protocol: ProtocolType::Udp,
                        ip_version: 6,
                        local_ip: l_ip.to_string(),
                        local_port: l_port,
                        remote_ip: "::".to_string(),
                        remote_port: 0,
                        state: SocketState::UdpBound,
                        direction: crate::types::Direction::Inbound,
                        bytes_sent: 0,
                        bytes_recv: 0,
                        rtt_ms: None,
                        has_byte_telemetry: false,
                        last_seen_ms: now,
                    });
                }
            }
        }

        // 5. Merge live ETW-captured UDP remote flows & short-lived TCP flows (active in last 20s)!
        for (ekey, ec) in etw_snapshot {
            if consumed_etw.contains(&ekey) {
                continue;
            }
            let age_ms = now.saturating_sub(ec.last_seen_ms);
            if age_ms > 20_000 {
                continue;
            }
            let ip_ver = if ekey.remote_ip.is_ipv6() { 6 } else { 4 };
            let tag = match (ekey.proto, ip_ver) {
                (ProtocolType::Udp, 4) => "UDP4",
                (ProtocolType::Udp, 6) => "UDP6",
                (_, 4) => "TCP4",
                (_, _) => "TCP6",
            };
            let key = if ip_ver == 6 {
                format!(
                    "{}|{}|[{}]:{}|[{}]:{}",
                    tag, ekey.pid, ekey.local_ip, ekey.local_port, ekey.remote_ip, ekey.remote_port
                )
            } else {
                format!(
                    "{}|{}|{}:{}|{}:{}",
                    tag, ekey.pid, ekey.local_ip, ekey.local_port, ekey.remote_ip, ekey.remote_port
                )
            };
            let state = if ekey.proto == ProtocolType::Udp {
                if age_ms < 8_000 {
                    SocketState::UdpActive
                } else {
                    SocketState::Closed
                }
            } else {
                SocketState::Closed
            };
            results.push(RawConnection {
                key,
                pid: ekey.pid,
                protocol: ekey.proto,
                ip_version: ip_ver,
                local_ip: ekey.local_ip.to_string(),
                local_port: ekey.local_port,
                remote_ip: ekey.remote_ip.to_string(),
                remote_port: ekey.remote_port,
                state,
                direction: infer_direction(ekey.local_port, ekey.remote_port),
                bytes_sent: ec.bytes_sent,
                bytes_recv: ec.bytes_recv,
                rtt_ms: None,
                has_byte_telemetry: true,
                last_seen_ms: ec.last_seen_ms,
            });
        }

        results
    }
}

fn map_tcp_state(dw_state: u32) -> SocketState {
    match dw_state {
        1 => SocketState::Close,
        2 => SocketState::Listen,
        3 => SocketState::SynSent,
        4 => SocketState::SynRecv,
        5 => SocketState::Established,
        6 => SocketState::FinWait1,
        7 => SocketState::FinWait2,
        8 => SocketState::CloseWait,
        9 => SocketState::Closing,
        10 => SocketState::LastAck,
        11 => SocketState::TimeWait,
        12 => SocketState::DeleteTcb,
        _ => SocketState::Unknown,
    }
}
