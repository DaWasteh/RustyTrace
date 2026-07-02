#![allow(dead_code)]
#![allow(non_snake_case)]

/// WFP Backend - Windows Filtering Platform Backend
///
/// NOTE: The windows 0.60 crate has a significantly different WFP API.
/// Server-side functions (FwpsCalloutRegister0, etc.) are not available.
/// We use extern "system" to declare the functions we need.
use crate::core::rule_engine::AccessRule;
use crate::error::WfpError;
use crate::types::{RuleAction, RuleDirection};
use crate::wfp::flows::FlowData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;
use std::sync::RwLock;
use windows::core::GUID;

// ---------------------------------------------------------------------------
// Callback-related WFP types (defined locally)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct FWPS_FLOW_CONTEXT0 {
    pub contextKey: GUID,
    pub data: *mut std::ffi::c_void,
}

#[repr(C)]
pub struct FWPS_CLASSIFY_IN0 {
    pub LayerId: u32,
    pub FlowContext: *mut std::ffi::c_void,
    pub Reserved: *mut std::ffi::c_void,
    pub Flags: u32,
    pub Rights: u32,
    pub Filter: *mut std::ffi::c_void,
    pub ConstFilter: *const std::ffi::c_void,
    pub WeightIndex: u32,
    pub ClassificationContext: u32,
    pub UserData: *mut std::ffi::c_void,
    pub UserDataLength: u32,
    pub LayerData: *mut std::ffi::c_void,
}

#[repr(C)]
pub struct FWPS_CLASSIFY_OUT0 {
    pub Action: FWPS_ACTION0,
    pub Rights: u32,
    pub Filter: *mut std::ffi::c_void,
    pub Reserved: *mut std::ffi::c_void,
    pub ActionFlags: u32,
    pub Metadata: FWPS_METADATA_FIELD0,
    pub FilterId: u64,
    pub FlowContext: u64,
    pub UserData: *mut std::ffi::c_void,
    pub UserDataLength: u32,
}

#[repr(C)]
pub struct FWPS_ACTION0 {
    pub Type_: u32,
    pub Flags: u32,
}

#[repr(C)]
pub struct FWPS_METADATA_FIELD0 {
    pub Flags: u32,
    pub Value: FWPS_VALUE0,
}

#[repr(C)]
pub struct FWPS_VALUE0 {
    pub type_: u32,
    pub uint32: u32,
    pub uint64: u64,
    pub uint16: u16,
    pub uint8: u8,
    pub boolean: i32,
    pub Guid: GUID,
    pub Sid: *mut std::ffi::c_void,
    pub String: *const u16,
    pub NetAddr: *mut std::ffi::c_void,
    pub IpRange: *mut std::ffi::c_void,
}

#[repr(C)]
pub struct FWPS_CONNECT_IN0 {
    pub flowContext: *mut std::ffi::c_void,
    pub options: *mut FWPS_CONNECT_OPTIONS,
    pub reserved: *mut std::ffi::c_void,
}

#[repr(C)]
pub struct FWPS_CONNECT_OPTIONS {
    pub flags: u32,
    pub processId: u32,
    pub ipVersion: u8,
    pub transportProtocol: u8,
    pub localAddress0: SOCKET_ADDRESS,
    pub localAddress1: SOCKET_ADDRESS,
    pub remoteAddress0: SOCKET_ADDRESS,
    pub remoteAddress1: SOCKET_ADDRESS,
    pub interfaceIndex: u32,
    pub subInterfaceIndex: u32,
    pub listenEvent: i32,
    pub addressFamily: i32,
}

#[repr(C)]
pub struct SOCKET_ADDRESS {
    pub lpSockaddr: *mut std::ffi::c_void,
    pub iSockaddrLength: i32,
}

#[repr(C)]
pub struct FWPS_FIELDS_ALE_AUTH_CONNECT_V4 {
    pub ipVersion: u8,
    pub sourceAddress: IN_ADDR,
    pub destinationAddress: IN_ADDR,
    pub sourcePort: u16,
    pub destinationPort: u16,
    pub transportProtocol: u8,
    pub reserved: u32,
    pub aleContext: u64,
    pub remoteProcessId: u32,
    pub localProcessId: u32,
}

#[repr(C)]
pub struct FWPS_FIELDS_ALE_AUTH_CONNECT_V6 {
    pub ipVersion: u8,
    pub sourceAddress: IN6_ADDR,
    pub destinationAddress: IN6_ADDR,
    pub sourcePort: u16,
    pub destinationPort: u16,
    pub transportProtocol: u8,
    pub reserved: u32,
    pub aleContext: u64,
    pub remoteProcessId: u32,
    pub localProcessId: u32,
}

#[repr(C)]
pub union IN_ADDR_0 {
    pub S_addr: u32,
}

#[repr(C)]
pub struct IN_ADDR {
    pub S_un: IN_ADDR_0,
}

#[repr(C)]
pub union IN6_ADDR_0 {
    pub Byte: [u8; 16],
}

#[repr(C)]
pub struct IN6_ADDR {
    pub u: IN6_ADDR_0,
}

// ---------------------------------------------------------------------------
// GUIDs for WFP components
// ---------------------------------------------------------------------------

const CALLOUT_GUID: GUID = GUID::from_u128(0xa1b2c3d4_0000_0000_0000_000000000000);
const SUB_LAYER_GUID: GUID = GUID::from_u128(0xb2c3d4e5_0000_0000_0000_000000000000);
const CONTEXT_GUID: GUID = GUID::from_u128(0xc3d4e5f6_0000_0000_0000_000000000000);

// ---------------------------------------------------------------------------
// WFP Layer IDs
// ---------------------------------------------------------------------------

const LAYER_ALE_AUTH_CONNECT_V4: u32 = 0x00060007;
const LAYER_ALE_AUTH_CONNECT_V6: u32 = 0x00060008;
const LAYER_ALE_AUTH_RECV_ACCEPT_V4: u32 = 0x0006000B;
const LAYER_ALE_AUTH_RECV_ACCEPT_V6: u32 = 0x0006000C;

// ---------------------------------------------------------------------------
// WFP Action Constants
// ---------------------------------------------------------------------------

const FWPS_ACTION_PERMIT: u32 = 0;
const FWPS_ACTION_BLOCK: u32 = 1;
const FWPS_ACTION_CONTINUE: u32 = 2;

// ---------------------------------------------------------------------------
// Global shared state for WFP callbacks
// ---------------------------------------------------------------------------

pub struct WfpCallbackState {
    pub engine_handle: std::sync::Mutex<Option<isize>>,
    pub flows: std::sync::Mutex<Vec<FlowData>>,
    pub seen_flow_keys: std::sync::Mutex<std::collections::HashSet<String>>,
    pub flow_counter: AtomicU64,
    pub process_cache: ProcessNameCache,
    pub rules: RwLock<Vec<AccessRule>>,
}

impl WfpCallbackState {
    pub fn new() -> Self {
        Self {
            engine_handle: std::sync::Mutex::new(None),
            flows: std::sync::Mutex::new(Vec::new()),
            seen_flow_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
            flow_counter: AtomicU64::new(0),
            process_cache: ProcessNameCache::new(),
            rules: RwLock::new(Vec::new()),
        }
    }
}

static WFP_CALLBACK_STATE: LazyLock<std::sync::Arc<WfpCallbackState>> =
    LazyLock::new(|| std::sync::Arc::new(WfpCallbackState::new()));

// ---------------------------------------------------------------------------
// Process name cache
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct ProcessNameCache {
    cache: std::sync::RwLock<std::collections::HashMap<u32, String>>,
}

impl ProcessNameCache {
    pub fn new() -> Self {
        Self {
            cache: std::sync::RwLock::new(std::collections::HashMap::new()),
        }
    }

    pub fn get_or_resolve(&self, pid: u32) -> String {
        if pid == 0 {
            return "System".to_string();
        }
        {
            let cache = self.cache.read().unwrap();
            if let Some(name) = cache.get(&pid) {
                return name.clone();
            }
        }
        let name = resolve_process_name(pid);
        let mut cache = self.cache.write().unwrap();
        cache.insert(pid, name.clone());
        name
    }

    pub fn refresh(&self) {
        let mut cache = self.cache.write().unwrap();
        cache.clear();
    }
}

// ---------------------------------------------------------------------------
// Filter info
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct FilterInfo {
    pub filter_id: u32,
    pub process_path: String,
    pub action: RuleAction,
    pub direction: RuleDirection,
}

// ---------------------------------------------------------------------------
// WFP Backend
// ---------------------------------------------------------------------------

pub struct WFPBackend {
    engine_handle: Option<isize>,
    has_admin: bool,
    initialized: bool,
    wfp_available: bool,
    callout_keys: std::sync::Mutex<Vec<GUID>>,
    active_filters: std::sync::Mutex<Vec<FilterInfo>>,
    filter_counter: AtomicU64,
}

impl WFPBackend {
    pub fn new() -> Result<Self, WfpError> {
        let has_admin = Self::check_admin_rights();
        tracing::info!("[WFP] Backend created, admin={}", has_admin);
        Ok(Self {
            engine_handle: None,
            has_admin,
            initialized: false,
            wfp_available: false,
            callout_keys: std::sync::Mutex::new(Vec::new()),
            active_filters: std::sync::Mutex::new(Vec::new()),
            filter_counter: AtomicU64::new(0),
        })
    }

    #[cfg(windows)]
    fn check_admin_rights() -> bool {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut process_handle: HANDLE = HANDLE(std::ptr::null_mut());
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut process_handle).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_length: u32 = 0;
            let success = GetTokenInformation(
                process_handle,
                TokenElevation,
                Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_length,
            );
            success.is_ok() && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(not(windows))]
    fn check_admin_rights() -> bool {
        tracing::warn!("Admin rights check is only available on Windows");
        false
    }

    /// Initialize the WFP backend
    pub fn initialize(&mut self) -> Result<(), WfpError> {
        if !self.has_admin {
            tracing::warn!("[WFP] Administrator rights required for WFP operations");
            self.initialized = true;
            return Ok(());
        }

        #[cfg(windows)]
        unsafe {
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

            // 1. Open WFP engine
            let mut engine_handle: HANDLE = HANDLE(std::ptr::null_mut());
            let status = FwpmEngineOpen0(None, 10, None, None, &mut engine_handle);
            if status != 0 {
                tracing::error!("[WFP] FwpmEngineOpen0 failed: 0x{:08X}", status);
                return Err(WfpError::InitFailed(format!(
                    "Engine open failed: 0x{:08X}",
                    status
                )));
            }
            tracing::info!("[WFP] Engine opened");

            // Store engine handle
            if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
                *state.engine_handle.lock().unwrap() = Some(engine_handle.0 as isize);
            }

            // 2. Create sublayer
            let sublayer_name = windows::core::w!("RustyTrace");
            let sublayer_desc = windows::core::w!("RustyTrace Network Monitor");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: SUB_LAYER_GUID,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: windows::core::PWSTR(sublayer_name.as_ptr() as *mut u16),
                    description: windows::core::PWSTR(sublayer_desc.as_ptr() as *mut u16),
                },
                flags: 0,
                providerKey: std::ptr::null_mut(),
                providerData: std::mem::zeroed(),
                weight: 1,
            };
            let status = FwpmSubLayerAdd0(engine_handle, &sublayer, None);
            if status != 0 {
                tracing::warn!("[WFP] FwpmSubLayerAdd0 failed: 0x{:08X}", status);
            } else {
                tracing::info!("[WFP] Sublayer created");
            }

            // 3. Register callout
            // NOTE: FwpmCalloutRegister0 is not available in windows 0.60.
            // We define the callback functions here but cannot register them.
            // This is a known limitation of the windows 0.60 crate.
            tracing::warn!(
                "[WFP] Callout registration not available in windows 0.60 — using stub mode"
            );
            tracing::warn!("[WFP] To enable real WFP callouts, upgrade to windows 0.61+ or use extern \"system\" declarations");

            self.engine_handle = Some(engine_handle.0 as isize);
            self.initialized = true;
            // wfp_available stays false because callouts aren't registered
            tracing::info!(
                "[WFP] Backend initialized (stub mode — callout registration unavailable)"
            );
        }

        #[cfg(not(windows))]
        {
            tracing::warn!("[WFP] Not on Windows — stub mode");
            self.initialized = true;
        }

        Ok(())
    }

    fn poll_system_flows(&self, state: &std::sync::Arc<WfpCallbackState>) {
        #[cfg(windows)]
        {
            let mut polled = self.poll_tcp_ipv4_flows(state);
            polled.extend(self.poll_tcp_ipv6_flows(state));
            if polled.is_empty() {
                return;
            }

            let mut seen = state.seen_flow_keys.lock().unwrap();
            let mut flows = state.flows.lock().unwrap();
            for (key, mut flow) in polled {
                if !seen.insert(key) {
                    continue;
                }
                flow.flow_id = state.flow_counter.fetch_add(1, Ordering::Relaxed);
                if flows.len() < 100_000 {
                    flows.push(flow);
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = state;
        }
    }

    #[cfg(windows)]
    fn poll_tcp_ipv4_flows(
        &self,
        state: &std::sync::Arc<WfpCallbackState>,
    ) -> Vec<(String, FlowData)> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_ALL,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        let mut size = 0u32;
        unsafe {
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                true,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if size == 0 {
            return Vec::new();
        }

        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
                &mut size,
                true,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != 0 {
            tracing::error!("[WFP] GetExtendedTcpTable failed with status {}. This may be due to insufficient permissions or a system error.", status);
            return Vec::new();
        }

        let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                table.dwNumEntries as usize,
            )
        };

        let mut result = Vec::with_capacity(rows.len());
        let now = chrono::Utc::now();
        for row in rows {
            let local_port = mib_port_to_u16(row.dwLocalPort);
            let remote_port = mib_port_to_u16(row.dwRemotePort);
            if remote_port == 0 || row.dwRemoteAddr == 0 {
                continue;
            }

            let local_ip = mib_ipv4_to_string(row.dwLocalAddr);
            let remote_ip = mib_ipv4_to_string(row.dwRemoteAddr);
            let process_id = row.dwOwningPid;
            let process_name = state.process_cache.get_or_resolve(process_id);
            let process_path = resolve_process_path(process_id);
            let direction = infer_direction(local_port, remote_port);
            let state_name = tcp_state_name(row.dwState);
            let key = format!(
                "TCP|{}|{}:{}|{}:{}|{}",
                process_id, local_ip, local_port, remote_ip, remote_port, state_name
            );

            result.push((
                key,
                FlowData {
                    flow_id: 0,
                    process_id,
                    process_name,
                    process_path,
                    direction,
                    protocol: "TCP".to_string(),
                    ip_version: "IPv4".to_string(),
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    bytes_sent: 0,
                    bytes_received: 0,
                    timestamp: now,
                    payload: None,
                },
            ));
        }

        result
    }

    #[cfg(windows)]
    fn poll_tcp_ipv6_flows(
        &self,
        state: &std::sync::Arc<WfpCallbackState>,
    ) -> Vec<(String, FlowData)> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_ALL,
        };
        use windows::Win32::Networking::WinSock::AF_INET6;

        let mut size = 0u32;
        unsafe {
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                true,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if size == 0 {
            return Vec::new();
        }

        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr() as *mut std::ffi::c_void),
                &mut size,
                true,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status != 0 {
            tracing::warn!(
                "[WFP] GetExtendedTcpTable(AF_INET6) failed with status {}",
                status
            );
            return Vec::new();
        }

        let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
        let rows = unsafe {
            std::slice::from_raw_parts(
                table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
                table.dwNumEntries as usize,
            )
        };

        let mut result = Vec::with_capacity(rows.len());
        let now = chrono::Utc::now();
        for row in rows {
            let local_port = mib_port_to_u16(row.dwLocalPort);
            let remote_port = mib_port_to_u16(row.dwRemotePort);
            if remote_port == 0 || row.ucRemoteAddr.iter().all(|b| *b == 0) {
                continue;
            }

            let local_ip = mib_ipv6_to_string(row.ucLocalAddr, row.dwLocalScopeId);
            let remote_ip = mib_ipv6_to_string(row.ucRemoteAddr, row.dwRemoteScopeId);
            let process_id = row.dwOwningPid;
            let process_name = state.process_cache.get_or_resolve(process_id);
            let process_path = resolve_process_path(process_id);
            let direction = infer_direction(local_port, remote_port);
            let state_name = tcp_state_name(row.dwState);
            let key = format!(
                "TCP6|{}|{}:{}|{}:{}|{}",
                process_id, local_ip, local_port, remote_ip, remote_port, state_name
            );

            result.push((
                key,
                FlowData {
                    flow_id: 0,
                    process_id,
                    process_name,
                    process_path,
                    direction,
                    protocol: "TCP".to_string(),
                    ip_version: "IPv6".to_string(),
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    bytes_sent: 0,
                    bytes_received: 0,
                    timestamp: now,
                    payload: None,
                },
            ));
        }

        result
    }

    pub fn refresh_process_cache(&self) {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            state.process_cache.refresh();
        }
    }

    pub fn get_process_name(&self, pid: u32) -> String {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            state.process_cache.get_or_resolve(pid)
        } else {
            resolve_process_name(pid)
        }
    }

    pub fn get_flows(&self) -> Vec<FlowData> {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            self.poll_system_flows(state);
            state.flows.lock().unwrap().clone()
        } else {
            Vec::new()
        }
    }

    pub fn flow_count(&self) -> usize {
        self.get_flows().len()
    }

    pub fn clear_flows(&mut self) {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            state.flows.lock().unwrap().clear();
            state.seen_flow_keys.lock().unwrap().clear();
        }
    }

    pub fn flow_counter(&self) -> u64 {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            state.flow_counter.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    pub fn update_rules(&self, rules: Vec<AccessRule>) {
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            let rules_len = rules.len();
            *state.rules.write().unwrap() = rules;
            tracing::debug!("[WFP] Updated {} rules for filtering", rules_len);
        }
    }

    #[cfg(windows)]
    pub fn create_filter(
        &mut self,
        process_path: &str,
        action: RuleAction,
    ) -> Result<u32, WfpError> {
        if !self.has_admin || !self.wfp_available {
            return Err(WfpError::NotAvailable);
        }
        let filter_id = self.filter_counter.fetch_add(1, Ordering::Relaxed) as u32;
        self.active_filters.lock().unwrap().push(FilterInfo {
            filter_id,
            process_path: process_path.to_string(),
            action,
            direction: RuleDirection::Both,
        });
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            let mut rules = state.rules.write().unwrap();
            rules.retain(|r| !r.process_path.contains(process_path));
            let mut rule = AccessRule::new(filter_id, process_path, action);
            rule.direction = RuleDirection::Both;
            rules.push(rule);
        }
        tracing::info!("[WFP] Created filter #{} for '{}'", filter_id, process_path);
        Ok(filter_id)
    }

    #[cfg(windows)]
    pub fn remove_filter(&mut self, filter_id: u32) -> Result<(), WfpError> {
        if !self.has_admin || !self.wfp_available {
            return Err(WfpError::NotAvailable);
        }
        self.active_filters
            .lock()
            .unwrap()
            .retain(|f| f.filter_id != filter_id);
        if let Some(state) = LazyLock::get(&WFP_CALLBACK_STATE) {
            let mut rules = state.rules.write().unwrap();
            rules.retain(|r| r.rule_id != filter_id);
        }
        tracing::info!("[WFP] Removed filter #{}", filter_id);
        Ok(())
    }

    pub fn get_active_filters(&self) -> Vec<FilterInfo> {
        self.active_filters.lock().unwrap().clone()
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
    pub fn has_admin_rights(&self) -> bool {
        self.has_admin
    }
    pub fn is_wfp_available(&self) -> bool {
        self.wfp_available
    }
}

impl Drop for WFPBackend {
    fn drop(&mut self) {
        if self.wfp_available {
            #[cfg(windows)]
            unsafe {
                use windows::Win32::Foundation::HANDLE;
                use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
                if let Some(handle_val) = self.engine_handle {
                    let engine_handle = HANDLE(handle_val as *mut _);
                    FwpmEngineClose0(engine_handle);
                    tracing::info!("[WFP] Backend cleaned up");
                }
            }
        }
    }
}

impl Default for WFPBackend {
    fn default() -> Self {
        Self {
            engine_handle: None,
            has_admin: false,
            initialized: false,
            wfp_available: false,
            callout_keys: std::sync::Mutex::new(Vec::new()),
            active_filters: std::sync::Mutex::new(Vec::new()),
            filter_counter: AtomicU64::new(0),
        }
    }
}

// ---------------------------------------------------------------------------
// WFP Callback Functions (defined but not registered in windows 0.60)
// ---------------------------------------------------------------------------

/// Classify callback — extracts flow data and applies rules.
#[cfg(windows)]
unsafe extern "system" fn wfp_classify_callback(
    classifyRecord: *const FWPS_CLASSIFY_IN0,
    classifyOut: *mut FWPS_CLASSIFY_OUT0,
    _reserved: *mut std::ffi::c_void,
) {
    if classifyRecord.is_null() || classifyOut.is_null() {
        return;
    }

    let classify_record = &*classifyRecord;
    let layer_id = classify_record.LayerId;

    let direction =
        if layer_id == LAYER_ALE_AUTH_CONNECT_V4 || layer_id == LAYER_ALE_AUTH_CONNECT_V6 {
            "OUTBOUND"
        } else {
            "INBOUND"
        };

    let (local_ip, remote_ip, local_port, remote_port, protocol_num, ip_ver) =
        extract_layer_data(classifyRecord, layer_id);

    let process_id = extract_process_id(classifyRecord);
    let process_name = if process_id != 0 {
        resolve_process_name(process_id)
    } else {
        "Unknown".to_string()
    };

    let state = LazyLock::get(&WFP_CALLBACK_STATE).unwrap();
    let flow_counter = state.flow_counter.fetch_add(1, Ordering::Relaxed);

    let protocol = match protocol_num {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPV6",
        _ => "UNKNOWN",
    };
    let ip_version = match ip_ver {
        4 => "IPv4",
        6 => "IPv6",
        _ => "IPv4",
    };

    let flow = FlowData {
        flow_id: flow_counter,
        process_id,
        process_name: process_name.clone(),
        process_path: String::new(),
        direction: direction.to_string(),
        protocol: protocol.to_string(),
        ip_version: ip_version.to_string(),
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        bytes_sent: 0,
        bytes_received: 0,
        timestamp: chrono::Utc::now(),
        payload: None,
    };

    {
        let mut flows = state.flows.lock().unwrap();
        if flows.len() < 100_000 {
            flows.push(flow);
        }
    }

    // Apply rules
    let action = {
        let rules = state.rules.read().unwrap();
        let mut action = FWPS_ACTION_PERMIT;
        for rule in rules.iter() {
            if !rule.enabled || rule.process_path.is_empty() {
                continue;
            }
            let dir_match = match rule.direction {
                RuleDirection::Both => true,
                RuleDirection::Outbound => direction == "OUTBOUND",
                RuleDirection::Inbound => direction == "INBOUND",
            };
            if !dir_match {
                continue;
            }
            let process_name_l = process_name.to_lowercase();
            let pattern_l = rule.process_path.to_lowercase();
            if process_name_l.contains(&pattern_l) {
                if rule.action == RuleAction::Block {
                    action = FWPS_ACTION_BLOCK;
                } else {
                    action = FWPS_ACTION_PERMIT;
                }
                break;
            }
        }
        action
    };

    (*classifyOut).Action.Type_ = action;
}

/// Connect callback — stores process ID in flow context.
#[cfg(windows)]
unsafe extern "system" fn wfp_connect_callback(
    connectRecord: *const FWPS_CONNECT_IN0,
    _connectOut: *mut std::ffi::c_void,
    _reserved: *mut std::ffi::c_void,
) {
    if connectRecord.is_null() {
        return;
    }
    let connect_record = &*connectRecord;
    let options = connect_record.options;
    if options.is_null() {
        return;
    }

    let process_id = (*options).processId;

    let flow_context = connect_record.flowContext;
    if !flow_context.is_null() {
        let context = &mut *(flow_context as *mut FWPS_FLOW_CONTEXT0);
        if context.contextKey == CONTEXT_GUID {
            *(context.data as *mut u32) = process_id;
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[cfg(windows)]
unsafe fn extract_layer_data(
    classifyRecord: *const FWPS_CLASSIFY_IN0,
    layer_id: u32,
) -> (String, String, u16, u16, u8, u8) {
    let record = &*classifyRecord;
    let layer_data = record.LayerData;
    if layer_data.is_null() {
        return ("0.0.0.0".to_string(), "0.0.0.0".to_string(), 0, 0, 0, 4);
    }

    match layer_id {
        LAYER_ALE_AUTH_CONNECT_V4 | LAYER_ALE_AUTH_RECV_ACCEPT_V4 => {
            let fields = layer_data as *const FWPS_FIELDS_ALE_AUTH_CONNECT_V4;
            if fields.is_null() {
                return ("0.0.0.0".to_string(), "0.0.0.0".to_string(), 0, 0, 0, 4);
            }
            let f = &*fields;
            (
                ipv4_addr_to_string(&f.sourceAddress),
                ipv4_addr_to_string(&f.destinationAddress),
                f.sourcePort,
                f.destinationPort,
                f.transportProtocol,
                f.ipVersion,
            )
        }
        LAYER_ALE_AUTH_CONNECT_V6 | LAYER_ALE_AUTH_RECV_ACCEPT_V6 => {
            let fields = layer_data as *const FWPS_FIELDS_ALE_AUTH_CONNECT_V6;
            if fields.is_null() {
                return ("::".to_string(), "::".to_string(), 0, 0, 0, 6);
            }
            let f = &*fields;
            (
                ipv6_addr_to_string(&f.sourceAddress),
                ipv6_addr_to_string(&f.destinationAddress),
                f.sourcePort,
                f.destinationPort,
                f.transportProtocol,
                f.ipVersion,
            )
        }
        _ => ("0.0.0.0".to_string(), "0.0.0.0".to_string(), 0, 0, 0, 4),
    }
}

#[cfg(windows)]
unsafe fn extract_process_id(classifyRecord: *const FWPS_CLASSIFY_IN0) -> u32 {
    let record = &*classifyRecord;
    let flow_context = record.FlowContext;
    if flow_context.is_null() {
        return 0;
    }
    let context = &*(flow_context as *const FWPS_FLOW_CONTEXT0);
    if context.contextKey == CONTEXT_GUID {
        return *(context.data as *const u32);
    }
    0
}

fn generate_filter_guid(layer_id: u32, index: u32) -> GUID {
    GUID::from_u128(
        ((0x80000000u128 ^ (layer_id.wrapping_add(index)) as u128) << 64)
            | ((layer_id >> 16) as u128) << 48
            | (((layer_id >> 8) & 0xFF) as u128) << 32
            | ((index & 0xFF) as u128) << 24
            | (((index >> 8) & 0xFF) as u128) << 16
            | 0xABCDu128 << 8
            | 0xEF12u128,
    )
}

#[cfg(windows)]
fn mib_ipv4_to_string(addr: u32) -> String {
    std::net::Ipv4Addr::from(u32::from_be(addr)).to_string()
}

#[cfg(windows)]
fn mib_port_to_u16(port: u32) -> u16 {
    u16::from_be(port as u16)
}

#[cfg(windows)]
fn mib_ipv6_to_string(addr: [u8; 16], scope_id: u32) -> String {
    let ip = std::net::Ipv6Addr::from(addr);
    if scope_id == 0 {
        ip.to_string()
    } else {
        format!("{}%{}", ip, scope_id)
    }
}

#[cfg(windows)]
fn infer_direction(local_port: u16, remote_port: u16) -> String {
    let local_ephemeral = local_port >= 49152;
    let remote_ephemeral = remote_port >= 49152;
    if local_ephemeral && !remote_ephemeral {
        "OUTBOUND".to_string()
    } else if !local_ephemeral && remote_ephemeral {
        "INBOUND".to_string()
    } else {
        "OUTBOUND".to_string()
    }
}

#[cfg(windows)]
fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(windows)]
fn resolve_process_path(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) if !h.is_invalid() => h,
            _ => return String::new(),
        };

        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);

        if result.is_ok() && size > 0 {
            String::from_utf16_lossy(&buffer[..size as usize])
        } else {
            String::new()
        }
    }
}

#[cfg(not(windows))]
fn resolve_process_path(_pid: u32) -> String {
    String::new()
}

#[cfg(windows)]
fn resolve_process_name(pid: u32) -> String {
    if pid == 0 {
        return "System".to_string();
    }
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::GetModuleFileNameExW;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let process_handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return format!("PID:{}", pid),
        };
        if process_handle.is_invalid() {
            return format!("PID:{}", pid);
        }

        let mut buffer = [0u16; 260];
        let result = GetModuleFileNameExW(Some(process_handle), None, &mut buffer);
        if result > 0 {
            let full_path = String::from_utf16_lossy(&buffer[..result as usize]);
            if let Some(name) = full_path.rsplit('\\').next() {
                return name.to_string();
            }
        }

        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(s) => s,
            Err(_) => return format!("PID:{}", pid),
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID == pid {
                    let name_end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    return String::from_utf16_lossy(&entry.szExeFile[..name_end]);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        format!("PID:{}", pid)
    }
}

#[cfg(not(windows))]
fn resolve_process_name(_pid: u32) -> String {
    format!("PID:{}", _pid)
}

#[cfg(windows)]
unsafe fn ipv4_addr_to_string(addr: *const IN_ADDR) -> String {
    if addr.is_null() {
        return "0.0.0.0".to_string();
    }
    let addr = &*addr;
    let s_addr = addr.S_un.S_addr;
    format!(
        "{}.{}.{}.{}",
        (s_addr & 0xFF) as u8,
        ((s_addr >> 8) & 0xFF) as u8,
        ((s_addr >> 16) & 0xFF) as u8,
        ((s_addr >> 24) & 0xFF) as u8
    )
}

#[cfg(windows)]
unsafe fn ipv6_addr_to_string(addr: *const IN6_ADDR) -> String {
    if addr.is_null() {
        return "::".to_string();
    }
    let addr = &*addr;
    let bytes = addr.u.Byte;
    format!("{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
           bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
           bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
           bytes[12], bytes[13], bytes[14], bytes[15])
}
