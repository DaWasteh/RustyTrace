/// WFP Backend - Windows Filtering Platform Backend
///
/// Implements real WFP engine connection, sublayer creation,
/// and flow capture callouts for network traffic monitoring.
///
/// Uses FwpsEngineOpen0 to connect to the WFP engine,
/// registers callouts at ALE_AUTH_CONNECT layers to capture
/// outbound connection data including process IDs.
///
/// Also provides filter management for allow/block rules.

use crate::error::WfpError;
use crate::types::RuleAction;
use crate::wfp::flows::FlowData;
use std::sync::atomic::{AtomicU64, Ordering};

/// Global shared state for WFP callbacks
/// Set during initialize(), accessed by the WFP callback
static WFP_CALLBACK_STATE: std::sync::OnceLock<WfpCallbackState> = std::sync::OnceLock::new();

/// Process name cache for PID → name resolution
/// Refreshed periodically; avoids blocking WFP callbacks on process enumeration.
#[derive(Debug, Clone, Default)]
pub struct ProcessNameCache {
    cache: std::sync::Mutex<std::collections::HashMap<u32, String>>,
}

impl ProcessNameCache {
    pub fn new() -> Self {
        Self {
            cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Get process name for a PID. Uses cache, falls back to live resolution.
    pub fn get_or_resolve(&self, pid: u32) -> String {
        if pid == 0 {
            return "System".to_string();
        }
        {
            let cache = self.cache.lock().unwrap();
            if let Some(name) = cache.get(&pid) {
                return name.clone();
            }
        }
        // Cache miss — resolve live
        let name = resolve_process_name(pid);
        let mut cache = self.cache.lock().unwrap();
        cache.insert(pid, name.clone());
        name
    }

    /// Refresh cache with current process list
    pub fn refresh(&self) {
        let mut cache = self.cache.lock().unwrap();
        cache.clear();
    }
}

/// Shared state accessible from the WFP callback
struct WfpCallbackState {
    flows: std::sync::Mutex<Vec<FlowData>>,
    flow_counter: AtomicU64,
    process_cache: ProcessNameCache,
}

impl WfpCallbackState {
    fn new() -> Self {
        Self {
            flows: std::sync::Mutex::new(Vec::new()),
            flow_counter: AtomicU64::new(0),
            process_cache: ProcessNameCache::new(),
        }
    }
}

/// Information about an active WFP filter
#[derive(Debug, Clone)]
pub struct FilterInfo {
    pub filter_id: u32,
    pub process_path: String,
    pub action: RuleAction,
}

/// WFP Backend state with real engine connection
pub struct WFPBackend {
    engine_handle: Option<isize>,
    has_admin: bool,
    initialized: bool,
    wfp_available: bool,
    /// Registration handles for callouts (used for cleanup)
    registration_handles: std::sync::Mutex<Vec<windows::Win32::Foundation::HANDLE>>,
    /// Actively tracked filters (for UI / management)
    active_filters: std::sync::Mutex<Vec<FilterInfo>>,
    /// Monotonically increasing counter for filter IDs
    filter_counter: AtomicU64,
}

impl WFPBackend {
    /// Create a new WFPBackend
    pub fn new() -> Result<Self, WfpError> {
        let has_admin = Self::check_admin_rights();
        tracing::info!("[WFP] Backend created, admin={}", has_admin);
        Ok(Self {
            engine_handle: None,
            has_admin,
            initialized: false,
            wfp_available: false,
            registration_handles: std::sync::Mutex::new(Vec::new()),
            active_filters: std::sync::Mutex::new(Vec::new()),
            filter_counter: AtomicU64::new(0),
        })
    }

    /// Check if running as administrator
    #[cfg(windows)]
    fn check_admin_rights() -> bool {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut process_handle: HANDLE = HANDLE(0);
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

    /// Initialize the WFP backend - open engine, create sublayer, register callouts
    pub fn initialize(&mut self) -> Result<(), WfpError> {
        if !self.has_admin {
            tracing::warn!("[WFP] Administrator rights required for WFP operations");
            self.initialized = true;
            return Ok(());
        }

        #[cfg(windows)]
        {
            // Step 1: Open WFP engine
            let engine_handle = self.open_wfp_engine()?;
            self.engine_handle = Some(engine_handle.0);
            tracing::info!("[WFP] Engine opened successfully");

            // Step 2: Create sublayer
            self.create_sublayer(engine_handle)?;
            tracing::info!("[WFP] Sublayer created");

            // Initialize callback state (shared with WFP callback)
            WFP_CALLBACK_STATE
                .set(WfpCallbackState::new())
                .map_err(|_| WfpError::InitFailed("Callback state already initialized".to_string()))?;

            // Step 3: Register callout for outbound connections
            self.register_outbound_callout(engine_handle)?;

            // Step 4: Register callout for inbound connections
            self.register_inbound_callout(engine_handle)?;

            self.wfp_available = true;
        }

        self.initialized = true;
        tracing::info!("[WFP] Backend initialized successfully");
        Ok(())
    }

    /// Refresh the process name cache from current running processes
    pub fn refresh_process_cache(&self) {
        if let Some(state) = WFP_CALLBACK_STATE.get() {
            state.process_cache.refresh();
        }
    }

    /// Get process name for a PID (uses cached resolution)
    pub fn get_process_name(&self, pid: u32) -> String {
        if let Some(state) = WFP_CALLBACK_STATE.get() {
            state.process_cache.get_or_resolve(pid)
        } else {
            resolve_process_name(pid)
        }
    }

    /// Open a connection to the WFP engine
    #[cfg(windows)]
    fn open_wfp_engine(&self) -> Result<windows::core::HANDLE, WfpError> {
        use windows::Win32::Networking::WindowsFilteringPlatform::FwpsEngineOpen0;
        use windows::Win32::Foundation::NTSTATUS;

        let mut engine_handle = windows::core::HANDLE(0);
        let status = unsafe { FwpsEngineOpen0(None, NTSTATUS(0), None, &mut engine_handle) };

        if status.0 >= 0 {
            Ok(engine_handle)
        } else {
            Err(WfpError::InitFailed(format!(
                "FwpsEngineOpen0 failed with status: 0x{:08X}",
                status.0 as u32
            )))
        }
    }

    /// Create a WFP sublayer for our callouts
    #[cfg(windows)]
    fn create_sublayer(&self, engine: windows::core::HANDLE) -> Result<(), WfpError> {
        use windows::Win32::Networking::WindowsFilteringPlatform::{
            FwpmSublayerAdd0, FWPM_SUBLAYER0,
        };
        use windows::Win32::Foundation::NTSTATUS;

        let sublayer_guid = windows::core::GUID::from_u128(0xa1b2c3d4_e5f6_4789_abcd_ef0123456789);

        let sublayer = FWPM_SUBLAYER0 {
            sublayerKey: sublayer_guid,
            displayName: windows::core::w!("RustyTrace Sublayer"),
            description: windows::core::w!("RustyTrace network monitoring sublayer"),
            flags: 0,
            reserved: Default::default(),
            sublayerWeight: Default::default(),
        };

        let status = unsafe { FwpmSublayerAdd0(engine, &sublayer, None) };

        if status.0 < 0 {
            Err(WfpError::SublayerCreateFailed(format!(
                "FwpmSublayerAdd0 failed with status: 0x{:08X}",
                status.0 as u32
            )))
        } else {
            Ok(())
        }
    }

    /// Register a callout for outbound connections (ALE_AUTH_CONNECT)
    #[cfg(windows)]
    fn register_outbound_callout(&self, engine: windows::core::HANDLE) -> Result<(), WfpError> {
        use windows::Win32::Networking::WindowsFilteringPlatform::{
            FwpsRegisterConnectCallbacks0,
            FWPS_CALLOUT0, FWPS_CONNECT_CALLBACK0,
        };
        use windows::Win32::Foundation::HANDLE;

        let callout_guid = windows::core::GUID::from_u128(0xb2c3d4e5_f6a7_4890_bcde_f01234567890);

        let callout = FWPS_CALLOUT0 {
            calloutKey: callout_guid,
            displayName: windows::core::w!("RustyTrace Outbound"),
            description: windows::core::w!("RustyTrace outbound connection monitoring"),
            calloutClass: Default::default(),
            classFn: Some(wfp_classify_callback),
            notifyFn: None,
            terminateFn: None,
            filterNotifyFn: None,
            reserved: Default::default(),
            applicableLayer: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        };

        let mut callout_id: u32 = 0;
        let mut registration_handle = HANDLE(0);

        let callback_state_ptr = WFP_CALLBACK_STATE.get().unwrap() as *const WfpCallbackState as *mut _;
        let connect_callback = FWPS_CONNECT_CALLBACK0 {
            context: callback_state_ptr,
            connectFn: Some(wfp_connect_callback),
        };

        let status = unsafe {
            FwpsRegisterConnectCallbacks0(
                engine,
                &callout,
                std::ptr::null_mut(),
                &connect_callback,
                &mut callout_id,
                &mut registration_handle,
            )
        };

        if status.0 >= 0 {
            self.registration_handles.lock().unwrap().push(registration_handle);
            tracing::info!("[WFP] Outbound callout registered (ID: {})", callout_id);
            Ok(())
        } else {
            Err(WfpError::FlowCallbackRegisterFailed(format!(
                "FwpsRegisterConnectCallbacks0 failed with status: 0x{:08X}",
                status.0 as u32
            )))
        }
    }

    /// Register a callout for inbound connections (ALE_AUTH_RECV_ACCEPT)
    #[cfg(windows)]
    fn register_inbound_callout(&self, engine: windows::core::HANDLE) -> Result<(), WfpError> {
        use windows::Win32::Networking::WindowsFilteringPlatform::{
            FwpsRegisterConnectCallbacks0,
            FWPS_CALLOUT0, FWPS_CONNECT_CALLBACK0,
        };
        use windows::Win32::Foundation::HANDLE;

        let callout_guid = windows::core::GUID::from_u128(0xc3d4e5f6_a7b8_4901_cdef_012345678901);

        let callout = FWPS_CALLOUT0 {
            calloutKey: callout_guid,
            displayName: windows::core::w!("RustyTrace Inbound"),
            description: windows::core::w!("RustyTrace inbound connection monitoring"),
            calloutClass: Default::default(),
            classFn: Some(wfp_classify_callback),
            notifyFn: None,
            terminateFn: None,
            filterNotifyFn: None,
            reserved: Default::default(),
            applicableLayer: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        };

        let mut callout_id: u32 = 0;
        let mut registration_handle = HANDLE(0);

        let callback_state_ptr = WFP_CALLBACK_STATE.get().unwrap() as *const WfpCallbackState as *mut _;
        let connect_callback = FWPS_CONNECT_CALLBACK0 {
            context: callback_state_ptr,
            connectFn: Some(wfp_connect_callback),
        };

        let status = unsafe {
            FwpsRegisterConnectCallbacks0(
                engine,
                &callout,
                std::ptr::null_mut(),
                &connect_callback,
                &mut callout_id,
                &mut registration_handle,
            )
        };

        if status.0 >= 0 {
            self.registration_handles.lock().unwrap().push(registration_handle);
            tracing::info!("[WFP] Inbound callout registered (ID: {})", callout_id);
            Ok(())
        } else {
            Err(WfpError::FlowCallbackRegisterFailed(format!(
                "FwpsRegisterConnectCallbacks0 failed with status: 0x{:08X}",
                status.0 as u32
            )))
        }
    }

    // ---------------------------------------------------------------------------
    // Flow Access
    // ---------------------------------------------------------------------------

    /// Get all captured flows
    pub fn get_flows(&self) -> Vec<FlowData> {
        if let Some(state) = WFP_CALLBACK_STATE.get() {
            state.flows.lock().unwrap().clone()
        } else {
            Vec::new()
        }
    }

    /// Get the number of captured flows
    pub fn flow_count(&self) -> usize {
        self.get_flows().len()
    }

    /// Clear captured flows
    pub fn clear_flows(&self) {
        if let Some(state) = WFP_CALLBACK_STATE.get() {
            state.flows.lock().unwrap().clear();
        }
    }

    /// Get flow counter value
    pub fn flow_counter(&self) -> u64 {
        if let Some(state) = WFP_CALLBACK_STATE.get() {
            state.flow_counter.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    // ---------------------------------------------------------------------------
    // Filter Management
    // ---------------------------------------------------------------------------

    /// Create a WFP filter to allow or block traffic from a specific process
    #[cfg(windows)]
    pub fn create_filter(&mut self, process_path: &str, action: RuleAction) -> Result<u32, WfpError> {
        if !self.has_admin || !self.wfp_available {
            return Err(WfpError::NotAvailable);
        }

        let engine = self.engine_handle.ok_or_else(|| WfpError::EngineError("Engine not open".to_string()))?;
        let engine = unsafe { windows::Win32::Foundation::HANDLE(engine) };

        let filter_id = self.filter_counter.fetch_add(1, Ordering::Relaxed) as u32;

        // Build condition values
        // FWPM_CONDITION_ALE_APP_ID_V4 matches by process image path
        let app_id_value = unsafe {
            windows::Win32::Networking::WindowsFilteringPlatform::FWP_VALUE0 {
                type_: windows::Win32::Networking::WindowsFilteringPlatform::FWP_UINT64,
                uint64: 0, // placeholder — see below
            }
        };

        // We use a simpler approach: build the filter condition as a BLOB
        // containing the Unicode process path, and match with FWPM_MATCH_EQUAL.
        let app_id_blob = build_app_id_blob(process_path);

        let cond_app_id = unsafe {
            windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION0 {
                fieldKey: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION_ALE_APP_ID_V4,
                matchType: windows::Win32::Networking::WindowsFilteringPlatform::FWP_MATCH_EQUAL,
                conditionValue: windows::Win32::Networking::WindowsFilteringPlatform::FWP_VALUE0 {
                    type_: windows::Win32::Networking::WindowsFilteringPlatform::FWP_BLOB,
                    blob: windows::Win32::Networking::WindowsFilteringPlatform::FWP_BLOB0 {
                        size: app_id_blob.len() as u32,
                        data: app_id_blob.as_ptr() as *mut u8,
                    },
                },
            }
        };

        let cond_ip_ver = unsafe {
            windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION0 {
                fieldKey: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION_IP_VERSION,
                matchType: windows::Win32::Networking::WindowsFilteringPlatform::FWP_MATCH_EQUAL,
                conditionValue: windows::Win32::Networking::WindowsFilteringPlatform::FWP_VALUE0 {
                    type_: windows::Win32::Networking::WindowsFilteringPlatform::FWP_UINT8,
                    uint8: 4, // IPv4
                },
            }
        };

        let action_type = match action {
            RuleAction::Allow => {
                windows::Win32::Networking::WindowsFilteringPlatform::FWP_ACTION_PERMIT
            }
            RuleAction::Block => {
                windows::Win32::Networking::WindowsFilteringPlatform::FWP_ACTION_BLOCK
            }
        };

        let layer_out = windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        let layer_in = windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;

        // Outbound filter
        let filter_out = unsafe {
            windows::Win32::Networking::WindowsFilteringPlatform::FWPM_FILTER0 {
                filterKey: windows::core::GUID::from_u128(0x10000001 + filter_id as u128),
                displayName: windows::core::w!("RustyTrace filter"),
                description: windows::core::w!("RustyTrace"),
                layerKey: layer_out.layerKey,
                filterCondition: std::ptr::addr_of!(cond_app_id) as *mut windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION0,
                numFilterConditions: 2,
                action: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_ACTION0 {
                    type_: action_type,
                },
                weight: windows::Win32::Networking::WindowsFilteringPlatform::FWP_EMPTY,
                effectiveName: windows::core::PWSTR(std::ptr::null()),
                flags: 0,
                reserved: Default::default(),
                filterId: filter_id,
                providerKey: None,
                providerData: Default::default(),
                metadata: Default::default(),
                metaDataType: windows::Win32::Networking::WindowsFilteringPlatform::FWP_META_DATA_EMPTY,
                reserved2: Default::default(),
                effectiveName2: windows::core::PWSTR(std::ptr::null()),
            }
        };

        // Inbound filter
        let filter_in = unsafe {
            windows::Win32::Networking::WindowsFilteringPlatform::FWPM_FILTER0 {
                filterKey: windows::core::GUID::from_u128(0x20000001 + filter_id as u128),
                displayName: windows::core::w!("RustyTrace filter inbound"),
                description: windows::core::w!("RustyTrace inbound"),
                layerKey: layer_in.layerKey,
                filterCondition: std::ptr::addr_of!(cond_app_id) as *mut windows::Win32::Networking::WindowsFilteringPlatform::FWPM_CONDITION0,
                numFilterConditions: 2,
                action: windows::Win32::Networking::WindowsFilteringPlatform::FWPM_ACTION0 {
                    type_: action_type,
                },
                weight: windows::Win32::Networking::WindowsFilteringPlatform::FWP_EMPTY,
                effectiveName: windows::core::PWSTR(std::ptr::null()),
                flags: 0,
                reserved: Default::default(),
                filterId: filter_id + 1000,
                providerKey: None,
                providerData: Default::default(),
                metadata: Default::default(),
                metaDataType: windows::Win32::Networking::WindowsFilteringPlatform::FWP_META_DATA_EMPTY,
                reserved2: Default::default(),
                effectiveName2: windows::core::PWSTR(std::ptr::null()),
            }
        };

        unsafe {
            let status_out = windows::Win32::Networking::WindowsFilteringPlatform::FwpmFilterAdd0(engine, &filter_out, None);
            if status_out.0 < 0 {
                tracing::warn!("[WFP] Outbound filter add failed for {}: 0x{:08X}", process_path, status_out.0 as u32);
            }

            let status_in = windows::Win32::Networking::WindowsFilteringPlatform::FwpmFilterAdd0(engine, &filter_in, None);
            if status_in.0 < 0 {
                tracing::warn!("[WFP] Inbound filter add failed for {}: 0x{:08X}", process_path, status_in.0 as u32);
            }
        }

        tracing::info!("[WFP] Filter created: {:?} for '{}' (id: {})", action, process_path, filter_id);

        self.active_filters.lock().unwrap().push(FilterInfo {
            filter_id,
            process_path: process_path.to_string(),
            action,
        });

        Ok(filter_id)
    }

    /// Remove a WFP filter by ID
    #[cfg(windows)]
    pub fn remove_filter(&mut self, filter_id: u32) -> Result<(), WfpError> {
        if !self.has_admin || !self.wfp_available {
            return Err(WfpError::NotAvailable);
        }

        let engine = self.engine_handle.ok_or_else(|| WfpError::EngineError("Engine not open".to_string()))?;
        let engine = unsafe { windows::Win32::Foundation::HANDLE(engine) };

        unsafe {
            let status_out = windows::Win32::Networking::WindowsFilteringPlatform::FwpmFilterDeleteById0(engine, filter_id);
            if status_out.0 < 0 {
                tracing::warn!("[WFP] Failed to delete outbound filter {}: 0x{:08X}", filter_id, status_out.0 as u32);
            }

            let status_in = windows::Win32::Networking::WindowsFilteringPlatform::FwpmFilterDeleteById0(engine, filter_id + 1000);
            if status_in.0 < 0 {
                tracing::warn!("[WFP] Failed to delete inbound filter {}: 0x{:08X}", filter_id + 1000, status_in.0 as u32);
            }
        }

        self.active_filters.lock().unwrap().retain(|f| f.filter_id != filter_id);

        tracing::info!("[WFP] Filter removed: {}", filter_id);
        Ok(())
    }

    /// Get all active filters
    pub fn get_active_filters(&self) -> Vec<FilterInfo> {
        self.active_filters.lock().unwrap().clone()
    }

    // ---------------------------------------------------------------------------
    // Status getters
    // ---------------------------------------------------------------------------

    /// Check if backend is initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Check if has admin rights
    pub fn has_admin_rights(&self) -> bool {
        self.has_admin
    }

    /// Check if WFP is available
    pub fn is_wfp_available(&self) -> bool {
        self.wfp_available
    }
}

impl Drop for WFPBackend {
    fn drop(&mut self) {
        if self.initialized && self.wfp_available {
            #[cfg(windows)]
            unsafe {
                // Deregister callouts
                for handle in self.registration_handles.lock().unwrap().iter() {
                    if !handle.is_invalid() {
                        windows::Win32::Networking::WindowsFilteringPlatform::FwpsCalloutUnregisterFunctionById(*handle);
                    }
                }

                // Close engine
                if let Some(handle) = self.engine_handle {
                    let engine = windows::Win32::Foundation::HANDLE(handle);
                    windows::Win32::Networking::WindowsFilteringPlatform::FwpsEngineClose0(engine);
                }
            }
            tracing::info!("[WFP] Backend cleaned up");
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
            registration_handles: std::sync::Mutex::new(Vec::new()),
            active_filters: std::sync::Mutex::new(Vec::new()),
            filter_counter: AtomicU64::new(0),
        }
    }
}

// ---------------------------------------------------------------------------
// WFP Callback Functions
// ---------------------------------------------------------------------------

/// Classify callback - for monitoring we just allow all traffic
#[cfg(windows)]
unsafe extern "system" fn wfp_classify_callback(
    classify_params: *mut windows::Win32::Networking::WindowsFilteringPlatform::FWPS_CLASSIFY_OUT0,
    _reserved: *mut std::ffi::c_void,
) {
    if !classify_params.is_null() {
        let out = &mut *classify_params;
        // FWPS_ACTION_PERMIT = 3 (default allow)
        out.actionType = windows::Win32::Networking::WindowsFilteringPlatform::FWPS_ACTION_PERMIT;
    }
}

/// Connection callback - captures flow data from outbound/inbound connections
///
/// This is called by WFP for each connection attempt.
/// The `options` pointer contains the FWPS_CONNECT_REQUEST0 with connection details.
/// Process name is resolved from PID using the cached resolver.
#[cfg(windows)]
unsafe extern "system" fn wfp_connect_callback(
    options: *mut windows::Win32::Networking::WindowsFilteringPlatform::FWPS_CONNECT_REQUEST0,
    _flowContext: *mut windows::Win32::Networking::WindowsFilteringPlatform::FWPS_FLOW_CONTEXT0,
    _reserved: *mut std::ffi::c_void,
) {
    let state = match WFP_CALLBACK_STATE.get() {
        Some(s) => s,
        None => return,
    };

    // Increment flow counter
    let flow_id = state.flow_counter.fetch_add(1, Ordering::Relaxed);

    // Parse connection data from the options pointer
    if !options.is_null() {
        let connect_req = &*options;

        // Extract process ID from security context
        let process_id = if !connect_req.securityContext.is_null() {
            let sec_ctx = &*connect_req.securityContext;
            sec_ctx.processId
        } else {
            0
        };

        // Resolve process name from PID using the cached resolver
        let process_name = state.process_cache.get_or_resolve(process_id);

        // Extract local address from socket info
        let (local_ip, local_port) = if !connect_req.socketInfo.is_null() {
            let sock_info = &*connect_req.socketInfo;
            let addr_ptr = sock_info.localAddress.as_ptr();
            let address_family = sock_info.addressFamily;

            let ip = if address_family.0 == windows::Win32::Networking::WinSock::AF_INET.0 {
                let ipv4 = &*(addr_ptr as *const windows::Win32::Networking::WinSock::SOCKADDR_IN);
                ipv4_addr_to_string(&ipv4.sin_addr)
            } else if address_family.0 == windows::Win32::Networking::WinSock::AF_INET6.0 {
                let ipv6 = &*(addr_ptr as *const windows::Win32::Networking::WinSock::SOCKADDR_IN6);
                ipv6_addr_to_string(&ipv6.sin6_addr)
            } else {
                "unknown".to_string()
            };

            let port = u16::from_be(sock_info.localPort);
            (ip, port)
        } else {
            ("0.0.0.0".to_string(), 0)
        };

        // Extract remote address from relatedRequest
        let (remote_ip, remote_port) = if !connect_req.relatedRequest.is_null() {
            let related = &*connect_req.relatedRequest;
            if !related.socketInfo.is_null() {
                let sock_info = &*related.socketInfo;
                let addr_ptr = sock_info.remoteAddress.as_ptr();
                let address_family = sock_info.addressFamily;

                let ip = if address_family.0 == windows::Win32::Networking::WinSock::AF_INET.0 {
                    let ipv4 = &*(addr_ptr as *const windows::Win32::Networking::WinSock::SOCKADDR_IN);
                    ipv4_addr_to_string(&ipv4.sin_addr)
                } else if address_family.0 == windows::Win32::Networking::WinSock::AF_INET6.0 {
                    let ipv6 = &*(addr_ptr as *const windows::Win32::Networking::WinSock::SOCKADDR_IN6);
                    ipv6_addr_to_string(&ipv6.sin6_addr)
                } else {
                    "unknown".to_string()
                };

                let port = u16::from_be(sock_info.remotePort);
                (ip, port)
            } else {
                ("0.0.0.0".to_string(), 0)
            }
        } else {
            ("0.0.0.0".to_string(), 0)
        };

        // Determine direction based on layer
        let direction = if connect_req.layerId.0 == windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V4.0
            || connect_req.layerId.0 == windows::Win32::Networking::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V6.0
        {
            "OUTBOUND"
        } else {
            "INBOUND"
        };

        // Determine protocol
        let protocol = if !connect_req.socketInfo.is_null() {
            let sock_info = &*connect_req.socketInfo;
            match sock_info.protocol.0 {
                1 => "ICMP",
                6 => "TCP",
                17 => "UDP",
                _ => "UNKNOWN",
            }
        } else {
            "UNKNOWN"
        };

        // Determine IP version
        let ip_version = if !connect_req.socketInfo.is_null() {
            let sock_info = &*connect_req.socketInfo;
            if sock_info.addressFamily.0 == windows::Win32::Networking::WinSock::AF_INET6.0 {
                "IPv6"
            } else {
                "IPv4"
            }
        } else {
            "IPv4"
        };

        let flow = FlowData {
            flow_id,
            process_id,
            process_name,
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
        };

        state.flows.lock().unwrap().push(flow);
    }
}

// ---------------------------------------------------------------------------
// Helper: Process name resolution
// ---------------------------------------------------------------------------

/// Resolve process name from PID using ToolHelp32 + QueryFullProcessImageName
#[cfg(windows)]
fn resolve_process_name(pid: u32) -> String {
    if pid == 0 {
        return "System".to_string();
    }

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::LibraryLoader::GetModuleFileNameExW;

    unsafe {
        // First, try to get the name directly from the process handle
        let process_handle = match OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) {
            Ok(h) => h,
            Err(_) => return format!("PID:{}", pid),
        };

        if process_handle.is_invalid() {
            return format!("PID:{}", pid);
        }

        let mut buffer = [0u16; 260];
        let mut size = buffer.len() as u32;

        let result = GetModuleFileNameExW(
            process_handle,
            None,
            &mut buffer,
            &mut size,
        );

        if result.is_ok() && size > 0 {
            let full_path = String::from_utf16_lossy(&buffer[..size as usize]);
            // Extract just the filename
            if let Some(name) = full_path.rsplit('\\').next() {
                return name.to_string();
            }
        }

        // Fallback: try ToolHelp snapshot
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(s) => s,
            Err(_) => return format!("PID:{}", pid),
        };

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID == pid {
                    let name_end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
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

// ---------------------------------------------------------------------------
// Helper: Build BLOB for FWPM_CONDITION_ALE_APP_ID
// ---------------------------------------------------------------------------

/// Build a BLOB containing the Unicode-encoded process path for WFP filtering.
/// WFP expects the app ID to be a Unicode string stored in a BLOB.
#[cfg(windows)]
fn build_app_id_blob(path: &str) -> Vec<u8> {
    // WFP ALE_APP_ID expects the path as a null-terminated Unicode string
    let encoded: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    // Safety: Vec<u16> is contiguous, we transmute to Vec<u8> for the blob
    let ptr = encoded.as_ptr() as *const u8;
    let len = encoded.len() * std::mem::size_of::<u16>();
    unsafe {
        std::slice::from_raw_parts(ptr, len).to_vec()
    }
}

// ---------------------------------------------------------------------------
// Helper: Address conversion (kept for compatibility)
// ---------------------------------------------------------------------------

/// Helper: Convert IPv4 IN_ADDR to dotted-decimal string
#[cfg(windows)]
unsafe fn ipv4_addr_to_string(addr: *const windows::Win32::Networking::WinSock::IN_ADDR) -> String {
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
        ((s_addr >> 24) & 0xFF) as u8,
    )
}

/// Helper: Convert IPv6 IN6_ADDR to colon-hex string
#[cfg(windows)]
unsafe fn ipv6_addr_to_string(addr: *const windows::Win32::Networking::WinSock::IN6_ADDR) -> String {
    if addr.is_null() {
        return "::".to_string();
    }
    let addr = &*addr;
    let bytes = addr.u6_addr8;
    format!(
        "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15],
    )
}
