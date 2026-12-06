/// Native User-Mode Windows Filtering Platform (WFP) Firewall Driver.
///
/// Uses `fwpuclnt.dll` directly via `windows` crate — NO kernel driver/callout required!
/// Supports true kernel-enforced filtering by:
/// - Application executable (`FWPM_CONDITION_ALE_APP_ID` via `FwpmGetAppIdFromFileName0`)
/// - Single IPv4/IPv6 or CIDR subnet (`FWPM_CONDITION_IP_REMOTE_ADDRESS`)
/// - Remote port or port range (`FWPM_CONDITION_IP_REMOTE_PORT`)
/// - IP protocol (`FWPM_CONDITION_IP_PROTOCOL` — TCP/UDP/ICMP/ICMPv6)
/// - Direction (`Outbound` -> `ALE_AUTH_CONNECT_V4/V6`, `Inbound` -> `ALE_AUTH_RECV_ACCEPT_V4/V6`, `Both`)
/// - **Permanent rules**: `FWPM_FILTER_FLAG_PERSISTENT` on non-dynamic session (survives app close & reboot!)
/// - **Temporary rules**: non-persistent filters on a `FWPM_SESSION_FLAG_DYNAMIC` session (auto-cleaned on TTL expiry AND auto-reaped by Windows kernel if app terminates unexpectedly!)
/// - **Instant kill**: `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` terminates existing matching IPv4 TCP connections immediately.
use crate::core::firewall::{
    EnforcementScope, FirewallBackendSummary, InstalledRuleHandle, RuleEnforcementState,
};
use crate::core::process_info::resolve_matching_exe_paths;
use crate::core::rule_engine::{AccessRule, IpTarget};
use crate::dns_cache::strip_ipv6_scope;
use crate::platform::FirewallDriver;
use crate::types::{RuleAction, RuleDirection};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::ffi::OsStrExt;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Networking::WinSock::AF_INET;

/// Unique persistent provider GUID for RustyTrace.
pub const RUSTYTRACE_PROVIDER_GUID: GUID =
    GUID::from_u128(0x8a4d2c71_59e2_4b0d_9c3f_11e87a4b9001);

/// Unique persistent high-priority sublayer GUID for RustyTrace.
pub const RUSTYTRACE_SUBLAYER_GUID: GUID =
    GUID::from_u128(0x8a4d2c71_59e2_4b0d_9c3f_11e87a4b9002);

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS_U32: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND_U32: u32 = 0x8032_0003;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct WindowsWfpFirewall {
    elevated: bool,
    /// Non-dynamic session used for provider, sublayer, and PERMANENT persistent filters.
    persistent_engine: Option<isize>,
    /// Dynamic session used for TEMPORARY TTL filters (kernel auto-removes if process dies).
    dynamic_engine: Option<isize>,
    status_detail: String,
}

impl WindowsWfpFirewall {
    pub fn new() -> Self {
        let elevated = crate::winmanifest::is_elevated();
        Self {
            elevated,
            persistent_engine: None,
            dynamic_engine: None,
            status_detail: if elevated {
                "Initializing Windows Filtering Platform...".to_string()
            } else {
                "Run as Administrator to enable kernel WFP blocking".to_string()
            },
        }
    }

    fn open_session(dynamic: bool, name: &str) -> Result<HANDLE, String> {
        let mut name_w = to_wide_null(name);
        let mut desc_w = to_wide_null("RustyTrace Native WFP Firewall Session");
        let session = FWPM_SESSION0 {
            sessionKey: GUID::zeroed(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            txnWaitTimeoutInMSec: 5000,
            processId: 0,
            sid: std::ptr::null_mut(),
            username: PWSTR::null(),
            kernelMode: false.into(),
        };
        let mut handle = HANDLE(std::ptr::null_mut());
        let status = unsafe {
            FwpmEngineOpen0(
                None,
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        if status != 0 {
            Err(format!("FwpmEngineOpen0 failed: 0x{status:08X}"))
        } else {
            Ok(handle)
        }
    }

    fn ensure_provider_and_sublayer(engine: HANDLE) -> Result<(), String> {
        let mut prov_name = to_wide_null("RustyTrace Firewall");
        let mut prov_desc = to_wide_null("RustyTrace Per-App & Per-IP Network Control");
        let provider = FWPM_PROVIDER0 {
            providerKey: RUSTYTRACE_PROVIDER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(prov_name.as_mut_ptr()),
                description: PWSTR(prov_desc.as_mut_ptr()),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            providerData: FWP_BYTE_BLOB::default(),
            serviceName: PWSTR::null(),
        };
        let st = unsafe { FwpmProviderAdd0(engine, &provider, None) };
        if st != 0 && st != FWP_E_ALREADY_EXISTS_U32 {
            return Err(format!("FwpmProviderAdd0 failed: 0x{st:08X}"));
        }

        let mut sl_name = to_wide_null("RustyTrace Sublayer");
        let mut sl_desc = to_wide_null("High-priority RustyTrace rule enforcement sublayer");
        let mut prov_guid = RUSTYTRACE_PROVIDER_GUID;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: RUSTYTRACE_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sl_name.as_mut_ptr()),
                description: PWSTR(sl_desc.as_mut_ptr()),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut prov_guid,
            providerData: FWP_BYTE_BLOB::default(),
            weight: 0xFFFF,
        };
        let st = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
        if st != 0 && st != FWP_E_ALREADY_EXISTS_U32 {
            return Err(format!("FwpmSubLayerAdd0 failed: 0x{st:08X}"));
        }

        Ok(())
    }

    /// Install one concrete WFP filter in `layer_key`.
    #[allow(clippy::too_many_arguments)]
    fn add_single_filter(
        engine: HANDLE,
        rule: &AccessRule,
        layer_key: GUID,
        exe_path: Option<&str>,
        ip_target: Option<IpTarget>,
        persistent: bool,
    ) -> Result<u64, String> {
        let mut app_id_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        if let Some(path) = exe_path {
            let wide_path = to_wide_null(path);
            let st =
                unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut app_id_blob) };
            if st != 0 || app_id_blob.is_null() {
                return Err(format!(
                    "FwpmGetAppIdFromFileName0('{path}') failed: 0x{st:08X}"
                ));
            }
        }

        // Owned storage backing raw pointers inside `conditions` until `FwpmFilterAdd0` returns.
        #[allow(unused_assignments)]
        let mut v4_mask = FWP_V4_ADDR_AND_MASK::default();
        #[allow(unused_assignments)]
        let mut v6_mask = FWP_V6_ADDR_AND_MASK::default();
        #[allow(unused_assignments)]
        let mut port_range = FWP_RANGE0::default();
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(4);

        if !app_id_blob.is_null() {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: app_id_blob,
                    },
                },
            });
        }

        if let Some(target) = ip_target {
            match target {
                IpTarget::V4 { .. } => {
                    if let Some((addr, mask)) = target.v4_addr_and_mask() {
                        v4_mask = FWP_V4_ADDR_AND_MASK { addr, mask };
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V4_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v4AddrMask: &mut v4_mask,
                                },
                            },
                        });
                    }
                }
                IpTarget::V6 { .. } => {
                    if let Some((addr, prefix_len)) = target.v6_addr_and_prefix() {
                        v6_mask = FWP_V6_ADDR_AND_MASK {
                            addr,
                            prefixLength: prefix_len,
                        };
                        conditions.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_V6_ADDR_MASK,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    v6AddrMask: &mut v6_mask,
                                },
                            },
                        });
                    }
                }
            }
        }

        if let Some(proto_num) = rule.protocol.ip_proto_number() {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto_num },
                },
            });
        }

        if let Some(start_port) = rule.remote_port {
            let end_port = rule.remote_port_end.unwrap_or(start_port);
            if end_port > start_port {
                port_range = FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: start_port },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: end_port },
                    },
                };
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_RANGE,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            rangeValue: &mut port_range,
                        },
                    },
                });
            } else {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: start_port },
                    },
                });
            }
        }

        let mode_tag = if persistent { "PERM" } else { "TEMP" };
        let display_name = format!(
            "RustyTrace #{} [{}] {} {} -> {}",
            rule.rule_id,
            mode_tag,
            rule.action,
            rule.app_display(),
            ip_target
                .map(|t| t.to_canonical())
                .unwrap_or_else(|| "ALL".to_string())
        );
        let mut name_w = to_wide_null(&display_name);
        let mut desc_w = to_wide_null(if rule.note.is_empty() {
            "Managed by RustyTrace"
        } else {
            &rule.note
        });
        let mut prov_guid = RUSTYTRACE_PROVIDER_GUID;
        // Lower rule_id => higher priority weight (safe 64-bit range).
        let mut weight_val: u64 = 0x7FFF_FFFF_FFFF_0000u64.saturating_sub(rule.rule_id as u64);

        let action_type = match rule.action {
            RuleAction::Block => FWP_ACTION_BLOCK,
            RuleAction::Allow => FWP_ACTION_PERMIT,
        };

        let filter = FWPM_FILTER0 {
            filterKey: GUID::zeroed(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            flags: if persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAGS(0)
            },
            providerKey: &mut prov_guid,
            providerData: FWP_BYTE_BLOB::default(),
            layerKey: layer_key,
            subLayerKey: RUSTYTRACE_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight_val,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action_type,
                Anonymous: FWPM_ACTION0_0::default(),
            },
            Anonymous: FWPM_FILTER0_0::default(),
            reserved: std::ptr::null_mut(),
            filterId: 0,
            effectiveWeight: FWP_VALUE0::default(),
        };

        let mut filter_id: u64 = 0;
        let status = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id)) };

        if !app_id_blob.is_null() {
            let mut ptr = app_id_blob as *mut std::ffi::c_void;
            unsafe { FwpmFreeMemory0(&mut ptr) };
        }

        if status != 0 {
            Err(format!("FwpmFilterAdd0 failed: 0x{status:08X}"))
        } else {
            Ok(filter_id)
        }
    }

    /// Enumerate all currently installed WFP filter IDs inside `RUSTYTRACE_SUBLAYER_GUID`.
    pub fn list_rustytrace_filter_ids(engine: HANDLE) -> Result<Vec<(u64, String, bool)>, String> {
        let mut enum_handle = HANDLE(std::ptr::null_mut());
        let st = unsafe { FwpmFilterCreateEnumHandle0(engine, None, &mut enum_handle) };
        if st != 0 {
            return Err(format!("FwpmFilterCreateEnumHandle0 failed: 0x{st:08X}"));
        }

        let mut out = Vec::new();
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count: u32 = 0;
            let st = unsafe { FwpmFilterEnum0(engine, enum_handle, 128, &mut entries, &mut count) };
            if st != 0 || count == 0 || entries.is_null() {
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(entries, count as usize) };
            for &fptr in slice {
                if fptr.is_null() {
                    continue;
                }
                let f = unsafe { &*fptr };
                if f.subLayerKey == RUSTYTRACE_SUBLAYER_GUID {
                    let name = if !f.displayData.name.0.is_null() {
                        unsafe { f.displayData.name.to_string().unwrap_or_default() }
                    } else {
                        String::new()
                    };
                    let is_persistent = (f.flags.0 & FWPM_FILTER_FLAG_PERSISTENT.0) != 0;
                    out.push((f.filterId, name, is_persistent));
                }
            }
            let mut ptr = entries as *mut std::ffi::c_void;
            unsafe { FwpmFreeMemory0(&mut ptr) };
            if count < 128 {
                break;
            }
        }
        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
        }
        Ok(out)
    }
}

impl Default for WindowsWfpFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallDriver for WindowsWfpFirewall {
    fn initialize(&mut self) -> Result<String, String> {
        self.elevated = crate::winmanifest::is_elevated();
        if !self.elevated {
            self.status_detail =
                "Running without Administrator privileges (monitoring only; click Elevate for WFP blocking)"
                    .to_string();
            return Ok(self.status_detail.clone());
        }

        // Close any previously opened engine handles on re-initialization so handles never leak.
        if let Some(raw) = self.persistent_engine.take() {
            unsafe {
                let _ = FwpmEngineClose0(HANDLE(raw as *mut _));
            }
        }
        if let Some(raw) = self.dynamic_engine.take() {
            unsafe {
                let _ = FwpmEngineClose0(HANDLE(raw as *mut _));
            }
        }

        let p_engine = Self::open_session(false, "RustyTrace Persistent Session")?;
        if let Err(e) = Self::ensure_provider_and_sublayer(p_engine) {
            unsafe {
                let _ = FwpmEngineClose0(p_engine);
            }
            self.status_detail = e.clone();
            return Err(e);
        }

        let d_engine = match Self::open_session(true, "RustyTrace Dynamic Temp Session") {
            Ok(h) => h,
            Err(e) => {
                unsafe {
                    let _ = FwpmEngineClose0(p_engine);
                }
                self.status_detail = e.clone();
                return Err(e);
            }
        };
        self.persistent_engine = Some(p_engine.0 as isize);
        self.dynamic_engine = Some(d_engine.0 as isize);
        self.status_detail =
            "Windows Filtering Platform (WFP) active — kernel per-app & per-IP enforcement ready"
                .to_string();
        Ok(self.status_detail.clone())
    }

    fn summary(&self) -> FirewallBackendSummary {
        FirewallBackendSummary {
            backend_name: "Windows Filtering Platform (WFP)".to_string(),
            elevated: self.elevated,
            available: self.persistent_engine.is_some() && self.dynamic_engine.is_some(),
            per_app_supported: true,
            persistent_supported: true,
            active_kernel_filters: 0,
            status_detail: self.status_detail.clone(),
        }
    }

    fn apply_rule(
        &mut self,
        rule: &AccessRule,
        extra_domain_ips: &[IpAddr],
    ) -> Result<InstalledRuleHandle, String> {
        let persistent = !rule.temporary;
        let engine_raw = if persistent {
            self.persistent_engine
        } else {
            self.dynamic_engine
        }
        .ok_or_else(|| "WFP engine not initialized".to_string())?;
        let engine = HANDLE(engine_raw as *mut _);

        // Determine application paths
        let app_paths: Vec<Option<String>> = if rule.is_global_app() {
            vec![None]
        } else {
            let resolved = resolve_matching_exe_paths(&rule.process_path);
            if resolved.is_empty() {
                return Ok(InstalledRuleHandle {
                    state: Some(RuleEnforcementState::PendingAppPath {
                        hint: format!(
                            "Waiting to locate executable for '{}' (select full .exe path or launch app)",
                            rule.process_path
                        ),
                    }),
                    ..Default::default()
                });
            }
            resolved.into_iter().map(Some).collect()
        };

        // Validate IP target strictly so malformed rules.toml entries can never widen to * -> *.
        if rule.has_remote_ip() && rule.parsed_ip_target().is_none() {
            return Err(format!(
                "Invalid remote IP/CIDR target '{}'",
                rule.remote_ip.as_deref().unwrap_or("")
            ));
        }

        // Determine IP targets (`None` means match all IPv4 & IPv6 destinations for a specific app)
        let mut ip_targets: Vec<IpTarget> = Vec::new();
        if let Some(t) = rule.parsed_ip_target() {
            ip_targets.push(t);
        }
        for &ip in extra_domain_ips {
            let t = match ip {
                IpAddr::V4(v4) => IpTarget::V4 {
                    addr: v4,
                    prefix: 32,
                },
                IpAddr::V6(v6) => IpTarget::V6 {
                    addr: v6,
                    prefix: 128,
                },
            };
            if !ip_targets.contains(&t) {
                ip_targets.push(t);
            }
        }
        if rule.is_global_app()
            && ip_targets.is_empty()
            && rule.remote_port.is_none()
            && rule.protocol == crate::types::RuleProtocol::Any
        {
            return Err("Refusing to install an unrestricted global '* -> *' kernel filter".to_string());
        }

        let want_out = matches!(rule.direction, RuleDirection::Outbound | RuleDirection::Both);
        let want_in = matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both);

        let txn_status = unsafe { FwpmTransactionBegin0(engine, 0) };
        let in_txn = txn_status == 0;

        let mut filter_ids = Vec::new();
        let mut resolved_labels = Vec::new();

        let install_res: Result<(), String> = (|| {
            for exe_opt in &app_paths {
                let exe_ref = exe_opt.as_deref();
                if ip_targets.is_empty() {
                    if exe_ref.is_none()
                        && rule.remote_port.is_none()
                        && rule.protocol == crate::types::RuleProtocol::Any
                    {
                        return Err(
                            "Refusing to install a zero-condition global kernel filter".to_string()
                        );
                    }
                    // Match all traffic (both IPv4 & IPv6) for this application / port / protocol
                    let mut layers = Vec::new();
                    if want_out {
                        layers.push(FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                        layers.push(FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                    }
                    if want_in {
                        layers.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                        layers.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
                    }
                    for layer in layers {
                        let id = Self::add_single_filter(
                            engine, rule, layer, exe_ref, None, persistent,
                        )?;
                        filter_ids.push(id);
                    }
                    resolved_labels.push(
                        exe_ref
                            .map(|p| format!("{p} -> *"))
                            .unwrap_or_else(|| "* -> *".to_string()),
                    );
                } else {
                    for &target in &ip_targets {
                        let mut layers = Vec::new();
                        match target {
                            IpTarget::V4 { .. } => {
                                if want_out {
                                    layers.push(FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                                }
                                if want_in {
                                    layers.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                                }
                            }
                            IpTarget::V6 { .. } => {
                                if want_out {
                                    layers.push(FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                                }
                                if want_in {
                                    layers.push(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
                                }
                            }
                        }
                        for layer in layers {
                            let id = Self::add_single_filter(
                                engine,
                                rule,
                                layer,
                                exe_ref,
                                Some(target),
                                persistent,
                            )?;
                            filter_ids.push(id);
                        }
                        resolved_labels.push(target.to_canonical());
                    }
                }
            }
            Ok(())
        })();

        match install_res {
            Ok(()) => {
                if in_txn {
                    let cst = unsafe { FwpmTransactionCommit0(engine) };
                    if cst != 0 {
                        return Err(format!("FwpmTransactionCommit0 failed: 0x{cst:08X}"));
                    }
                }
            }
            Err(e) => {
                if in_txn {
                    unsafe {
                        let _ = FwpmTransactionAbort0(engine);
                    }
                } else {
                    for id in filter_ids {
                        unsafe {
                            let _ = FwpmFilterDeleteById0(engine, id);
                        }
                    }
                }
                return Err(e);
            }
        }

        let scope = if rule.is_global_app() {
            EnforcementScope::HostWideIp {
                reason: "Global rule (all applications)".to_string(),
            }
        } else {
            EnforcementScope::PerAppKernelWfp
        };

        Ok(InstalledRuleHandle {
            state: Some(RuleEnforcementState::Active {
                backend: "WFP".to_string(),
                scope,
                filter_count: filter_ids.len(),
                persistent,
                resolved_targets: resolved_labels,
            }),
            wfp_filter_ids: filter_ids,
            ..Default::default()
        })
    }

    fn remove_rule(&mut self, _rule_id: u32, handle: &InstalledRuleHandle) -> Result<(), String> {
        let p_eng = self.persistent_engine.map(|h| HANDLE(h as *mut _));
        let d_eng = self.dynamic_engine.map(|h| HANDLE(h as *mut _));
        let mut last_err = None;

        for &id in &handle.wfp_filter_ids {
            // Try persistent handle first; dynamic filters belong to dynamic session (also deletable via dynamic handle).
            let mut deleted = false;
            if let Some(eng) = d_eng {
                let st = unsafe { FwpmFilterDeleteById0(eng, id) };
                if st == 0 || st == FWP_E_FILTER_NOT_FOUND_U32 {
                    deleted = true;
                }
            }
            if !deleted {
                if let Some(eng) = p_eng {
                    let st = unsafe { FwpmFilterDeleteById0(eng, id) };
                    if st == 0 || st == FWP_E_FILTER_NOT_FOUND_U32 {
                        deleted = true;
                    } else {
                        last_err = Some(format!("FwpmFilterDeleteById0({id}) failed: 0x{st:08X}"));
                    }
                }
            }
            let _ = deleted;
        }

        if let Some(err) = last_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn purge_all_rustytrace_filters(&mut self) -> Result<usize, String> {
        let Some(p_raw) = self.persistent_engine else {
            return Ok(0);
        };
        let p_eng = HANDLE(p_raw as *mut _);
        let d_eng = self.dynamic_engine.map(|h| HANDLE(h as *mut _));

        let filters = Self::list_rustytrace_filter_ids(p_eng)?;
        let mut removed = 0usize;
        for (id, _name, is_persistent) in filters {
            let st = if is_persistent {
                unsafe { FwpmFilterDeleteById0(p_eng, id) }
            } else if let Some(de) = d_eng {
                let s = unsafe { FwpmFilterDeleteById0(de, id) };
                if s != 0 {
                    unsafe { FwpmFilterDeleteById0(p_eng, id) }
                } else {
                    s
                }
            } else {
                unsafe { FwpmFilterDeleteById0(p_eng, id) }
            };
            if st == 0 {
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn count_installed_filters(&self) -> Result<usize, String> {
        let Some(p_raw) = self.persistent_engine else {
            return Ok(0);
        };
        Ok(Self::list_rustytrace_filter_ids(HANDLE(p_raw as *mut _))?.len())
    }

    fn kill_matching_connections(&self, rule: &AccessRule) -> usize {
        if !self.elevated {
            return 0;
        }
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let mut size = 0u32;
        let mut buf: Vec<u64> = Vec::new();
        let mut ok = false;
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
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if st == 0 {
                ok = !buf.is_empty();
                break;
            }
            if st == ERROR_INSUFFICIENT_BUFFER && size > 0 {
                let words = (size as usize + 1024).div_ceil(std::mem::size_of::<u64>());
                buf.resize(words, 0);
                size = (buf.len() * std::mem::size_of::<u64>()) as u32;
                continue;
            }
            return 0;
        }
        if !ok {
            return 0;
        }
        let byte_len = buf.len() * std::mem::size_of::<u64>();
        if byte_len < 4 {
            return 0;
        }
        let raw = buf.as_ptr() as *const u8;
        let num_entries = unsafe { u32::from_ne_bytes(*(raw as *const [u8; 4])) } as usize;
        let row_off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_sz = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let max_rows = byte_len.saturating_sub(row_off) / row_sz.max(1);
        let rows = unsafe {
            std::slice::from_raw_parts(
                raw.add(row_off) as *const MIB_TCPROW_OWNER_PID,
                num_entries.min(max_rows),
            )
        };

        let procs: std::collections::HashMap<u32, (String, String)> =
            crate::core::process_info::enumerate_processes()
                .into_iter()
                .map(|p| (p.pid, (p.name, p.path)))
                .collect();

        let mut killed = 0usize;
        for row in rows {
            if row.dwState != MIB_TCP_STATE_ESTAB.0 as u32 {
                continue;
            }
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string();
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            let (pname, ppath) = procs
                .get(&row.dwOwningPid)
                .cloned()
                .unwrap_or_default();
            let dom = crate::dns_cache::get_dns_name(&remote_ip);
            let q = crate::core::rule_engine::FlowQuery {
                process_name: &pname,
                process_path: &ppath,
                remote_ip: &remote_ip,
                remote_port,
                remote_domain: dom.as_deref(),
                protocol: crate::types::ProtocolType::Tcp,
                direction: crate::platform::infer_direction(local_port, remote_port),
            };
            if rule.matches_flow(&q)
                && self
                    .kill_single_tcp(&local_ip, local_port, &remote_ip, remote_port)
                    .is_ok()
            {
                killed += 1;
            }
        }
        killed
    }

    fn kill_single_tcp(
        &self,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Result<(), String> {
        if !self.elevated {
            return Err("Administrator privileges required to terminate TCP connections".to_string());
        }
        let l_ip: Ipv4Addr = strip_ipv6_scope(local_ip)
            .parse()
            .map_err(|_| "Windows SetTcpEntry supports terminating IPv4 TCP sockets only".to_string())?;
        let r_ip: Ipv4Addr = strip_ipv6_scope(remote_ip)
            .parse()
            .map_err(|_| "Windows SetTcpEntry supports terminating IPv4 TCP sockets only".to_string())?;
        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32,
            },
            dwLocalAddr: u32::from_ne_bytes(l_ip.octets()),
            dwLocalPort: u32::from(local_port.to_be()),
            dwRemoteAddr: u32::from_ne_bytes(r_ip.octets()),
            dwRemotePort: u32::from(remote_port.to_be()),
        };
        let st = unsafe { SetTcpEntry(&row) };
        if st == 0 {
            Ok(())
        } else {
            Err(format!("SetTcpEntry failed with Win32 error {st}"))
        }
    }
}

impl Drop for WindowsWfpFirewall {
    fn drop(&mut self) {
        if let Some(raw) = self.dynamic_engine.take() {
            unsafe {
                let _ = FwpmEngineClose0(HANDLE(raw as *mut _));
            }
        }
        if let Some(raw) = self.persistent_engine.take() {
            unsafe {
                let _ = FwpmEngineClose0(HANDLE(raw as *mut _));
            }
        }
    }
}

/// Standalone CLI helper (`--cleanup-firewall`) to purge every RustyTrace WFP filter.
pub fn cleanup_all_wfp_filters_cli() -> Result<usize, String> {
    let mut fw = WindowsWfpFirewall::new();
    if !fw.elevated {
        return Err("Administrator privileges required to clean up WFP filters.".to_string());
    }
    fw.initialize()?;
    fw.purge_all_rustytrace_filters()
}
