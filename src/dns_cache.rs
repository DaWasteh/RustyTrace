/// Cross-Platform DNS Name Resolution, Reverse DNS Cache & Provider Classification
///
/// Windows DNS cache inspiration credited to freak288's NetWatch-Map (`refresh_windows_dns_name_cache`).
/// Upgraded with:
/// - Zero-flash Windows hidden `ipconfig /displaydns` (`CREATE_NO_WINDOW`)
/// - Linux `/etc/hosts` + `resolvectl` cache support
/// - Background non-blocking reverse DNS (PTR) worker pool
/// - Rich offline IP range -> Cloud/CDN/Provider classification (works completely offline!)
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Priority tokens for ranking DNS names (inspired by NetWatch-Map)
const DNS_NAME_PRIORITY_TOKENS: &[&str] = &[
    // Video/Streaming
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "youtu.be",
    "youtubei.googleapis.com",
    "ttvnw.net",
    "twitch.tv",
    "twitchcdn.net",
    "jtvnw.net",
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "nflxso.net",
    "nflxext.com",
    "tiktokcdn.com",
    "tiktokv.com",
    "tiktok.com",
    "byteoversea.com",
    "ibyteimg.com",
    "muscdn.com",
    "disneyplus.com",
    "disneystreaming.com",
    "bamgrid.com",
    "primevideo.com",
    "amazonvideo.com",
    "media-amazon.com",
    "hbomax.com",
    "max.com",
    "hbo.com",
    "hulu.com",
    "hulustream.com",
    "peacocktv.com",
    "paramountplus.com",
    "pluto.tv",
    "crunchyroll.com",
    "vimeo.com",
    "vimeocdn.com",
    "dailymotion.com",
    "kick.com",
    "rumble.com",
    "streamable.com",
    // Social / Messaging
    "fbcdn.net",
    "facebook.com",
    "instagram.com",
    "cdninstagram.com",
    "whatsapp.net",
    "video.twimg.com",
    "twimg.com",
    "twitter.com",
    "x.com",
    "redditmedia.com",
    "redditstatic.com",
    "reddit.com",
    "redd.it",
    "telegram.org",
    "signal.org",
    // Gaming
    "discordapp.net",
    "discord.com",
    "discord.gg",
    "discordcdn.com",
    "steamcontent.com",
    "steamstatic.com",
    "steampowered.com",
    "epicgames.com",
    "riotgames.com",
    "battle.net",
    "akamaihd.net",
    "akamaized.net",
    "edgesuite.net",
    "edgekey.net",
    "akadns.net",
    // Dev & Cloud
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "crates.io",
    "npmjs.org",
    "pypi.org",
    "docker.io",
    // Music
    "spotify.com",
    "scdn.co",
    // Cloud/CDN
    "cloudflarestream.com",
    "cloudfront.net",
    "cloudflare.com",
    "cdnjs.cloudflare.com",
    "azureedge.net",
    "trafficmanager.net",
    "msecnd.net",
    "fastly.net",
    "fastlylb.net",
    "cdn77.org",
    "b-cdn.net",
    "bunnycdn.com",
    "bunny.net",
    "jsdelivr.net",
    "unpkg.com",
    "wp.com",
    // General CDN patterns
    "cdn",
    "hls",
    "dash",
    "m3u8",
    "mpd",
    "video",
    "stream",
    "media",
    "vod",
    "live",
];

/// Browser process names that commonly use DoH/DoT
const BROWSER_PROCESS_NAMES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "zen.exe",
    "waterfox.exe",
    "librewolf.exe",
    "browser.exe",
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "msedge",
    "microsoft-edge",
    "firefox",
    "firefox-bin",
    "brave",
    "brave-browser",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "librewolf",
    "safari",
];

/// Metadata per cached IP: (ttl_secs, record_type)
static DNS_IP_META: LazyLock<RwLock<HashMap<String, (Option<u32>, &'static str)>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Timestamped offline observation log of newly discovered `(timestamp_ms, ip, domain, record_type)` mappings.
static DNS_OBSERVATION_LOG: LazyLock<Mutex<(VecDeque<DnsObservation>, HashSet<(String, String)>)>> =
    LazyLock::new(|| Mutex::new((VecDeque::with_capacity(256), HashSet::new())));

#[derive(Debug, Clone)]
pub struct DnsObservation {
    pub timestamp_ms: u64,
    pub ip: String,
    pub domain: String,
    pub record_type: &'static str,
    pub provider: String,
}

/// Cached DNS name mappings: IP -> list of (name, rank)
static DNS_NAME_CACHE: LazyLock<RwLock<HashMap<String, Vec<(String, u32)>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Reverse mapping: lowercase domain -> resolved IPs
static DOMAIN_TO_IPS_CACHE: LazyLock<RwLock<HashMap<String, Vec<String>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Reverse DNS (PTR) cache: IP -> Option<hostname>
static REVERSE_DNS_CACHE: LazyLock<RwLock<HashMap<String, Option<String>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Pending IPs queued for background reverse DNS resolution
static REVERSE_DNS_QUEUE: LazyLock<Mutex<(VecDeque<String>, HashSet<String>)>> =
    LazyLock::new(|| Mutex::new((VecDeque::new(), HashSet::new())));

static REVERSE_WORKER_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Last time the OS DNS cache was refreshed
static DNS_CACHE_LAST_REFRESH: LazyLock<Mutex<Option<Instant>>> =
    LazyLock::new(|| Mutex::new(None));

/// Refresh interval for DNS cache
const DNS_CACHE_REFRESH_INTERVAL: Duration = Duration::from_secs(4);

/// Snapshot entry for the DNS Cache Browser UI
#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub ip: String,
    pub primary_domain: String,
    pub all_domains: Vec<String>,
    pub provider: String,
    pub source: &'static str,
    pub record_type: &'static str,
    pub ttl_secs: Option<u32>,
}

/// Rank a DNS name by priority (lower = higher priority)
fn rank_dns_name(name: &str) -> u32 {
    let lowered = name.to_lowercase();
    for (index, token) in DNS_NAME_PRIORITY_TOKENS.iter().enumerate() {
        if lowered.contains(*token) {
            return index as u32;
        }
    }
    1000 + lowered.len() as u32
}

/// Ensure background reverse DNS worker threads are running.
pub fn ensure_reverse_dns_worker() {
    if REVERSE_WORKER_STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // Spawn 2 lightweight worker threads so slow PTR lookups never stall telemetry or UI.
    for idx in 0..2 {
        let _ = std::thread::Builder::new()
            .name(format!("rt-rdns-{idx}"))
            .spawn(|| loop {
                let next_ip = {
                    let mut q = REVERSE_DNS_QUEUE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    q.0.pop_front()
                };
                match next_ip {
                    Some(ip_str) => {
                        if let Some(resolved) = perform_ptr_lookup_cacheable(&ip_str) {
                            let mut cache = REVERSE_DNS_CACHE
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            if cache.len() > 8192 {
                                cache.clear();
                            }
                            cache.insert(ip_str.clone(), resolved);
                        }
                        let mut q = REVERSE_DNS_QUEUE
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        q.1.remove(&ip_str);
                    }
                    None => std::thread::sleep(Duration::from_millis(200)),
                }
            });
    }
}

/// Enqueue an IP address for non-blocking background reverse DNS resolution.
pub fn enqueue_reverse_dns(ip: &str) {
    let clean = strip_ipv6_scope(ip);
    if clean.is_empty() || is_special_non_routable_for_rdns(clean) {
        return;
    }
    if REVERSE_DNS_CACHE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(clean)
    {
        return;
    }
    ensure_reverse_dns_worker();
    let mut q = REVERSE_DNS_QUEUE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if q.0.len() < 256 && q.1.insert(clean.to_string()) {
        q.0.push_back(clean.to_string());
    }
}

fn is_special_non_routable_for_rdns(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast()
        }
        Ok(IpAddr::V6(v6)) => v6.is_unspecified() || v6.is_loopback() || v6.is_multicast(),
        Err(_) => true,
    }
}

#[cfg(windows)]
fn ensure_winsock_initialized() -> bool {
    use std::sync::OnceLock;
    use windows::Win32::Networking::WinSock::{WSAStartup, WSADATA};
    static WSA_OK: OnceLock<bool> = OnceLock::new();
    *WSA_OK.get_or_init(|| unsafe {
        let mut data = WSADATA::default();
        WSAStartup(0x0202, &mut data) == 0
    })
}

/// Returns `Some(result)` when the PTR result may be cached, or `None` on transient init failure.
#[cfg(windows)]
fn perform_ptr_lookup_cacheable(ip_str: &str) -> Option<Option<String>> {
    use windows::Win32::Networking::WinSock::{
        getnameinfo, socklen_t, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
        NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, WSANOTINITIALISED,
        WSATRY_AGAIN,
    };

    if !ensure_winsock_initialized() {
        return None;
    }
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return Some(None);
    };
    let mut host_buf = [0u8; 256];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(v4.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                getnameinfo(
                    &sa as *const SOCKADDR_IN as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN>() as i32),
                    Some(&mut host_buf),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
            IpAddr::V6(v6) => {
                let sa = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: v6.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                };
                getnameinfo(
                    &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                    socklen_t(std::mem::size_of::<SOCKADDR_IN6>() as i32),
                    Some(&mut host_buf),
                    None,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc == WSANOTINITIALISED.0 || rc == WSATRY_AGAIN.0 {
        return None;
    }
    if rc != 0 {
        return Some(None);
    }
    let nul = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
    let name = String::from_utf8_lossy(&host_buf[..nul])
        .trim()
        .trim_end_matches('.')
        .to_lowercase();
    if name.is_empty() || name == ip_str {
        Some(None)
    } else {
        Some(Some(name))
    }
}

#[cfg(unix)]
fn perform_ptr_lookup_cacheable(ip_str: &str) -> Option<Option<String>> {
    Some(perform_ptr_lookup(ip_str))
}

#[cfg(unix)]
fn perform_ptr_lookup(ip_str: &str) -> Option<String> {
    let ip: IpAddr = ip_str.parse().ok()?;
    let mut host_buf = [0 as libc::c_char; 256];
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                libc::getnameinfo(
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(host_buf.as_ptr()) };
    let name = cstr
        .to_string_lossy()
        .trim()
        .trim_end_matches('.')
        .to_lowercase();
    if name.is_empty() || name == ip_str {
        None
    } else {
        Some(name)
    }
}

#[cfg(not(any(windows, unix)))]
fn perform_ptr_lookup(_ip_str: &str) -> Option<String> {
    None
}

/// Refresh the OS DNS name cache safely (rate-limited, never spawns visible console windows).
pub fn refresh_dns_cache() {
    {
        let last_refresh = DNS_CACHE_LAST_REFRESH
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(t) = *last_refresh {
            if t.elapsed() < DNS_CACHE_REFRESH_INTERVAL {
                return;
            }
        }
    }

    let mut ip_to_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut ip_meta: HashMap<String, (Option<u32>, &'static str)> = HashMap::new();

    #[cfg(windows)]
    {
        parse_windows_hosts_file(&mut ip_to_names);
        for ip in ip_to_names.keys() {
            ip_meta.entry(ip.clone()).or_insert((None, "HOSTS"));
        }
        parse_windows_displaydns_with_meta(&mut ip_to_names, &mut ip_meta);
    }

    #[cfg(unix)]
    {
        parse_unix_hosts_file(&mut ip_to_names);
        for ip in ip_to_names.keys() {
            ip_meta.entry(ip.clone()).or_insert((None, "HOSTS"));
        }
        #[cfg(target_os = "linux")]
        parse_linux_resolvectl(&mut ip_to_names, &mut ip_meta);
    }

    let mut domain_to_ips: HashMap<String, Vec<String>> = HashMap::new();
    let mut ranked_cache: HashMap<String, Vec<(String, u32)>> = HashMap::new();

    for (ip, mut names) in ip_to_names {
        names.sort();
        names.dedup();
        for name in &names {
            let entry = domain_to_ips.entry(name.clone()).or_default();
            if !entry.contains(&ip) {
                entry.push(ip.clone());
            }
        }
        let mut ranked: Vec<(String, u32)> = names
            .into_iter()
            .map(|name| {
                let r = rank_dns_name(&name);
                (name, r)
            })
            .collect();
        ranked.sort_by_key(|(_, r)| *r);
        ranked_cache.insert(ip, ranked);
    }

    // Record newly observed primary (ip, domain) mappings in the offline observation log.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(mut obs) = DNS_OBSERVATION_LOG.lock() {
        for (ip, ranked) in &ranked_cache {
            if let Some((primary, _)) = ranked.first() {
                if obs.1.len() > 8192 {
                    obs.1.clear();
                }
                if obs.1.insert((ip.clone(), primary.clone())) {
                    let rtype = ip_meta
                        .get(ip)
                        .map(|m| m.1)
                        .unwrap_or_else(|| if ip.contains(':') { "AAAA" } else { "A" });
                    obs.0.push_front(DnsObservation {
                        timestamp_ms: now_ms,
                        ip: ip.clone(),
                        domain: primary.clone(),
                        record_type: rtype,
                        provider: infer_provider_from_ip(ip).unwrap_or("External").to_string(),
                    });
                    if obs.0.len() > 1000 {
                        obs.0.pop_back();
                    }
                }
            }
        }
    }

    // Merge into cache instead of discarding recently seen entries abruptly (cap at 16k).
    {
        let mut cache = DNS_NAME_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() > 16_384 {
            cache.clear();
        }
        for (ip, ranked) in ranked_cache {
            cache.insert(ip, ranked);
        }
    }
    {
        let mut meta = DNS_IP_META.write().unwrap_or_else(|e| e.into_inner());
        if meta.len() > 16_384 {
            meta.clear();
        }
        for (ip, m) in ip_meta {
            meta.insert(ip, m);
        }
    }
    {
        let mut dcache = DOMAIN_TO_IPS_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if dcache.len() > 16_384 {
            dcache.clear();
        }
        for (dom, ips) in domain_to_ips {
            let entry = dcache.entry(dom).or_default();
            for ip in ips {
                if !entry.contains(&ip) {
                    entry.push(ip);
                }
            }
        }
    }

    *DNS_CACHE_LAST_REFRESH
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

#[cfg(windows)]
fn parse_windows_hosts_file(ip_to_names: &mut HashMap<String, Vec<String>>) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let path = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    if let Ok(content) = std::fs::read_to_string(path) {
        parse_hosts_content(&content, ip_to_names);
    }
}

#[cfg(unix)]
fn parse_unix_hosts_file(ip_to_names: &mut HashMap<String, Vec<String>>) {
    if let Ok(content) = std::fs::read_to_string("/etc/hosts") {
        parse_hosts_content(&content, ip_to_names);
    }
}

fn parse_hosts_content(content: &str, ip_to_names: &mut HashMap<String, Vec<String>>) {
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(ip_tok) = parts.next() else { continue };
        let Ok(ip) = ip_tok.parse::<IpAddr>() else {
            continue;
        };
        let ip_str = ip.to_string();
        for host in parts {
            let h = host.trim().trim_end_matches('.').to_lowercase();
            if !h.is_empty() {
                ip_to_names.entry(ip_str.clone()).or_default().push(h);
            }
        }
    }
}

/// Decode Windows console output using the system OEM codepage (`CP_OEMCP`) so localized
/// German/French/European labels (e.g. `Gültigkeitsdauer`, `Durée de vie`) survive intact.
#[cfg(windows)]
fn decode_windows_oem(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    const CP_OEMCP: u32 = 1;
    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }
    let len_i32 = bytes.len().min(i32::MAX as usize) as i32;
    let needed = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len_i32, std::ptr::null_mut(), 0)
    };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(
            CP_OEMCP,
            0,
            bytes.as_ptr(),
            len_i32,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

#[cfg(windows)]
fn parse_windows_displaydns_with_meta(
    ip_to_names: &mut HashMap<String, Vec<String>>,
    ip_meta: &mut HashMap<String, (Option<u32>, &'static str)>,
) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ipconfig_exe = crate::platform::windows_system32_exe("ipconfig.exe");
    let output = match std::process::Command::new(ipconfig_exe)
        .args(["/displaydns"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => decode_windows_oem(&out.stdout),
        _ => return,
    };

    parse_displaydns_output_with_meta(&output, ip_to_names, ip_meta);
}

#[cfg(target_os = "linux")]
fn parse_linux_resolvectl(
    ip_to_names: &mut HashMap<String, Vec<String>>,
    ip_meta: &mut HashMap<String, (Option<u32>, &'static str)>,
) {
    let out = match std::process::Command::new("resolvectl")
        .args(["show-cache"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return,
    };
    parse_resolvectl_output(&out, ip_to_names, ip_meta);
}

/// Parse `resolvectl show-cache` lines (`domain IN A|AAAA|CNAME target`) with CNAME propagation.
pub fn parse_resolvectl_output(
    output: &str,
    ip_to_names: &mut HashMap<String, Vec<String>>,
    ip_meta: &mut HashMap<String, (Option<u32>, &'static str)>,
) {
    let mut cname_to_aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut direct_records: Vec<(String, String, &'static str)> = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[1].eq_ignore_ascii_case("IN") {
            continue;
        }
        let owner = parts[0].trim_end_matches('.').to_lowercase();
        let rtype = parts[2].to_ascii_uppercase();
        let target = parts[3].trim_end_matches('.').to_lowercase();
        if owner.is_empty() || target.is_empty() {
            continue;
        }
        match rtype.as_str() {
            "CNAME" => {
                cname_to_aliases.entry(target).or_default().push(owner);
            }
            "A" => {
                if target.parse::<Ipv4Addr>().is_ok() {
                    direct_records.push((target, owner, "A"));
                }
            }
            "AAAA" => {
                let clean = strip_ipv6_scope(&target);
                if clean.parse::<Ipv6Addr>().is_ok() {
                    direct_records.push((clean.to_string(), owner, "AAAA"));
                }
            }
            _ => {}
        }
    }
    for (ip, owner, rtype) in direct_records {
        let mut all = collect_cname_chain(&owner, &cname_to_aliases);
        all.push(owner);
        ip_to_names.entry(ip.clone()).or_default().extend(all);
        ip_meta.entry(ip).or_insert((None, rtype));
    }
}

fn collect_cname_chain(
    canonical: &str,
    target_to_aliases: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(canonical.to_string());
    queue.push_back(canonical.to_string());
    while let Some(cur) = queue.pop_front() {
        if out.len() >= 16 {
            break;
        }
        if let Some(aliases) = target_to_aliases.get(&cur) {
            for a in aliases {
                if visited.insert(a.clone()) {
                    out.push(a.clone());
                    queue.push_back(a.clone());
                }
            }
        }
    }
    out
}

/// Parse `ipconfig /displaydns` output (English, German & French locales, with CNAME propagation).
pub fn parse_displaydns_output(output: &str, ip_to_names: &mut HashMap<String, Vec<String>>) {
    let mut meta = HashMap::new();
    parse_displaydns_output_with_meta(output, ip_to_names, &mut meta);
}

/// Parse `ipconfig /displaydns` output capturing TTL, record type (`A`/`AAAA`), and CNAME alias chains.
pub fn parse_displaydns_output_with_meta(
    output: &str,
    ip_to_names: &mut HashMap<String, Vec<String>>,
    ip_meta: &mut HashMap<String, (Option<u32>, &'static str)>,
) {
    let mut current_name = String::new();
    let mut current_ttl: Option<u32> = None;
    let mut current_rtype: Option<u16> = None;
    let mut cname_to_aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut pending_ips: Vec<(String, String, Option<u32>, &'static str)> = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || !line.contains(':') {
            continue;
        }
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let label_norm: String = label
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect();
        let value_clean = value.trim().trim_end_matches('.').to_lowercase();
        if value_clean.is_empty() {
            continue;
        }

        if label_norm == "recordname"
            || label_norm == "eintragsname"
            || label_norm == "nomdenregistrement"
        {
            current_name = value_clean;
            current_ttl = None;
            current_rtype = None;
            continue;
        }

        if current_name.is_empty() {
            continue;
        }

        if label_norm == "recordtype"
            || label_norm == "eintragstyp"
            || label_norm == "typedenregistrement"
        {
            current_rtype = value_clean.parse::<u16>().ok();
            continue;
        }

        if label_norm == "timetolive"
            || label_norm == "gültigkeitsdauer"
            || label_norm == "gultigkeitsdauer"
            || label_norm == "duréedevie"
            || label_norm == "dureedevie"
        {
            current_ttl = value_clean.parse::<u32>().ok();
            continue;
        }

        if label_norm.contains("cname") || current_rtype == Some(5) {
            if !value_clean.contains(' ')
                && value_clean.contains('.')
                && value_clean != current_name
                && extract_ips(&value_clean).is_empty()
            {
                cname_to_aliases
                    .entry(value_clean)
                    .or_default()
                    .push(current_name.clone());
                continue;
            }
        }

        // Only collect A / AAAA record values (not TTL/Section numbers)
        for candidate in extract_ips(&value_clean) {
            let rtype = if candidate.contains(':') { "AAAA" } else { "A" };
            pending_ips.push((candidate, current_name.clone(), current_ttl, rtype));
        }
    }

    for (ip, owner, ttl, rtype) in pending_ips {
        let mut names = collect_cname_chain(&owner, &cname_to_aliases);
        names.push(owner);
        ip_to_names.entry(ip.clone()).or_default().extend(names);
        ip_meta
            .entry(ip)
            .and_modify(|e| {
                if let Some(t) = ttl {
                    e.0 = Some(e.0.map_or(t, |prev| prev.max(t)));
                }
                if e.1 == "HOSTS" {
                    // Preserve HOSTS tag when explicitly overridden
                } else {
                    e.1 = rtype;
                }
            })
            .or_insert((ttl, rtype));
    }
}

/// Extract valid IPv4/IPv6 addresses from a string.
pub fn extract_ips(s: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for candidate in s.split_whitespace() {
        let trimmed = candidate.trim_matches(|c| c == '[' || c == ']' || c == ',' || c == ';');
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            ips.push(ip.to_string());
            continue;
        }
        if trimmed.contains(':') && trimmed.chars().filter(|c| *c == ':').count() >= 2 {
            let clean = strip_ipv6_scope(trimmed);
            if let Ok(ip) = clean.parse::<Ipv6Addr>() {
                ips.push(ip.to_string());
            }
        }
    }
    ips
}

/// Strip IPv6 zone index (`fe80::1%12` -> `fe80::1`).
#[inline]
pub fn strip_ipv6_scope(ip: &str) -> &str {
    ip.split('%').next().unwrap_or(ip)
}

/// Resolve a domain pattern to known IP addresses:
/// - `/regex/flags`: matches cached DNS domains only (offline, never queries OS resolver)
/// - `=exact.com`: strict exact match in cache + OS resolver lookup
/// - `*.wild.com`: strict subdomain match in cache (does not block bare apex domain)
/// - `example.com`: suffix match (exact + subdomains) in cache + OS resolver lookup
pub fn resolve_domain_ips(domain: &str) -> Vec<IpAddr> {
    let raw = domain.trim();
    if raw.is_empty() {
        return Vec::new();
    }

    let mut out: Vec<IpAddr> = Vec::new();
    let mut push_unique = |ip: IpAddr| {
        if !out.contains(&ip) {
            out.push(ip);
        }
    };

    if let Some((body, _)) = crate::suffix_trie::parse_regex_literal(raw) {
        if let Ok(re) = regex::Regex::new(&format!("(?i){body}")) {
            if let Ok(dcache) = DOMAIN_TO_IPS_CACHE.read() {
                for (dom, ips) in dcache.iter() {
                    if re.is_match(dom) {
                        for ip_s in ips {
                            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                                push_unique(ip);
                            }
                        }
                    }
                }
            }
        }
        return out;
    }
    if raw.starts_with('/') {
        return out;
    }

    let (is_exact, is_wildcard, stripped) = if let Some(rest) = raw.strip_prefix('=') {
        (true, false, rest)
    } else if let Some(rest) = raw.strip_prefix("*.") {
        (false, true, rest)
    } else {
        (false, false, raw)
    };
    let clean = stripped.trim().trim_matches('.').to_lowercase();
    if clean.is_empty() {
        return out;
    }
    let dot_suffix = format!(".{clean}");

    // 1. Check cached DNS entries according to pattern semantics
    if let Ok(dcache) = DOMAIN_TO_IPS_CACHE.read() {
        for (dom, ips) in dcache.iter() {
            let matched = if is_exact {
                dom == &clean
            } else if is_wildcard {
                dom.ends_with(&dot_suffix)
            } else {
                dom == &clean || dom.ends_with(&dot_suffix)
            };
            if matched {
                for ip_s in ips {
                    if let Ok(ip) = ip_s.parse::<IpAddr>() {
                        push_unique(ip);
                    }
                }
            }
        }
    }

    // 2. Ask OS resolver for exact/suffix rules (skip bare apex resolution for strict `*.` wildcards)
    if !is_wildcard {
        if let Ok(addrs) = (clean.as_str(), 0u16).to_socket_addrs() {
            for sa in addrs {
                let ip = match sa {
                    SocketAddr::V4(v4) => IpAddr::V4(*v4.ip()),
                    SocketAddr::V6(v6) => IpAddr::V6(*v6.ip()),
                };
                push_unique(ip);
            }
        }
    }

    out
}

/// Get the best DNS name for an IP address (forward cache first, then reverse PTR cache).
pub fn get_dns_name(ip: &str) -> Option<String> {
    let clean = strip_ipv6_scope(ip);
    if let Ok(cache) = DNS_NAME_CACHE.read() {
        if let Some(entries) = cache.get(clean) {
            if let Some((best, _)) = entries.iter().min_by_key(|(_, rank)| *rank) {
                return Some(best.clone());
            }
        }
    }
    if let Ok(rcache) = REVERSE_DNS_CACHE.read() {
        if let Some(Some(host)) = rcache.get(clean) {
            return Some(host.clone());
        }
    }
    None
}

/// Return all cached forward/PTR hostnames for `ip` (ordered best priority first).
pub fn get_all_dns_names(ip: &str) -> Vec<String> {
    let clean = strip_ipv6_scope(ip);
    let mut out = Vec::new();
    if let Ok(cache) = DNS_NAME_CACHE.read() {
        if let Some(entries) = cache.get(clean) {
            for (name, _) in entries {
                if !out.contains(name) {
                    out.push(name.clone());
                }
            }
        }
    }
    if let Ok(rcache) = REVERSE_DNS_CACHE.read() {
        if let Some(Some(host)) = rcache.get(clean) {
            if !out.contains(host) {
                out.push(host.clone());
            }
        }
    }
    out
}

/// Return true if an IP has a forward DNS cache entry (not solely reverse PTR).
pub fn has_forward_dns_name(ip: &str) -> bool {
    let clean = strip_ipv6_scope(ip);
    DNS_NAME_CACHE
        .read()
        .is_ok_and(|c| c.get(clean).is_some_and(|v| !v.is_empty()))
}

/// Well-known public DoH resolver IPs and domains (offline check).
pub fn is_known_doh_resolver(ip: &str, domain: Option<&str>) -> bool {
    let clean = strip_ipv6_scope(ip);
    const DOH_IPS: &[&str] = &[
        "1.1.1.1",
        "1.0.0.1",
        "1.1.1.2",
        "1.0.0.2",
        "1.1.1.3",
        "1.0.0.3",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "94.140.14.14",
        "94.140.15.15",
        "208.67.222.222",
        "208.67.220.220",
        "45.90.28.0",
        "45.90.30.0",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
    ];
    if DOH_IPS.contains(&clean) {
        return true;
    }
    if let Some(d) = domain {
        let dl = d.to_lowercase();
        const DOH_HOSTS: &[&str] = &[
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "dns.google",
            "dns.quad9.net",
            "dns.adguard-dns.com",
            "dns.adguard.com",
            "dns.nextdns.io",
            "doh.opendns.com",
            "doh.cleanbrowsing.org",
            "dns.mullvad.net",
        ];
        if DOH_HOSTS
            .iter()
            .any(|h| dl == *h || dl.ends_with(&format!(".{h}")))
        {
            return true;
        }
    }
    false
}

/// Tag DoT (port 853), DoH (port 443 to known public resolver), or Direct IP (public IP without
/// forward DNS from a non-browser process).
pub fn classify_dns_tag(
    remote_ip: &str,
    remote_port: u16,
    domain: Option<&str>,
    is_local: bool,
    process_name: &str,
) -> Option<crate::types::DnsSecurityTag> {
    if is_local || remote_port == 0 {
        return None;
    }
    if remote_port == 853 {
        return Some(crate::types::DnsSecurityTag::DoT);
    }
    if remote_port == 443 && is_known_doh_resolver(remote_ip, domain) {
        return Some(crate::types::DnsSecurityTag::DoH);
    }
    if domain.is_none() && !has_forward_dns_name(remote_ip) && !is_browser_process(process_name) {
        return Some(crate::types::DnsSecurityTag::DirectIp);
    }
    None
}

/// Snapshot the offline ring buffer of newly discovered domain→IP observations (newest first).
pub fn snapshot_observations() -> Vec<DnsObservation> {
    DNS_OBSERVATION_LOG
        .lock()
        .map(|g| g.0.iter().cloned().collect())
        .unwrap_or_default()
}

/// Check if a process is a known browser (commonly using DoH/DoT).
pub fn is_browser_process(process_name: &str) -> bool {
    let lower = process_name.to_lowercase();
    BROWSER_PROCESS_NAMES.iter().any(|&b| lower == b)
}

/// Get a display-friendly label for an IP address (domain -> provider -> raw IP).
pub fn get_display_name(ip: &str, process_name: &str) -> String {
    if let Some(dns) = get_dns_name(ip) {
        return dns;
    }
    if let Some(provider) = infer_provider_from_ip(ip) {
        if is_browser_process(process_name) {
            return format!("{provider} (DoH)");
        }
        return provider.to_string();
    }
    ip.to_string()
}

/// Offline IP-range -> Provider/Category classification.
pub fn infer_provider_from_ip(ip: &str) -> Option<&'static str> {
    let clean = strip_ipv6_scope(ip);
    let parsed: IpAddr = clean.parse().ok()?;
    match parsed {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Some("Localhost");
            }
            if v4.is_private() {
                return Some("LAN (Private)");
            }
            if v4.is_link_local() {
                return Some("Link-Local");
            }
            if v4.is_multicast() {
                return Some("Multicast");
            }
            if v4.is_broadcast() {
                return Some("Broadcast");
            }
            let [a, b, c, _] = v4.octets();
            match (a, b) {
                // DNS / Cloudflare
                (1, 1) | (1, 0) => Some("Cloudflare DNS"),
                (104, 16..=31) | (172, 64..=71) | (162, 158..=159) | (188, 114) | (198, 41) => {
                    Some("Cloudflare")
                }
                // Google
                (8, 8) => Some("Google DNS"),
                (64, 233) if (160..=191).contains(&c) => Some("Google / YouTube"),
                (66, 102) if c <= 15 => Some("Google / YouTube"),
                (66, 249) if (64..=95).contains(&c) => Some("Google / YouTube"),
                (72, 14) if c >= 192 => Some("Google / YouTube"),
                (108, 177) if c <= 127 => Some("Google / YouTube"),
                (209, 85) if c >= 128 => Some("Google / YouTube"),
                (216, 58) if (192..=223).contains(&c) => Some("Google / YouTube"),
                (216, 239) if (32..=63).contains(&c) => Some("Google / YouTube"),
                (142, 250..=251)
                | (172, 217)
                | (172, 253)
                | (173, 194)
                | (74, 125)
                | (34, 0..=127)
                | (35, 184..=247) => Some("Google / YouTube"),
                // Public DNS providers
                (94, 140) if (14..=15).contains(&c) => Some("AdGuard DNS"),
                (208, 67) if matches!(c, 220 | 222) => Some("OpenDNS"),
                (45, 90) if matches!(c, 28 | 30) => Some("NextDNS"),
                (149, 112) if c == 112 => Some("Quad9 DNS"),
                // BunnyCDN / Oracle / Vultr
                (89, 187) | (185, 93) => Some("BunnyCDN"),
                (129, 146..=159) | (132, 145) | (140, 238) => Some("Oracle Cloud"),
                (45, 32) | (45, 63) | (45, 76..=77) | (108, 61) => Some("Vultr"),
                // Microsoft / Azure
                (13, 64..=107)
                | (20, 0..=255)
                | (40, 64..=127)
                | (52, 96..=191)
                | (52, 224..=255)
                | (204, 79) => Some("Microsoft / Azure"),
                // GitHub
                (140, 82) | (185, 199) | (192, 30) => Some("GitHub"),
                // OVH (checked before AWS 54.0.0.0/8)
                (51, 38) | (51, 68) | (51, 75..=91) | (54, 36..=38) => Some("OVHcloud"),
                // AWS
                (3, 0..=255)
                | (18, 0..=255)
                | (35, 152..=183)
                | (52, 0..=95)
                | (54, 0..=255)
                | (99, 79..=86) => Some("Amazon AWS"),
                // Fastly
                (151, 101) | (146, 75) | (199, 232) => Some("Fastly CDN"),
                // Akamai
                (23, 0..=67) | (23, 192..=223) | (104, 64..=127) | (2, 16..=23) => {
                    Some("Akamai CDN")
                }
                // Meta
                (31, 13) | (157, 240) | (69, 63) | (69, 171) | (185, 60) => Some("Meta"),
                // Valve / Steam
                (155, 133) | (162, 254) | (185, 25) => Some("Valve / Steam"),
                // Apple
                (17, 0..=255) => Some("Apple"),
                // Discord / Quad9
                (9, 9) => Some("Quad9 DNS"),
                (66, 22) => Some("Discord Voice"),
                // Hetzner
                (65, 21) | (65, 108..=109) | (95, 216..=217) | (116, 202..=203) | (135, 181) => {
                    Some("Hetzner")
                }
                // DigitalOcean
                (104, 131) | (104, 236) | (134, 209) | (159, 65) | (167, 99) | (178, 128) => {
                    Some("DigitalOcean")
                }
                // Tailscale / CGNAT
                (100, 64..=127) => Some("CGNAT / Tailscale"),
                // Netflix
                (45, 57) | (198, 38) | (198, 45) => Some("Netflix CDN"),
                // Twitch
                (52, 223) if c < 255 => Some("Twitch / AWS"),
                (99, 181) => Some("Twitch"),
                _ => None,
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Some("Localhost (IPv6)");
            }
            if v6.is_multicast() {
                return Some("Multicast (IPv6)");
            }
            let seg = v6.segments();
            if (seg[0] & 0xfe00) == 0xfc00 {
                return Some("LAN ULA (IPv6)");
            }
            if (seg[0] & 0xffc0) == 0xfe80 {
                return Some("Link-Local (IPv6)");
            }
            match (seg[0], seg[1]) {
                (0x2606, 0x4700) => Some("Cloudflare"),
                (0x2001, 0x4860)
                | (0x2404, 0x6800)
                | (0x2607, 0xf8b0)
                | (0x2a00, 0x1450)
                | (0x2c0f, 0xfb50) => Some("Google / YouTube"),
                (0x2603, _) | (0x2620, 0x01ec) | (0x2a01, 0x0111) => Some("Microsoft / Azure"),
                (0x2a03, 0x2880) => Some("Meta"),
                (0x2a04, 0x4e40..=0x4e4f) => Some("Fastly CDN"),
                (0x2600, 0x1400..=0x14ff) | (0x2a02, 0x26f0) => Some("Akamai CDN"),
                (0x2600, 0x1f00..=0x1fff) | (0x2600, 0x9000) => Some("Amazon AWS"),
                (0x2a01, 0x04f8..=0x04ff) => Some("Hetzner"),
                (0x2620, 0x0149) => Some("Apple"),
                (0x2620, 0x00fe) => Some("Quad9 DNS"),
                _ => None,
            }
        }
    }
}

/// Whether an IP address is local/private/loopback/link-local/multicast.
pub fn is_local_or_private_ip(ip: &str) -> bool {
    let clean = strip_ipv6_scope(ip);
    match clean.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        Ok(IpAddr::V6(v6)) => {
            let s0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (s0 & 0xfe00) == 0xfc00
                || (s0 & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// Snapshot all cached DNS & reverse DNS entries for the UI browser.
pub fn snapshot_cache_entries() -> Vec<DnsCacheEntry> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    let meta_snap = DNS_IP_META.read().ok();
    if let Ok(cache) = DNS_NAME_CACHE.read() {
        for (ip, ranked) in cache.iter() {
            if let Some((primary, _)) = ranked.first() {
                seen.insert(ip.clone());
                let (ttl_secs, record_type) = meta_snap
                    .as_ref()
                    .and_then(|m| m.get(ip).copied())
                    .unwrap_or_else(|| (None, if ip.contains(':') { "AAAA" } else { "A" }));
                entries.push(DnsCacheEntry {
                    ip: ip.clone(),
                    primary_domain: primary.clone(),
                    all_domains: ranked.iter().map(|(n, _)| n.clone()).collect(),
                    provider: infer_provider_from_ip(ip).unwrap_or("External").to_string(),
                    source: if record_type == "HOSTS" { "Hosts" } else { "DNS Cache" },
                    record_type,
                    ttl_secs,
                });
            }
        }
    }
    drop(meta_snap);

    if let Ok(rcache) = REVERSE_DNS_CACHE.read() {
        for (ip, maybe_host) in rcache.iter() {
            if seen.contains(ip) {
                continue;
            }
            if let Some(host) = maybe_host {
                entries.push(DnsCacheEntry {
                    ip: ip.clone(),
                    primary_domain: host.clone(),
                    all_domains: vec![host.clone()],
                    provider: infer_provider_from_ip(ip).unwrap_or("External").to_string(),
                    source: "Reverse PTR",
                    record_type: "PTR",
                    ttl_secs: None,
                });
            }
        }
    }

    entries.sort_by(|a, b| a.primary_domain.cmp(&b.primary_domain));
    entries
}

/// Get total cached DNS entry count.
pub fn cache_size() -> usize {
    DNS_NAME_CACHE.read().map(|c| c.len()).unwrap_or(0)
        + REVERSE_DNS_CACHE
            .read()
            .map(|c| c.values().filter(|v| v.is_some()).count())
            .unwrap_or(0)
}

/// Clear all DNS caches (used by user reset & unit tests).
pub fn clear_cache() {
    if let Ok(mut c) = DNS_NAME_CACHE.write() {
        c.clear();
    }
    if let Ok(mut d) = DOMAIN_TO_IPS_CACHE.write() {
        d.clear();
    }
    if let Ok(mut m) = DNS_IP_META.write() {
        m.clear();
    }
    if let Ok(mut o) = DNS_OBSERVATION_LOG.lock() {
        o.0.clear();
        o.1.clear();
    }
    if let Ok(mut r) = REVERSE_DNS_CACHE.write() {
        r.clear();
    }
}

/// Inject a synthetic mapping (handy for unit tests).
#[cfg(test)]
pub fn insert_test_mapping(ip: &str, domain: &str) {
    let rank = rank_dns_name(domain);
    DNS_NAME_CACHE
        .write()
        .unwrap()
        .entry(ip.to_string())
        .or_default()
        .push((domain.to_lowercase(), rank));
    DOMAIN_TO_IPS_CACHE
        .write()
        .unwrap()
        .entry(domain.to_lowercase())
        .or_default()
        .push(ip.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rank_streaming_priority() {
        let yt = rank_dns_name("rr3---sn-4g5e6nze.googlevideo.com");
        let random = rank_dns_name("api.some-generic-service.io");
        assert!(yt < random);
    }

    #[test]
    fn test_parse_displaydns_english_and_german() {
        let sample = r#"
    youtube.com
    ----------------------------------------
    Record Name . . . . . : youtube.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 120
    A (Host) Record . . . : 142.250.185.206

    github.com
    ----------------------------------------
    Eintragsname  . . . . : github.com
    Eintragstyp . . . . . : 1
    A-Eintrag (Host)  . . : 140.82.121.4
    AAAA-Eintrag  . . . . : 2606:4700::1
"#;
        let mut map = HashMap::new();
        parse_displaydns_output(sample, &mut map);
        assert_eq!(map.get("142.250.185.206").unwrap(), &vec!["youtube.com"]);
        assert_eq!(map.get("140.82.121.4").unwrap(), &vec!["github.com"]);
        assert_eq!(map.get("2606:4700::1").unwrap(), &vec!["github.com"]);
    }

    #[test]
    fn test_provider_inference() {
        assert_eq!(infer_provider_from_ip("1.1.1.1"), Some("Cloudflare DNS"));
        assert_eq!(infer_provider_from_ip("8.8.8.8"), Some("Google DNS"));
        assert_eq!(infer_provider_from_ip("140.82.121.4"), Some("GitHub"));
        assert_eq!(infer_provider_from_ip("192.168.1.5"), Some("LAN (Private)"));
        assert_eq!(infer_provider_from_ip("127.0.0.1"), Some("Localhost"));
        assert_eq!(
            infer_provider_from_ip("2606:4700:4700::1111"),
            Some("Cloudflare")
        );
    }

    #[test]
    fn test_extract_ips_strips_scope() {
        let ips = extract_ips("fe80::1%14 10.0.0.1");
        assert_eq!(ips, vec!["fe80::1", "10.0.0.1"]);
    }

    #[test]
    fn test_displaydns_cname_ttl_and_resolvectl() {
        let sample = r#"
    Record Name . . . . . : www.youtube.com
    Record Type . . . . . : 5
    Time To Live  . . . . : 300
    CNAME Record  . . . . : youtube-ui.l.google.com

    Record Name . . . . . : youtube-ui.l.google.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 180
    A (Host) Record . . . : 142.250.185.78
"#;
        let mut map = HashMap::new();
        let mut meta = HashMap::new();
        parse_displaydns_output_with_meta(sample, &mut map, &mut meta);
        let names = map.get("142.250.185.78").expect("IP mapped");
        assert!(names.contains(&"www.youtube.com".to_string()));
        assert!(names.contains(&"youtube-ui.l.google.com".to_string()));
        assert_eq!(meta.get("142.250.185.78"), Some(&(Some(180), "A")));

        let resolv = "\
app.example.com IN CNAME edge.example.net\n\
edge.example.net IN A 93.184.216.34\n\
v6.example.net IN AAAA 2606:2800:220:1:248:1893:25c8:1946\n";
        let mut rmap = HashMap::new();
        let mut rmeta = HashMap::new();
        parse_resolvectl_output(resolv, &mut rmap, &mut rmeta);
        let rnames = rmap.get("93.184.216.34").unwrap();
        assert!(rnames.contains(&"app.example.com".to_string()));
        assert!(rnames.contains(&"edge.example.net".to_string()));
        assert_eq!(rmeta.get("2606:2800:220:1:248:1893:25c8:1946"), Some(&(None, "AAAA")));
    }

    #[test]
    fn test_doh_dot_direct_ip_and_listener_direction() {
        use crate::platform::{port_service_name, resolve_listener_directions, RawConnection, SocketState};
        use crate::types::{Direction, DnsSecurityTag, ProtocolType};

        assert_eq!(port_service_name(443, ProtocolType::Tcp), Some("HTTPS"));
        assert_eq!(port_service_name(443, ProtocolType::Udp), Some("QUIC"));
        assert_eq!(port_service_name(3389, ProtocolType::Tcp), Some("RDP"));
        assert_eq!(
            classify_dns_tag("1.1.1.1", 443, None, false, "chrome.exe"),
            Some(DnsSecurityTag::DoH)
        );
        assert_eq!(
            classify_dns_tag("9.9.9.9", 853, None, false, "svchost.exe"),
            Some(DnsSecurityTag::DoT)
        );
        assert_eq!(
            classify_dns_tag("198.51.100.42", 4444, None, false, "beacon.exe"),
            Some(DnsSecurityTag::DirectIp)
        );
        assert_eq!(
            classify_dns_tag("198.51.100.42", 443, None, false, "chrome.exe"),
            None
        );

        let mut conns = vec![
            RawConnection {
                key: "L".into(),
                pid: 42,
                protocol: ProtocolType::Tcp,
                ip_version: 4,
                local_ip: "0.0.0.0".into(),
                local_port: 3389,
                remote_ip: "0.0.0.0".into(),
                remote_port: 0,
                state: SocketState::Listen,
                direction: Direction::Inbound,
                bytes_sent: 0,
                bytes_recv: 0,
                rtt_ms: None,
                has_byte_telemetry: false,
                last_seen_ms: 0,
            },
            RawConnection {
                key: "IN".into(),
                pid: 42,
                protocol: ProtocolType::Tcp,
                ip_version: 4,
                local_ip: "10.0.0.5".into(),
                local_port: 3389,
                remote_ip: "10.0.0.99".into(),
                remote_port: 51234,
                state: SocketState::Established,
                direction: Direction::Outbound,
                bytes_sent: 0,
                bytes_recv: 0,
                rtt_ms: None,
                has_byte_telemetry: false,
                last_seen_ms: 0,
            },
        ];
        resolve_listener_directions(&mut conns);
        assert_eq!(conns[1].direction, Direction::Inbound);
    }
}
