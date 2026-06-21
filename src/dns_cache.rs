/// DNS Name Resolution from Windows DNS Cache
///
/// Parses `ipconfig /displaydns` output to map resolved IPs to domain names.
/// This is inspired by NetWatch-Map's `refresh_windows_dns_name_cache` function.
///
/// The Windows DNS cache contains recently resolved domain names and their
/// corresponding IPs. By parsing it, we can show human-readable domain names
/// for IP addresses in network flows, even when DoH/DoT/QUIC hide them from
/// the browser.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// Priority tokens for ranking DNS names (inspired by NetWatch-Map)
const DNS_NAME_PRIORITY_TOKENS: &[&str] = &[
    // Video/Streaming
    "googlevideo.com", "youtube.com", "ytimg.com", "youtu.be",
    "youtubei.googleapis.com",
    "ttvnw.net", "twitch.tv", "twitchcdn.net", "jtvnw.net",
    "netflix.com", "nflxvideo.net", "nflximg.net",
    "tiktokcdn.com", "tiktokv.com", "tiktok.com",
    // Social
    "fbcdn.net", "facebook.com", "instagram.com",
    "video.twimg.com", "twimg.com", "twitter.com", "x.com",
    "redditmedia.com", "redd.it",
    // Gaming
    "discordapp.net", "discord.com", "discordcdn.com",
    "steamcontent.com", "steamstatic.com", "akamaihd.net",
    // Music
    "spotify.com", "scdn.co",
    // Cloud/CDN
    "cloudflarestream.com", "cloudfront.net", "cloudflare.com",
    "azureedge.net", "trafficmanager.net",
    "fastly.net", "cdn77.org", "b-cdn.net", "bunny.net",
    "jsdelivr.net", "unpkg.com",
    // General CDN patterns
    "cdn", "hls", "dash", "m3u8", "mpd",
    "video", "stream", "media", "vod", "live",
];

/// Browser process names that commonly use DoH/DoT (hiding DNS from traditional methods)
const BROWSER_PROCESS_NAMES: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
    "vivaldi.exe", "browser.exe",
    "chrome", "google-chrome", "chromium", "msedge", "firefox", "brave",
];

/// Cached DNS name mappings: IP -> list of (name, rank)
static DNS_NAME_CACHE: LazyLock<std::sync::RwLock<HashMap<String, Vec<(String, u32)>>>> =
    LazyLock::new(|| std::sync::RwLock::new(HashMap::new()));

/// Last time the DNS cache was refreshed
static DNS_CACHE_LAST_REFRESH: LazyLock<std::sync::Mutex<Instant>> =
    LazyLock::new(|| std::sync::Mutex::new(Instant::now()));

/// Refresh interval for DNS cache (2 seconds, same as NetWatch-Map)
const DNS_CACHE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// Rank a DNS name by priority (lower = higher priority)
fn rank_dns_name(name: &str) -> u32 {
    let lowered = name.to_lowercase();
    for (index, token) in DNS_NAME_PRIORITY_TOKENS.iter().enumerate() {
        if lowered.contains(*token) {
            return index as u32;
        }
    }
    // Default rank: length-based (shorter names get lower rank)
    lowered.len() as u32
}

/// Refresh the Windows DNS name cache by parsing `ipconfig /displaydns`
pub fn refresh_dns_cache() {
    let mut last_refresh = DNS_CACHE_LAST_REFRESH.lock().unwrap();
    if last_refresh.elapsed() < DNS_CACHE_REFRESH_INTERVAL {
        return; // Too soon, skip
    }

    let output = match std::process::Command::new("ipconfig")
        .args(["/displaydns"])
        .output()
    {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => return, // ipconfig not available
    };

    let mut ip_to_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut current_name = String::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || !line.contains(':') {
            continue;
        }

        let (label, value) = line.split_once(':').unwrap();
        let label = label.trim().to_lowercase();
        let value = value.trim().trim_end_matches('.').to_lowercase();

        if value.is_empty() {
            continue;
        }

        // Record name
        let normalized_label: String = label.chars().filter(|c| c.is_alphanumeric()).collect();
        if normalized_label == "recordname" || normalized_label == "eintragsname" {
            current_name = value;
            continue;
        }

        if current_name.is_empty() {
            continue;
        }

        // Extract IPv4 addresses from the line
        for candidate in extract_ips(line) {
            ip_to_names
                .entry(candidate)
                .or_default()
                .push(current_name.clone());
        }
    }

    // Build the final cache with rankings
    let mut cache = DNS_NAME_CACHE.write().unwrap();
    cache.clear();

    for (ip, names) in ip_to_names {
        let ranked: Vec<(String, u32)> = names
            .into_iter()
            .map(|name| (name.clone(), rank_dns_name(&name)))
            .collect();
        cache.insert(ip, ranked);
    }

    *last_refresh = Instant::now();
}

/// Extract IP addresses from a string
fn extract_ips(s: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for candidate in s.split_whitespace() {
        // Try IPv4
        if let Ok(ip) = candidate.parse::<std::net::Ipv4Addr>() {
            ips.push(ip.to_string());
            continue;
        }
        // Try IPv6 (simplified)
        if candidate.contains(':') && candidate.chars().filter(|c| *c == ':').count() >= 2 {
            if let Ok(ip) = candidate.parse::<std::net::Ipv6Addr>() {
                ips.push(ip.to_string());
            }
        }
    }
    ips
}

/// Get the best DNS name for an IP address
///
/// Returns the highest-priority domain name that resolved to this IP,
/// or an empty string if no name was found.
pub fn get_dns_name(ip: &str) -> String {
    refresh_dns_cache();

    let cache = DNS_NAME_CACHE.read().unwrap();
    if let Some(names) = cache.get(ip) {
        if let Some((best_name, _)) = names.iter().min_by_key(|(_, rank)| *rank) {
            return best_name.clone();
        }
    }

    String::new()
}

/// Get all DNS names for an IP, ranked by priority
pub fn get_all_dns_names(ip: &str) -> Vec<String> {
    refresh_dns_cache();

    let cache = DNS_NAME_CACHE.read().unwrap();
    cache
        .get(ip)
        .map(|names| {
            let mut names: Vec<_> = names.iter().map(|(name, _)| name.clone()).collect();
            names.sort_by_key(|n| rank_dns_name(n));
            names
        })
        .unwrap_or_default()
}

/// Check if a process name is a browser (which may hide DNS via DoH)
pub fn is_browser_process(process_name: &str) -> bool {
    let name = process_name.to_lowercase();
    BROWSER_PROCESS_NAMES
        .iter()
        .any(|browser| name.contains(browser.to_lowercase().as_str()))
}

/// Check if an IP belongs to a known provider network (inspired by NetWatch-Map)
///
/// This helps identify services when DNS is hidden by DoH/DoT.
pub fn infer_provider_from_ip(ip: &str, _process_name: &str, remote_port: u16) -> Option<String> {
    // Only infer for common web ports
    if !matches!(remote_port, 80 | 443) {
        return None;
    }

    let addr = match ip.parse::<std::net::IpAddr>() {
        Ok(a) => a,
        Err(_) => return None,
    };

    // Check known provider networks
    if let std::net::IpAddr::V4(v4) = addr {
        let octets = v4.octets();
        let addr_u32 = u32::from_be_bytes(octets);

        // Google/Youtube ranges (simplified from NetWatch-Map)
        if (0x40eff000..=0x40f7ffff).contains(&addr_u32)
            || (0x42000000..=0x4203ffff).contains(&addr_u32)
            || (0x48110000..=0x4811ffff).contains(&addr_u32)
            || (0x8e000000..=0x8e00ffff).contains(&addr_u32)
            || (0xa9100000..=0xa910ffff).contains(&addr_u32)
            || (0x8a100000..=0x8a10ffff).contains(&addr_u32)
            || (0x8e170000..=0x8e17ffff).contains(&addr_u32)
            || (0xd8120000..=0xd812ffff).contains(&addr_u32)
        {
            return Some("Google/YouTube (inferred)".to_string());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rank_dns_name_prioritizes_video() {
        let youtube_rank = rank_dns_name("googlevideo.com");
        let generic_rank = rank_dns_name("some-random-domain.com");
        assert!(youtube_rank < generic_rank, "YouTube should be ranked higher");
    }

    #[test]
    fn test_is_browser_process() {
        assert!(is_browser_process("chrome.exe"));
        assert!(is_browser_process("msedge.exe"));
        assert!(is_browser_process("firefox.exe"));
        assert!(!is_browser_process("code.exe"));
        assert!(!is_browser_process("rust-analyzer.exe"));
    }

    #[test]
    fn test_rank_ordering() {
        let names = vec![
            "googlevideo.com",
            "random-site.com",
            "cdn.example.com",
            "youtube.com",
        ];
        let mut ranked: Vec<_> = names.iter().map(|n| (*n, rank_dns_name(n))).collect();
        ranked.sort_by_key(|(_, r)| *r);
        assert_eq!(ranked[0].0, "googlevideo.com"); // highest priority
    }
}
