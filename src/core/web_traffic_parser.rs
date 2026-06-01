use crate::types::WebProtocolType;
use chrono::{DateTime, Utc};
/// Web Traffic Parser - Web Protocol Analysis and Extraction
///
/// Provides parsing and analysis of web traffic data.
/// Implements HTTP parsing, TLS handshake analysis with SNI extraction.
///
/// Based on the original Python WebTrafficParser implementation.
/// FIX: Added full SNI extraction from TLS extensions.
use serde::{Deserialize, Serialize};

/// Parsed TLS ClientHello data with SNI extraction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TLSClientHello {
    pub version: u32,
    pub cipher_suites: Vec<u16>,
    pub cipher_suite_count: usize,
    pub session_id_length: usize,
    pub server_name: String, // SNI (Server Name Indication)
    pub is_valid: bool,
}

/// Parsed HTTP request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HTTPRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub headers: std::collections::HashMap<String, String>,
    pub is_valid: bool,
}

/// Web flow with parsed traffic data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFlow {
    pub flow_id: u64,
    pub process_pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub direction: String,
    pub protocol: WebProtocolType,
    pub tls_version: String,
    pub is_encrypted: bool,
    pub http_method: String,
    pub url: String,
    pub host: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packet_count: u64,
    pub start_time: Option<DateTime<Utc>>,
    pub end_time: Option<DateTime<Utc>>,
    pub tls_handshake: Option<TLSClientHello>,
    pub http_request: Option<HTTPRequest>,
    pub entropy: f64,
    pub encryption_type: String,
}

/// Web traffic parser
///
/// FIX: Full TLS extension parsing with SNI extraction
/// The plan had a simplified version that didn't parse SNI.
pub struct WebTrafficParser {
    initialized: bool,
    flows: std::collections::HashMap<u64, WebFlow>,
    flow_counter: u64,
}

impl WebTrafficParser {
    pub fn new() -> Self {
        Self {
            initialized: false,
            flows: std::collections::HashMap::new(),
            flow_counter: 0,
        }
    }

    pub fn initialize(&mut self) {
        self.initialized = true;
        tracing::info!("WebTrafficParser initialized");
    }

    /// Parse a TLS ClientHello record and extract SNI (Server Name Indication).
    ///
    /// TLS records use a 5-byte record header followed by a 4-byte handshake
    /// header. Older code in this project looked at `payload[3]` for the
    /// handshake type; in real TLS packets that byte is part of the record
    /// length. The handshake type is at offset 5.
    pub fn parse_tls_client_hello(&self, payload: &[u8]) -> Option<TLSClientHello> {
        if payload.len() < 9 || payload[0] != 0x16 {
            return None;
        }

        // TLSPlaintext: type(1), legacy_record_version(2), length(2)
        let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if record_len == 0 {
            return None;
        }

        // Handshake: msg_type(1), length(3), ClientHello body...
        if payload[5] != 0x01 {
            return None;
        }
        let handshake_len =
            ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | payload[8] as usize;
        let handshake_end = (9 + handshake_len).min(payload.len());
        if handshake_end <= 9 {
            return None;
        }

        let mut result = TLSClientHello {
            version: 0,
            cipher_suites: Vec::new(),
            cipher_suite_count: 0,
            session_id_length: 0,
            server_name: String::new(),
            is_valid: true,
        };

        let mut offset = 9;

        // ClientHello.legacy_version (2 bytes)
        if offset + 2 > handshake_end {
            return None;
        }
        result.version = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as u32;
        offset += 2;

        // random (32 bytes)
        if offset + 32 > handshake_end {
            return None;
        }
        offset += 32;

        // legacy_session_id
        if offset + 1 > handshake_end {
            return Some(result);
        }
        result.session_id_length = payload[offset] as usize;
        offset += 1;
        if offset + result.session_id_length > handshake_end {
            result.is_valid = false;
            return Some(result);
        }
        offset += result.session_id_length;

        // cipher_suites vector length is in bytes.
        if offset + 2 > handshake_end {
            return Some(result);
        }
        let cipher_bytes = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;
        let cipher_end = offset + cipher_bytes;
        if cipher_end > handshake_end || cipher_bytes % 2 != 0 {
            result.is_valid = false;
            return Some(result);
        }
        for suite in payload[offset..cipher_end].chunks_exact(2) {
            result
                .cipher_suites
                .push(u16::from_be_bytes([suite[0], suite[1]]));
        }
        result.cipher_suite_count = result.cipher_suites.len();
        offset = cipher_end;

        // compression_methods
        if offset + 1 > handshake_end {
            return Some(result);
        }
        let compression_len = payload[offset] as usize;
        offset += 1;
        if offset + compression_len > handshake_end {
            result.is_valid = false;
            return Some(result);
        }
        offset += compression_len;

        // extensions_length + extensions
        if offset + 2 > handshake_end {
            return Some(result);
        }
        let extensions_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;
        let extensions_end = (offset + extensions_len).min(handshake_end);

        while offset + 4 <= extensions_end {
            let ext_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let ext_len = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]) as usize;
            offset += 4;
            let ext_end = offset + ext_len;
            if ext_end > extensions_end {
                result.is_valid = false;
                return Some(result);
            }

            // server_name extension (RFC 6066), extension type 0.
            if ext_type == 0 && ext_len >= 2 {
                let list_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                let mut name_offset = offset + 2;
                let list_end = (name_offset + list_len).min(ext_end);

                while name_offset + 3 <= list_end {
                    let name_type = payload[name_offset];
                    let name_len =
                        u16::from_be_bytes([payload[name_offset + 1], payload[name_offset + 2]])
                            as usize;
                    name_offset += 3;

                    if name_type == 0 && name_offset + name_len <= list_end {
                        if let Ok(name) =
                            std::str::from_utf8(&payload[name_offset..name_offset + name_len])
                        {
                            result.server_name = name.to_string();
                            return Some(result);
                        }
                    }
                    name_offset += name_len;
                }
            }

            offset = ext_end;
        }

        Some(result)
    }

    /// Parse HTTP request from payload
    pub fn parse_http_request(&self, payload: &[u8]) -> Option<HTTPRequest> {
        let text = std::str::from_utf8(payload).ok()?;
        let lines: Vec<&str> = text.lines().collect();

        if lines.is_empty() {
            return None;
        }

        let request_line = lines[0];
        let parts: Vec<&str> = request_line.split_whitespace().collect();

        if parts.len() < 2 {
            return None;
        }

        let method = parts[0].to_string();
        let url = parts[1].to_string();

        let mut headers = std::collections::HashMap::new();
        let mut host = String::new();

        for line in &lines[1..] {
            if line.is_empty() {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim().to_lowercase();
                let value = value.trim().to_string();
                headers.insert(key.clone(), value.clone());
                if key == "host" {
                    host = value;
                }
            }
        }

        Some(HTTPRequest {
            method,
            url,
            host,
            headers,
            is_valid: true,
        })
    }

    /// Detect protocol type from payload
    pub fn detect_protocol(
        &self,
        payload: &[u8],
    ) -> (WebProtocolType, Option<TLSClientHello>, Option<HTTPRequest>) {
        // Check for TLS ClientHello.
        if payload.len() >= 9 && payload[0] == 0x16 && payload[5] == 0x01 {
            if let Some(tls) = self.parse_tls_client_hello(payload) {
                return (WebProtocolType::TlsHandshake, Some(tls), None);
            }
        }

        // Check for HTTP
        let text = match std::str::from_utf8(payload) {
            Ok(t) => t,
            Err(_) => return (WebProtocolType::Unknown, None, None),
        };

        let http_methods = [
            "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ",
        ];
        if http_methods.iter().any(|m| text.starts_with(m)) {
            if let Some(http) = self.parse_http_request(payload) {
                // Check for WebSocket upgrade (headers are case-insensitive).
                let lower = text.to_lowercase();
                if lower.contains("upgrade: websocket") && lower.contains("connection: upgrade") {
                    return (WebProtocolType::WebSocket, None, Some(http));
                }
                return (WebProtocolType::Http, None, Some(http));
            }
        }

        (WebProtocolType::Unknown, None, None)
    }

    /// Add a web flow
    pub fn add_flow(&mut self, flow: WebFlow) {
        self.flows.insert(self.flow_counter, flow);
        self.flow_counter += 1;
    }

    /// Get all web flows
    pub fn get_flows(&self) -> Vec<&WebFlow> {
        self.flows.values().collect()
    }

    /// Get flow count
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Get flows by domain
    pub fn get_flows_by_domain(&self, domain: &str) -> Vec<&WebFlow> {
        self.flows
            .values()
            .filter(|f| {
                f.host.to_lowercase() == domain.to_lowercase()
                    || f.tls_handshake.as_ref().map_or(false, |t| {
                        t.server_name.to_lowercase() == domain.to_lowercase()
                    })
            })
            .collect()
    }

    /// Get flows by URL
    pub fn get_flows_by_url(&self, url: &str) -> Vec<&WebFlow> {
        self.flows
            .values()
            .filter(|f| f.url.to_lowercase().contains(&url.to_lowercase()))
            .collect()
    }

    /// Get statistics
    pub fn get_statistics(&self) -> serde_json::Value {
        let total = self.flows.len();
        let encrypted: usize = self.flows.values().filter(|f| f.is_encrypted).count();
        let tls_handshakes: usize = self
            .flows
            .values()
            .filter(|f| f.protocol == WebProtocolType::TlsHandshake)
            .count();
        let http_requests: usize = self
            .flows
            .values()
            .filter(|f| f.protocol == WebProtocolType::Http)
            .count();
        let websocket: usize = self
            .flows
            .values()
            .filter(|f| f.protocol == WebProtocolType::WebSocket)
            .count();

        let mut domains = std::collections::HashSet::new();
        for flow in self.flows.values() {
            if !flow.host.is_empty() {
                domains.insert(&flow.host);
            }
            if let Some(ref tls) = flow.tls_handshake {
                if !tls.server_name.is_empty() {
                    domains.insert(&tls.server_name);
                }
            }
        }

        serde_json::json!({
            "total_flows": total,
            "encrypted_flows": encrypted,
            "unencrypted_flows": total - encrypted,
            "tls_handshakes": tls_handshakes,
            "http_requests": http_requests,
            "websocket_connections": websocket,
            "unique_domains": domains.into_iter().collect::<Vec<_>>(),
        })
    }
}

impl Default for WebTrafficParser {
    fn default() -> Self {
        Self::new()
    }
}

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
static WEB_TRAFFIC_PARSER_INSTANCE: std::sync::LazyLock<std::sync::RwLock<WebTrafficParser>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(WebTrafficParser::new()));

/// Get the singleton WebTrafficParser instance
pub fn get_web_traffic_parser() -> std::sync::RwLockReadGuard<'static, WebTrafficParser> {
    WEB_TRAFFIC_PARSER_INSTANCE.read().unwrap()
}

/// Get mutable reference to singleton
pub fn get_web_traffic_parser_mut() -> std::sync::RwLockWriteGuard<'static, WebTrafficParser> {
    WEB_TRAFFIC_PARSER_INSTANCE.write().unwrap()
}

/// Clear the singleton WebTrafficParser instance (for testing)
pub fn clear_web_traffic_parser() {
    let mut parser = WEB_TRAFFIC_PARSER_INSTANCE.write().unwrap();
    parser.flows.clear();
    parser.flow_counter = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_parsing() {
        let parser = WebTrafficParser::new();
        let http_request =
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        let request = parser.parse_http_request(http_request);
        assert!(request.is_some());
        let request = request.unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.url, "/index.html");
        assert_eq!(request.host, "example.com");
    }

    #[test]
    fn test_tls_detection() {
        let parser = WebTrafficParser::new();
        // Minimal valid TLS ClientHello with SNI "example.com".
        let mut payload = vec![
            0x16, 0x03, 0x01, 0x00, 0x43, // TLS record header
            0x01, 0x00, 0x00, 0x3f, // Handshake header: ClientHello, len 63
            0x03, 0x03, // ClientHello legacy_version
        ];
        payload.extend([0u8; 32]); // random
        payload.extend([
            0x00, // session id length
            0x00, 0x02, 0x13, 0x01, // one cipher suite
            0x01, 0x00, // one compression method: null
            0x00, 0x14, // extensions length 20
            0x00, 0x00, 0x00, 0x10, // SNI extension header
            0x00, 0x0e, // server name list length
            0x00, // host_name
            0x00, 0x0b, // name length
        ]);
        payload.extend(b"example.com");

        let (proto, tls, http) = parser.detect_protocol(&payload);
        assert_eq!(proto, WebProtocolType::TlsHandshake);
        let tls = tls.expect("TLS ClientHello should parse");
        assert_eq!(tls.server_name, "example.com");
        assert!(http.is_none());
    }
}
