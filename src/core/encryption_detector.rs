/// Encryption Detector - Encryption Detection for Network Flows
///
/// Analyzes packet payloads to detect encryption types.
/// Uses entropy analysis and protocol signatures.
///
/// Based on the original Python EncryptionDetector implementation.
use crate::types::EncryptionType;

/// Result of encryption analysis
#[derive(Debug, Clone)]
pub struct EncryptionAnalysis {
    pub encryption_type: EncryptionType,
    pub confidence: f64,
    pub entropy: f64,
    pub payload_size: usize,
    pub indicators: Vec<String>,
}

/// TLS/SSL Handshake Analyzer
pub struct TLSHandshakeAnalyzer;

impl TLSHandshakeAnalyzer {
    /// Check if payload is a TLS Client Hello packet
    pub fn analyze_tls_client_hello(payload: &[u8]) -> (bool, String) {
        if payload.len() < 5 {
            return (false, "Packet too small".to_string());
        }
        if payload[0] != 0x16 {
            return (false, "Not Handshake Content Type".to_string());
        }
        if payload[1] == 0x03 {
            return (true, "TLS Client Hello detected".to_string());
        }
        (false, "Invalid TLS Version".to_string())
    }

    /// Detect TLS version from handshake
    pub fn detect_tls_version(payload: &[u8]) -> Option<String> {
        if payload.len() < 5 {
            return None;
        }
        match payload[1] {
            0x01 => Some("TLS 1.0".to_string()),
            0x02 => Some("TLS 1.1".to_string()),
            0x03 => Some("TLS 1.2+".to_string()),
            _ => None,
        }
    }
}

/// SSH Banner Analyzer
pub struct SSHBannerAnalyzer;

impl SSHBannerAnalyzer {
    /// Check if payload is an SSH Banner (starts with "SSH-2.0")
    pub fn analyze_ssh_banner(payload: &[u8]) -> (bool, String) {
        if payload.len() < 7 {
            return (false, "Packet too small".to_string());
        }
        if &payload[..7] == b"SSH-2.0" {
            return (true, "SSH Banner detected".to_string());
        }
        (false, "Not an SSH Banner".to_string())
    }
}

/// WireGuard Analyzer
pub struct WireGuardAnalyzer;

impl WireGuardAnalyzer {
    /// Check for WireGuard Magic Bytes (0x17 0x2b 0x8c 0x8e)
    pub fn analyze_wireguard_magic(payload: &[u8]) -> (bool, String) {
        if payload.len() < 4 {
            return (false, "Packet too small".to_string());
        }
        if &payload[..4] == b"\x17\x2b\x8c\x8e" {
            return (true, "WireGuard Magic Bytes detected".to_string());
        }
        (false, "No WireGuard Magic Bytes".to_string())
    }
}

/// Entropy Analyzer for encryption detection
pub struct EntropyAnalyzer;

impl EntropyAnalyzer {
    /// Calculate Shannon entropy of byte data
    pub fn calculate_shannon_entropy(data: &[u8]) -> f64 {
        if data.is_empty() {
            return 0.0;
        }
        let mut byte_counts = [0u32; 256];
        for &byte in data {
            byte_counts[byte as usize] += 1;
        }
        let total = data.len() as f64;
        let mut entropy = 0.0;
        for &count in &byte_counts {
            if count > 0 {
                let probability = count as f64 / total;
                entropy -= probability * probability.log2();
            }
        }
        entropy
    }

    /// Analyze entropy patterns in data
    /// Encrypted data has consistent high entropy across chunks.
    pub fn analyze_entropy_patterns(data: &[u8]) -> serde_json::Value {
        if data.len() < 64 {
            return serde_json::json!({"insufficient_data": true});
        }
        let chunk_size = 64;
        let mut chunk_entropies = Vec::new();
        for i in (0..data.len()).step_by(chunk_size) {
            let chunk = &data[i..(i + chunk_size).min(data.len())];
            chunk_entropies.push(Self::calculate_shannon_entropy(chunk));
        }
        if chunk_entropies.is_empty() {
            return serde_json::json!({"insufficient_data": true});
        }
        let avg_entropy: f64 = chunk_entropies.iter().sum::<f64>() / chunk_entropies.len() as f64;
        let variance: f64 = chunk_entropies
            .iter()
            .map(|e| (e - avg_entropy) * (e - avg_entropy))
            .sum::<f64>()
            / chunk_entropies.len() as f64;
        serde_json::json!({
            "average_entropy": avg_entropy,
            "entropy_variance": variance,
            "min_entropy": chunk_entropies.iter().cloned().fold(f64::MAX, f64::min),
            "max_entropy": chunk_entropies.iter().cloned().fold(f64::MIN, f64::max),
            "consistent_high_entropy": avg_entropy > 7.0 && variance < 0.5,
        })
    }
}

/// Calculate Shannon entropy of byte data
///
/// Higher entropy indicates more randomness (likely encrypted).
/// Alias for EntropyAnalyzer::calculate_shannon_entropy
pub fn calculate_shannon_entropy(data: &[u8]) -> f64 {
    EntropyAnalyzer::calculate_shannon_entropy(data)
}

/// Detect encryption type from payload data
///
/// Uses protocol signature matching first, then entropy as fallback.
pub fn detect_encryption_type(payload: &[u8], entropy: f64) -> EncryptionType {
    if payload.is_empty() {
        return EncryptionType::None;
    }
    // Check for specific protocol signatures first (regardless of entropy)
    // TLS Client Hello: content_type=0x16, version starts with 0x03
    if payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
        return EncryptionType::Tls;
    }
    // SSH banner
    if payload.len() >= 7 && &payload[..7] == b"SSH-2.0" {
        return EncryptionType::Ssh;
    }
    // WireGuard magic bytes
    if payload.len() >= 4 && &payload[..4] == b"\x17\x2b\x8c\x8e" {
        return EncryptionType::Wireguard;
    }
    // High entropy (> 7.0) without specific signature indicates generic encryption
    if entropy > 7.0 {
        return EncryptionType::Encrypted;
    }
    EncryptionType::None
}

/// Main encryption detection class
/// Combines TLS, SSH, WireGuard, and entropy-based detection.
pub struct EncryptionDetector {
    tls_analyzer: TLSHandshakeAnalyzer,
    ssh_analyzer: SSHBannerAnalyzer,
    wg_analyzer: WireGuardAnalyzer,
    entropy_analyzer: EntropyAnalyzer,
}

impl EncryptionDetector {
    pub fn new() -> Self {
        Self {
            tls_analyzer: TLSHandshakeAnalyzer,
            ssh_analyzer: SSHBannerAnalyzer,
            wg_analyzer: WireGuardAnalyzer,
            entropy_analyzer: EntropyAnalyzer,
        }
    }

    /// Perform full encryption analysis
    pub fn detect(&self, payload: &[u8]) -> EncryptionAnalysis {
        if payload.is_empty() {
            return EncryptionAnalysis {
                encryption_type: EncryptionType::None,
                confidence: 0.0,
                entropy: 0.0,
                payload_size: 0,
                indicators: Vec::new(),
            };
        }

        let mut indicators = Vec::new();
        let mut max_confidence = 0.0;
        let mut encryption_type = EncryptionType::None;

        let entropy = EntropyAnalyzer::calculate_shannon_entropy(payload);
        indicators.push(format!("Entropy: {:.2}", entropy));

        // Check TLS
        if let (true, msg) = TLSHandshakeAnalyzer::analyze_tls_client_hello(payload) {
            indicators.push(msg);
            max_confidence = 0.9;
            encryption_type = EncryptionType::Tls;
        }

        // Check SSH
        if let (true, msg) = SSHBannerAnalyzer::analyze_ssh_banner(payload) {
            indicators.push(msg);
            if 0.95 > max_confidence {
                max_confidence = 0.95;
                encryption_type = EncryptionType::Ssh;
            }
        }

        // Check WireGuard
        if let (true, msg) = WireGuardAnalyzer::analyze_wireguard_magic(payload) {
            indicators.push(msg);
            if 0.95 > max_confidence {
                max_confidence = 0.95;
                encryption_type = EncryptionType::Wireguard;
            }
        }

        // High entropy fallback
        if entropy > 7.0 && encryption_type == EncryptionType::None {
            indicators.push(format!("High entropy: {:.2}", entropy));
            max_confidence = 0.7;
            encryption_type = EncryptionType::Encrypted;
        }

        EncryptionAnalysis {
            encryption_type,
            confidence: max_confidence,
            entropy,
            payload_size: payload.len(),
            indicators,
        }
    }
}

impl Default for EncryptionDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_detection() {
        let detector = EncryptionDetector::new();
        let payload = &[0x16u8, 0x03, 0x03, 0x00, 0x50, 0xFF];
        let analysis = detector.detect(payload);
        assert_eq!(analysis.encryption_type, EncryptionType::Tls);
        assert!(analysis.confidence > 0.0);
    }

    #[test]
    fn test_ssh_detection() {
        let detector = EncryptionDetector::new();
        let payload = b"SSH-2.0-OpenSSH_8.9";
        let analysis = detector.detect(payload);
        assert_eq!(analysis.encryption_type, EncryptionType::Ssh);
        assert_eq!(analysis.confidence, 0.95);
    }

    #[test]
    fn test_wireguard_detection() {
        let detector = EncryptionDetector::new();
        let payload = b"\x17\x2b\x8c\x8e";
        let analysis = detector.detect(payload);
        assert_eq!(analysis.encryption_type, EncryptionType::Wireguard);
        assert_eq!(analysis.confidence, 0.95);
    }

    #[test]
    fn test_empty_payload() {
        let detector = EncryptionDetector::new();
        let analysis = detector.detect(&[]);
        assert_eq!(analysis.encryption_type, EncryptionType::None);
        assert_eq!(analysis.confidence, 0.0);
    }
}
