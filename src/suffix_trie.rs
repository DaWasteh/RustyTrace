//! DomainSuffixTrie, RegexIndex & Blocklist Parser
//!
//! Inspired by `PyGuardDNS` (`DomainSuffixTrie` & `RegexIndex`).
//!
//! Stores domain labels in reverse order for `O(k)` matching where `k` is the label count
//! (typically 2–6), with separate block, allow, and rewrite tries, strict exact vs suffix vs
//! wildcard semantics, safe regex literal-bucket pre-filtering, and an offline parser for
//! `hosts`, Adblock (`||domain^`), plain domain, and IP/CIDR blocklists.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// A node in the reverse-label domain trie.
#[derive(Debug, Default)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    value: Option<String>,
    terminal: bool,
}

impl TrieNode {
    fn new() -> Self {
        Self::default()
    }

    fn normalized_labels(domain: &str) -> Vec<String> {
        domain
            .trim()
            .trim_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
            .map(str::to_lowercase)
            .collect()
    }

    pub fn add(&mut self, domain: &str, value: Option<String>) {
        let labels = Self::normalized_labels(domain);
        if labels.is_empty() {
            return;
        }
        let mut node = self;
        for label in labels.iter().rev() {
            node = node.children.entry(label.clone()).or_insert_with(TrieNode::new);
        }
        node.terminal = true;
        node.value = value;
    }

    /// Suffix match: matches exact domain OR any subdomain (returns most specific terminal).
    pub fn match_suffix(&self, domain: &str) -> Option<String> {
        let labels = Self::normalized_labels(domain);
        if labels.is_empty() {
            return None;
        }
        let mut best: Option<String> = None;
        let mut node = self;
        for label in labels.iter().rev() {
            node = match node.children.get(label) {
                Some(n) => n,
                None => break,
            };
            if node.terminal {
                best = node.value.clone();
            }
        }
        best
    }

    /// Strict exact match: matches only when all labels match and the final node is terminal.
    pub fn match_exact(&self, domain: &str) -> Option<String> {
        let labels = Self::normalized_labels(domain);
        if labels.is_empty() {
            return None;
        }
        let mut node = self;
        for label in labels.iter().rev() {
            node = node.children.get(label)?;
        }
        if node.terminal {
            node.value.clone()
        } else {
            None
        }
    }

    /// Strict wildcard match (`*.example.com`): requires at least one extra subdomain label
    /// (`sub.example.com` matches, bare `example.com` does NOT).
    pub fn match_wildcard(&self, domain: &str) -> Option<String> {
        let labels = Self::normalized_labels(domain);
        if labels.len() < 2 {
            return None;
        }
        let mut best: Option<String> = None;
        let mut node = self;
        // Stop before consuming the leftmost label so at least one subdomain label remains.
        for label in labels[1..].iter().rev() {
            node = match node.children.get(label) {
                Some(n) => n,
                None => break,
            };
            if node.terminal {
                best = node.value.clone();
            }
        }
        best
    }
}

/// Separate reverse-label tries for block, allow, and rewrite lookups.
///
/// Priority within `check_block`: exact > suffix > wildcard.
#[derive(Debug, Default)]
pub struct DomainSuffixTrieSet {
    exact: TrieNode,
    suffix: TrieNode,
    wildcard: TrieNode,
    allow_exact: TrieNode,
    allow_suffix: TrieNode,
    allow_wildcard: TrieNode,
    rewrite_exact: TrieNode,
    rewrite_wildcard: TrieNode,
}

impl DomainSuffixTrieSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a strict exact block rule (matches `domain`, NOT `sub.domain`).
    pub fn add_exact(&mut self, domain: &str) {
        let clean = domain.trim().trim_start_matches('=');
        if !clean.is_empty() {
            self.exact.add(clean, Some(format!("={clean}")));
        }
    }

    /// Add a suffix block rule (matches `domain` and all subdomains).
    pub fn add_suffix(&mut self, domain: &str) {
        let clean = domain.trim();
        if !clean.is_empty() {
            self.suffix.add(clean, Some(clean.to_string()));
        }
    }

    /// Add a wildcard block rule (e.g. `"*.example.com"` — matches subdomains only).
    pub fn add_wildcard(&mut self, domain: &str) {
        let clean = domain
            .trim()
            .strip_prefix("*.")
            .or_else(|| domain.trim().strip_prefix('*'))
            .unwrap_or(domain.trim());
        if !clean.is_empty() {
            self.wildcard.add(clean, Some(domain.trim().to_string()));
        }
    }

    /// Add an explicit allow rule (`=exact`, `*.wildcard`, or suffix).
    pub fn add_allow(&mut self, domain: &str) {
        let t = domain.trim();
        if let Some(exact) = t.strip_prefix('=') {
            if !exact.is_empty() {
                self.allow_exact.add(exact, Some(t.to_string()));
            }
        } else if let Some(wild) = t.strip_prefix("*.") {
            if !wild.is_empty() {
                self.allow_wildcard.add(wild, Some(t.to_string()));
            }
        } else if !t.is_empty() {
            self.allow_suffix.add(t, Some(t.to_string()));
        }
    }

    /// Add a rewrite rule (`*.local` or exact domain).
    pub fn add_rewrite(&mut self, domain: &str) {
        let t = domain.trim();
        if let Some(wild) = t.strip_prefix("*.") {
            if !wild.is_empty() {
                self.rewrite_wildcard.add(wild, Some(t.to_string()));
            }
        } else if !t.is_empty() {
            self.rewrite_exact.add(t, Some(t.to_string()));
        }
    }

    /// Check if a domain is blocked (`exact > suffix > wildcard`).
    pub fn check_block(&self, domain: &str) -> Option<String> {
        self.exact
            .match_exact(domain)
            .or_else(|| self.suffix.match_suffix(domain))
            .or_else(|| self.wildcard.match_wildcard(domain))
    }

    /// Check if a domain is explicitly allowed (uses dedicated allow tries, never block tries).
    pub fn check_allow(&self, domain: &str) -> Option<String> {
        self.allow_exact
            .match_exact(domain)
            .or_else(|| self.allow_suffix.match_suffix(domain))
            .or_else(|| self.allow_wildcard.match_wildcard(domain))
    }

    /// Check if a rewrite rule applies (uses dedicated rewrite tries).
    pub fn check_rewrite(&self, domain: &str) -> Option<String> {
        self.rewrite_exact
            .match_exact(domain)
            .or_else(|| self.rewrite_wildcard.match_wildcard(domain))
    }

    /// Return counts of `(exact, suffix, wildcard)` block rules.
    pub fn stats(&self) -> (usize, usize, usize) {
        (
            count_nodes(&self.exact),
            count_nodes(&self.suffix),
            count_nodes(&self.wildcard),
        )
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

fn count_nodes(node: &TrieNode) -> usize {
    let mut count = usize::from(node.terminal);
    for child in node.children.values() {
        count += count_nodes(child);
    }
    count
}

/// Parse a `/pattern/flags` literal into `(pattern_body, case_insensitive)`.
pub fn parse_regex_literal(raw: &str) -> Option<(&str, bool)> {
    let t = raw.trim();
    if !t.starts_with('/') || t.len() < 3 {
        return None;
    }
    let last_slash = t.rfind('/')?;
    if last_slash == 0 {
        return None;
    }
    let body = &t[1..last_slash];
    let flags = &t[last_slash + 1..];
    if body.is_empty() || !flags.chars().all(|c| matches!(c, 'i' | 'm' | 's' | 'u')) {
        return None;
    }
    // Domain matching is case-insensitive by default unless specified otherwise.
    Some((body, true))
}

/// Fast regex rule matcher with conservative literal-bucket pre-filtering (zero false negatives).
#[derive(Debug, Default)]
pub struct RegexIndex {
    rules: Vec<(regex::Regex, String)>,
    /// Literal substring (lowercased, ≥ 3 chars) -> indices of rules requiring that substring.
    literal_buckets: Vec<(String, Vec<usize>)>,
    literal_pos: HashMap<String, usize>,
    fallback: Vec<usize>,
}

impl RegexIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compile and add a regex rule (`/pattern/` or `/pattern/i` or raw regex). Silently ignores invalid patterns.
    pub fn add(&mut self, raw_pattern: &str) {
        let _ = self.try_add(raw_pattern);
    }

    /// Compile and add a regex rule, returning an error message if the pattern is invalid.
    pub fn try_add(&mut self, raw_pattern: &str) -> Result<(), String> {
        let trimmed = raw_pattern.trim();
        let pattern = if let Some((body, _)) = parse_regex_literal(trimmed) {
            body
        } else if trimmed.starts_with('/') {
            return Err("Unclosed regex delimiter (use /pattern/ or /pattern/i)".to_string());
        } else {
            trimmed
        };
        if pattern.is_empty() {
            return Err("Regex pattern cannot be empty".to_string());
        }

        let compiled = regex::Regex::new(&format!("(?i){pattern}"))
            .map_err(|e| format!("Invalid regex: {e}"))?;

        let idx = self.rules.len();
        self.rules.push((compiled, trimmed.to_string()));

        // Pick a SINGLE guaranteed-required literal anchor per rule (prevents redundant hits).
        if let Some(lit) = extract_best_required_literal(pattern) {
            if let Some(&pos) = self.literal_pos.get(&lit) {
                self.literal_buckets[pos].1.push(idx);
            } else {
                let pos = self.literal_buckets.len();
                self.literal_pos.insert(lit.clone(), pos);
                self.literal_buckets.push((lit, vec![idx]));
            }
        } else {
            self.fallback.push(idx);
        }
        Ok(())
    }

    /// Check if `domain` matches any indexed regex rule (substring-safe, zero false negatives).
    pub fn matches(&self, domain: &str) -> Option<String> {
        let lowered = domain.trim().trim_end_matches('.').to_lowercase();
        let mut candidates: Vec<usize> = Vec::new();
        let mut seen: HashSet<usize> = HashSet::new();

        for (lit, indices) in &self.literal_buckets {
            if lowered.contains(lit.as_str()) {
                for &idx in indices {
                    if seen.insert(idx) {
                        candidates.push(idx);
                    }
                }
            }
        }
        for &idx in &self.fallback {
            if seen.insert(idx) {
                candidates.push(idx);
            }
        }
        candidates.sort_unstable();

        for idx in candidates {
            if self.rules[idx].0.is_match(&lowered) {
                return Some(self.rules[idx].1.clone());
            }
        }
        None
    }

    pub fn stats(&self) -> RegexStats {
        let total = self.rules.len();
        let fallback = self.fallback.len();
        let ratio = if total == 0 {
            0.0
        } else {
            fallback as f64 / total as f64
        };
        RegexStats {
            total_rules: total,
            fallback_rules: fallback,
            fallback_ratio: ratio,
            warning: if total > 0 && ratio > 0.25 {
                Some(format!(
                    "{fallback}/{total} regex rule(s) ({:.0}%) lack a required literal and run in fallback scan",
                    ratio * 100.0
                ))
            } else {
                None
            },
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug)]
pub struct RegexStats {
    pub total_rules: usize,
    pub fallback_rules: usize,
    pub fallback_ratio: f64,
    pub warning: Option<String>,
}

/// Conservatively extract one guaranteed-required lowercase literal substring (≥ 3 chars)
/// from `pattern`. Any pattern with top-level alternation `|` or literals inside groups `(...)`,
/// char classes `[...]`, or followed by `?`, `*`, `{0,...}` is skipped to guarantee zero false negatives.
fn extract_best_required_literal(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let n = chars.len();
    let mut paren_depth = 0usize;
    let mut in_bracket = false;
    let mut current = String::new();
    let mut literals: Vec<String> = Vec::new();

    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if cur.len() >= 3 {
            out.push(cur.to_lowercase());
        }
        cur.clear();
    };

    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if in_bracket {
            if ch == '\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if ch == ']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }

        if ch == '\\' && i + 1 < n {
            let next = chars[i + 1];
            let followed_by_opt = is_optional_quantifier(&chars, i + 2);
            if paren_depth == 0
                && !followed_by_opt
                && matches!(next, '.' | '-' | '_')
            {
                current.push(next);
            } else {
                flush(&mut current, &mut literals);
            }
            i += 2;
            continue;
        }

        match ch {
            '|' if paren_depth == 0 => {
                // Top-level alternation means no single branch is guaranteed required.
                return None;
            }
            '(' => {
                flush(&mut current, &mut literals);
                paren_depth += 1;
            }
            ')' => {
                flush(&mut current, &mut literals);
                paren_depth = paren_depth.saturating_sub(1);
            }
            '[' => {
                flush(&mut current, &mut literals);
                in_bracket = true;
            }
            '^' | '$' | '.' | '*' | '+' | '?' | '{' | '}' => {
                flush(&mut current, &mut literals);
            }
            _ if paren_depth == 0 => {
                if is_optional_quantifier(&chars, i + 1) {
                    flush(&mut current, &mut literals);
                } else if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    current.push(ch);
                } else {
                    flush(&mut current, &mut literals);
                }
            }
            _ => {}
        }
        i += 1;
    }
    flush(&mut current, &mut literals);

    const IGNORED: &[&str] = &["com", "net", "org", "www", "http", "https"];
    literals
        .into_iter()
        .map(|s| s.trim_matches('.').to_string())
        .filter(|s| s.len() >= 3 && !IGNORED.contains(&s.as_str()))
        .max_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)))
}

fn is_optional_quantifier(chars: &[char], idx: usize) -> bool {
    match chars.get(idx).copied() {
        Some('?' | '*') => true,
        Some('{') => chars.get(idx + 1).copied() == Some('0'),
        _ => false,
    }
}

/// Parsed entry from an imported `hosts`, Adblock (`||domain^`), plain domain, or CIDR blocklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocklistEntry {
    BlockDomain(String),
    AllowDomain(String),
    BlockIp(String),
}

/// Parse lines from common offline blocklist formats:
/// - `hosts` files (`0.0.0.0 ads.example.com`, `127.0.0.1 tracker.io`, `:: bad.host`)
/// - Adblock / Pi-hole syntax (`||ads.example.com^`, `@@||safe.example.com^`)
/// - Plain domains (`doubleclick.net`), wildcards (`*.telemetry.io`), exact (`=api.foo.com`), regex (`/ads\..+/i`)
/// - IPv4 / IPv6 addresses and CIDRs (`198.51.100.0/24`, `1.1.1.1`)
pub fn parse_blocklist_text(text: &str) -> Vec<BlocklistEntry> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with('[')
            || line.starts_with("//")
        {
            continue;
        }
        // Strip inline `#` comments (except inside `/regex/`).
        if !line.starts_with('/') {
            if let Some((before, _)) = line.split_once('#') {
                line = before.trim();
            }
        }
        if line.is_empty() {
            continue;
        }

        // Adblock allow `@@||domain^`
        if let Some(rest) = line.strip_prefix("@@||") {
            let dom = rest.split(['^', '$', '/']).next().unwrap_or("").trim().to_lowercase();
            if is_valid_domain_token(&dom) && seen.insert(format!("A:{dom}")) {
                out.push(BlocklistEntry::AllowDomain(dom));
            }
            continue;
        }
        // Adblock block `||domain^`
        if let Some(rest) = line.strip_prefix("||") {
            let dom = rest.split(['^', '$', '/']).next().unwrap_or("").trim().to_lowercase();
            if is_valid_domain_token(&dom) && seen.insert(format!("D:{dom}")) {
                out.push(BlocklistEntry::BlockDomain(dom));
            }
            continue;
        }

        // Regex rule `/pattern/i`
        if parse_regex_literal(line).is_some() {
            if seen.insert(format!("D:{line}")) {
                out.push(BlocklistEntry::BlockDomain(line.to_string()));
            }
            continue;
        }

        // `hosts` format: `<ip> <host1> [host2 ...]`
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[0].parse::<IpAddr>().is_ok() {
            let is_sink = matches!(parts[0], "0.0.0.0" | "127.0.0.1" | "::" | "::1");
            if is_sink {
                for &host in &parts[1..] {
                    let dom = host.trim().trim_end_matches('.').to_lowercase();
                    if is_valid_domain_token(&dom)
                        && !matches!(
                            dom.as_str(),
                            "localhost" | "localhost.localdomain" | "local" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"
                        )
                        && seen.insert(format!("D:{dom}"))
                    {
                        out.push(BlocklistEntry::BlockDomain(dom));
                    }
                }
            }
            continue;
        }

        let token = parts[0].trim();
        // Single IP or CIDR
        if crate::core::rule_engine::IpTarget::parse(token).is_ok() {
            let canon = token.to_lowercase();
            if seen.insert(format!("I:{canon}")) {
                out.push(BlocklistEntry::BlockIp(canon));
            }
            continue;
        }

        // Exact `=domain`, wildcard `*.domain`, or plain suffix domain
        let lower = token.trim_end_matches('.').to_lowercase();
        let body = lower
            .strip_prefix('=')
            .or_else(|| lower.strip_prefix("*."))
            .unwrap_or(&lower);
        if is_valid_domain_token(body) && seen.insert(format!("D:{lower}")) {
            out.push(BlocklistEntry::BlockDomain(lower));
        }
    }

    out
}

fn is_valid_domain_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suffix_trie_basic() {
        let mut trie = DomainSuffixTrieSet::new();
        trie.add_suffix("example.com");
        trie.add_suffix("youtube.com");

        assert!(trie.check_block("www.example.com").is_some());
        assert!(trie.check_block("sub.example.com").is_some());
        assert!(trie.check_block("youtube.com").is_some());
        assert!(trie.check_block("www.youtube.com").is_some());
        assert!(trie.check_block("notexample.com").is_none());
        assert!(trie.check_block("google.com").is_none());
    }

    #[test]
    fn test_exact_allow_and_wildcard_semantics() {
        let mut trie = DomainSuffixTrieSet::new();
        trie.add_exact("example.com");
        assert!(trie.check_block("example.com").is_some());
        assert!(
            trie.check_block("sub.example.com").is_none(),
            "exact rule must not match subdomains"
        );
        assert!(
            trie.check_allow("example.com").is_none(),
            "block exact rule must not mark domain allowed"
        );

        trie.add_allow("=safe.example.com");
        assert!(trie.check_allow("safe.example.com").is_some());
        assert!(trie.check_allow("other.safe.example.com").is_none());

        trie.add_wildcard("*.ads.io");
        assert!(trie.check_block("a.ads.io").is_some());
        assert!(trie.check_block("x.y.ads.io").is_some());
        assert!(
            trie.check_block("ads.io").is_none(),
            "wildcard rule requires at least one subdomain label"
        );

        trie.add_rewrite("*.local");
        assert!(trie.check_rewrite("printer.local").is_some());
        assert!(trie.check_rewrite("local").is_none());
        assert!(trie.check_rewrite("notlocal.com").is_none());
    }

    #[test]
    fn test_regex_index_substring_optional_and_flags() {
        let mut index = RegexIndex::new();
        index.try_add("/ads\\.example\\.com/").unwrap();
        index.try_add("/adserver/i").unwrap();
        index.try_add("/^a(tracker)?\\.com$/").unwrap();
        assert!(index.try_add("/[unclosed/").is_err());

        assert!(index.matches("ads.example.com").is_some());
        assert!(index.matches("myadserver.cdn.net").is_some());
        assert!(index.matches("a.com").is_some());
        assert!(index.matches("atracker.com").is_some());
        assert!(index.matches("clean.example.org").is_none());
    }

    #[test]
    fn test_parse_blocklist_formats() {
        let raw = r#"
# Comment
! Adblock header
0.0.0.0 localhost
0.0.0.0 tracker.example.com ads.example.com
||telemetry.vendor.io^$third-party
@@||allow.vendor.io^
*.metrics.app
=exact.host.net
198.51.100.0/24
/^pixel[0-9]+\./i
"#;
        let parsed = parse_blocklist_text(raw);
        assert_eq!(
            parsed,
            vec![
                BlocklistEntry::BlockDomain("tracker.example.com".into()),
                BlocklistEntry::BlockDomain("ads.example.com".into()),
                BlocklistEntry::BlockDomain("telemetry.vendor.io".into()),
                BlocklistEntry::AllowDomain("allow.vendor.io".into()),
                BlocklistEntry::BlockDomain("*.metrics.app".into()),
                BlocklistEntry::BlockDomain("=exact.host.net".into()),
                BlocklistEntry::BlockIp("198.51.100.0/24".into()),
                BlocklistEntry::BlockDomain("/^pixel[0-9]+\\./i".into()),
            ]
        );
    }
}
