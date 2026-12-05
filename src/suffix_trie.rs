/// DomainSuffixTrie — Fast domain suffix matching
///
/// Inspired by PyGuardDNS's `DomainSuffixTrie` implementation.
///
/// A trie (prefix tree) that stores domain labels in REVERSE order,
/// enabling O(k) suffix matching where k is the number of labels
/// in the domain (typically 2-6 for most domains).
///
/// Example:
/// ```
/// use rustytrace::suffix_trie::DomainSuffixTrieSet;
/// let mut trie = DomainSuffixTrieSet::new();
/// trie.add_suffix("example.com");
/// assert!(trie.check_block("www.example.com").is_some());
/// assert!(trie.check_block("notexample.com").is_none());
/// ```

use std::collections::HashMap;

/// A node in the domain suffix trie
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

    /// Add a domain to the trie
    pub fn add(&mut self, domain: &str, value: Option<String>) {
        let mut node = self;
        let labels: Vec<&str> = domain.split('.').filter(|l| !l.is_empty()).collect();
        for label in labels.iter().rev() {
            let label = label.to_lowercase();
            node = node.children.entry(label).or_insert_with(TrieNode::new);
        }
        node.terminal = true;
        node.value = value;
    }

    /// Match a domain against the trie, returning the matched domain suffix
    pub fn match_domain(&self, domain: &str) -> Option<String> {
        let mut best: Option<String> = None;
        let mut node = self;

        let labels: Vec<&str> = domain.split('.').filter(|l| !l.is_empty()).collect();
        for label in labels.iter().rev() {
            let label = label.to_lowercase();
            node = match node.children.get(&label) {
                Some(n) => n,
                None => break,
            };
            if node.terminal {
                best = node.value.clone();
            }
        }

        best
    }

    /// Check if a domain matches any entry in the trie
    #[allow(dead_code)]
    pub fn contains(&self, domain: &str) -> bool {
        self.match_domain(domain).is_some()
    }
}

/// A domain suffix trie for efficient block/allow/rewrite lookups
///
/// Maintains separate tries for different rule types, enabling
/// fast O(k) matching where k is the number of domain labels.
#[derive(Debug, Default)]
pub struct DomainSuffixTrieSet {
    exact: TrieNode,
    suffix: TrieNode,
    wildcard: TrieNode,
}

impl DomainSuffixTrieSet {
    /// Create a new empty trie set
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an exact match rule
    pub fn add_exact(&mut self, domain: &str) {
        self.exact.add(domain, Some(domain.to_string()));
    }

    /// Add a suffix match rule (matches subdomains)
    pub fn add_suffix(&mut self, domain: &str) {
        self.suffix.add(domain, Some(domain.to_string()));
    }

    /// Add a wildcard rule (e.g., "*.example.com")
    pub fn add_wildcard(&mut self, domain: &str) {
        let clean = domain.strip_prefix('*').unwrap_or(domain);
        self.wildcard.add(clean, Some(domain.to_string()));
    }

    /// Check if a domain is blocked (exact > suffix > wildcard priority)
    pub fn check_block(&self, domain: &str) -> Option<String> {
        if let Some(matched) = self.exact.match_domain(domain) {
            return Some(matched);
        }
        if let Some(matched) = self.suffix.match_domain(domain) {
            return Some(matched);
        }
        if let Some(matched) = self.wildcard.match_domain(domain) {
            return Some(matched);
        }
        None
    }

    /// Check if a domain is explicitly allowed
    pub fn check_allow(&self, domain: &str) -> Option<String> {
        self.exact.match_domain(domain)
    }

    /// Check if a rewrite rule applies
    pub fn check_rewrite(&self, domain: &str) -> Option<String> {
        self.wildcard.match_domain(domain)
    }

    /// Get the number of rules in each category
    pub fn stats(&self) -> (usize, usize, usize) {
        (
            count_nodes(&self.exact),
            count_nodes(&self.suffix),
            count_nodes(&self.wildcard),
        )
    }
}

/// Count the number of terminal nodes in a trie
fn count_nodes(node: &TrieNode) -> usize {
    let mut count = if node.terminal { 1 } else { 0 };
    for child in node.children.values() {
        count += count_nodes(child);
    }
    count
}

/// RegexIndex — Fast regex rule matching with literal bucket pre-filtering
///
/// Inspired by PyGuardDNS's `RegexIndex` implementation.
/// Uses required literal extraction to avoid running regex on every domain.
#[derive(Debug, Default)]
pub struct RegexIndex {
    rules: Vec<(regex::Regex, String)>,
    literal_buckets: HashMap<String, Vec<usize>>,
    fallback: Vec<usize>,
}

impl RegexIndex {
    /// Create a new empty regex index
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a regex rule (raw pattern with delimiters, e.g., "/pattern/i")
    pub fn add(&mut self, raw_pattern: &str) {
        let pattern = raw_pattern
            .strip_prefix('/')
            .and_then(|s| s.strip_suffix('/'))
            .unwrap_or(raw_pattern);

        let compiled = match regex::Regex::new(&format!("(?i){}", pattern)) {
            Ok(r) => r,
            Err(_) => return,
        };

        let idx = self.rules.len();
        self.rules.push((compiled, raw_pattern.to_string()));

        let literals = extract_required_literals(pattern);
        if literals.is_empty() {
            self.fallback.push(idx);
        } else {
            for lit in literals {
                self.literal_buckets.entry(lit).or_default().push(idx);
            }
        }
    }

    /// Check if a domain matches any regex rule
    pub fn matches(&self, domain: &str) -> Option<String> {
        // Generate case-folded label and suffix n-gram tokens
        let lowered = domain.to_lowercase();
        let labels: Vec<&str> = lowered.split('.').filter(|l| !l.is_empty()).collect();
        let mut all_tokens: std::collections::HashSet<String> =
            labels.iter().map(|s| (*s).to_string()).collect();

        for i in 0..labels.len() {
            for j in (i + 1)..=labels.len() {
                let joined = labels[i..j].join(".");
                if joined.len() >= 3 {
                    all_tokens.insert(joined);
                }
            }
        }

        let mut candidates: std::collections::HashSet<usize> = std::collections::HashSet::new();

        for token in &all_tokens {
            if let Some(indices) = self.literal_buckets.get(token.as_str()) {
                for &idx in indices {
                    candidates.insert(idx);
                }
            }
        }

        for &idx in &self.fallback {
            candidates.insert(idx);
        }

        for &idx in &candidates {
            if self.rules[idx].0.is_match(domain) {
                return Some(self.rules[idx].1.clone());
            }
        }

        None
    }

    /// Get statistics about the regex index
    pub fn stats(&self) -> RegexStats {
        let total = self.rules.len();
        let fallback = self.fallback.len();
        let ratio = fallback as f64 / total.max(1) as f64;

        RegexStats {
            total_rules: total,
            fallback_rules: fallback,
            fallback_ratio: ratio,
            warning: if ratio > 0.10 {
                Some("High regex fallback ratio: many regex rules cannot be indexed".to_string())
            } else {
                None
            },
        }
    }
}

/// Statistics for a RegexIndex
#[derive(Debug)]
pub struct RegexStats {
    pub total_rules: usize,
    pub fallback_rules: usize,
    pub fallback_ratio: f64,
    pub warning: Option<String>,
}

/// Extract required literal substrings from a regex pattern
fn extract_required_literals(pattern: &str) -> Vec<String> {
    // Normalize escaped dots (`\.` and double-escaped `\\.`) to literal dots before splitting
    let p = pattern
        .to_lowercase()
        .replace("\\\\.", ".")
        .replace("\\.", ".");
    let mut literals = Vec::new();

    // If pattern uses top-level alternation `|`, literals are not guaranteed required
    if p.contains('|') {
        return literals;
    }

    let chunks: Vec<&str> = regex::Regex::new(r"\\[a-zA-Z]|[\[\]\(\)\{\}\^\$\*\+\?\\]")
        .ok()
        .map(|re| re.split(&p).collect())
        .unwrap_or_default();

    let ignored = ["com", "net", "org", "www", "http", "https", "invalid", "local"];

    for chunk in chunks {
        let chunk = chunk
            .trim()
            .trim_matches(|c| c == '.' || c == '-' || c == '_');
        if chunk.len() < 3 {
            continue;
        }
        if ignored.contains(&chunk) {
            continue;
        }
        if !chunk
            .chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            continue;
        }

        literals.push(chunk.to_string());

        for label in chunk.split('.') {
            if label.len() >= 3 && !ignored.contains(&label) {
                literals.push(label.to_string());
            }
        }
    }

    literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    literals.dedup();
    literals.truncate(6);

    literals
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
    fn test_suffix_trie_wildcard() {
        let mut trie = DomainSuffixTrieSet::new();
        trie.add_wildcard("*.local");

        assert!(trie.check_rewrite("printer.local").is_some());
        assert!(trie.check_rewrite("nas.local").is_some());
        assert!(trie.check_rewrite("notlocal.com").is_none());
    }

    #[test]
    fn test_regex_index_basic() {
        let mut index = RegexIndex::new();
        index.add("/ads\\.example\\.com/");
        index.add("/tracker\\.\\w+\\.com/");

        assert!(index.matches("ads.example.com").is_some());
        assert!(index.matches("tracker.analytics.com").is_some());
        assert!(index.matches("normal.example.com").is_none());
    }

    #[test]
    fn test_extract_literals() {
        let literals = extract_required_literals("ads\\\\.example\\\\.com");
        assert!(literals.iter().any(|l| l.contains("ads")));
        assert!(literals.iter().any(|l| l.contains("example")));
    }
}
