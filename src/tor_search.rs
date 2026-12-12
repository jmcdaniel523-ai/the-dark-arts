//! Built-In Zero-JavaScript Tor `.onion` Site Search Engine.
//!
//! Routes all live `.onion` and private web search queries strictly through
//! Tor SOCKS5h (`IsolateSOCKSAuth`) with zero clearnet IP/DNS leakage and zero
//! JavaScript execution. Every returned result is inspected automatically by
//! `phishing_shield::inspect_url()` before the user clicks it.

use crate::live_browser;
use crate::phishing_shield::{self, PinnedOnion, ShieldReport};

pub const AHMIA_ONION_HOST: &str =
    "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion";
pub const DDG_ONION_HOST: &str =
    "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SearchEngine {
    AhmiaOnion,
    DuckDuckGoOnion,
    VerifiedDirectory,
}

impl SearchEngine {
    pub fn label(self) -> &'static str {
        match self {
            SearchEngine::AhmiaOnion => "Ahmia .onion Search",
            SearchEngine::DuckDuckGoOnion => "DuckDuckGo Lite .onion",
            SearchEngine::VerifiedDirectory => "Verified Directory (Instant)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    #[allow(dead_code)]
    pub engine_label: String,
    pub shield: ShieldReport,
}

/// Detect whether raw address-bar input is a plain search query rather than a direct URL.
pub fn looks_like_search_query(input: &str) -> bool {
    let t = input.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        return false;
    }
    if t.contains(char::is_whitespace) {
        return true;
    }
    !t.contains('.')
}

/// RFC 3986 percent-encoding for safe URL query parameters.
pub fn url_encode_query(query: &str) -> String {
    let mut out = String::with_capacity(query.len() * 2);
    for b in query.trim().bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

/// Execute a Tor `.onion` or private web search strictly over SOCKS5h (or instant local directory).
pub fn execute_search(
    engine: SearchEngine,
    proxy_endpoint: Option<&str>,
    query: &str,
    pinned: &[PinnedOnion],
) -> Result<Vec<SearchResult>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("Enter one or more keywords to search Tor sites.".into());
    }

    if engine == SearchEngine::VerifiedDirectory {
        return Ok(search_verified_directory(q, pinned));
    }

    let Some(ep) = proxy_endpoint else {
        return Err(
            "No live Tor SOCKS5h tunnel active. Click 'Start Managed Tor' and 'Probe Local Tor / Arti' first (or switch to Verified Directory)."
                .into(),
        );
    };

    let enc = url_encode_query(q);
    match engine {
        SearchEngine::AhmiaOnion => {
            let search_url = format!("http://{AHMIA_ONION_HOST}/search/?q={enc}");
            let (_status, html) = live_browser::fetch_raw_html_over_tor(ep, &search_url, "search-ahmia")?;
            let results = parse_ahmia_results(&html, pinned);
            if results.is_empty() {
                return Err(format!(
                    "Ahmia .onion returned 0 parsed results for '{q}'. Try broader keywords or DuckDuckGo Lite .onion."
                ));
            }
            Ok(results)
        }
        SearchEngine::DuckDuckGoOnion => {
            let search_url = format!("https://{DDG_ONION_HOST}/lite/?q={enc}");
            let (_status, html) = live_browser::fetch_raw_html_over_tor(ep, &search_url, "search-ddg")?;
            let results = parse_ddg_lite_results(&html, pinned);
            if results.is_empty() {
                return Err(format!(
                    "DuckDuckGo Lite .onion returned 0 parsed results for '{q}'. Try different keywords."
                ));
            }
            Ok(results)
        }
        SearchEngine::VerifiedDirectory => Ok(search_verified_directory(q, pinned)),
    }
}

pub fn search_verified_directory(query: &str, pinned: &[PinnedOnion]) -> Vec<SearchResult> {
    let needle = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for item in pinned {
        if needle.is_empty()
            || item.label.to_ascii_lowercase().contains(&needle)
            || item.host.to_ascii_lowercase().contains(&needle)
            || needle == "all"
            || needle == "onion"
        {
            let url = format!("http://{}/", item.host);
            let shield = phishing_shield::inspect_url(&url, pinned);
            out.push(SearchResult {
                title: item.label.clone(),
                url,
                snippet: "Pinned & checksum-verified .onion v3 entry from your trusted local directory.".into(),
                engine_label: "Verified Directory".into(),
                shield,
            });
        }
    }
    out
}

/// Parse Ahmia `.onion` search result cards (`<li class="result">`) cleanly without JS.
pub fn parse_ahmia_results(html: &str, pinned: &[PinnedOnion]) -> Vec<SearchResult> {
    let mut results = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;

    while results.len() < 20 {
        let Some(pos) = lower[cursor..].find("class=\"result\"") else {
            break;
        };
        let block_start = cursor + pos;
        let block_end = lower[block_start..]
            .find("</li>")
            .map(|e| block_start + e)
            .unwrap_or_else(|| (block_start + 1800).min(html.len()));
        let block = &html[block_start..block_end];
        cursor = block_end;

        let url = extract_onion_from_block(block);
        let Some(url) = url else {
            continue;
        };
        let title = extract_first_anchor_text(block)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| url.clone());
        let snippet = extract_tag_inner(block, "p")
            .unwrap_or_else(|| "Indexed Tor hidden service discovered via Ahmia .onion.".into());

        if !results.iter().any(|r: &SearchResult| r.url == url) {
            let shield = phishing_shield::inspect_url(&url, pinned);
            results.push(SearchResult {
                title: truncate_clean(&title, 90),
                url,
                snippet: truncate_clean(&snippet, 190),
                engine_label: "Ahmia .onion".into(),
                shield,
            });
        }
    }

    // Fallback: scan any raw `.onion` v3 URLs if Ahmia changes its class markup.
    if results.is_empty() {
        for url in extract_any_onion_urls(html, 16) {
            if url.contains(AHMIA_ONION_HOST) {
                continue;
            }
            let shield = phishing_shield::inspect_url(&url, pinned);
            results.push(SearchResult {
                title: url.clone(),
                url,
                snippet: "Discovered .onion address in Ahmia search response.".into(),
                engine_label: "Ahmia .onion".into(),
                shield,
            });
        }
    }

    results
}

/// Parse DuckDuckGo Lite `.onion` HTML results (`result-link` anchors + `result-snippet`).
pub fn parse_ddg_lite_results(html: &str, pinned: &[PinnedOnion]) -> Vec<SearchResult> {
    let mut results = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;

    while results.len() < 16 {
        let Some(pos) = lower[cursor..].find("result-link") else {
            break;
        };
        let hit = cursor + pos;
        let tag_start = lower[..hit].rfind("<a").unwrap_or(hit);
        let window_end = (hit + 1400).min(html.len());
        let region = &html[tag_start..window_end];
        cursor = hit + 11;

        let Some(raw_href) = extract_attr(region, "href") else {
            continue;
        };
        let url = unwrap_ddg_redirect(&raw_href);
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let title = region
            .find('>')
            .and_then(|gt| {
                let after = &region[gt + 1..];
                after.find("</a>").map(|end| strip_tags(&after[..end]))
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| url.clone());

        let snippet = region
            .to_ascii_lowercase()
            .find("result-snippet")
            .and_then(|sp| {
                let s_after = &region[sp..];
                let gt = s_after.find('>')?;
                let inner = &s_after[gt + 1..];
                let end = inner.to_ascii_lowercase().find("</td>").unwrap_or(inner.len().min(220));
                Some(strip_tags(&inner[..end]))
            })
            .unwrap_or_else(|| "Private Tor search result via DuckDuckGo Lite .onion.".into());

        if !results.iter().any(|r: &SearchResult| r.url == url) {
            let shield = phishing_shield::inspect_url(&url, pinned);
            results.push(SearchResult {
                title: truncate_clean(&title, 90),
                url,
                snippet: truncate_clean(&snippet, 190),
                engine_label: "DuckDuckGo Lite .onion".into(),
                shield,
            });
        }
    }
    results
}

fn unwrap_ddg_redirect(href: &str) -> String {
    let decoded = decode_entities(href.trim());
    if let Some(idx) = decoded.find("uddg=") {
        let enc = &decoded[idx + 5..];
        let end = enc.find('&').unwrap_or(enc.len());
        return percent_decode(&enc[..end]);
    }
    if decoded.starts_with("//") {
        return format!("https:{decoded}");
    }
    decoded
}

fn extract_onion_from_block(block: &str) -> Option<String> {
    if let Some(cite) = extract_tag_inner(block, "cite") {
        let c = cite.trim();
        if c.to_ascii_lowercase().contains(".onion") {
            return Some(if c.starts_with("http://") || c.starts_with("https://") {
                c.to_string()
            } else {
                format!("http://{c}")
            });
        }
    }
    if let Some(href) = extract_attr(block, "href") {
        let dec = decode_entities(&href);
        if let Some(idx) = dec.find("redirect_url=") {
            let target = percent_decode(&dec[idx + 13..]);
            if target.to_ascii_lowercase().contains(".onion") {
                return Some(target);
            }
        }
        if dec.to_ascii_lowercase().contains(".onion") {
            return Some(dec);
        }
    }
    extract_any_onion_urls(block, 1).into_iter().next()
}

fn extract_any_onion_urls(text: &str, limit: usize) -> Vec<String> {
    let mut found = Vec::new();
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut idx = 0usize;

    while found.len() < limit {
        let Some(pos) = lower[idx..].find(".onion") else {
            break;
        };
        let end_host = idx + pos + 6;
        let mut start = idx + pos;
        while start > 0 {
            let b = bytes[start - 1];
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
                start -= 1;
            } else {
                break;
            }
        }
        let host = &lower[start..end_host];
        if host.len() >= 16 && host.ends_with(".onion") {
            let url = format!("http://{host}/");
            if !found.contains(&url) {
                found.push(url);
            }
        }
        idx = end_host;
    }
    found
}

fn extract_attr(snippet: &str, attr: &str) -> Option<String> {
    let lower = snippet.to_ascii_lowercase();
    let pat = format!("{attr}=\"");
    let pos = lower.find(&pat)?;
    let start = pos + pat.len();
    let end = snippet[start..].find('"')?;
    Some(snippet[start..start + end].trim().to_string())
}

fn extract_first_anchor_text(block: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let a = lower.find("<a ")?;
    let gt = lower[a..].find('>')? + a + 1;
    let end = lower[gt..].find("</a>")? + gt;
    Some(strip_tags(&block[gt..end]))
}

fn extract_tag_inner(block: &str, tag: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let s = lower.find(&open)?;
    let gt = lower[s..].find('>')? + s + 1;
    let end = lower[gt..].find(&close)? + gt;
    let cleaned = strip_tags(&block[gt..end]);
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    decode_entities(&out).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let mut t: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phishing_shield::{default_pinned_directory, is_valid_onion_v3_checksum, ShieldVerdict};

    #[test]
    fn validates_ahmia_and_pinned_v3_checksums() {
        assert!(is_valid_onion_v3_checksum(AHMIA_ONION_HOST));
        assert!(is_valid_onion_v3_checksum(DDG_ONION_HOST));
        for entry in default_pinned_directory() {
            assert!(
                is_valid_onion_v3_checksum(&entry.host),
                "Invalid pinned .onion v3 checksum: {}",
                entry.host
            );
        }
    }

    #[test]
    fn distinguishes_search_queries_from_direct_urls() {
        assert!(looks_like_search_query("monero wallet"));
        assert!(looks_like_search_query("privacy"));
        assert!(!looks_like_search_query("https://check.torproject.org/"));
        assert!(!looks_like_search_query(DDG_ONION_HOST));
        assert!(!looks_like_search_query("arcanedesignstudio.com"));
    }

    #[test]
    fn parses_ahmia_html_and_runs_phishing_shield() {
        let sample = r#"
            <ol class="searchResults">
              <li class="result">
                <h4><a href="/search/redirect?redirect_url=http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/">The Tor Project</a></h4>
                <p>Defend yourself against tracking and surveillance.</p>
                <cite>2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion</cite>
              </li>
            </ol>
        "#;
        let pinned = default_pinned_directory();
        let res = parse_ahmia_results(sample, &pinned);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].title, "The Tor Project");
        assert_eq!(res[0].shield.verdict, ShieldVerdict::VerifiedPinned);
    }

    #[test]
    fn parses_ddg_lite_results_cleanly() {
        let sample = r#"
            <tr><td><a rel="nofollow" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fcheck.torproject.org%2F" class="result-link">Tor Check</a></td></tr>
            <tr><td class="result-snippet">Verify whether your connection routes through Tor.</td></tr>
        "#;
        let res = parse_ddg_lite_results(sample, &default_pinned_directory());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].url, "https://check.torproject.org/");
        assert!(res[0].snippet.contains("Verify whether"));
    }
}
