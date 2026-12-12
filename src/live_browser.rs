//! Live Zero-JavaScript `.onion` & HTTPS Page Fetcher over Tor SOCKS5h.
//!
//! Fetches real web pages strictly through `tor_engine::connect_socks5h`
//! (remote DNS, zero clearnet leak) using pure-Rust `rustls` + `webpki-roots`
//! for HTTPS and plain HTTP for `.onion` v3 services. Executes ZERO JavaScript.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::tor_engine;

#[derive(Clone, Debug)]
pub struct PageLink {
    pub label: String,
    pub href: String,
}

#[derive(Clone, Debug)]
pub struct LivePage {
    pub url: String,
    pub status_line: String,
    pub title: String,
    pub text_preview: String,
    pub links: Vec<PageLink>,
    pub onion_location: Option<String>,
    pub bytes_received: usize,
    pub via_proxy: String,
}

/// Fetch raw HTTP status line and HTML body strictly through Tor SOCKS5h with stream isolation.
pub fn fetch_raw_html_over_tor(
    proxy_endpoint: &str,
    raw_url: &str,
    isolation_prefix: &str,
) -> Result<(String, String), String> {
    let trimmed = raw_url.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (true, trimmed)
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().unwrap_or(if use_tls { 443 } else { 80 }),
        ),
        None => (host_port.to_string(), if use_tls { 443 } else { 80 }),
    };

    if host.is_empty() {
        return Err("Empty hostname in URL.".into());
    }

    let is_onion = host.to_ascii_lowercase().ends_with(".onion");
    if !use_tls && !is_onion {
        return Err("Blocked plaintext HTTP to clearnet. Use HTTPS or a .onion address.".into());
    }

    let isolation_token = format!("{isolation_prefix}:{host}:{port}");
    let tcp = tor_engine::connect_socks5h_isolated(proxy_endpoint, &host, port, Some(&isolation_token))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: text/html,text/plain;q=0.9\r\nAccept-Language: en-US,en;q=0.5\r\nConnection: close\r\n\r\n"
    );

    let mut raw_resp = Vec::new();
    let max_bytes: usize = 350_000;

    if use_tls {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS handshake init failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("TLS write over Tor failed: {e}"))?;
        let _ = tls.flush();
        read_bounded(&mut tls, &mut raw_resp, max_bytes);
    } else {
        let mut plain = tcp;
        plain
            .write_all(request.as_bytes())
            .map_err(|e| format!("HTTP write over Tor failed: {e}"))?;
        let _ = plain.flush();
        read_bounded(&mut plain, &mut raw_resp, max_bytes);
    }

    if raw_resp.is_empty() {
        return Err("Empty response received from Tor circuit.".into());
    }

    let text = String::from_utf8_lossy(&raw_resp);
    let (headers, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => ("HTTP/1.1 200 OK", text.as_ref()),
    };
    let status_line = headers.lines().next().unwrap_or("HTTP/1.1").trim().to_string();
    Ok((status_line, body.to_string()))
}

/// Fetch a live `.onion` or `https://` URL strictly through Tor SOCKS5h.
pub fn fetch_over_tor(proxy_endpoint: &str, raw_url: &str) -> Result<LivePage, String> {
    let trimmed = raw_url.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (true, trimmed)
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().unwrap_or(if use_tls { 443 } else { 80 }),
        ),
        None => (host_port.to_string(), if use_tls { 443 } else { 80 }),
    };

    if host.is_empty() {
        return Err("Empty hostname in URL.".into());
    }

    // Refuse plaintext HTTP to clearnet (only allow HTTP to `.onion` v3 services).
    let is_onion = host.to_ascii_lowercase().ends_with(".onion");
    if !use_tls && !is_onion {
        return Err("Blocked plaintext HTTP to clearnet. Use HTTPS or a .onion address.".into());
    }

    let isolation_token = format!("tab:{host}:{port}");
    let tcp = tor_engine::connect_socks5h_isolated(proxy_endpoint, &host, port, Some(&isolation_token))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: text/html,text/plain;q=0.9\r\nAccept-Language: en-US,en;q=0.5\r\nConnection: close\r\n\r\n"
    );

    let mut raw_resp = Vec::new();
    let max_bytes: usize = 350_000;

    if use_tls {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS handshake init failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("TLS write over Tor failed: {e}"))?;
        let _ = tls.flush();
        read_bounded(&mut tls, &mut raw_resp, max_bytes);
    } else {
        let mut plain = tcp;
        plain
            .write_all(request.as_bytes())
            .map_err(|e| format!("HTTP write over Tor failed: {e}"))?;
        let _ = plain.flush();
        read_bounded(&mut plain, &mut raw_resp, max_bytes);
    }

    if raw_resp.is_empty() {
        return Err("Empty response received from Tor circuit.".into());
    }

    let text = String::from_utf8_lossy(&raw_resp);
    let (headers, body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => ("HTTP/1.1 200 OK", text.as_ref()),
    };
    let status_line = headers.lines().next().unwrap_or("HTTP/1.1").trim().to_string();
    let onion_location = extract_onion_location_header(headers);
    let title = extract_tag_text(body, "title").unwrap_or_else(|| host.clone());
    let links = extract_links(body, &host, use_tls);
    let clean_text = html_to_readable_text(body);

    Ok(LivePage {
        url: trimmed.to_string(),
        status_line,
        title,
        text_preview: clean_text,
        links,
        onion_location,
        bytes_received: raw_resp.len(),
        via_proxy: proxy_endpoint.to_string(),
    })
}

fn extract_onion_location_header(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("onion-location") {
                let candidate = v.trim();
                if candidate.to_ascii_lowercase().contains(".onion") {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn read_bounded<R: Read>(reader: &mut R, out: &mut Vec<u8>, limit: usize) {
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(limit - out.len());
                out.extend_from_slice(&buf[..take]);
            }
            Err(_) => break,
        }
    }
}

fn extract_tag_text(html: &str, tag: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start_tag = lower.find(&open)?;
    let content_start = lower[start_tag..].find('>')? + start_tag + 1;
    let end = lower[content_start..].find(&close)? + content_start;
    let raw = html[content_start..end].trim();
    if raw.is_empty() { None } else { Some(decode_entities(raw)) }
}

fn extract_links(html: &str, base_host: &str, use_tls: bool) -> Vec<PageLink> {
    let mut links = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let scheme = if use_tls { "https" } else { "http" };

    while links.len() < 16 {
        let Some(pos) = lower[cursor..].find("href=\"") else {
            break;
        };
        let href_start = cursor + pos + 6;
        let Some(end_rel) = html[href_start..].find('"') else {
            break;
        };
        let raw_href = html[href_start..href_start + end_rel].trim();
        cursor = href_start + end_rel + 1;

        if raw_href.is_empty() || raw_href.starts_with('#') || raw_href.starts_with("javascript:") {
            continue;
        }
        let resolved = if raw_href.starts_with("http://") || raw_href.starts_with("https://") {
            raw_href.to_string()
        } else if raw_href.starts_with('/') {
            format!("{scheme}://{base_host}{raw_href}")
        } else {
            continue;
        };
        let label = resolved
            .strip_prefix("https://")
            .or_else(|| resolved.strip_prefix("http://"))
            .unwrap_or(&resolved)
            .chars()
            .take(58)
            .collect::<String>();
        if !links.iter().any(|l: &PageLink| l.href == resolved) {
            links.push(PageLink { label, href: resolved });
        }
    }
    links
}

fn html_to_readable_text(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut skip_block = false;
    let mut tag_buf = String::new();

    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                tag_buf.clear();
            }
            '>' if in_tag => {
                in_tag = false;
                let t = tag_buf.trim().to_ascii_lowercase();
                if t.starts_with("script") || t.starts_with("style") || t.starts_with("noscript") {
                    skip_block = true;
                } else if t.starts_with("/script") || t.starts_with("/style") || t.starts_with("/noscript") {
                    skip_block = false;
                } else if (t.starts_with("p") || t.starts_with("br") || t.starts_with("h1") || t.starts_with("h2") || t.starts_with("li") || t.starts_with("div"))
                    && !out.ends_with('\n') {
                        out.push('\n');
                    }
            }
            c if in_tag => tag_buf.push(c),
            c if !skip_block => out.push(c),
            _ => {}
        }
        if out.len() > 4500 {
            break;
        }
    }

    let cleaned = decode_entities(&out);
    cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_title_and_readable_text_without_scripts() {
        let html = "<html><head><title>Tor Check &amp; Status</title><script>evil()</script></head><body><h1>Congratulations</h1><p>This browser is configured to use Tor.</p><a href=\"/about\">About</a></body></html>";
        assert_eq!(extract_tag_text(html, "title").as_deref(), Some("Tor Check & Status"));
        let txt = html_to_readable_text(html);
        assert!(txt.contains("Congratulations"));
        assert!(!txt.contains("evil()"));
        let links = extract_links(html, "check.torproject.org", true);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].href, "https://check.torproject.org/about");
    }
}
