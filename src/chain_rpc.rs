//! Live Tor-Routed Blockchain RPC (Bitcoin Electrum & Monero `.onion` Node).
//!
//! All blockchain balance queries and node probes route strictly through
//! `tor_engine::connect_socks5h` so no Electrum or Monero node ever learns the
//! user's real IP address.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use sha2::{Digest, Sha256};

use crate::tor_engine;

pub const DEFAULT_ELECTRUM_HOST: &str = "electrum.blockstream.info";
pub const DEFAULT_ELECTRUM_PORT: u16 = 50002;

#[derive(Clone, Debug)]
pub struct BtcBalanceResult {
    pub address: String,
    pub scripthash: String,
    pub confirmed_sats: u64,
    pub unconfirmed_sats: i64,
    pub server: String,
}

/// Convert a Bech32 Bitcoin Native SegWit (`bc1q...`) address into an Electrum
/// reversed-SHA256 scripthash (`SHA256(OP_0 <20-byte-hash>)` reversed).
pub fn btc_bech32_to_electrum_scripthash(address: &str) -> Result<String, String> {
    let (_hrp, version, program) = bech32::segwit::decode(address.trim())
        .map_err(|e| format!("Invalid Bech32 SegWit address: {e}"))?;
    if version.to_u8() != 0 || program.len() != 20 {
        return Err("Only SegWit v0 P2WPKH (bc1q...) addresses are supported for Electrum sync.".into());
    }

    // scriptPubKey = OP_0 (0x00) PUSH_20 (0x14) <20-byte pubkey hash>
    let mut script = Vec::with_capacity(22);
    script.push(0x00);
    script.push(0x14);
    script.extend_from_slice(&program);

    let hash = Sha256::digest(&script);
    let mut hex = String::with_capacity(64);
    for b in hash.iter().rev() {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// Query real confirmed and unconfirmed BTC satoshi balance via Electrum TLS over Tor SOCKS5h.
pub fn fetch_btc_balance_over_tor(
    proxy_endpoint: &str,
    address: &str,
    electrum_host: &str,
    electrum_port: u16,
) -> Result<BtcBalanceResult, String> {
    let scripthash = btc_bech32_to_electrum_scripthash(address)?;
    let iso = format!("wallet-btc:{}", &scripthash[..16]);
    let tcp = tor_engine::connect_socks5h_isolated(proxy_endpoint, electrum_host, electrum_port, Some(&iso))?;

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(electrum_host.to_string())
        .map_err(|_| format!("Invalid Electrum TLS host: {electrum_host}"))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("Electrum TLS init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.scripthash.get_balance\",\"params\":[\"{scripthash}\"]}}\n"
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("Electrum write failed: {e}"))?;
    let _ = tls.flush();

    let mut reader = BufReader::new(tls.take(65_536));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Electrum read failed: {e}"))?;

    let val: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("Invalid Electrum JSON: {e}"))?;
    let result = val
        .get("result")
        .ok_or_else(|| format!("Electrum server returned error: {line}"))?;

    let confirmed = result
        .get("confirmed")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let unconfirmed = result
        .get("unconfirmed")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);

    Ok(BtcBalanceResult {
        address: address.to_string(),
        scripthash,
        confirmed_sats: confirmed,
        unconfirmed_sats: unconfirmed,
        server: format!("{electrum_host}:{electrum_port}"),
    })
}

/// Broadcast a finalized raw Bitcoin transaction hex strictly over Tor SOCKS5h -> Electrum TLS.
pub fn broadcast_raw_tx_over_tor(
    proxy_endpoint: &str,
    electrum_host: &str,
    electrum_port: u16,
    raw_tx_hex: &str,
) -> Result<String, String> {
    let hex_clean = raw_tx_hex.trim();
    if hex_clean.len() < 120 || !hex_clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid raw transaction hex payload.".into());
    }

    let tcp = tor_engine::connect_socks5h(proxy_endpoint, electrum_host, electrum_port)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(electrum_host.to_string())
        .map_err(|_| "Invalid Electrum hostname.".to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name)
        .map_err(|e| format!("TLS init error: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"blockchain.transaction.broadcast\",\"params\":[\"{hex_clean}\"]}}\n"
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| format!("Electrum broadcast write failed: {e}"))?;

    let mut reader = BufReader::new(tls.take(16_384));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Electrum broadcast read failed: {e}"))?;

    let val: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("Invalid Electrum JSON: {e}"))?;
    if let Some(txid) = val.get("result").and_then(|v| v.as_str()) {
        return Ok(txid.to_string());
    }
    Err(format!("Electrum broadcast rejected: {}", line.trim()))
}

/// Probe a Monero `.onion` RPC daemon (`get_info`) over Tor SOCKS5h.
pub fn probe_monero_onion_node(
    proxy_endpoint: &str,
    onion_host: &str,
    port: u16,
) -> Result<String, String> {
    let mut stream = tor_engine::connect_socks5h(proxy_endpoint, onion_host, port)?;
    let body = r#"{"jsonrpc":"2.0","id":"0","method":"get_info"}"#;
    let req = format!(
        "POST /json_rpc HTTP/1.1\r\nHost: {onion_host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Monero RPC write failed: {e}"))?;
    let mut raw = Vec::new();
    let _ = stream.take(65_536).read_to_end(&mut raw);
    let txt = String::from_utf8_lossy(&raw);
    let json_body = txt.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&txt);
    let val: serde_json::Value =
        serde_json::from_str(json_body.trim()).map_err(|e| format!("Monero RPC parse failed: {e}"))?;
    let height = val
        .pointer("/result/height")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let synced = val
        .pointer("/result/synchronized")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(format!(
        "Monero .onion node live: height {height}, synchronized={synced}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_real_bc1q_electrum_scripthash() {
        // Known valid SegWit v0 address
        let sh = btc_bech32_to_electrum_scripthash("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
            .expect("scripthash");
        assert_eq!(sh.len(), 64);
        assert!(sh.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
