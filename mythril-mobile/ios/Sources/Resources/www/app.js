(() => {
  "use strict";

  const VAULT_STORAGE_KEY = "mythril_encrypted_vault_v1";
  const INTRO_PREF_KEY = "mythril_show_intro_on_launch";

  let vaultKey = null;
  let unlockBusy = false;
  let lockGeneration = 0;
  let privacyMasked = false;
  let airgapMode = false;
  let swapDir = "btc-xmr";
  let swapStep = 0;
  let selectedFee = 12;
  let asbMode = "custom";
  let nativeTorReady = false;
  let nativeTorPct = 0;
  let txFilter = "all";
  let lastVerifiedMaker = "";

  function emptyVaultData() {
    return {
      seedWords: "",
      utxos: [],
      orders: [],
      xmrBalance: 0
    };
  }

  let vaultData = emptyVaultData();

  const $ = (id) => document.getElementById(id);

  // =========================================================================
  // 0. NATIVE BRIDGE (ANDROID + iOS ASYNC TOR / KEYCHAIN ADAPTER)
  // =========================================================================
  let bridgeSeq = 0;
  const pendingTorPings = new Map();
  const pendingNewNyms = new Map();
  const pendingKeychain = new Map();

  function hasAndroidBridge() {
    return Boolean(window.MythrilBridge && typeof window.MythrilBridge.torPingOnionAsync === "function");
  }

  function hasIOSBridge() {
    return Boolean(window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.mythrilBridge);
  }

  function hasNativeTorBridge() {
    return hasAndroidBridge() || hasIOSBridge();
  }

  window.__onMythrilTorPing = (requestId, result) => {
    const entry = pendingTorPings.get(requestId);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingTorPings.delete(requestId);
    entry.resolve(String(result || "ERROR: Empty native Tor response."));
  };

  window.__onMythrilNewNym = (requestId, result) => {
    const entry = pendingNewNyms.get(requestId);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingNewNyms.delete(requestId);
    entry.resolve(String(result || "ERROR: Empty native NEWNYM response."));
  };

  window.__onMythrilKeychainResult = (requestId, status, value) => {
    const entry = pendingKeychain.get(requestId);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingKeychain.delete(requestId);
    entry.resolve({
      status: String(status || "error"),
      value: value == null ? null : String(value)
    });
  };

  function nativeTorPing(host, port) {
    return new Promise((resolve) => {
      const id = "ping-" + (++bridgeSeq);
      const timer = setTimeout(() => {
        pendingTorPings.delete(id);
        resolve("ERROR: Tor SOCKS5 ping timed out after 12 seconds.");
      }, 12000);
      pendingTorPings.set(id, { resolve, timer });

      if (hasAndroidBridge()) {
        window.MythrilBridge.torPingOnionAsync(id, host, port);
      } else if (hasIOSBridge()) {
        window.webkit.messageHandlers.mythrilBridge.postMessage({
          action: "torPingOnionAsync",
          requestId: id,
          host,
          port
        });
      } else {
        clearTimeout(timer);
        pendingTorPings.delete(id);
        resolve("ERROR: Native Tor daemon unavailable in browser preview.");
      }
    });
  }

  function nativeSendNewNym() {
    return new Promise((resolve) => {
      const id = "nym-" + (++bridgeSeq);
      const timer = setTimeout(() => {
        pendingNewNyms.delete(id);
        resolve("ERROR: Tor NEWNYM timed out.");
      }, 8000);
      pendingNewNyms.set(id, { resolve, timer });

      if (window.MythrilBridge && typeof window.MythrilBridge.sendNewNymAsync === "function") {
        window.MythrilBridge.sendNewNymAsync(id);
      } else if (hasIOSBridge()) {
        window.webkit.messageHandlers.mythrilBridge.postMessage({
          action: "sendNewNymAsync",
          requestId: id
        });
      } else {
        clearTimeout(timer);
        pendingNewNyms.delete(id);
        resolve("ERROR: Native Tor ControlPort NEWNYM requires the Android or iOS app.");
      }
    });
  }

  function iosKeychainCall(action, payload) {
    return new Promise((resolve) => {
      if (!hasIOSBridge()) {
        resolve({ status: "error", value: "iOS bridge unavailable." });
        return;
      }
      const id = "kc-" + (++bridgeSeq);
      const timer = setTimeout(() => {
        pendingKeychain.delete(id);
        resolve({ status: "error", value: "iOS Keychain request timed out." });
      }, 5000);
      pendingKeychain.set(id, { resolve, timer });
      window.webkit.messageHandlers.mythrilBridge.postMessage({
        action,
        requestId: id,
        payload: payload || ""
      });
    });
  }

  async function readStoredVaultBlob() {
    if (hasIOSBridge()) {
      // Strictly trust Keychain outcome on iOS; NEVER treat an error/timeout as "not_found".
      return await iosKeychainCall("vaultLoad");
    }
    const raw = localStorage.getItem(VAULT_STORAGE_KEY);
    return raw ? { status: "found", value: raw } : { status: "not_found", value: null };
  }

  async function writeStoredVaultBlob(blobStr) {
    if (hasIOSBridge()) {
      const res = await iosKeychainCall("vaultSave", blobStr);
      if (res.status !== "ok") {
        return { ok: false, error: res.value || "iOS Keychain save failed." };
      }
      return { ok: true };
    }
    try {
      localStorage.setItem(VAULT_STORAGE_KEY, blobStr);
      return { ok: true };
    } catch {
      return { ok: false, error: "Local storage quota exceeded or blocked." };
    }
  }

  async function removeStoredVaultBlob() {
    if (hasIOSBridge()) {
      const res = await iosKeychainCall("vaultDelete");
      return res.status === "ok";
    }
    localStorage.removeItem(VAULT_STORAGE_KEY);
    return true;
  }

  // =========================================================================
  // 1. PURE-JS KECCAK / SHA3-256, TOR V3 .ONION, BTC & XMR CHECKSUMS + BIP-174 PSBT
  // =========================================================================
  const RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];
  const ROTC = [1n,3n,6n,10n,15n,21n,28n,36n,45n,55n,2n,14n,27n,41n,56n,8n,25n,43n,62n,18n,39n,61n,20n,44n];
  const PILN = [10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1];
  const MASK64 = 0xffffffffffffffffn;
  const rotl64 = (x, n) => ((x << n) | (x >> (64n - n))) & MASK64;

  function keccakF1600(st) {
    const bc = new Array(5);
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1n);
        for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = PILN[i];
        bc[0] = st[j];
        st[j] = rotl64(t, ROTC[i]);
        t = bc[0];
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
      st[0] ^= RC[r];
    }
  }

  function keccakSponge256(bytes, domainPad) {
    const rate = 136;
    const st = new Array(25).fill(0n);
    const padLen = rate - (bytes.length % rate);
    const padded = new Uint8Array(bytes.length + padLen);
    padded.set(bytes);
    padded[bytes.length] = domainPad;
    padded[padded.length - 1] |= 0x80;
    for (let off = 0; off < padded.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) {
        let lane = 0n;
        for (let b = 0; b < 8; b++) lane |= BigInt(padded[off + i * 8 + b]) << BigInt(8 * b);
        st[i] ^= lane;
      }
      keccakF1600(st);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 4; i++) {
      for (let b = 0; b < 8; b++) out[i * 8 + b] = Number((st[i] >> BigInt(8 * b)) & 0xffn);
    }
    return out;
  }

  const sha3_256 = (bytes) => keccakSponge256(bytes, 0x06);
  const keccak_256 = (bytes) => keccakSponge256(bytes, 0x01);

  function verifyOnionV3(raw) {
    const cleaned = String(raw || "").trim().toLowerCase()
      .replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
    if (!cleaned.endsWith(".onion")) return { ok: false, msg: "Address must end with .onion" };
    const stem = cleaned.slice(0, -6);
    if (stem.length !== 56 || !/^[a-z2-7]{56}$/.test(stem)) {
      return { ok: false, msg: "Tor v3 onion address must be 56 lowercase Base32 characters." };
    }
    const decoded = new Uint8Array(35);
    let bitBuf = 0, bitCount = 0, idx = 0;
    for (let i = 0; i < stem.length; i++) {
      const c = stem.charCodeAt(i);
      const v = c >= 97 ? c - 97 : c - 50 + 26;
      bitBuf = (bitBuf << 5) | v;
      bitCount += 5;
      if (bitCount >= 8) {
        bitCount -= 8;
        decoded[idx++] = (bitBuf >> bitCount) & 0xff;
      }
    }
    if (decoded[34] !== 0x03) return { ok: false, msg: "Invalid Tor v3 version byte (expected 0x03)." };
    const prefix = new TextEncoder().encode(".onion checksum");
    const checkBuf = new Uint8Array(prefix.length + 32 + 1);
    checkBuf.set(prefix, 0);
    checkBuf.set(decoded.subarray(0, 32), prefix.length);
    checkBuf[prefix.length + 32] = 0x03;
    const digest = sha3_256(checkBuf);
    if (digest[0] !== decoded[32] || digest[1] !== decoded[33]) {
      return { ok: false, msg: "SHA3-256 rend-spec-v3 checksum mismatch — possible phishing address." };
    }
    return { ok: true, host: cleaned, msg: "Authentic Tor v3 .onion checksum verified (SHA3-256 PASS)." };
  }

  // Real BIP-173 / BIP-350 Bech32/Bech32m Validator
  const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  function bech32Polymod(values) {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of values) {
      const b = chk >> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) {
        if ((b >> i) & 1) chk ^= GEN[i];
      }
    }
    return chk;
  }

  function convertBits(data, fromBits, toBits) {
    let acc = 0, bits = 0;
    const out = [];
    const maxv = (1 << toBits) - 1;
    for (const value of data) {
      if (value < 0 || (value >> fromBits) !== 0) return null;
      acc = (acc << fromBits) | value;
      bits += fromBits;
      while (bits >= toBits) {
        bits -= toBits;
        out.push((acc >> bits) & maxv);
      }
    }
    if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) return null;
    return new Uint8Array(out);
  }

  function validateBitcoinBech32(addr) {
    if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) return null;
    const lower = addr.toLowerCase();
    const pos = lower.lastIndexOf("1");
    if (pos < 1 || pos + 7 > lower.length || lower.length > 90) return null;
    const hrp = lower.slice(0, pos);
    if (hrp !== "bc" && hrp !== "tb") return null;
    const data = [];
    for (let i = pos + 1; i < lower.length; i++) {
      const idx = BECH32_CHARSET.indexOf(lower[i]);
      if (idx === -1) return null;
      data.push(idx);
    }
    const hrpExp = [];
    for (let i = 0; i < hrp.length; i++) hrpExp.push(hrp.charCodeAt(i) >> 5);
    hrpExp.push(0);
    for (let i = 0; i < hrp.length; i++) hrpExp.push(hrp.charCodeAt(i) & 31);
    const polymod = bech32Polymod(hrpExp.concat(data));
    const version = data[0];
    if (version === 0 && polymod !== 1) return null;
    if (version >= 1 && version <= 16 && polymod !== 0x2bc830a3) return null;
    if (version > 16) return null;
    const prog = convertBits(data.slice(1, -6), 5, 8);
    if (!prog || prog.length < 2 || prog.length > 40) return null;
    if (version === 0 && prog.length !== 20 && prog.length !== 32) return null;
    if (version === 1 && prog.length !== 32) return null;
    const scriptPubKey = new Uint8Array(2 + prog.length);
    scriptPubKey[0] = version === 0 ? 0x00 : 0x50 + version;
    scriptPubKey[1] = prog.length;
    scriptPubKey.set(prog, 2);
    return {
      coin: "BTC",
      kind: version === 0 ? (prog.length === 20 ? "Bech32 P2WPKH" : "Bech32 P2WSH") : "Bech32m Taproot (v" + version + ")",
      scriptPubKey
    };
  }

  // Real Base58Check Bitcoin Validator (double SHA-256)
  const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function base58Decode(str) {
    let n = 0n;
    for (let i = 0; i < str.length; i++) {
      const idx = B58_ALPHABET.indexOf(str[i]);
      if (idx === -1) return null;
      n = n * 58n + BigInt(idx);
    }
    const bytes = [];
    while (n > 0n) {
      bytes.push(Number(n & 0xffn));
      n >>= 8n;
    }
    bytes.reverse();
    let leadingZeros = 0;
    while (leadingZeros < str.length && str[leadingZeros] === "1") leadingZeros++;
    const out = new Uint8Array(leadingZeros + bytes.length);
    out.set(bytes, leadingZeros);
    return out;
  }

  async function validateBitcoinBase58(addr) {
    const raw = base58Decode(addr);
    if (!raw || raw.length !== 25) return null;
    const payload = raw.subarray(0, 21);
    const chk = raw.subarray(21, 25);
    const h1 = new Uint8Array(await crypto.subtle.digest("SHA-256", payload));
    const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", h1));
    for (let i = 0; i < 4; i++) {
      if (h2[i] !== chk[i]) return null;
    }
    const ver = payload[0];
    const hash160 = payload.subarray(1, 21);
    if (ver === 0x00) {
      const spk = new Uint8Array(25);
      spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14;
      spk.set(hash160, 3);
      spk[23] = 0x88; spk[24] = 0xac;
      return { coin: "BTC", kind: "Base58Check P2PKH", scriptPubKey: spk };
    }
    if (ver === 0x05) {
      const spk = new Uint8Array(23);
      spk[0] = 0xa9; spk[1] = 0x14;
      spk.set(hash160, 2);
      spk[22] = 0x87;
      return { coin: "BTC", kind: "Base58Check P2SH", scriptPubKey: spk };
    }
    return null;
  }

  // Real Monero Base58 + Keccak-256 Checksum Validator
  const XMR_ENC_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11];
  function validateMoneroAddress(addr) {
    if (addr.length !== 95 && addr.length !== 106) return null;
    const fullBlocks = Math.floor(addr.length / 11);
    const lastBlockLen = addr.length % 11;
    const lastBytes = XMR_ENC_BLOCK_SIZES.indexOf(lastBlockLen);
    if (lastBytes === -1) return null;
    const out = new Uint8Array(fullBlocks * 8 + lastBytes);
    for (let b = 0; b < fullBlocks; b++) {
      let num = 0n;
      for (let i = 0; i < 11; i++) {
        const v = B58_ALPHABET.indexOf(addr[b * 11 + i]);
        if (v === -1) return null;
        num = num * 58n + BigInt(v);
      }
      if (num >= (1n << 64n)) return null;
      for (let i = 7; i >= 0; i--) {
        out[b * 8 + i] = Number(num & 0xffn);
        num >>= 8n;
      }
    }
    if (lastBytes > 0) {
      let num = 0n;
      const start = fullBlocks * 11;
      for (let i = 0; i < lastBlockLen; i++) {
        const v = B58_ALPHABET.indexOf(addr[start + i]);
        if (v === -1) return null;
        num = num * 58n + BigInt(v);
      }
      if (num >= (1n << BigInt(lastBytes * 8))) return null;
      for (let i = lastBytes - 1; i >= 0; i--) {
        out[fullBlocks * 8 + i] = Number(num & 0xffn);
        num >>= 8n;
      }
    }
    const netByte = out[0];
    if (netByte !== 18 && netByte !== 42 && netByte !== 19) return null;
    const payload = out.subarray(0, out.length - 4);
    const chk = out.subarray(out.length - 4);
    const digest = keccak_256(payload);
    for (let i = 0; i < 4; i++) {
      if (digest[i] !== chk[i]) return null;
    }
    const kind = netByte === 18 ? "Monero Mainnet Standard" : netByte === 42 ? "Monero Mainnet Subaddress" : "Monero Integrated";
    return { coin: "XMR", kind, scriptPubKey: null };
  }

  // Real BIP-174 Unsigned PSBT Assembler (v0 global unsigned transaction)
  function writeVarInt(buf, n) {
    if (n < 0xfd) { buf.push(n); return; }
    if (n <= 0xffff) { buf.push(0xfd, n & 0xff, (n >> 8) & 0xff); return; }
    buf.push(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
  }
  function writeUint32LE(buf, n) {
    buf.push(n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
  }
  function writeUint64LE(buf, big) {
    let v = BigInt(big);
    for (let i = 0; i < 8; i++) {
      buf.push(Number(v & 0xffn));
      v >>= 8n;
    }
  }
  function parseTxidVout(rawRef) {
    const m = /^([0-9a-fA-F]{64}):(\d+)$/.exec(String(rawRef || "").trim());
    if (!m) return null;
    const hex = m[1];
    const vout = parseInt(m[2], 10);
    if (!Number.isSafeInteger(vout) || vout < 0 || vout > 0xffffffff) return null;
    const hashLE = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      hashLE[31 - i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return { hashLE, vout, normalized: hex.toLowerCase() + ":" + vout };
  }

  function buildUnsignedBip174Psbt(spendableUtxos, destScriptPubKey, feeRateSatVb) {
    const parsedInputs = [];
    for (const u of spendableUtxos) {
      const ref = parseTxidVout(u.txid);
      if (!ref) {
        return { ok: false, msg: "UTXO outpoint \"" + u.txid + "\" is not a valid 64-char hex txid:vout." };
      }
      parsedInputs.push(ref);
    }
    const totalSats = spendableUtxos.reduce((acc, u) => acc + Math.round((Number(u.btc) || 0) * 1e8), 0);
    const estVbytes = 11 + spendableUtxos.length * 68 + 31;
    const feeSats = estVbytes * feeRateSatVb;
    const outSats = totalSats - feeSats;
    if (outSats <= 546) {
      return { ok: false, msg: "Spendable UTXO sum (" + totalSats + " sats) does not cover estimated fee (" + feeSats + " sats) + dust threshold." };
    }

    // Build unsigned Bitcoin v2 transaction (BIP-125 RBF sequence 0xfffffffd)
    const tx = [];
    writeUint32LE(tx, 2); // version 2
    writeVarInt(tx, parsedInputs.length);
    for (const { hashLE, vout } of parsedInputs) {
      for (let i = 0; i < 32; i++) tx.push(hashLE[i]);
      writeUint32LE(tx, vout);
      tx.push(0x00); // empty scriptSig (unsigned)
      writeUint32LE(tx, 0xfffffffd); // BIP-125 RBF enabled
    }
    writeVarInt(tx, 1); // 1 output
    writeUint64LE(tx, outSats);
    writeVarInt(tx, destScriptPubKey.length);
    for (let i = 0; i < destScriptPubKey.length; i++) tx.push(destScriptPubKey[i]);
    writeUint32LE(tx, 0); // locktime 0

    // Wrap into BIP-174 PSBT binary: magic + global unsigned tx (key 0x00) + global separator + per-input/output separators
    const psbt = [0x70, 0x73, 0x62, 0x74, 0xff];
    psbt.push(0x01, 0x00); // key len 1, type 0x00 (PSBT_GLOBAL_UNSIGNED_TX)
    writeVarInt(psbt, tx.length);
    for (let i = 0; i < tx.length; i++) psbt.push(tx[i]);
    psbt.push(0x00); // end global map
    for (let i = 0; i < spendableUtxos.length; i++) psbt.push(0x00); // per-input map separator
    psbt.push(0x00); // per-output map separator

    return {
      ok: true,
      bytes: new Uint8Array(psbt),
      b64: toB64(new Uint8Array(psbt)),
      outSats,
      feeSats
    };
  }

  // =========================================================================
  // 2. OPENING CAVERN DOORS SEQUENCE (2-Beat Vault Doors -> Mythril Seal)
  // =========================================================================
  function isIntroEnabled() {
    return localStorage.getItem(INTRO_PREF_KEY) !== "off";
  }

  function syncIntroSettingBtn() {
    const on = isIntroEnabled();
    const btn = $("introSettingToggle");
    if (btn) {
      btn.textContent = on ? "ON" : "OFF";
      btn.className = "toggle-btn chamfer-sm" + (on ? " on" : "");
    }
    const qsw = $("quickIntroSwitch");
    if (qsw) qsw.classList.toggle("on", on);
  }

  let introTimers = [];
  function clearIntroTimers() {
    introTimers.forEach((id) => clearTimeout(id));
    introTimers = [];
  }

  let deleteArmedUntil = 0;
  let idleLockTimer = null;

  function resetIdleTimer() {
    if (idleLockTimer) clearTimeout(idleLockTimer);
    if (vaultKey) {
      idleLockTimer = setTimeout(() => lockVault("Auto-locked after 5 minutes of inactivity."), 300000);
    }
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden && vaultKey) lockVault("Auto-locked when app moved to background.");
  });
  window.__onMythrilBackgroundLock = () => {
    if (vaultKey) lockVault("Auto-locked when app moved to background.");
  };
  ["pointerdown", "keydown"].forEach((ev) => document.addEventListener(ev, resetIdleTimer, { passive: true }));

  function closeIntro() {
    clearIntroTimers();
    document.body.classList.remove("splash-active");
    const el = $("cavernIntro");
    if (el) {
      el.classList.add("hidden");
      el.setAttribute("inert", "");
    }
  }

  function openDoorsAndEnter(targetTab = "welcome") {
    const el = $("cavernIntro");
    if (!el) return;
    clearIntroTimers();
    document.body.classList.remove("splash-active");
    el.classList.add("phase-exit");
    introTimers.push(setTimeout(() => {
      closeIntro();
      if (targetTab) switchTab(targetTab);
    }, 520));
  }

  function playCavernIntro(force = false) {
    const el = $("cavernIntro");
    if (!el) return;
    if (!force && (!isIntroEnabled() || window.matchMedia("(prefers-reduced-motion: reduce)").matches)) {
      closeIntro();
      return;
    }
    clearIntroTimers();
    document.body.classList.add("splash-active");
    el.removeAttribute("inert");
    el.classList.remove(
      "hidden",
      "phase-glow",
      "phase-open",
      "phase-tablet",
      "phase-tablet-out",
      "phase-mythril",
      "phase-mythril-out",
      "phase-exit"
    );
    introTimers.push(setTimeout(() => el.classList.add("phase-glow"), 450));
    introTimers.push(setTimeout(() => el.classList.add("phase-open"), 1050));
    introTimers.push(setTimeout(() => el.classList.add("phase-mythril"), 2050));
    introTimers.push(setTimeout(() => el.classList.add("phase-mythril-out"), 3350));
    introTimers.push(setTimeout(() => {
      document.body.classList.remove("splash-active");
      el.classList.add("phase-exit");
    }, 3900));
    introTimers.push(setTimeout(() => closeIntro(), 4600));
  }

  // =========================================================================
  // 3. WEBCRYPTO PBKDF2-600K + AES-256-GCM ENCRYPTED VAULT
  // =========================================================================
  async function deriveVaultKey(passphrase, saltBytes) {
    const baseKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: 600000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function toB64(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
  }
  function fromB64(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  let currentSaltB64 = "";

  async function saveEncryptedVault() {
    if (!vaultKey || !currentSaltB64) return false;
    const keySnap = vaultKey;
    const saltSnap = currentSaltB64;
    const genSnap = lockGeneration;
    const dataSnap = JSON.stringify(vaultData);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const pt = new TextEncoder().encode(dataSnap);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, keySnap, pt));
    if (genSnap !== lockGeneration) return false;
    const blob = JSON.stringify({ v: 2, salt: saltSnap, iv: toB64(iv), ct: toB64(ct) });
    const saved = await writeStoredVaultBlob(blob);
    if (!saved.ok) {
      setBanner("vaultStatusBox", "Vault save failed: " + (saved.error || "secure storage unavailable."), false);
      return false;
    }
    return true;
  }

  function setBanner(id, text, ok) {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.className = "toast-banner" + (ok === true ? " ok" : ok === false ? " err" : "");
  }

  async function unlockVault() {
    if (unlockBusy) return;
    const pass = $("vaultPassInput").value;
    const confirmPass = $("vaultPassConfirmInput") ? $("vaultPassConfirmInput").value : "";
    if (!pass || pass.length < 12) {
      setBanner("vaultStatusBox", "Passphrase must be at least 12 characters for AES-256-GCM security.", false);
      return;
    }
    unlockBusy = true;
    const myGen = lockGeneration;
    const unlockBtn = $("unlockVaultBtn");
    if (unlockBtn) unlockBtn.disabled = true;
    try {
      const stored = await readStoredVaultBlob();
      if (myGen !== lockGeneration) return;
      if (stored.status === "error") {
        setBanner("vaultStatusBox", "Secure storage read error (" + (stored.value || "unavailable") + "). Refusing to overwrite existing vault.", false);
        return;
      }
      if (stored.status === "not_found") {
        if (!confirmPass) {
          setBanner("vaultStatusBox", "Re-enter your passphrase in Confirm Passphrase before creating a new vault.", false);
          return;
        }
        if (confirmPass !== pass) {
          setBanner("vaultStatusBox", "Passphrase confirmation does not match.", false);
          return;
        }
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const newKey = await deriveVaultKey(pass, salt);
        if (myGen !== lockGeneration) return;
        const newSaltB64 = toB64(salt);
        vaultData = emptyVaultData();
        currentSaltB64 = newSaltB64;
        vaultKey = newKey;
        const ok = await saveEncryptedVault();
        if (!ok || myGen !== lockGeneration) {
          vaultKey = null;
          currentSaltB64 = "";
          return;
        }
        setBanner("vaultStatusBox", "AES-256-GCM (PBKDF2-600k) Mythril Vault forged and unsealed.", true);
      } else {
        try {
          const parsed = JSON.parse(stored.value || "");
          if (!parsed.salt || !parsed.iv || !parsed.ct) throw new Error("corrupt");
          const key = await deriveVaultKey(pass, fromB64(parsed.salt));
          if (myGen !== lockGeneration) return;
          const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(parsed.iv) }, key, fromB64(parsed.ct));
          if (myGen !== lockGeneration) return;
          const dec = JSON.parse(new TextDecoder().decode(pt));
          vaultData = {
            seedWords: typeof dec.seedWords === "string" ? dec.seedWords : "",
            utxos: Array.isArray(dec.utxos) ? dec.utxos : [],
            orders: Array.isArray(dec.orders) ? dec.orders : [],
            xmrBalance: Number.isFinite(Number(dec.xmrBalance)) ? Number(dec.xmrBalance) : 0
          };
          currentSaltB64 = parsed.salt;
          vaultKey = key;
          setBanner("vaultStatusBox", "Vault unsealed cleanly via PBKDF2-SHA256 (600k) + AES-256-GCM.", true);
        } catch {
          setBanner("vaultStatusBox", "Incorrect passphrase or tampered vault ciphertext.", false);
          return;
        }
      }
      $("vaultPassInput").value = "";
      if ($("vaultPassConfirmInput")) $("vaultPassConfirmInput").value = "";
      $("vaultChip").textContent = "VAULT UNSEALED";
      $("vaultChip").className = "vault-seal-tag unlocked chamfer-sm";
      resetIdleTimer();
      renderUtxos();
      renderOrders();
      updateBalances();
    } finally {
      unlockBusy = false;
      if (unlockBtn) unlockBtn.disabled = false;
    }
  }

  function lockVault(reason) {
    lockGeneration++;
    const safeReason = typeof reason === "string" && reason.trim()
      ? reason
      : "Vault sealed and sensitive data cleared from memory.";
    vaultKey = null;
    currentSaltB64 = "";
    if (idleLockTimer) clearTimeout(idleLockTimer);
    vaultData = emptyVaultData();
    $("seedDisplayBox").style.display = "none";
    $("seedDisplayBox").textContent = "";
    $("vaultChip").textContent = "VAULT SEALED";
    $("vaultChip").className = "vault-seal-tag chamfer-sm";
    renderUtxos();
    renderOrders();
    updateBalances();
    setBanner("vaultStatusBox", safeReason, true);
  }

  async function deleteWallet() {
    const now = Date.now();
    if (now > deleteArmedUntil) {
      deleteArmedUntil = now + 8000;
      const warn = "Confirm Delete: tap Delete Wallet a second time within 8 seconds to permanently shred local keys.";
      setBanner("vaultStatusBox", warn, false);
      setBanner("welcomeNoticeBox", warn, false);
      return;
    }
    deleteArmedUntil = 0;
    const removed = await removeStoredVaultBlob();
    if (!removed) {
      setBanner("vaultStatusBox", "Keychain deletion reported an error — retry when device is unlocked.", false);
      return;
    }
    lockVault("Local encrypted wallet permanently shredded.");
    setBanner("welcomeNoticeBox", "Local encrypted wallet shredded. Tap Deposit to forge a new stronghold.", true);
  }

  // =========================================================================
  // 4. PORTFOLIO, SWAP, UTXO & PSBT (ZERO FABRICATED BALANCES OR MARKET DATA)
  // =========================================================================
  function renderBalanceCurve() {
    const lineEl = $("detailLinePath");
    const areaEl = $("detailAreaPath");
    const heroLine = $("heroSparkLine");
    const heroArea = $("heroSparkArea");
    const active = privacyMasked ? [] : vaultData.utxos.filter((u) => !u.frozen);
    if (!active.length) {
      if (lineEl) lineEl.setAttribute("d", "M4 86 L316 86");
      if (areaEl) areaEl.setAttribute("d", "M4 86 L316 86 L316 94 L4 94 Z");
      if (heroLine) {
        heroLine.setAttribute("d", "M2 42 L94 42");
        heroLine.setAttribute("stroke", "#8a7c66");
        heroLine.setAttribute("stroke-dasharray", "3 3");
      }
      if (heroArea) heroArea.setAttribute("d", "M2 42 L94 42 L94 48 L2 48 Z");
      return;
    }
    let running = 0;
    const pts = [0];
    for (let i = active.length - 1; i >= 0; i--) {
      running += Number(active[i].btc) || 0;
      pts.push(running);
    }
    const maxVal = Math.max(0.00000001, ...pts);
    const coords = pts.map((v, i) => {
      const x = Math.round(4 + (312 * i) / Math.max(1, pts.length - 1));
      const y = Math.round(86 - (70 * v) / maxVal);
      return (i === 0 ? "M" : "L") + x + " " + y;
    });
    const d = coords.join(" ");
    if (lineEl) lineEl.setAttribute("d", d);
    if (areaEl) areaEl.setAttribute("d", d + " L316 94 L4 94 Z");

    const heroCoords = pts.map((v, i) => {
      const x = Math.round(2 + (92 * i) / Math.max(1, pts.length - 1));
      const y = Math.round(42 - (34 * v) / maxVal);
      return (i === 0 ? "M" : "L") + x + " " + y;
    }).join(" ");
    if (heroLine) {
      heroLine.setAttribute("d", heroCoords);
      heroLine.setAttribute("stroke", "#e2cca8");
      heroLine.removeAttribute("stroke-dasharray");
    }
    if (heroArea) heroArea.setAttribute("d", heroCoords + " L94 48 L2 48 Z");
  }

  function renderHomeLedger() {
    const host = $("homeTxList");
    if (!host) return;
    host.textContent = "";

    const rows = [];
    vaultData.utxos.forEach((u) => {
      rows.push({
        type: u.frozen ? "withdraw" : "deposit",
        title: u.label || "Watch-Only UTXO",
        sub: u.txid + (u.frozen ? " · Auto-Frozen Anti-Dust" : " · Bitcoin Native SegWit"),
        amt: u.frozen ? "FROZEN" : "+" + Number(u.btc).toFixed(8) + " BTC",
        cls: u.frozen ? "dn" : "up"
      });
    });
    vaultData.orders.forEach((o) => {
      rows.push({
        type: "swap",
        title: o.label,
        sub: o.id + (o.notes ? " · " + o.notes : ""),
        amt: "RECEIPT",
        cls: "up"
      });
    });

    const filtered = rows.filter((r) => txFilter === "all" || r.type === txFilter);
    if (!filtered.length) {
      const empty = document.createElement("div");
      empty.className = "tx-row";
      const left = document.createElement("div");
      const t = document.createElement("div");
      t.className = "tx-title";
      t.textContent = vaultKey ? "No Recorded UTXOs or Receipts Yet" : "Vault Sealed · Zero Unverified Entries";
      const s = document.createElement("div");
      s.className = "tx-sub";
      s.textContent = vaultKey
        ? "Add a watch-only UTXO in the UTXO tab or seal a swap receipt in Vault."
        : "Unseal your vault to view decrypted UTXOs and encrypted receipts.";
      left.appendChild(t);
      left.appendChild(s);
      const right = document.createElement("div");
      right.className = "tx-amt";
      right.textContent = "0.00 BTC";
      empty.appendChild(left);
      empty.appendChild(right);
      host.appendChild(empty);
      return;
    }

    filtered.forEach((r) => {
      const row = document.createElement("div");
      row.className = "tx-row";
      row.dataset.txType = r.type;
      const left = document.createElement("div");
      const t = document.createElement("div");
      t.className = "tx-title";
      t.textContent = r.title;
      const s = document.createElement("div");
      s.className = "tx-sub";
      s.textContent = r.sub;
      left.appendChild(t);
      left.appendChild(s);
      const right = document.createElement("div");
      right.className = "tx-amt " + r.cls;
      right.textContent = privacyMasked ? "••••••" : r.amt;
      row.appendChild(left);
      row.appendChild(right);
      host.appendChild(row);
    });
  }

  function updateBalances() {
    const activeBtc = vaultData.utxos.filter((u) => !u.frozen).reduce((a, b) => a + (Number(b.btc) || 0), 0);
    const frozenCount = vaultData.utxos.filter((u) => u.frozen).length;
    const xmrBal = Number.isFinite(Number(vaultData.xmrBalance)) ? Number(vaultData.xmrBalance) : 0;

    if ($("watchUtxoCount")) $("watchUtxoCount").textContent = vaultData.utxos.length + " Active";
    if ($("watchUtxoFrozen")) $("watchUtxoFrozen").textContent = frozenCount + " Frozen";

    if (privacyMasked) {
      $("totalFiatText").textContent = "•••••••• BTC";
      $("totalBtcSub").textContent = "PRIVACY MASK ACTIVE";
      $("btcRowBal").textContent = "•••••• BTC";
      $("btcRowFiat").textContent = "••••••";
      $("xmrRowBal").textContent = "•••••• XMR";
      if ($("heroFiatVal")) $("heroFiatVal").textContent = "••••••••";
      if ($("heroDeltaAmt")) $("heroDeltaAmt").textContent = "MASKED";
      if ($("watchBtcUsd")) $("watchBtcUsd").textContent = "••••••";
      if ($("watchXmrUsd")) $("watchXmrUsd").textContent = "••••••";
      if ($("colBtcVal")) $("colBtcVal").textContent = "••••••";
      if ($("colXmrVal")) $("colXmrVal").textContent = "••••••";
      $("swapAvailLabel").textContent = "Avail: ••••••";
    } else {
      const btcFull = activeBtc.toFixed(8) + " BTC";
      const btcShort = activeBtc.toFixed(4) + " BTC";
      $("totalFiatText").textContent = btcFull;
      $("totalBtcSub").textContent = "OFFLINE · NO CLEARNET PRICE FEED";
      $("btcRowBal").textContent = btcFull;
      $("btcRowFiat").textContent = vaultData.utxos.length > 0 ? "WATCH-ONLY" : "SELF-CUSTODY";
      $("xmrRowBal").textContent = xmrBal.toFixed(6) + " XMR";
      if ($("heroFiatVal")) $("heroFiatVal").textContent = btcFull;
      if ($("heroDeltaAmt")) $("heroDeltaAmt").textContent = vaultKey ? "UNSEALED" : "SEALED";
      if ($("heroDeltaPill")) $("heroDeltaPill").textContent = vaultData.utxos.length > 0 ? "WATCH-ONLY" : "OFFLINE · ZERO CLEARNET";
      if ($("watchBtcUsd")) $("watchBtcUsd").textContent = btcShort;
      if ($("watchXmrUsd")) $("watchXmrUsd").textContent = xmrBal > 0 ? xmrBal.toFixed(4) + " XMR" : "SHIELDED";
      if ($("colBtcVal")) $("colBtcVal").textContent = "Self-Custody";
      if ($("colXmrVal")) $("colXmrVal").textContent = xmrBal.toFixed(4) + " XMR";
      $("swapAvailLabel").textContent = swapDir === "btc-xmr"
        ? "Avail: " + activeBtc.toFixed(6) + " BTC"
        : "Avail: " + xmrBal.toFixed(4) + " XMR";
    }
    renderUtxos();
    renderHomeLedger();
    renderBalanceCurve();
    updateSwapEstimate();
  }

  function updateSwapEstimate() {
    const amt = parseFloat($("swapAmtInput").value || "0");
    if (!Number.isFinite(amt) || amt <= 0) {
      $("swapEstOut").textContent = "ENTER AMOUNT";
      return;
    }
    $("swapEstOut").textContent = "PEER-TO-PEER ASB";
  }

  function flipSwapPair() {
    swapDir = swapDir === "btc-xmr" ? "xmr-btc" : "btc-xmr";
    const isBtc = swapDir === "btc-xmr";
    $("fromCoinIcon").textContent = isBtc ? "₿" : "ɱ";
    $("fromCoinSym").textContent = isBtc ? "BTC" : "XMR";
    $("toCoinIcon").textContent = isBtc ? "ɱ" : "₿";
    $("toCoinSym").textContent = isBtc ? "XMR" : "BTC";
    $("swapAmtInput").value = isBtc ? "0.010" : "2.50";
    updateBalances();
  }

  function renderSwapRail() {
    document.querySelectorAll("#swapRail .rail-node").forEach((n, i) => {
      n.className = "rail-node chamfer-sm" + (i < swapStep ? " done" : i === swapStep ? " active" : "");
    });
  }

  function renderUtxos() {
    const host = $("utxoList");
    host.textContent = "";
    if (!vaultData.utxos.length) {
      const empty = document.createElement("div");
      empty.className = "mono";
      empty.style.marginBottom = "10px";
      empty.textContent = vaultKey
        ? "No watch-only UTXOs recorded yet. Add one below to manage Coin Control and anti-dust freeze rules."
        : "Vault sealed. Unseal your vault to view or manage encrypted UTXO entries.";
      host.appendChild(empty);
      return;
    }
    vaultData.utxos.forEach((u) => {
      const row = document.createElement("div");
      row.className = "item-pill chamfer-sm" + (u.frozen ? " frozen" : "");
      const info = document.createElement("div");
      const title = document.createElement("div");
      title.style.fontWeight = "700";
      title.style.fontSize = "13px";
      title.textContent = (privacyMasked ? "•••••• BTC · " : Number(u.btc).toFixed(8) + " BTC · ") + u.label;
      const meta = document.createElement("div");
      meta.className = "mono";
      meta.textContent = u.txid + (u.frozen ? " · FROZEN" : " · SPENDABLE");
      info.appendChild(title);
      info.appendChild(meta);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "forged-steel-btn chamfer-sm";
      btn.style.flex = "0 0 auto";
      btn.style.minHeight = "36px";
      btn.textContent = u.frozen ? "Unfreeze" : "Freeze";
      btn.addEventListener("click", async () => {
        if (!vaultKey) {
          setBanner("sendStatusBox", "Unseal your vault first to modify UTXO freeze state.", false);
          return;
        }
        u.frozen = !u.frozen;
        const ok = await saveEncryptedVault();
        if (!ok) {
          u.frozen = !u.frozen;
          return;
        }
        renderUtxos();
        updateBalances();
      });
      row.appendChild(info);
      row.appendChild(btn);
      host.appendChild(row);
    });
  }

  function renderOrders() {
    const host = $("ordersList");
    host.textContent = "";
    if (!vaultData.orders.length) {
      const empty = document.createElement("div");
      empty.className = "mono";
      empty.textContent = "No encrypted receipts stored yet.";
      host.appendChild(empty);
      return;
    }
    vaultData.orders.forEach((o) => {
      const row = document.createElement("div");
      row.className = "item-pill chamfer-sm";
      const left = document.createElement("div");
      const t = document.createElement("div");
      t.style.fontWeight = "700";
      t.style.fontSize = "13px";
      t.textContent = o.label;
      const m = document.createElement("div");
      m.className = "mono";
      m.textContent = o.id + " · " + o.notes;
      left.appendChild(t);
      left.appendChild(m);
      row.appendChild(left);
      host.appendChild(row);
    });
  }

  // =========================================================================
  // 5. NAVIGATION & EVENT WIRING
  // =========================================================================
  window.__onMythrilTorState = (pct, text, ready) => {
    nativeTorPct = Number(pct) || 0;
    nativeTorReady = Boolean(ready);
    $("torHudText").textContent = nativeTorReady ? "TOR 100% SEALED" : "TOR " + nativeTorPct + "%";
    setBanner("torSecStatusBox", text, nativeTorReady);
  };

  function switchTab(name) {
    document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + name));
    document.querySelectorAll(".dock-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    window.scrollTo({ top: 0, behavior: "smooth" });
    setTimeout(syncRedScrollThumb, 60);
  }

  document.querySelectorAll(".dock-tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.jump)));

  $("welcomeCreateBtn").addEventListener("click", () => {
    switchTab("vault");
    setTimeout(() => $("vaultPassInput")?.focus(), 200);
  });
  $("welcomeBackupBtn").addEventListener("click", () => {
    switchTab("vault");
    if (vaultKey && vaultData.seedWords) {
      $("seedDisplayBox").style.display = "block";
      $("seedDisplayBox").textContent = "Backup Seed: " + vaultData.seedWords;
    } else {
      setBanner("vaultStatusBox", "Unseal your vault below, then tap Forge 128-Bit Seed.", true);
    }
  });
  $("welcomeSwapBtn").addEventListener("click", () => switchTab("swap"));
  $("welcomeDeleteBtn").addEventListener("click", () => void deleteWallet());

  if ($("torLockSwitch")) {
    $("torLockSwitch").addEventListener("click", () => {
      setBanner("welcomeNoticeBox", "Tor Circuit Lock is permanently enforced (fail-closed, zero clearnet fallback).", true);
    });
  }

  if ($("doorCreateWalletBtn")) {
    $("doorCreateWalletBtn").addEventListener("click", () => {
      openDoorsAndEnter("vault");
      setTimeout(() => $("vaultPassInput")?.focus(), 1650);
    });
  }
  if ($("skipIntroBtn")) {
    $("skipIntroBtn").addEventListener("click", () => openDoorsAndEnter("welcome"));
  }
  if ($("cavernIntro")) {
    $("cavernIntro").addEventListener("click", () => openDoorsAndEnter("welcome"));
    $("cavernIntro").addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openDoorsAndEnter("welcome");
      }
    });
  }
  $("replayIntroBtn").addEventListener("click", () => playCavernIntro(true));
  $("introSettingToggle").addEventListener("click", () => {
    localStorage.setItem(INTRO_PREF_KEY, isIntroEnabled() ? "off" : "on");
    syncIntroSettingBtn();
  });
  if ($("quickIntroSwitch")) {
    $("quickIntroSwitch").addEventListener("click", () => {
      localStorage.setItem(INTRO_PREF_KEY, isIntroEnabled() ? "off" : "on");
      syncIntroSettingBtn();
    });
  }
  if ($("quickMaskSwitch")) {
    $("quickMaskSwitch").addEventListener("click", () => {
      privacyMasked = !privacyMasked;
      $("quickMaskSwitch").classList.toggle("on", privacyMasked);
      updateBalances();
    });
  }
  const MODE_COPY = {
    standard: "Balanced Tor-routed vault with AES-256-GCM seed protection enabled.",
    privacy: "Strict privacy mode: masked balances, zero cookies, auto-frozen dust UTXOs.",
    airgap: "Offline UI mode: blocks all in-app .onion probes and Tor circuit rotation."
  };
  document.querySelectorAll("#vaultModeSeg .mode-seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll("#vaultModeSeg .mode-seg-btn").forEach((x) => x.classList.toggle("active", x === b));
      const m = b.dataset.mode || "standard";
      airgapMode = m === "airgap";
      if ($("vaultModeCaption")) $("vaultModeCaption").textContent = MODE_COPY[m] || MODE_COPY.standard;
      if (m === "privacy" && !privacyMasked) {
        privacyMasked = true;
        if ($("quickMaskSwitch")) $("quickMaskSwitch").classList.add("on");
        updateBalances();
      }
    });
  });

  document.querySelectorAll("#txFilterRow .tx-filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      txFilter = chip.dataset.txFilter || "all";
      document.querySelectorAll("#txFilterRow .tx-filter-chip").forEach((c) => c.classList.toggle("active", c === chip));
      renderHomeLedger();
    });
  });

  document.querySelectorAll("#chartTfRow .chart-tf-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#chartTfRow .chart-tf-btn").forEach((b) => b.classList.toggle("active", b === btn));
      renderBalanceCurve();
    });
  });

  $("privacyEyeBtn").addEventListener("click", () => { privacyMasked = !privacyMasked; updateBalances(); });
  $("panicLockBtn").addEventListener("click", () => lockVault());
  $("unlockVaultBtn").addEventListener("click", () => void unlockVault());
  $("wipeVaultBtn").addEventListener("click", () => void deleteWallet());
  $("flipSwapBtn").addEventListener("click", flipSwapPair);
  $("swapAmtInput").addEventListener("input", updateSwapEstimate);

  if ($("addUtxoBtn")) {
    $("addUtxoBtn").addEventListener("click", async () => {
      if (!vaultKey) {
        setBanner("sendStatusBox", "Unseal your vault first before recording a watch-only UTXO.", false);
        return;
      }
      const rawTxid = ($("newUtxoTxidInput")?.value || "").trim().toLowerCase();
      const parsedRef = parseTxidVout(rawTxid);
      const btc = parseFloat($("newUtxoBtcInput")?.value || "0");
      const label = ($("newUtxoLabelInput")?.value || "").trim() || "Watch-Only UTXO";
      if (!parsedRef) {
        setBanner("sendStatusBox", "Enter a full 64-character hex txid:vout outpoint (for example, 64 hex chars followed by :0).", false);
        return;
      }
      const txid = parsedRef.normalized;
      if (vaultData.utxos.some((u) => (parseTxidVout(u.txid)?.normalized || u.txid.toLowerCase()) === txid)) {
        setBanner("sendStatusBox", "This outpoint is already recorded in your vault.", false);
        return;
      }
      if (!Number.isFinite(btc) || btc <= 0) {
        setBanner("sendStatusBox", "Enter a positive BTC amount.", false);
        return;
      }
      const isDust = btc <= 0.00001;
      const entry = {
        id: "utxo-" + Date.now().toString(36),
        txid,
        btc,
        label: isDust ? label + " (Auto-Frozen Dust)" : label,
        frozen: isDust
      };
      vaultData.utxos.unshift(entry);
      const ok = await saveEncryptedVault();
      if (!ok) {
        vaultData.utxos.shift();
        return;
      }
      if ($("newUtxoTxidInput")) $("newUtxoTxidInput").value = "";
      if ($("newUtxoBtcInput")) $("newUtxoBtcInput").value = "";
      if ($("newUtxoLabelInput")) $("newUtxoLabelInput").value = "";
      updateBalances();
      setBanner("sendStatusBox", isDust ? "Dust UTXO recorded and auto-frozen for privacy." : "Watch-only UTXO encrypted into vault.", true);
    });
  }

  $("genSeedBtn").addEventListener("click", async () => {
    if (!vaultKey) {
      setBanner("vaultStatusBox", "Unseal your encrypted vault first before forging or viewing your 128-bit entropy key.", false);
      return;
    }
    if (!vaultData.seedWords) {
      const entropy = crypto.getRandomValues(new Uint8Array(16));
      const hex = Array.from(entropy, (b) => b.toString(16).padStart(2, "0")).join("");
      vaultData.seedWords = hex.match(/.{1,4}/g).join("-");
      const ok = await saveEncryptedVault();
      if (!ok) {
        vaultData.seedWords = "";
        return;
      }
    }
    $("seedDisplayBox").style.display = "block";
    $("seedDisplayBox").textContent = "128-Bit CSPRNG Master Entropy (AES-256-GCM local): " + vaultData.seedWords;
    setBanner("vaultStatusBox", "128-bit cryptographic entropy stored encrypted. Write it offline and never share it.", true);
  });

  $("toggleSwapHelpBtn").addEventListener("click", () => {
    const box = $("swapHelpBox");
    box.style.display = box.style.display === "none" ? "block" : "none";
  });

  document.querySelectorAll("#asbModeGrid .fee-chip").forEach((c) => {
    c.addEventListener("click", () => {
      asbMode = c.dataset.asbMode || "custom";
      document.querySelectorAll("#asbModeGrid .fee-chip").forEach((x) => x.classList.toggle("active", x === c));
      $("customAsbWrap").style.display = asbMode === "custom" ? "block" : "none";
      if (asbMode === "auto") {
        setBanner("exchangeStatusBox", "Rendezvous discovery requires a verified Tor v3 .onion maker endpoint. Switch to Custom .onion and paste a maker address to verify reachability over Tor.", false);
      }
    });
  });

  $("quoteSwapBtn").addEventListener("click", async () => {
    const amt = parseFloat($("swapAmtInput").value || "0");
    if (!Number.isFinite(amt) || amt <= 0) {
      setBanner("exchangeStatusBox", "Enter a positive swap amount first.", false);
      return;
    }
    if (asbMode !== "custom") {
      swapStep = 0;
      renderSwapRail();
      setBanner("exchangeStatusBox", "No live rendezvous directory configured. Switch to Custom .onion and paste a verified 56-char Tor v3 ASB maker address.", false);
      return;
    }
    const asb = $("asbOnionInput").value.trim();
    if (!asb) {
      setBanner("exchangeStatusBox", "Paste a 56-char v3 .onion ASB maker address first.", false);
      return;
    }
    const chk = verifyOnionV3(asb);
    if (!chk.ok) {
      swapStep = 0;
      renderSwapRail();
      setBanner("exchangeStatusBox", chk.msg, false);
      return;
    }
    swapStep = 1;
    renderSwapRail();
    if (airgapMode) {
      setBanner("exchangeStatusBox", "Air-Gap mode active — network Tor dials are disabled. Switch Vault Mode to Standard or Privacy to probe .onion makers.", false);
      return;
    }
    if (!hasNativeTorBridge()) {
      setBanner("exchangeStatusBox", chk.msg + " · Install native Android or iOS app to probe this .onion maker over embedded Tor SOCKS5.", false);
      return;
    }
    setBanner("exchangeStatusBox", "Probing verified v3 .onion maker over embedded Tor SOCKS5 (port 9939)...", true);
    const pingRes = await nativeTorPing(chk.host, 9939);
    if (String(pingRes).startsWith("ERROR:")) {
      swapStep = 0;
      renderSwapRail();
      lastVerifiedMaker = "";
      setBanner("exchangeStatusBox", "Tor maker probe failed — " + pingRes, false);
      return;
    }
    lastVerifiedMaker = chk.host;
    swapStep = 2;
    renderSwapRail();
    setBanner("exchangeStatusBox", "Verified .onion maker reachable over Tor SOCKS5 (" + pingRes + "). Execute swap with your ASB peer or tap Log Encrypted Swap Intent.", true);
  });

  $("advanceSwapBtn").addEventListener("click", async () => {
    if (!vaultKey) {
      setBanner("exchangeStatusBox", "Unseal your encrypted vault first to log a swap intent receipt.", false);
      return;
    }
    const amt = parseFloat($("swapAmtInput").value || "0");
    if (!Number.isFinite(amt) || amt <= 0) {
      setBanner("exchangeStatusBox", "Enter a positive swap amount before logging an intent receipt.", false);
      return;
    }
    const makerNote = lastVerifiedMaker ? "Maker " + lastVerifiedMaker.slice(0, 16) + "... (Tor probe PASS)" : "Unprobed local intent";
    const entry = {
      id: "INTENT-" + Date.now().toString(36).toUpperCase(),
      label: "Swap Intent (" + $("fromCoinSym").textContent + "→" + $("toCoinSym").textContent + ")",
      notes: amt + " " + $("fromCoinSym").textContent + " · " + makerNote,
      ts: new Date().toISOString()
    };
    vaultData.orders.unshift(entry);
    const ok = await saveEncryptedVault();
    if (!ok) {
      vaultData.orders.shift();
      return;
    }
    swapStep = 3;
    renderSwapRail();
    renderOrders();
    updateBalances();
    setBanner("exchangeStatusBox", "Encrypted swap intent logged locally in Vault (on-chain execution stays external to this offline vault).", true);
  });

  document.querySelectorAll("#feeGrid .fee-chip").forEach((c) => {
    c.addEventListener("click", () => {
      selectedFee = parseInt(c.dataset.fee, 10) || 12;
      document.querySelectorAll("#feeGrid .fee-chip").forEach((x) => x.classList.toggle("active", x === c));
    });
  });

  $("validateAddrBtn").addEventListener("click", async () => {
    const addr = $("sendAddrInput").value.trim();
    if (!addr) {
      setBanner("sendStatusBox", "Enter a Bitcoin (Bech32/Bech32m/Base58Check) or Monero destination address.", false);
      return;
    }
    const parsed = validateBitcoinBech32(addr)
      || (await validateBitcoinBase58(addr))
      || validateMoneroAddress(addr);
    if (!parsed) {
      setBanner("sendStatusBox", "Checksum validation failed — invalid Bitcoin (BIP-173/350/Base58Check) or Monero (Keccak-256) address.", false);
      return;
    }
    if (parsed.coin === "XMR") {
      setBanner("sendStatusBox", "Verified " + parsed.kind + " checksum (Keccak-256 PASS). Monero transactions use RingCT offline signing rather than BIP-174 PSBT.", true);
      return;
    }
    const spendable = vaultData.utxos.filter((u) => !u.frozen);
    if (!spendable.length) {
      setBanner("sendStatusBox", "Verified " + parsed.kind + " checksum PASS. Add at least one un-frozen watch-only UTXO above to assemble an unsigned BIP-174 PSBT.", true);
      return;
    }
    const built = buildUnsignedBip174Psbt(spendable, parsed.scriptPubKey, selectedFee);
    if (!built.ok) {
      setBanner("sendStatusBox", "Verified " + parsed.kind + " checksum PASS, but PSBT assembly failed: " + built.msg, false);
      return;
    }
    $("psbtInput").value = built.b64;
    setBanner("sendStatusBox", "Verified " + parsed.kind + " PASS · Built unsigned BIP-174 PSBT (" + built.bytes.length + " bytes, output " + (built.outSats / 1e8).toFixed(8) + " BTC, fee " + built.feeSats + " sats @ " + selectedFee + " sat/vB RBF) and loaded into PSBT Inspector below.", true);
  });

  $("inspectPsbtBtn").addEventListener("click", () => {
    const raw = $("psbtInput").value.trim().replace(/\s+/g, "");
    if (!raw) { setBanner("psbtStatusBox", "Paste a Base64 or Hex BIP-174 PSBT payload first.", false); return; }
    let bytes = null;
    if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
      bytes = new Uint8Array(raw.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    } else {
      try { bytes = fromB64(raw); } catch { bytes = null; }
    }
    const ok = Boolean(bytes && bytes.length >= 5 && bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74 && bytes[4] === 0xff);
    setBanner("psbtStatusBox", ok ? "Valid BIP-174 PSBT header (70736274ff) verified offline · " + bytes.length + " bytes." : "Invalid PSBT magic header.", ok);
  });

  $("saveOrderBtn").addEventListener("click", async () => {
    if (!vaultKey) { setBanner("vaultStatusBox", "Unseal vault first to encrypt receipts.", false); return; }
    const label = $("orderLabelInput").value.trim();
    const notes = $("orderNotesInput").value.trim();
    if (!label) return;
    vaultData.orders.unshift({ id: "ORD-" + Date.now().toString(36).toUpperCase(), label, notes, ts: new Date().toISOString() });
    const ok = await saveEncryptedVault();
    if (!ok) {
      vaultData.orders.shift();
      return;
    }
    $("orderLabelInput").value = "";
    $("orderNotesInput").value = "";
    renderOrders();
    updateBalances();
  });

  $("clearOrdersBtn").addEventListener("click", async () => {
    if (!vaultKey) {
      setBanner("torSecStatusBox", "Unseal your vault first to shred stored encrypted receipts.", false);
      return;
    }
    const backup = vaultData.orders.slice();
    vaultData.orders = [];
    const ok = await saveEncryptedVault();
    if (!ok) {
      vaultData.orders = backup;
      return;
    }
    renderOrders();
    updateBalances();
    setBanner("torSecStatusBox", "All encrypted receipts permanently shredded.", true);
  });

  $("pingTorBtn").addEventListener("click", async () => {
    const v = verifyOnionV3($("electrumOnionInput").value);
    if (!v.ok) { setBanner("torSecStatusBox", v.msg, false); return; }
    if (airgapMode) {
      setBanner("torSecStatusBox", "Air-Gap mode active — network Tor dials are disabled.", false);
      return;
    }
    if (hasNativeTorBridge()) {
      setBanner("torSecStatusBox", "Dialing " + v.host + ":50001 over embedded Tor SOCKS5...", true);
      const res = await nativeTorPing(v.host, 50001);
      const ok = !String(res).startsWith("ERROR:");
      setBanner("torSecStatusBox", v.msg + " · " + res, ok);
    } else {
      setBanner("torSecStatusBox", v.msg + " (Install native Android/iOS app for live Tor SOCKS5 ping).", true);
    }
  });

  $("newNymBtn").addEventListener("click", async () => {
    if (airgapMode) {
      setBanner("torSecStatusBox", "Offline UI mode active — Tor circuit rotation is disabled.", false);
      return;
    }
    if (hasNativeTorBridge()) {
      setBanner("torSecStatusBox", "Rotating Tor circuits via ControlPort NEWNYM...", true);
      const res = await nativeSendNewNym();
      const ok = !String(res).startsWith("ERROR:");
      setBanner("torSecStatusBox", res, ok);
    } else {
      setBanner("torSecStatusBox", "Native Tor ControlPort NEWNYM runs inside the Android APK and iOS app.", true);
    }
  });

  function syncRedScrollThumb() {
    const thumb = $("redScrollThumb");
    if (!thumb || !thumb.parentElement) return;
    const docH = Math.max(document.documentElement.scrollHeight, document.body.scrollHeight);
    const winH = window.innerHeight || 1;
    const maxScroll = Math.max(1, docH - winH);
    const ratio = Math.min(1, Math.max(0.16, winH / Math.max(winH, docH)));
    const pct = Math.min(1, Math.max(0, window.scrollY / maxScroll));
    const railH = thumb.parentElement.clientHeight || 1;
    const thumbH = Math.max(28, Math.round(railH * ratio));
    thumb.style.height = thumbH + "px";
    thumb.style.transform = "translateY(" + Math.round((railH - thumbH) * pct) + "px)";
  }
  window.addEventListener("scroll", syncRedScrollThumb, { passive: true });
  window.addEventListener("resize", syncRedScrollThumb, { passive: true });

  syncIntroSettingBtn();
  renderUtxos();
  renderOrders();
  updateBalances();
  syncRedScrollThumb();
  playCavernIntro(false);
})();
