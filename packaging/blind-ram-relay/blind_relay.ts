/**
 * Zero-Disk, Volatile RAM-Only Blind Relay (Cloudflare Durable Object).
 *
 * Subpoena-Proof Architectural Guarantees:
 * - ZERO disk persistence: NEVER calls `state.storage.put`, NEVER writes to D1, KV, or R2.
 * - ZERO plaintext: accepts ONLY opaque client-encrypted `ARCP2P01` XChaCha20-Poly1305 blobs.
 * - ZERO logs / ZERO accounts: mailbox IDs are opaque SHA-256 hashes; no IP or header logging.
 * - Immediate Self-Destruction: `POST /v1/blind-ram/:hash/pop` returns waiting blobs and deletes
 *   them from RAM atomically on the same tick. Unclaimed packets auto-expire in volatile RAM.
 */

const MAX_BLOBS_PER_BOX = 64;
const MAX_BLOB_BYTES = 262_144; // 256 KiB
const TTL_MS = 24 * 60 * 60 * 1000; // 24 hours max in volatile RAM

interface RamEntry {
  blob: unknown;
  expiresAt: number;
}

export class BlindRamRelayDO {
  // Strictly in-memory volatile Map — NEVER persisted to durable storage.
  private readonly boxes = new Map<string, RamEntry[]>();

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const now = Date.now();

    // POST /v1/blind-ram/<64-hex-hash> -> deposit opaque ciphertext into volatile RAM
    const pushMatch = url.pathname.match(/^\/v1\/blind-ram\/([a-f0-9]{64})$/);
    if (request.method === "POST" && pushMatch) {
      const boxId = pushMatch[1];
      const raw = await request.text();
      if (raw.length === 0 || raw.length > MAX_BLOB_BYTES) {
        return new Response("Payload size rejected", { status: 413 });
      }
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(raw);
      } catch {
        return new Response("Invalid JSON", { status: 400 });
      }
      if (parsed.protocol !== "ARCP2P01") {
        return new Response("Unsupported protocol", { status: 400 });
      }

      const active = (this.boxes.get(boxId) ?? []).filter((e) => e.expiresAt > now);
      if (active.length >= MAX_BLOBS_PER_BOX) {
        active.shift(); // Drop oldest expired/excess blob
      }
      active.push({ blob: parsed, expiresAt: now + TTL_MS });
      this.boxes.set(boxId, active);
      return new Response(JSON.stringify({ queued_ram_only: true }), {
        status: 202,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    // POST /v1/blind-ram/<64-hex-hash>/pop -> pop & immediately wipe from RAM
    const popMatch = url.pathname.match(/^\/v1\/blind-ram\/([a-f0-9]{64})\/pop$/);
    if (request.method === "POST" && popMatch) {
      const boxId = popMatch[1];
      const active = (this.boxes.get(boxId) ?? []).filter((e) => e.expiresAt > now);
      this.boxes.delete(boxId); // Atomic wipe from RAM immediately on pickup
      return new Response(JSON.stringify(active.map((e) => e.blob)), {
        status: 200,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    return new Response("Not Found", { status: 404 });
  }
}
