# Rocket 6.0.0 Architecture

Rocket 6.0.0 separates a reusable, zero-dependency Go encrypted key-value backend (rocket-kv) from a lightweight static web frontend.

## 1. Deployment and network topology

The server makes no assumptions about the proxy chain in front of it. It listens on plain HTTP (with optional TLS flags) and runs identically behind nginx with a Cloudflare Origin certificate, cloudflared, Caddy, or local Docker and Podman during development.

- Recommended layout: Serve the static frontend and the `/v1/*` API under the same origin when possible. Same-origin hosting eliminates CORS preflight requests that otherwise count against Cloudflare's rate-limiting quota. For local testing or single-container deployments, set STATIC_DIR (for example, `./dist/web`) so the Go server serves the static frontend on `/` through `os.OpenRoot` with strict CSP and `Referrer-Policy: no-referrer` headers while `/v1/*` routes take precedence.
- Configuration: The Go server supports a unified JSON configuration file (`CONFIG_FILE=/path/to/config.json`) covering listener, paths, concurrency, CORS, namespaces, and PoW bypass tokens, with zero YAML or third-party configuration libraries. Explicit environment variables (LISTEN_ADDR, DATA_DIR, INSTANCE_ID, PERSIST_MODE, STATIC_DIR, CORS_ORIGINS, OPRF_POW_BITS, NAMESPACES_JSON or NAMESPACES_FILE, BYPASS_TOKENS_JSON or BYPASS_TOKENS_FILE) override CONFIG_FILE values when set.
- Separate Pages layout: You can also host the static frontend on Cloudflare Pages or Workers Static Assets (free unlimited bandwidth, stays online with a clean offline notice if the backend server reboots) and configure CORS on the Go server.
- Cloudflare rules: Add a Cloudflare Cache Rule to bypass cache on `/v1/*`. Configure Cloudflare's free 10-second WAF rate-limiting rule on `/v1/*` to throttle single-IP floods at the edge.

## 2. Backend architecture (Latest stable Go, zero dependencies)

The Go server uses the latest stable Go release with zero third-party `go.mod` dependencies. The Go standard library provides method and wildcard routing (net/http), streaming body limits (http.MaxBytesReader), advancing per-chunk deadlines (http.ResponseController), all required cryptography (crypto/aes, crypto/cipher, crypto/hkdf, crypto/hmac, crypto/rsa, crypto/sha256, crypto/rand, math/big), and kernel-enforced filesystem containment (`os.Root` with Rename, RemoveAll, and MkdirAll).

### Idle efficiency (99 percent idle target)

The server sits empty most of the time. It targets near-zero CPU usage and under 15 MB of RSS RAM when idle:

- Shard maps and proof-of-work replay maps start nil and allocate only on first write. When a shard or minute bucket empties, it resets to nil so Go frees the backing memory.
- The background TTL sweeper ticks once per minute and checks an atomic entryCount (live objects plus tombstones). If `entryCount == 0`, the sweeper returns immediately with zero locks and zero disk I/O.
- Write-ahead log (WAL) compaction runs in durable mode both periodically and when log entries exceed twice `entryCount` and at least 1,000 operations have occurred.
- Set `GOMEMLIMIT` (for example, 256MiB) in Docker or Podman deployments for predictable memory ceilings.

### Swappable storage interface

Storage is isolated behind a clean Go interface so SQLite, S3, or Postgres backends can replace the local store without changing HTTP handlers or cryptography. Server-side AES-256-CTR encryption runs in the handler layer above the store, so the store handles only already-SSE-encrypted streams and dbKey:

```go
type PutResult struct {
    Created   bool
    ExpiresAt int64
}

type Store interface {
    Reserve(ctx context.Context, ns string, dbKey [32]byte, maxBytes int64, allowOverwrite bool, deleteToken *[32]byte) (Reservation, error)
    Commit(ctx context.Context, res Reservation, meta ObjectMeta, blobPath string) (PutResult, error)
    Abort(ctx context.Context, res Reservation)
    Get(ctx context.Context, ns string, dbKey [32]byte) (io.ReadCloser, ObjectMeta, error)
    Delete(ctx context.Context, ns string, dbKey [32]byte, deleteToken *[32]byte) error
    SweepExpired(ctx context.Context, now int64) (int, error)
    Stats(ctx context.Context, ns string) NamespaceStats
}
```

### Default ShardedFSStore

- Per-namespace sharded index: Each configured namespace owns 256 shards (`shard = dbKey[0]`), each protected by a sync.RWMutex and a `map[[32]byte]entry`. Every entry holds `{ fileID [16]byte, size int64, billedBytes int64, expiresAt int64, hasDeleteHash bool, deleteHash [32]byte, tombstone bool, pending bool }`, using roughly 160 bytes per entry (about 16 MB per 100,000 objects).
- On-disk blobs: Accessed through one long-lived `*os.Root` rooted at DATA_DIR using 1-level sharding at `blobs/<ns>/<h0>/<hex(fileID)>`. Namespace names are matched against the static configuration allowlist and never interpolated directly from untrusted URLs. Because every write uses a fresh random 128-bit fileID, writers stream straight to the final blob path and unlink on error without temporary-file rename races.
- Concurrent write safety and pending-overwrite isolation: `Reserve` checks lazy expiration (`expiresAt <= now`), rejects existing `pending` or `tombstone` entries with `409` regardless of `allowOverwrite` (and existing live entries with `409` when `allowOverwrite == false`), verifies `deleteToken` when overwriting a protected entry in a mutable namespace, isolates pending overwrites so an existing live object remains readable until `Commit` atomically replaces it (and `Abort` cleans up without disturbing the live entry), and atomically reserves `inFlightBytes` (`min(2^size_bucket, ns.max_object_bytes)` even for chunked uploads). Network streaming happens outside the shard lock. `entry.size` stores `len(client_blob)` (excluding the 36-byte SSE header) so `GET` reports exact `Content-Length`.
- Delete authorization and hour-rounded tombstones: `Delete` checks `hasDeleteHash` and verifies the peppered delete hash (`HMAC-SHA256(server_pepper, "rocket-v6-delhash:" || UTF8(ns) || 0x00 || delete_hash[32])`, where `delete_hash = SHA-256(*deleteToken)`) against stored `deleteHash` using `subtle.ConstantTimeCompare`. Only the peppered `deleteHash` is persisted in the WAL, and `deleteHash` is zeroed out when an entry converts to a tombstone. If matched and `delete_tombstone` is enabled, the store unlinks the blob, frees `billedBytes`, sets `tombstone` to true, and sets tombstone expiration to `ceil((now + min(remaining_ttl, max_tombstone_ttl_sec)) / 3600) * 3600` (default `max_tombstone_ttl_sec = 43200` / 12 hours). Both live entries and tombstones count toward `max_objects` and `entryCount`.
- Quota and slowloris protection: Every object bills `max(actualSize, 4096)` bytes against quota_bytes. Global read and write semaphores cap active streams. http.ResponseController advances the connection deadline on each copied chunk to enforce a minimum throughput floor without breaking valid 96 MiB mobile uploads.

### Persistence modes (Docker and Podman)

Persistence is controlled by mounting a volume at DATA_DIR and setting PERSIST_MODE:

| Mode | Secrets (SERVER_PEPPER, SSE_MASTER_KEY, OPRF_RSA_KEY) | Startup and disk behavior |
|---|---|---|
| ephemeral (Rocket default) | Generated in RAM on boot (disable swap or use mlockall on the host if desired). | Refuses to auto-wipe if `meta.log` exists unless `FORCE_EPHEMERAL_WIPE=true`. Otherwise renames `blobs/` to `blobs.trash.<rand>/`, sweeps any leftover `blobs.trash.*` asynchronously, and writes no WAL. |
| durable (reusable K-V option) | Loaded from external env or secret files outside DATA_DIR. Startup fails fast if any secret is missing or invalid (key.Validate(), 3072-bit, e = 65537, 32-byte keys). | Replays CRC32-framed binary WAL (`meta.log`, truncating any partial crash tail), drops expired entries, sweeps orphan blob files, and fsyncs every commit before returning 201 or 200. Compaction acquires walMu first and snapshots shards in order 0..255 to prevent lock inversions, rebuilding shrunk shard maps. |

## 3. Frontend architecture

- Lightweight bundle: Zero-dependency vanilla JS/TS under 50 KB brotli total (HTML, CSS, ES modules, `@noble/hashes/argon2` fallback, and ~10 KB brotli Argon2id WASM). Pin instance_id in the static build so a malicious server cannot partition users across different salts.
- Security headers: Serve `Referrer-Policy: no-referrer` and a strict CSP:
  `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; img-src 'self' blob:; connect-src 'self' <api-origin>; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
- Create flow (memory-safe on mobile):
  1. On page load, fetch `GET /v1/ns/rocket/params` in the background to cache clock_offset, RSA (N, e), key_id, coprimality proof, and namespace policies.
  2. When the user clicks Create, run the Argon2id Worker first and call `worker.terminate()` immediately after deriving pre. This frees the 64 MiB WASM heap before buffering large files on iOS Safari. Small shares under 16 MiB can overlap compression and KDF safely.
  3. Run `POST /v1/oprf` and derive master and subkeys.
  4. Pack the inner payload (URL or Message + 0..N Attachments), apply optional continuous deflate-raw compression and Rocket-specific Padmé padding, encrypt in 16 MiB AES-256-GCM chunks using a fresh random DEK, wrap DEK, and prepend the 114-byte header.
  5. Solve the POST Hashcash proof in a synchronous SHA-256 Worker using the final payload size bucket, and upload via `POST /v1/ns/rocket/object`.
- View flow (safe rendering):
  1. Read the share ID from location.hash, immediately scrub it from the address bar and current history entry with `history.replaceState`, run the Argon2id Worker, and call `worker.terminate()` before downloading.
  2. Run `POST /v1/oprf` and solve the GET Hashcash proof.
  3. Fetch `GET /v1/ns/rocket/object`, verify `key_commit` in constant time, unwrap `DEK`, decrypt all 16 MiB chunks in order verifying `is_final` and exact byte consumption (enforcing the no-early-release invariant: never release or render any plaintext before all chunks authenticate), verify all-zero Padmé padding, and decompress up to 128 MiB with a 120-second timeout.
  4. Render safely: allow only http and https schemes for URL shares, sanitize attachment filenames against path and bidirectional text spoofing, force application/octet-stream on download Blobs with the download attribute (delaying revokeObjectURL by 60 seconds for Safari), and never render untrusted HTML or SVG inline.
