# Rocket 6.0.0 API Specification (/v1)

rocket-kv exposes a single-resource, zero-knowledge encrypted key-value and blob API. It has no awareness of URLs, filenames, MIME types, or the Rocket user interface.

See the sequence diagrams below and in [Create.drawio.svg](assets/Create.drawio.svg), [Get.drawio.svg](assets/Get.drawio.svg), and [Delete.drawio.svg](assets/Delete.drawio.svg).

### Create Flow

The client derives keys, runs Argon2id and the Blind RSA-3072 OPRF, encrypts chunks with AEAD, and uploads to `POST /v1/ns/{ns}/object`.

<p align="center">
  <img src="assets/Create.drawio.svg" alt="Create Sequence Diagram" width="680" style="max-width: 100%; height: auto;">
</p>

### Get Flow

The client fetches namespace parameters, derives the OPRF lookup key, downloads from `GET /v1/ns/{ns}/object`, verifies the key commitment, and decrypts the payload.

<p align="center">
  <img src="assets/Get.drawio.svg" alt="Get Sequence Diagram" width="680" style="max-width: 100%; height: auto;">
</p>

### Delete Flow

The client derives the delete token, solves a high-difficulty Hashcash proof-of-work, and sends `DELETE /v1/ns/{ns}/object` to create a tombstone.

<p align="center">
  <img src="assets/Delete.drawio.svg" alt="Delete Sequence Diagram" width="680" style="max-width: 100%; height: auto;">
</p>

## 1. Global HTTP rules

- Cache policy: Every `/v1/*` response sets `Cache-Control: no-store, private` and `X-Content-Type-Options: nosniff`, except `GET /v1/ns/{ns}/params` which sets `Cache-Control: public, max-age=10`.
- Opaque paths: The lookup key never appears in the URL path or query string.
- Strict header encodings:
  - X-KV-Key, X-KV-Delete-Hash, and X-KV-Delete-Token must be exact 43-character unpadded base64url strings. The server decodes them with strict padding-bit checks (`base64.RawURLEncoding.Strict()`, 32 bytes).
  - X-KV-PoW follows `<timestamp_sec>.<size_bucket>.<nonce_hex>` matching `^\d+\.\d+\.[0-9a-f]{1,16}$`. size_bucket must be an integer from 10 to 27 (always 10 for GET, DELETE, and OPRF).
  - X-KV-TTL is a positive integer in seconds. If omitted, it defaults to ns.max_ttl_sec. Values below ns.min_ttl_sec clamp to ns.min_ttl_sec. Values above ns.max_ttl_sec clamp to ns.max_ttl_sec. Non-numeric or negative values return 400 Bad Request.
  - X-KV-Bypass is an optional fixed-use proof-of-work bypass token. When set on POST or PUT (or on DELETE if the token has allow_delete set to true), the server hashes it with SHA-256, atomically decrements its remaining uses, skips proof-of-work verification, and returns X-KV-Bypass-Remaining. Invalid, expired, or exhausted tokens return 403 Forbidden. GET ignores X-KV-Bypass so viewing links never spends uses. Remaining use counts are held in memory only and reset to configured values on server restart.
- Cross-origin support (CORS): Host the frontend and API on the same origin to avoid preflight requests. When hosted cross-origin (such as Cloudflare Pages to a separate API origin), the server handles OPTIONS and returns Access-Control-Allow-Origin (allowlisted origin with Vary: Origin), Access-Control-Allow-Methods (GET, POST, PUT, DELETE, OPTIONS), Access-Control-Allow-Headers (Content-Type, X-KV-Key, X-KV-PoW, X-KV-TTL, X-KV-Delete-Hash, X-KV-Delete-Token, X-KV-OPRF-Key-ID, X-KV-Bypass), Access-Control-Expose-Headers (X-KV-Expires-At, X-KV-Bypass-Remaining, Content-Length), and Access-Control-Max-Age (7200).

## 2. Endpoints

### GET /v1/ns/{ns}/params

Returns jittered and rounded server time ((now + rand[-5, +5]) rounded to 10-second increments), a stateless rotating 300-second PoW epoch token (`pow_epoch`), OPRF public key, coprimality proof, and policy for the requested namespace {ns}. Unknown {ns} returns 404 Not Found so the server never enumerates configured namespaces.

Response 200 OK (application/json):

```json
{
  "version": 6,
  "instance_id": "rkt.one",
  "server_time": 1797264000,
  "pow_epoch": "<22-char unpadded base64url of 16-byte HMAC epoch token>",
  "oprf": {
    "alg": "rsa-3072-fdh-hkdf-sha256",
    "key_id": "a1b2c3d4e5f60718",
    "n_b64": "<512-char unpadded base64url of 384-byte big-endian N>",
    "e": 65537,
    "coprime_proof": ["<9 base64url 384-byte roots y_0..y_8>"],
    "pow_bits": 0
  },
  "namespace": {
    "name": "rocket",
    "max_object_bytes": 101711872,
    "min_ttl_sec": 60,
    "max_ttl_sec": 604800,
    "allow_put": false,
    "delete_tombstone": true,
    "max_tombstone_ttl_sec": 43200,
    "require_delete_hash": true,
    "pow": {
      "get_bits": 16,
      "post_base_bits": 18,
      "post_size_step_bits": 1,
      "delete_bits": 24
    }
  }
}
```

### POST /v1/oprf

Evaluates the Blind RSA-3072 OPRF.

- Request headers: Content-Type (application/octet-stream), X-KV-OPRF-Key-ID (16-char hex key_id), and X-KV-PoW (op = O, key_slot = SHA-256(body), size_bucket = 10) when oprf.pow_bits > 0.
- Request body: Exact 384 raw bytes (`I2OSP(b, 384)`).
- Response 200 OK: Exact 384 raw bytes (`I2OSP(s_blind, 384)`).
- Errors: 400 Bad Request (wrong size or invalid b), 403 Forbidden (invalid or replayed PoW), 409 Conflict (stale X-KV-OPRF-Key-ID, prompting the client to refresh `/v1/ns/{ns}/params`), 503 Service Unavailable (server concurrency or replay-map saturation; edge WAFs may additionally return 429 Too Many Requests).

### GET /v1/ns/{ns}/object

Retrieves an encrypted object. Unknown `{ns}` returns `404 Not Found`.

- Request headers: `X-KV-Key` and `X-KV-PoW` (`op = G`, `size_bucket = 10`).
- Response 200 OK: `Content-Type` (`application/octet-stream`), exact `Content-Length`, and raw client ciphertext body. `X-KV-Expires-At` is omitted on GET so recipients cannot infer when the object was created.
- Replay behavior: Live-object GET hits are recorded in the partitioned GET replay map; GET 404 misses are tracked in a separate bounded 404 ring/LRU so 404 floods cannot exhaust the live replay map while rapid 404 PoW replays still return `403 Forbidden`.
- Errors: 400 Bad Request, 403 Forbidden (invalid, expired, or replayed PoW), 404 Not Found (missing, expired, or tombstoned), 503 Service Unavailable (server concurrency saturation; edge WAFs or per-object egress limiters may return 429 Too Many Requests).

### POST /v1/ns/{ns}/object

Creates a new immutable object. Fails with 409 Conflict if the key already exists, is pending, or is tombstoned.

- Request headers: X-KV-Key, X-KV-PoW (op = P), optional X-KV-TTL, and X-KV-Delete-Hash (required when require_delete_hash is true).
- Request body: Raw application/octet-stream, bounded by `min(2^size_bucket, ns.max_object_bytes)` via `http.MaxBytesReader`.
- Response 201 Created: X-KV-Expires-At (Unix seconds).
- Errors: 400 Bad Request, 403 Forbidden, 404 Not Found (unknown {ns}), 409 Conflict, 413 Payload Too Large, 507 Insufficient Storage, 503 Service Unavailable.

### PUT /v1/ns/{ns}/object

Creates or overwrites an object in mutable namespaces. Disabled for rocket (allow_put = false returns 405 Method Not Allowed).

- Request headers: Same as POST, except X-KV-PoW uses op = U with difficulty `max(POST_bits, delete_bits)`. When overwriting an existing object that has a stored delete_hash, the request must also include the matching X-KV-Delete-Token (otherwise 403 Forbidden).
- Response: 201 Created (new object) or 200 OK (overwritten), with X-KV-Expires-At.
- Errors: 400, 403, 404, 405, 409 (tombstoned), 413, 507, 503.

### DELETE /v1/ns/{ns}/object

Deletes an object and records a tombstone for `min(remaining_ttl, max_tombstone_ttl_sec)` rounded up to the next hour boundary when `ns.delete_tombstone` is true.

- Request headers: X-KV-Key, X-KV-PoW (op = D, size_bucket = 10, high difficulty), and X-KV-Delete-Token (required whenever the stored object has a delete_hash).
- Response 200 OK: Returned for every valid PoW request (whether the object existed or the token matched). Only malformed headers (400), invalid or replayed PoW (403), unknown {ns} (404), or server overload (503) return errors.

## 3. Server configuration schemas

### Namespace configuration (NAMESPACES_JSON / NAMESPACES_FILE)

```json
[
  {
    "name": "rocket",
    "max_object_bytes": 101711872,
    "max_objects": 100000,
    "quota_bytes": 10737418240,
    "min_ttl_sec": 60,
    "max_ttl_sec": 604800,
    "allow_put": false,
    "delete_tombstone": true,
    "max_tombstone_ttl_sec": 43200,
    "require_delete_hash": true,
    "pow": {
      "get_bits": 16,
      "post_base_bits": 18,
      "post_size_step_bits": 1,
      "delete_bits": 24
    }
  }
]
```

### PoW bypass tokens (BYPASS_TOKENS_JSON / BYPASS_TOKENS_FILE)

```json
[
  {
    "hash_hex": "<64-char hex SHA-256 of raw token>",
    "uses": 25,
    "expires_at": 1800000000,
    "allow_delete": false
  }
]
```

## 4. Future expansion beyond 96 MiB

Because rocket-kv stores arbitrary opaque objects up to 97 MiB on the wire, supporting larger multi-hundred-MB or multi-GB shares later requires zero backend API changes. A future client can upload child blob objects under random keys (deriving each child's X-KV-Delete-Hash from the parent share's delete_token so abuse takedowns can remove every child), then store a small encrypted manifest under lookup_key listing the child keys and SHA-256 ciphertext hashes.
