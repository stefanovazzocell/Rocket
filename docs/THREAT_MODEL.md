# Rocket 6.0.0 Threat Model

This document lists the assets Rocket 6.0.0 protects, the attackers it defends against, the mitigations in place, and the remaining risks.

## Assets to protect

| Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|
| User share ID | Critical (acts as password) | High (normalized consistently) | Not applicable |
| Plaintext payload and metadata | Critical | Critical (tamper-evident) | Best effort (ephemeral) |
| User identity and IP address | High (zero server logs) | Not applicable | Not applicable |
| Server resources (disk, RAM, FDs, uplink) | Not applicable | High (no silent link hijack) | High (abuse resistant) |
| Server operator liability | High (blind to content) | Not applicable | Not applicable |

## Trust boundaries and assumptions

1. The client runtime is trusted. We assume the browser, the CLI client, and the served static frontend files are untampered. Strict Content Security Policy (CSP) headers and static hosting protect this boundary.
2. The backend server is untrusted after creation. The server can be honest-but-curious or actively malicious, and an attacker can later compromise or restart it.
3. Network proxies are untrusted observers. CDNs and reverse proxies terminate TLS and can inspect URLs, query strings, IP addresses, and request headers.
4. Cryptanalysis will advance. Symmetric keys are 256-bit, and the RSA-3072 OPRF layer is strictly additive so breaking RSA never weakens client encryption.

## Threats and mitigations

### Malicious or compromised server

An attacker who controls the server can try to read stored shares, correlate namespaces, or brute-force weak share IDs offline.

- The share ID stays inside the URL fragment and never travels in HTTP requests.
- The client derives keys with Argon2id (64 MiB RAM, 3 passes) plus an additive Blind RSA-3072 OPRF, then splits lookup and encryption keys per namespace with HKDF-SHA256. The server never learns the key-encryption key or data key.
- In ephemeral mode, the server keeps its pepper, server-side encryption key, and RSA OPRF private key in RAM only, and deletes stored blobs on startup. Restarting into a malicious binary destroys access to prior shares unless the attacker dumped live RAM or swap space first.

### Storage or backup breach

An attacker can steal the server disk, a volume snapshot, or both the disk and external secret files in durable mode.

- In durable mode, secrets live outside the data directory.
- The server derives the database key with HMAC-SHA256 from the server pepper, namespace, and lookup key. It never writes the lookup key to disk.
- Server-side encryption (SSE) encrypts every blob on disk with AES-256-CTR using a per-write key derived from the SSE master key, a random write salt, the namespace, and the lookup key. Even with both the disk and external secrets, an attacker still must guess the share ID and pay the full Argon2id cost per guess because the lookup key is not on disk. In durable mode, stealing external secrets also exposes the RSA OPRF private key `d`, which reduces brute-force cost on weak custom IDs to Argon2id alone and enables multi-target `2^bits / T` amortization (see residual risk #1 below).

### Intercepted or malicious OPRF traffic

An attacker can intercept OPRF traffic, compromise the server to return bad values or a crafted RSA modulus, or exploit an implementation bug.

- Client blinding multiplies the hashed Argon2id output by a random mask raised to the public exponent modulo N. When the public exponent is coprime to the totient of N, the blinded value reveals zero bits of the input, even to a quantum attacker.
- A malicious server could send a modulus where `e | (p - 1)` for one or more prime factors `p` of `N` (so `gcd(e, phi(N)) != 1`), leaking a deterministic fingerprint of the blinded input. To block this, the server includes a boot-time Fiat-Shamir proof of coprimality in the parameters response, and the client checks the modulus bounds, small-prime coprimality (`gcd(N, primorial(4096)) == 1`), `key_id`, the 9-challenge proof, and the unblinded signature equation before using the output.
- The master key mixes both the raw Argon2id output and the hashed OPRF output through HKDF-SHA256. Even if RSA-3072 breaks or the OPRF fails, security never falls below full Argon2id.
- On the server, every RSA signing call uses base blinding, exponent blinding, and a post-signature check before replying. This defeats timing side-channels and CRT fault attacks on non-ECC memory.

### Proxy and CDN metadata logging

CDN analytics, WAF logs, and reverse-proxy access logs record URL paths and query strings by default.

- Every object operation uses the same opaque path for a given namespace, and the parameters endpoint is scoped to a single namespace so the server never lists all namespaces.
- The lookup key, proof-of-work solution, and delete credentials travel only in custom HTTP headers, which default proxy configurations do not log.
- GET responses omit X-KV-Expires-At so recipients cannot infer when a share was created.
- Every API response sets Cache-Control to no-store and private, paired with a CDN cache-bypass rule on the API prefix. This stops proxies from caching custom-header responses and serving them to another user.

### Abusive content and operator liability

An attacker can upload abusive content, or a rogue client can bypass frontend encryption and upload raw plaintext or known-bad file hashes directly to the API.

- Server-side AES-256-CTR encryption wraps every uploaded body before it touches disk, so raw plaintext and recognizable file hashes never exist on storage.
- Anyone who holds the share ID can derive the delete token and issue a high-difficulty proof-of-work delete request, removing the object immediately without operator intervention.
- Every object expires automatically between the namespace minimum and maximum lifetime (up to 7 days for Rocket).

### Link hijacking, key-swap attacks, and griefing

A recipient who knows the share ID can try to replace the content with malware, craft a ciphertext that decrypts differently under two keys, or mass-delete shares.

- For the Rocket namespace, PUT overwrites are disabled and delete tombstones are enabled. Deleting a share unlinks its blob and keeps a tombstone for the lesser of remaining lifetime and 12 hours, rounded up to the next hour boundary, so a follow-up POST to the same key fails with 409 Conflict.
- In mutable namespaces where PUT is enabled, overwriting an object that has a delete hash requires the matching delete token.
- The client header binds `k_commit`, namespace hash, lookup key, blob salt, wrap nonce, flags, chunk count, and wrapped data key into a constant-time `key_commit` tag checked before decryption, while `version` (`0x06`) is authenticated in `wrap_aad` and every `chunk_aad`. Swapping blobs across keys, versions, or namespaces always fails.
- Every delete requires the delete token (blocking observers who only saw the lookup key) and a high-difficulty proof-of-work (15 to 40 seconds on mobile). There is no batch-delete endpoint.

### Resource exhaustion and denial of service

Attackers can replay cheap proof-of-work solutions, flood 1-byte files to exhaust inodes, open slow trickle connections, or fill the server disk with maximum-size files.

- A rotating per-minute replay map tracks the last 8 bytes of every accepted proof-of-work digest across all operations (GET, POST, PUT, DELETE, and OPRF when enabled) over the `[now - 300s, now + 30s]` window. Each minute bucket has a hard entry cap to bound memory use, and every proof-of-work preimage binds `SHA-256(instance_id)[0:8]` and a stateless 300-second rotating HMAC `pow_epoch` token so offline precomputation across epochs and cross-instance replay are rejected.
- Quota accounting bills at least 4,096 bytes per object, enforces a maximum object count (including tombstones), and reserves in-flight upload bytes before reading request bodies.
- Global read and write concurrency semaphores and advancing per-chunk deadlines prevent slowloris file-descriptor exhaustion.
- Edge WAF rate-limiting rules throttle single-IP floods before traffic reaches the server.

## Explicit non-goals and residual risks

1. Weak custom share IDs and multi-target amortization under live server compromise: If a user picks a weak custom ID and an attacker compromises the live server (or steals durable secrets including the OPRF private key `d`), offline Argon2id cracking can recover short passwords. Because `kdf_salt` depends only on `instance_id` (not per-object or per-namespace), an attacker cracking `T` targets simultaneously amortizes work by `2^bits / T`; this makes 60-bit compact Crockford IDs less resilient than 80-bit default IDs against large-scale multi-target attacks. The web interface warns users on weak IDs and defaults weak IDs to a shorter lifetime.
2. Same-epoch PoW precomputation window: `pow_input` binds `SHA-256(instance_id)[0:8]` and a stateless 300-second rotating HMAC `pow_epoch` token served in `/params` (with `Cache-Control: public, max-age=10`), preventing cross-instance PoW replay and offline precomputation beyond the active 300-second epoch. Within a single 300-second epoch (and up to `[now - 300s, now + 30s]` across epoch boundaries), an attacker who already fetched `/params` can still precompute proofs for known `(ns, lookup_key)` targets.
3. GPU-driven GET egress amplification: The replay map stops reuse of a single GET proof-of-work, but a GPU farm can still mint fresh low-difficulty GET proofs rapidly. Global read concurrency caps, edge throttling, and optional per-object egress rate limits bound the blast radius.
4. GPU-driven disk-fill and object-table fill attacks: A 10 GiB quota holds roughly 106 maximum-size objects, while `max_objects` (default 100,000) can be filled by 100,000 minimal 18-bit POSTs. Scaling POST proof-of-work with size and capping long lifetimes on large files reduces abuse, but a determined GPU attacker can still fill either the byte quota or `max_objects` table until objects expire.
5. Post-tombstone link reuse, 12h tombstone cap, and ephemeral restart tradeoff: Capping delete tombstones at 12 hours (rather than full `original_expires_at`, up to 7 days) bounds tombstone storage and limits metadata retention, but after the tombstone expires anyone who still holds an old share ID can create a new share under that same ID. In ephemeral mode, a server restart wipes both blobs and tombstones and rotates the RSA OPRF modulus `N`, allowing immediate re-registration of old share IDs.
6. Tombstone versus pure deniability: Keeping a tombstone reveals to the server that an object existed at that database key before deletion. Rounding the tombstone expiration up to the next hour boundary reduces timing correlation, and namespaces that prefer pure deniability can disable tombstones in configuration. Strong on-disk deniability after deletion requires ephemeral mode (where no WAL is written and secrets stay in RAM only).
7. `instance_id` pinning requirement: Web builds should pin the expected `instance_id` via `<meta name="rocket-instance-id" content="...">` in `index.html`, and CLI users should pass `-instance-id` (or `ROCKET_INSTANCE_ID`), so a compromised server cannot silently partition users onto distinct `instance_id` salts to fingerprint or isolate victims.
8. Unauthenticated server-side encryption: Disk bit-rot or deliberate server tampering is not detected by AES-256-CTR on the server. The client catches and rejects all tampering during commitment and AES-256-GCM verification.
9. Edge-throttled OPRF: By default, the OPRF endpoint relies on edge throttling and a Go concurrency cap with zero proof-of-work bits to keep mobile loads fast. Under a distributed botnet attack, the operator can raise the OPRF proof-of-work difficulty dynamically in configuration.
10. CDN bulk-file proxy terms: Proxying large volumes of non-HTML binary files through a free CDN plan can draw scrutiny under provider terms if traffic scales heavily. Personal-scale usage stays safe.
11. iOS Lockdown Mode latency: Lockdown Mode disables both WebAssembly and JavaScript JIT compilation. Pure-JavaScript Argon2id at 64 MiB can take 30 to 90 seconds in that mode, exceeding the normal mobile latency target.
