# Rocket 6.0.0 Configuration Reference

The server loads non-secret configuration in this order, where later sources override earlier ones:

1. Built-in defaults.
2. The JSON file at CONFIG_FILE.
3. Individual environment variables.

See [config.example.json](../config.example.json) for a sample JSON file.

## 1. Server environment and JSON settings

| Environment Variable | JSON Key | Type | Default | Constraints and Meaning |
| --- | --- | --- | --- | --- |
| CONFIG_FILE | none | string | empty | Path to a JSON configuration file. |
| LISTEN_ADDR | listen_addr | string | :8080 | TCP address and port for the HTTP or HTTPS server. |
| DATA_DIR | data_dir | string | ./data | Directory for sharded blobs and metadata. Containerfile sets /data. |
| STATIC_DIR | static_dir | string | empty | Optional directory of static web files. Disabled when empty. Container images set /web; set STATIC_DIR="" for API-only mode. |
| INSTANCE_ID | instance_id | string | rkt.one | Public instance identifier returned by params and bound into Argon2id KDF, OPRF FDH, PoW input, and master key derivation. |
| PERSIST_MODE | persist_mode | string | ephemeral | Storage mode: ephemeral or durable (case-insensitive). |
| FORCE_EPHEMERAL_WIPE | force_ephemeral_wipe | bool | false | When true, ephemeral mode wipes a DATA_DIR that contains a durable meta.log file. |
| CORS_ORIGINS | cors_origins | string or array | empty | Comma-separated origins in env, or a JSON string array. |
| OPRF_POW_BITS | oprf_pow_bits | int | 0 | Range 0 to 64. Hashcash difficulty for POST /v1/oprf (0 disables PoW). |
| MAX_CONCURRENT_READS | max_concurrent_reads | int | 64 | Must be positive. Maximum concurrent GET object requests. |
| MAX_CONCURRENT_WRITES | max_concurrent_writes | int | 32 | Must be positive. Maximum concurrent POST and PUT object requests. |
| MAX_CONCURRENT_OPRF | max_concurrent_oprf | int | 32 | Must be positive. Maximum concurrent POST /v1/oprf evaluations. |
| MAX_IP_READS | max_ip_reads | int | 0 | Must be non-negative. Maximum concurrent GET object requests per client IP (0 disables per-IP read limiting). |
| MAX_IP_WRITES | max_ip_writes | int | 0 | Must be non-negative. Maximum concurrent POST and PUT object requests per client IP (0 disables per-IP write limiting). |
| TRUSTED_PROXY_CIDRS | trusted_proxy_cidrs | string or array | empty | Comma-separated CIDR ranges in env, or a JSON string array of trusted reverse proxy networks allowed to supply client IP forwarding headers. |
| TRUSTED_PROXY_HEADER | trusted_proxy_header | string | empty | Forwarding header name (for example, CF-Connecting-IP, X-Real-IP, or X-Forwarded-For) honored only when the peer address matches trusted_proxy_cidrs. |
| TLS_CERT_FILE | none | string | empty | Path to TLS certificate PEM. Set with TLS_KEY_FILE to enable HTTPS. |
| TLS_KEY_FILE | none | string | empty | Path to TLS private key PEM. Set with TLS_CERT_FILE to enable HTTPS. |

## 2. Cryptographic secrets

In ephemeral mode, the server generates any omitted secret randomly in RAM at startup. In durable mode, all three secrets are required and the server exits at startup if any secret is missing or invalid. You can pass each secret inline or through a file path variable.

| Environment Variable | File Variable | Format and Constraints | Purpose |
| --- | --- | --- | --- |
| SERVER_PEPPER | SERVER_PEPPER_FILE | 32 bytes: 64-char hex, 43-char base64url, or 44-char base64 | HMAC-SHA256 key for deriving storage database keys. |
| SSE_MASTER_KEY | SSE_MASTER_KEY_FILE | 32 bytes: 64-char hex, 43-char base64url, or 44-char base64 | Master key for server-side AES-256-CTR blob encryption. |
| OPRF_RSA_KEY | OPRF_RSA_KEY_FILE | PEM RSA-3072 private key (e = 65537, PKCS#1 or PKCS#8; `\n` escapes allowed) | Signing key for the Blind RSA-3072 OPRF. |

## 3. Namespaces

Configure namespaces with NAMESPACES_JSON (highest precedence), NAMESPACES_FILE, or the namespaces field in CONFIG_FILE. The server accepts both JSON arrays and name-keyed JSON objects. If you omit all three, the server creates a single default rocket namespace.

| JSON Key | Type | Default (rocket) | Constraints and Meaning |
| --- | --- | --- | --- |
| name | string | rocket | 1 to 32 characters of `[a-zA-Z0-9_-]`. Optional when using a name-keyed map. |
| max_object_bytes | int64 | 101711872 | Must be positive. Maximum wire object size in bytes (97 MiB). |
| max_objects | int64 | 100000 | Must be positive. Maximum active objects plus tombstones in the namespace. |
| quota_bytes | int64 | 10737418240 | Must be positive. Total storage quota in bytes (10 GiB), billed at max(size, 4096). |
| min_ttl_sec | int64 | 60 | Must be positive. Minimum allowed object lifetime in seconds. |
| max_ttl_sec | int64 | 604800 | Must be at least min_ttl_sec. Maximum and default object lifetime in seconds (7 days). |
| allow_put | bool | false | Enables PUT /v1/ns/{ns}/object overwrites when true. |
| delete_tombstone | bool | true | Records tombstones on DELETE to block key reuse until expiry. |
| max_tombstone_ttl_sec | int64 | 43200 | Must be non-negative. Maximum tombstone lifetime in seconds (12 hours). |
| require_delete_hash | bool | true | Requires X-KV-Delete-Hash on POST and PUT requests. |
| pow.get_bits | int | 16 | Must be non-negative. Hashcash difficulty for GET requests. |
| pow.post_base_bits | int | 18 | Must be non-negative. Base Hashcash difficulty for POST and PUT floor. |
| pow.post_size_step_bits | int | 1 | Must be non-negative. Extra PoW bits per 2 size_bucket steps above 18 (256 KiB): post_base_bits + max(0, (size_bucket - 18) / 2) * post_size_step_bits. |
| pow.delete_bits | int | 24 | Must be non-negative. Hashcash difficulty for DELETE and PUT floor. |

## 4. PoW bypass tokens

Configure optional fixed-use bypass tokens with BYPASS_TOKENS_JSON, BYPASS_TOKENS_FILE, or bypass_tokens in CONFIG_FILE. Remaining use counts are tracked in memory and reset on server restart.

| JSON Key | Type | Default | Constraints and Meaning |
| --- | --- | --- | --- |
| hash_hex | string | required | 64-char hex SHA-256 digest of the raw bypass token. |
| uses | int64 | required | Must be positive. Number of allowed bypass uses. |
| expires_at | int64 | 0 | Must be non-negative. Unix timestamp in seconds (0 means no expiry). |
| allow_delete | bool | false | Allows this token to bypass DELETE PoW checks when true. |
