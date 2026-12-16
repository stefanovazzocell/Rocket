# Rocket

Version: 6.0.0

Rocket is an encrypted key-value store and blob server paired with a small web interface for private link and file sharing. A hosted instance runs at [https://rkt.one](https://rkt.one). The server stores only opaque encrypted bytes and never sees user plaintext, filenames, or share passwords.

Version 6.0.0 redesigns Rocket around memory-hard Argon2id key derivation (a small Rust WebAssembly module with a JavaScript fallback), an additive Blind RSA-3072 OPRF, and chunked 256-bit symmetric encryption with key commitment. It runs as a single self-hosted Go binary behind a CDN or reverse proxy with no external server dependencies.

## Core goals

- Protect user data from a malicious or compromised server. Share passwords stay inside the browser URL fragment and never reach the server.
- Harden low-entropy share passwords. Pair memory-hard Argon2id key derivation with an additive Blind RSA-3072 oblivious pseudorandom function (OPRF, a protocol that lets a server mix a secret into a key without seeing the input), plus chunked 256-bit symmetric encryption and key commitment.
- Separate the reusable backend from the Rocket web interface. The Go server exposes a generic single-resource API under isolated namespaces so other projects can reuse it.
- Keep the Go server free of third-party dependencies. Use only the Go standard library so the server compiles to one small binary and idles near zero CPU and under 15 MB of RAM.
- Keep the web frontend lightweight. Stay under 50 KB brotli total using TypeScript/JavaScript, browser WebCrypto, browser CompressionStream, a tiny Argon2id WebAssembly module, and a TypeScript fallback.
- Stay CDN-friendly and deployment-agnostic. Put lookup keys in custom HTTP headers instead of URLs so proxies do not log them. Cap user payloads at 96 MiB (97 MiB on the wire) so uploads fit below typical 100 MiB CDN request limits.

## Documentation index

- [THREAT_MODEL.md](docs/THREAT_MODEL.md): Assets, adversaries, trust boundaries, security mitigations, and residual risks.
- [CRYPTO.md](docs/CRYPTO.md): Share IDs, Argon2id, additive Blind RSA-3072 OPRF, key wrapping, 16 MiB chunked encryption, server-side encryption, and proof-of-work.
- [ARCHITECTURE.md](docs/ARCHITECTURE.md): Go server, storage interface, sharded filesystem store, persistence modes, idle targets, deployment options, and browser pipeline.
- [API.md](docs/API.md): Generic version 1 HTTP endpoints, custom headers, status codes, CORS rules, namespace configuration, and future multi-object expansion.
- [CONFIGURATION.md](docs/CONFIGURATION.md): Environment variables, JSON configuration schema, cryptographic secrets, namespace limits, and PoW bypass tokens.
- [CONTAINER_SETUP.md](docs/CONTAINER_SETUP.md): Docker and Podman build, deployment, persistence, hardening, and Compose guide.
- [CHANGELOG.md](docs/CHANGELOG.md): Release history and key changes across Rocket versions.

### Diagrams

- [Create.drawio.svg](docs/assets/Create.drawio.svg): Sequence diagram for creating an encrypted share.
- [Get.drawio.svg](docs/assets/Get.drawio.svg): Sequence diagram for fetching and decrypting a share.
- [Delete.drawio.svg](docs/assets/Delete.drawio.svg): Sequence diagram for proof-of-work share deletion.
- [Encrypted Data Struct.drawio.svg](docs/assets/Encrypted%20Data%20Struct.drawio.svg): Layered binary layout on disk, on the wire, and inside the Rocket payload.

## Project layout

- `server/`: Zero-dependency Go backend (rocket-kv).
- `clients/ts/`: Standalone zero-dependency TypeScript library for crypto, OPRF, proof-of-work, API calls, and the Rocket payload envelope.
- `clients/web/`: Lightweight Rocket web interface built on `clients/ts/`.
- `clients/go/`: Zero-dependency Go client library and CLI for testing and comparison.
- `wasm/argon2id/`: Standalone Rust crate compiled to WebAssembly.
- `tests/interop/`: Cross-language test vectors, differential fuzzing, and live end-to-end tests.

## Build, test, and run

```bash
# Build server, CLI, and minified web bundle into dist/
make build-server build-cli build-web

# Run unit tests (Go server, Go client, TypeScript client, Rust Argon2id)
make test-server test-ts
(cd clients/go && go test -race ./...)
(cd wasm/argon2id && cargo test)

# Run cross-language KATs, differential fuzzing, and live E2E tests
./tests/interop/run.sh

# Spin up a local test server serving both /v1/* and the web UI
LISTEN_ADDR=127.0.0.1:8080 DATA_DIR=/tmp/rocket-data STATIC_DIR=./dist/web ./dist/rocket-server

# Or load non-secret configuration from a JSON file (env vars override)
CONFIG_FILE=/path/to/config.json ./dist/rocket-server
```

## Key numbers at a glance

- Default share ID: 16 Crockford Base32 characters in four blocks of four (80 bits of entropy), with a 12-character compact option (60 bits) and optional custom IDs of 4 to 256 URI-safe ASCII characters.
- Maximum user payload: 96 MiB, encrypted in 16 MiB chunks. The server allows up to 97 MiB on the wire for headers and framing, staying under typical 100 MiB CDN request limits.
- Latency targets: Simple share loads take 1 to 3 seconds. Simple share creates take 2 to 5 seconds. Large 96 MiB transfers or abuse deletes finish within 60 seconds on mobile devices (excluding iOS Lockdown Mode).
- Container persistence: Run in ephemeral mode (default) to wipe all keys and blobs on restart, or mount a Docker or Podman volume in durable mode to survive container updates. The container image bundles the web frontend at `/web` (`STATIC_DIR=/web`), and setting `STATIC_DIR=""` switches to API-only mode.
