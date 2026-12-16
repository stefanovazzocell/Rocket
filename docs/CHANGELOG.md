# Changelog

This document records the evolution of Rocket across its major iterations. Future minor and major releases of Rocket 6.x and beyond will be tracked here.

## v6.0.0

Version 6.0.0 separates the reusable encrypted key-value backend from the Rocket web interface. It publicly introduces memory-hard Argon2id key derivation and an additive Blind RSA-3072 OPRF, paired with chunked 256-bit symmetric encryption and key commitment.

- Built a zero-dependency Go server using only the standard library, replacing third-party packages used in v2-v4 and the cloud-hosted v5.0.0 backend.
- Added a sharded filesystem store with optional durable CRC32 write-ahead logging, server-side AES-256-CTR encryption, isolated namespaces, and stateless Hashcash proof-of-work.
- Introduced client-side Argon2id key derivation via a small Rust WebAssembly module with a TypeScript fallback, combined with an additive Blind RSA-3072 OPRF.
- Added 16 MiB chunked AES-256-GCM encryption with CMT-4 key commitment, supporting encrypted shares up to 96 MiB (97 MiB on the wire).
- Delivered a standalone zero-dependency TypeScript client library, a minimal CSP-clean web UI, and a Go CLI client.

## v6.0.0-alpha (Experimental Prototype)

An unfinished experimental prototype that explored a zero-knowledge key-value store in Go with expiration and proof-of-work abuse prevention.

- Prototyped Argon2id key derivation paired with an ECC-based VOPRF and hourly rotating ephemeral server keys, directly shaping the Argon2id and Blind OPRF design of v6.0.0.
- Added AES-256-GCM client-side encryption with SHA-256 proof-of-work challenges for GET, SET, and DELETE operations.

## v5.0.0

Version 5.0.0 moved Rocket to serverless hosting on Cloudflare Workers and R2 object storage, separating share metadata from large encrypted attachments.

- Supported up to 256 encrypted attachments per share alongside 140 KB of markdown share metadata.
- Added memorable passphrase share IDs and pre-encryption compression.
- Introduced stronger PBKDF2 iteration counts and cryptographic proof-of-work challenges to deter abuse.

## v4.0.0

Version 4.0.0 refreshed the user experience and expanded single-share storage up to 10 MB while keeping the web bundle under 17 KB.

- Introduced a Monokai-themed "Omni" interface that automatically detects links, messages, and multi-file shares.
- Added a Go CLI client and rewrote both the Go server and JavaScript client for better reliability and test coverage.

## v3.x

The v3.x series tightened browser privacy and hardened key derivation while laying the groundwork for programmatic clients.

- Doubled PBKDF2 rounds, removed share IDs from browser history, and improved client-side image compression.
- Added initial Go library support for interacting with Rocket shares.

## v2.0.0

Version 2.0.0 rebuilt the frontend as a single-page application powered by the browser Web Crypto API.

- Switched encryption to Web Crypto with PBKDF2, SHA-512, and AES-GCM, enabling asynchronous encryption without blocking the UI.
- Added file and image uploads up to 1.5 MB.

Earlier predecessors, Rocket and LaunchPad (2015-2017), began as a self-hosted encrypted URL shortener and image sharer.
