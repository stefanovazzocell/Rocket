# Rocket 6.0.0 Container Setup (Docker and Podman)

The Rocket container image bundles the static rocket-server binary, the compiled Rust Argon2id WebAssembly module, and the minified web frontend at `/web` on a distroless nonroot base (UID and GID 65532).

## 1. Build or pull the image

Build locally from the repository root:

```bash
# Docker
docker build -f Containerfile -t rocket-server:latest .

# Podman
podman build -f Containerfile -t rocket-server:latest .
```

Or pull a prebuilt multi-arch image (linux/amd64 and linux/arm64) from GitHub Container Registry:

```bash
docker pull ghcr.io/<owner>/<repo>:latest
# or with Podman:
podman pull ghcr.io/<owner>/<repo>:latest
```

## 2. Run the container

### Ephemeral mode (default)

By default, PERSIST_MODE is ephemeral, which generates all cryptographic keys in RAM and wipes `/data` on startup. STATIC_DIR defaults to `/web`, so the container serves both the API and the web UI:

```bash
docker run -d --name rocket \
  -p 8080:8080 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -e GOMEMLIMIT=256MiB \
  rocket-server:latest
```

To run in API-only mode without the web frontend, set STATIC_DIR to an empty string:

```bash
docker run -d --name rocket \
  -p 8080:8080 \
  -e STATIC_DIR="" \
  rocket-server:latest
```

### Mount config.json and persistent storage (durable mode)

1. Create a host data directory owned by UID and GID 65532:

   ```bash
   mkdir -p ./rocket-data
   chown 65532:65532 ./rocket-data
   ```

2. Mount your configuration file and `/data`. On SELinux hosts such as Fedora or RHEL with Podman, append `:Z` to volume mounts:

   ```bash
   # Docker
   docker run -d --name rocket \
     -p 8080:8080 \
     --read-only \
     --cap-drop=ALL \
     --security-opt=no-new-privileges \
     -v ./config.json:/etc/rocket/config.json:ro \
     -v ./rocket-data:/data \
     -e CONFIG_FILE=/etc/rocket/config.json \
     -e PERSIST_MODE=durable \
     -e SERVER_PEPPER_FILE=/run/secrets/server_pepper \
     -e SSE_MASTER_KEY_FILE=/run/secrets/sse_master_key \
     -e OPRF_RSA_KEY_FILE=/run/secrets/oprf_rsa_key \
     rocket-server:latest

   # Podman (SELinux :Z label)
   podman run -d --name rocket \
     -p 8080:8080 \
     --read-only \
     --cap-drop=ALL \
     --security-opt=no-new-privileges \
     -v ./config.json:/etc/rocket/config.json:ro,Z \
     -v ./rocket-data:/data:Z \
     -e CONFIG_FILE=/etc/rocket/config.json \
     -e PERSIST_MODE=durable \
     -e SERVER_PEPPER="..." \
     -e SSE_MASTER_KEY="..." \
     -e OPRF_RSA_KEY="..." \
     rocket-server:latest
   ```

See [CONFIGURATION.md](CONFIGURATION.md) for all environment variables, secret formats, and namespace options.

## 3. Docker or Podman Compose example

```yaml
services:
  rocket:
    image: rocket-server:latest
    build:
      context: .
      dockerfile: Containerfile
    ports:
      - "127.0.0.1:8080:8080"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      LISTEN_ADDR: ":8080"
      DATA_DIR: "/data"
      STATIC_DIR: "/web"
      PERSIST_MODE: "ephemeral"
      GOMEMLIMIT: "256MiB"
    volumes:
      - rocket_data:/data

volumes:
  rocket_data:
```

## 4. Reverse proxy notes

In production, run rocket-server behind a reverse proxy that terminates TLS and forwards requests to 127.0.0.1:8080:

- Preserve the Host header and pass through custom X-KV-* request and response headers without stripping them.
- Allow request bodies up to at least 97 MiB so maximum-size 96 MiB encrypted shares are not rejected.
- Do not cache `/v1/*` responses. The server already sets Cache-Control to no-store and private.
