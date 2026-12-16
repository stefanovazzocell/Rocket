# syntax=docker/dockerfile:1
# Multi-stage static Go + Rust WASM + web frontend build for rocket-server (Docker & Podman compatible)

FROM --platform=$BUILDPLATFORM rust:alpine AS wasm-builder

RUN rustup target add wasm32-unknown-unknown

WORKDIR /src/wasm/argon2id
COPY wasm/argon2id/Cargo.toml wasm/argon2id/Cargo.lock ./
COPY wasm/argon2id/src ./src
RUN cargo build --release --target wasm32-unknown-unknown

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder

RUN npm install -g esbuild

WORKDIR /src
COPY clients ./clients

RUN mkdir -p /out/web && \
    esbuild clients/ts/src/index.ts --bundle --minify --format=esm --outfile=/out/web/rocket-client.js && \
    esbuild clients/ts/src/kdf-worker.ts --bundle --minify --format=esm --outfile=/out/web/kdf-worker.js && \
    esbuild clients/ts/src/pow-worker.ts --bundle --minify --format=esm --outfile=/out/web/pow-worker.js && \
    esbuild clients/web/style.css --minify --outfile=/out/web/style.css && \
    esbuild clients/web/app.js --minify --format=esm --outfile=/out/web/app.js && \
    cp clients/web/index.html /out/web/index.html

COPY --from=wasm-builder /src/wasm/argon2id/target/wasm32-unknown-unknown/release/rocket_argon2id_wasm.wasm /out/web/argon2id.wasm

FROM --platform=$BUILDPLATFORM golang:alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src/server
COPY server/go.mod ./
RUN go mod download

COPY server/ ./
RUN set -eu; \
    ARCH="${TARGETARCH:-$(go env GOARCH)}"; \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${ARCH}" \
    go build -trimpath -ldflags="-s -w" -o /out/rocket-server ./cmd/rocket-server && \
    mkdir -p /data

FROM gcr.io/distroless/static-debian12:nonroot

ENV DATA_DIR=/data
ENV LISTEN_ADDR=:8080
ENV STATIC_DIR=/web
ENV GOMEMLIMIT=256MiB

COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/rocket-server /rocket-server
COPY --from=web-builder /out/web /web

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/rocket-server"]
