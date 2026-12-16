#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${SCRIPT_DIR}/.build"
mkdir -p "${BUILD_DIR}"

SERVER_PID=""
DATA_DIR=""
cleanup() {
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${DATA_DIR}" ]] && [[ -d "${DATA_DIR}" ]]; then
    rm -rf "${DATA_DIR}"
  fi
}
trap cleanup EXIT

echo "=== [1/5] Building interop helpers & rocket-server ==="
(cd "${SCRIPT_DIR}/rust" && cargo build --release --quiet)
RUST_BIN="${SCRIPT_DIR}/rust/target/release/rocket-interop-rust"

(cd "${SCRIPT_DIR}/go" && go build -o "${BUILD_DIR}/rocket-interop-go" .)
GO_BIN="${BUILD_DIR}/rocket-interop-go"

(cd "${REPO_ROOT}/server" && CGO_ENABLED=0 go build -trimpath -o "${BUILD_DIR}/rocket-server" ./cmd/rocket-server)
SERVER_BIN="${BUILD_DIR}/rocket-server"

esbuild "${SCRIPT_DIR}/ts/interop.ts" --bundle --platform=node --format=esm --outfile="${BUILD_DIR}/interop.mjs" --log-level=warning

echo "=== [2/5] Running Go & Rust RFC 9106 §5.3 / RFC 7693 internal KATs ==="
(cd "${REPO_ROOT}/clients/go" && go test -v ./pkg/rocket -run '^TestArgon2idRFC9106Section53$')
(cd "${REPO_ROOT}/wasm/argon2id" && cargo test --quiet argon2id_rfc9106_section_5_3_vector)
(cd "${REPO_ROOT}/wasm/argon2id" && cargo test --quiet blake2b_512_rfc7693_abc)

echo "=== [3/5] Running Cross-Language KATs & Differential Fuzzing ==="
node "${BUILD_DIR}/interop.mjs" unit "${GO_BIN}" "${RUST_BIN}"

echo "=== [4/5] Launching ephemeral rocket-server (low PoW: 8 bits) ==="
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
DATA_DIR="$(mktemp -d)"
BASE_URL="http://127.0.0.1:${PORT}"

NAMESPACES_JSON='[{"name":"rocket","max_object_bytes":101711872,"max_objects":1000,"quota_bytes":1073741824,"min_ttl_sec":60,"max_ttl_sec":3600,"allow_put":false,"delete_tombstone":true,"max_tombstone_ttl_sec":600,"require_delete_hash":true,"pow":{"get_bits":8,"post_base_bits":8,"post_size_step_bits":0,"delete_bits":8}}]' \
LISTEN_ADDR="127.0.0.1:${PORT}" \
DATA_DIR="${DATA_DIR}" \
INSTANCE_ID="rocket-interop.local" \
PERSIST_MODE="ephemeral" \
OPRF_POW_BITS="0" \
"${SERVER_BIN}" >"${BUILD_DIR}/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if curl -fsS "${BASE_URL}/v1/ns/rocket/params" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -fsS "${BASE_URL}/v1/ns/rocket/params" >/dev/null

echo "=== [5/5] Running Live End-to-End Server Interop (TS <-> Go) ==="
node "${BUILD_DIR}/interop.mjs" e2e "${GO_BIN}" "${BASE_URL}"

echo "=== ALL INTEROP TESTS PASSED ==="
