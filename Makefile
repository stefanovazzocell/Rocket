.PHONY: build-server test-server bench-server lint build-cli test-ts build-web build-wasm container

BIN_DIR := dist
WEB_DIST := $(BIN_DIR)/web
WASM_OUT := wasm/argon2id/target/wasm32-unknown-unknown/release/rocket_argon2id_wasm.wasm

build-server:
	@mkdir -p $(BIN_DIR)
	cd server && CGO_ENABLED=0 go build -trimpath -o ../$(BIN_DIR)/rocket-server ./cmd/rocket-server

test-server:
	cd server && go test -race ./...

bench-server:
	cd server && go test -bench=. -benchtime=10ms ./...

lint:
	@test -z "$$(cd server && gofmt -l .)" || (cd server && gofmt -l . && exit 1)
	cd server && go vet ./...
	@test -z "$$(cd clients/go && gofmt -l .)" || (cd clients/go && gofmt -l . && exit 1)
	cd clients/go && go vet ./...
	cd wasm/argon2id && cargo fmt --check && cargo clippy --target wasm32-unknown-unknown -- -D warnings
	cd clients/ts && npm run typecheck

build-cli:
	@mkdir -p $(BIN_DIR)
	cd clients/go && CGO_ENABLED=0 go build -trimpath -o ../../$(BIN_DIR)/rocket-cli ./cmd/rocket-cli

test-ts:
	cd clients/ts && npm test

build-web: build-wasm
	@mkdir -p $(WEB_DIST)
	esbuild clients/ts/src/index.ts --bundle --minify --format=esm --outfile=$(WEB_DIST)/rocket-client.js
	esbuild clients/ts/src/kdf-worker.ts --bundle --minify --format=esm --outfile=$(WEB_DIST)/kdf-worker.js
	esbuild clients/ts/src/pow-worker.ts --bundle --minify --format=esm --outfile=$(WEB_DIST)/pow-worker.js
	esbuild clients/web/style.css --minify --outfile=$(WEB_DIST)/style.css
	cp clients/web/index.html $(WEB_DIST)/index.html
	@if [ -f clients/js/src/index.js ]; then \
		esbuild clients/web/app.js --bundle --minify --format=esm --outfile=$(WEB_DIST)/app.js; \
	else \
		esbuild clients/web/app.js --minify --format=esm --outfile=$(WEB_DIST)/app.js; \
	fi

build-wasm:
	@mkdir -p $(WEB_DIST)
	cd wasm/argon2id && cargo build --release --target wasm32-unknown-unknown
	@if command -v wasm-opt >/dev/null 2>&1; then \
		wasm-opt -Oz $(WASM_OUT) -o $(WASM_OUT); \
	fi
	cp $(WASM_OUT) $(WEB_DIST)/argon2id.wasm

container:
	docker build -f Containerfile -t rocket-server:latest .
