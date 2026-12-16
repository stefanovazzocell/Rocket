package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/crypto"
	"github.com/stefanovazzoler/rocket/server/internal/store"
	"github.com/stefanovazzoler/rocket/server/internal/wire"
)

func setupTestServer(t *testing.T, allowPut bool) (*Server, *httptest.Server) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	var pepper, sse [32]byte
	_, _ = rand.Read(pepper[:])
	_, _ = rand.Read(sse[:])

	secrets := config.Secrets{
		ServerPepper: pepper,
		SSEMasterKey: sse,
		OPRFKey:      key,
	}
	ns := config.DefaultRocketNamespace()
	ns.AllowPut = allowPut
	ns.PoW = config.PoWConfig{
		GetBits:          4,
		PostBaseBits:     4,
		PostSizeStepBits: 1,
		DeleteBits:       4,
	}
	cfg := config.ServerConfig{
		InstanceID:          "test.rocket",
		PersistMode:         config.PersistEphemeral,
		CORSOrigins:         []string{"https://app.example"},
		MaxConcurrentReads:  8,
		MaxConcurrentWrites: 8,
		Namespaces:          map[string]config.NamespaceConfig{"rocket": ns},
	}

	oprfSrv, err := crypto.NewOPRFServer(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewShardedFSStore(t.TempDir(), config.PersistEphemeral, false, cfg.Namespaces, secrets.ServerPepper)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := NewServer(cfg, secrets, oprfSrv, st)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func solvePoWHeader(srv *Server, ns string, op byte, keySlot [32]byte, bucket int, bits int, now int64) string {
	nsHash := crypto.NSHash(ns)
	instHash := crypto.InstanceHash(srv.cfg.InstanceID)
	epochTok := crypto.PoWEpochToken(srv.secrets.ServerPepper, srv.cfg.InstanceID, crypto.PoWEpoch(now))
	epochs := [][wire.PoWEpochBytes]byte{epochTok}
	for nonce := uint64(0); ; nonce++ {
		proof := wire.PoWProof{
			TimestampSec: now,
			SizeBucket:   bucket,
			Nonce:        nonce,
		}
		if _, err := crypto.VerifyPoW(nsHash, op, keySlot, instHash, epochs, proof, bits, now); err == nil {
			return fmt.Sprintf("%d.%d.%x", now, bucket, nonce)
		}
	}
}

func TestParamsOPRFAndCORS(t *testing.T) {
	_, ts := setupTestServer(t, false)

	// Unknown namespace -> 404.
	resp, err := http.Get(ts.URL + "/v1/ns/unknown/params")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown ns, got %d", resp.StatusCode)
	}

	// Known namespace -> 200 + global headers + CORS.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/params", nil)
	req.Header.Set("Origin", "https://app.example")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("params status=%d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "public, max-age=10" {
		t.Fatalf("unexpected Cache-Control: %q", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("unexpected ACAO: %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}

	var p paramsResponse
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if p.Version != 6 || len(p.OPRF.CoprimeProof) != 9 || p.ServerTime%10 != 0 || len(p.PoWEpoch) != wire.PoWEpochB64Len {
		t.Fatalf("unexpected params payload: %+v", p)
	}
	if decodedEpoch, err := base64.RawURLEncoding.Strict().DecodeString(p.PoWEpoch); err != nil || len(decodedEpoch) != wire.PoWEpochBytes {
		t.Fatalf("invalid pow_epoch %q: len=%d err=%v", p.PoWEpoch, len(decodedEpoch), err)
	}

	// POST /v1/oprf: stale key_id -> 409, valid -> 200 (384 bytes).
	var blinded [384]byte
	blinded[383] = 7
	oprfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oprf", bytes.NewReader(blinded[:]))
	oprfReq.Header.Set(wire.HeaderOPRFKeyID, "0000000000000000")
	oprfResp, err := http.DefaultClient.Do(oprfReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = oprfResp.Body.Close()
	if oprfResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for stale key_id, got %d", oprfResp.StatusCode)
	}

	oprfReq2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oprf", bytes.NewReader(blinded[:]))
	oprfReq2.Header.Set(wire.HeaderOPRFKeyID, p.OPRF.KeyID)
	oprfResp2, err := http.DefaultClient.Do(oprfReq2)
	if err != nil {
		t.Fatal(err)
	}
	defer oprfResp2.Body.Close()
	out, _ := io.ReadAll(oprfResp2.Body)
	if oprfResp2.StatusCode != http.StatusOK || len(out) != 384 {
		t.Fatalf("expected 200 and 384 bytes, got %d and %d", oprfResp2.StatusCode, len(out))
	}
}

func TestObjectCRUDAndLimits(t *testing.T) {
	srv, ts := setupTestServer(t, false)
	now := time.Now().Unix()

	var lookupKey, delToken [32]byte
	_, _ = rand.Read(lookupKey[:])
	_, _ = rand.Read(delToken[:])
	delHash := sha256.Sum256(delToken[:])

	keyB64 := base64.RawURLEncoding.EncodeToString(lookupKey[:])
	dhB64 := base64.RawURLEncoding.EncodeToString(delHash[:])
	dtB64 := base64.RawURLEncoding.EncodeToString(delToken[:])

	body := []byte("hello-rocket-v6-ciphertext")

	// POST /v1/ns/rocket/object -> 201
	postReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader(body))
	postReq.Header.Set(wire.HeaderKey, keyB64)
	postReq.Header.Set(wire.HeaderDeleteHash, dhB64)
	postReq.Header.Set(wire.HeaderTTL, "120")
	postReq.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, lookupKey, 10, 4, now))

	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST expected 201, got %d", postResp.StatusCode)
	}
	if postResp.Header.Get(wire.HeaderExpiresAt) == "" {
		t.Fatal("POST expected X-KV-Expires-At header to be present")
	}

	// PUT on rocket (allow_put=false) -> 405
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/ns/rocket/object", bytes.NewReader(body))
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT expected 405, got %d", putResp.StatusCode)
	}

	// GET /v1/ns/rocket/object -> 200 with exact body
	getPoW := solvePoWHeader(srv, "rocket", wire.PoWOpGet, lookupKey, 10, 4, now)
	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/object", nil)
	getReq.Header.Set(wire.HeaderKey, keyB64)
	getReq.Header.Set(wire.HeaderPoW, getPoW)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotBody, body) {
		t.Fatalf("GET status=%d body=%q", getResp.StatusCode, gotBody)
	}
	if gotExp := getResp.Header.Get(wire.HeaderExpiresAt); gotExp != "" {
		t.Fatalf("GET expected X-KV-Expires-At to be absent, got %q", gotExp)
	}

	// Replay same GET PoW -> 403
	getReq2, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/object", nil)
	getReq2.Header.Set(wire.HeaderKey, keyB64)
	getReq2.Header.Set(wire.HeaderPoW, getPoW)
	getResp2, err := http.DefaultClient.Do(getReq2)
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp2.Body.Close()
	if getResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("GET replay expected 403, got %d", getResp2.StatusCode)
	}

	// DELETE -> 200, subsequent GET -> 404
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/ns/rocket/object", nil)
	delReq.Header.Set(wire.HeaderKey, keyB64)
	delReq.Header.Set(wire.HeaderDeleteToken, dtB64)
	delReq.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpDelete, lookupKey, 10, 4, now))
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE expected 200, got %d", delResp.StatusCode)
	}

	getReq3, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/object", nil)
	getReq3.Header.Set(wire.HeaderKey, keyB64)
	getReq3.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpGet, lookupKey, 10, 4, now+1))
	getResp3, err := http.DefaultClient.Do(getReq3)
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp3.Body.Close()
	if getResp3.StatusCode != http.StatusNotFound {
		t.Fatalf("GET after DELETE expected 404, got %d", getResp3.StatusCode)
	}

	// Oversized payload for bucket=10 (max 1024 bytes) -> 413
	var key2 [32]byte
	_, _ = rand.Read(key2[:])
	bigBody := make([]byte, 1025)
	bigReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader(bigBody))
	bigReq.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(key2[:]))
	bigReq.Header.Set(wire.HeaderDeleteHash, dhB64)
	bigReq.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, key2, 10, 4, now))
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", bigResp.StatusCode)
	}
}

func TestPutOverwriteDeleteToken(t *testing.T) {
	srv, ts := setupTestServer(t, true)
	now := time.Now().Unix()

	var lookupKey, delToken [32]byte
	_, _ = rand.Read(lookupKey[:])
	_, _ = rand.Read(delToken[:])
	delHash := sha256.Sum256(delToken[:])

	keyB64 := base64.RawURLEncoding.EncodeToString(lookupKey[:])
	dhB64 := base64.RawURLEncoding.EncodeToString(delHash[:])
	dtB64 := base64.RawURLEncoding.EncodeToString(delToken[:])

	// Initial PUT -> 201
	req1, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("v1")))
	req1.Header.Set(wire.HeaderKey, keyB64)
	req1.Header.Set(wire.HeaderDeleteHash, dhB64)
	req1.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPut, lookupKey, 10, 4, now))
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("initial PUT expected 201, got %d", resp1.StatusCode)
	}

	// Overwrite PUT without token -> 403
	req2, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("v2")))
	req2.Header.Set(wire.HeaderKey, keyB64)
	req2.Header.Set(wire.HeaderDeleteHash, dhB64)
	req2.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPut, lookupKey, 10, 4, now+1))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("overwrite PUT without token expected 403, got %d", resp2.StatusCode)
	}

	// Overwrite PUT with valid token -> 200
	req3, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("v2")))
	req3.Header.Set(wire.HeaderKey, keyB64)
	req3.Header.Set(wire.HeaderDeleteHash, dhB64)
	req3.Header.Set(wire.HeaderDeleteToken, dtB64)
	req3.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPut, lookupKey, 10, 4, now+2))
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("overwrite PUT with token expected 200, got %d", resp3.StatusCode)
	}
	if resp3.Header.Get(wire.HeaderExpiresAt) == "" {
		t.Fatal("PUT expected X-KV-Expires-At header to be present")
	}
}

func TestStaticDirServingAndHeaders(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<h1>rocket</h1>"), 0o600); err != nil {
		t.Fatal(err)
	}
	staticRoot, err := os.OpenRoot(staticDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staticRoot.Close() })

	srv, _ := setupTestServer(t, false)
	srv.SetStaticRoot(staticRoot)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Static root serves index.html with Referrer-Policy and strict CSP.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "<h1>rocket</h1>" {
		t.Fatalf("static GET status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unexpected Referrer-Policy: %q", resp.Header.Get("Referrer-Policy"))
	}
	if resp.Header.Get("Content-Security-Policy") != staticCSP {
		t.Fatalf("unexpected CSP: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", resp.Header.Get("X-Content-Type-Options"))
	}

	// /v1/ns/{ns}/params takes precedence and sets Cache-Control: public, max-age=10.
	apiResp, err := http.Get(ts.URL + "/v1/ns/rocket/params")
	if err != nil {
		t.Fatal(err)
	}
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/ns/rocket/params status=%d", apiResp.StatusCode)
	}
	if apiResp.Header.Get("Cache-Control") != "public, max-age=10" {
		t.Fatalf("unexpected API Cache-Control: %q", apiResp.Header.Get("Cache-Control"))
	}
}

func TestBypassTokenFlow(t *testing.T) {
	const rawToken = "secret-bypass-token-v6"
	tokenHash := sha256.Sum256([]byte(rawToken))

	srv, _ := setupTestServer(t, false)
	srv.bypass = NewBypassStore([]config.BypassTokenConfig{
		{
			HashHex:     fmt.Sprintf("%x", tokenHash),
			Uses:        2,
			AllowDelete: false,
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	var lookupKey1, lookupKey2, delToken [32]byte
	_, _ = rand.Read(lookupKey1[:])
	_, _ = rand.Read(lookupKey2[:])
	_, _ = rand.Read(delToken[:])
	delHash := sha256.Sum256(delToken[:])

	key1B64 := base64.RawURLEncoding.EncodeToString(lookupKey1[:])
	key2B64 := base64.RawURLEncoding.EncodeToString(lookupKey2[:])
	dhB64 := base64.RawURLEncoding.EncodeToString(delHash[:])

	// 1. Valid POST with X-KV-Bypass (no X-KV-PoW) -> 201, remaining=1.
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("bypass-1")))
	req1.Header.Set(wire.HeaderKey, key1B64)
	req1.Header.Set(wire.HeaderDeleteHash, dhB64)
	req1.Header.Set(wire.HeaderBypass, rawToken)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusCreated || resp1.Header.Get(wire.HeaderBypassRemaining) != "1" {
		t.Fatalf("POST 1 status=%d remaining=%q", resp1.StatusCode, resp1.Header.Get(wire.HeaderBypassRemaining))
	}

	// 2. GET with X-KV-Bypass ignores X-KV-Bypass (requires PoW, does not spend uses).
	getReqNoPoW, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/object", nil)
	getReqNoPoW.Header.Set(wire.HeaderKey, key1B64)
	getReqNoPoW.Header.Set(wire.HeaderBypass, rawToken)
	getRespNoPoW, err := http.DefaultClient.Do(getReqNoPoW)
	if err != nil {
		t.Fatal(err)
	}
	_ = getRespNoPoW.Body.Close()
	if getRespNoPoW.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET without PoW expected 400, got %d", getRespNoPoW.StatusCode)
	}

	// 3. DELETE with allow_delete=false -> 403 (does not spend use).
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/ns/rocket/object", nil)
	delReq.Header.Set(wire.HeaderKey, key1B64)
	delReq.Header.Set(wire.HeaderBypass, rawToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusForbidden {
		t.Fatalf("DELETE with allow_delete=false expected 403, got %d", delResp.StatusCode)
	}

	// 4. Second valid POST -> 201, remaining=0.
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("bypass-2")))
	req2.Header.Set(wire.HeaderKey, key2B64)
	req2.Header.Set(wire.HeaderDeleteHash, dhB64)
	req2.Header.Set(wire.HeaderBypass, rawToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated || resp2.Header.Get(wire.HeaderBypassRemaining) != "0" {
		t.Fatalf("POST 2 status=%d remaining=%q", resp2.StatusCode, resp2.Header.Get(wire.HeaderBypassRemaining))
	}

	// 5. Third POST with exhausted token -> 403.
	var lookupKey3 [32]byte
	_, _ = rand.Read(lookupKey3[:])
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("bypass-3")))
	req3.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(lookupKey3[:]))
	req3.Header.Set(wire.HeaderDeleteHash, dhB64)
	req3.Header.Set(wire.HeaderBypass, rawToken)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("exhausted token expected 403, got %d", resp3.StatusCode)
	}
}

func TestOPRFSemaphoreNotHeldBeforeValidation(t *testing.T) {
	srv, ts := setupTestServer(t, false)
	srv.cfg.OPRFPoWBits = 8

	// Exhaust oprfSem completely.
	for i := 0; i < cap(srv.oprfSem); i++ {
		srv.oprfSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(srv.oprfSem); i++ {
			<-srv.oprfSem
		}
	}()

	// Short body must return 400 (read & validated BEFORE acquiring oprfSem), not 503.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oprf", bytes.NewReader([]byte("short")))
	req.Header.Set(wire.HeaderOPRFKeyID, srv.oprf.KeyID())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 before oprfSem, got %d", resp.StatusCode)
	}

	// Missing PoW on 384-byte body must return 400 before oprfSem, not 503.
	var body [384]byte
	body[383] = 9
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oprf", bytes.NewReader(body[:]))
	req2.Header.Set(wire.HeaderOPRFKeyID, srv.oprf.KeyID())
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing PoW before oprfSem, got %d", resp2.StatusCode)
	}
}

func TestWildcardCORSAndSecurityHeadersAndStaticHardening(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<h1>ok</h1>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticDir, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(staticDir, "subdir"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticDir, "subdir", "file.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	staticRoot, err := os.OpenRoot(staticDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staticRoot.Close() })

	srv, _ := setupTestServer(t, false)
	srv.origins = map[string]struct{}{"*": {}}
	srv.SetStaticRoot(staticRoot)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Wildcard CORS emits literal "*" (never reflects Origin or "null") and API sets CSP + Referrer-Policy.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/params", nil)
	req.Header.Set("Origin", "null")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected literal '*', got %q", got)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != apiCSP {
		t.Fatalf("unexpected API CSP: %q", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("unexpected API Referrer-Policy: %q", got)
	}

	// Static root includes tightened security headers.
	sResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = sResp.Body.Close()
	if sResp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("unexpected COOP: %q", sResp.Header.Get("Cross-Origin-Opener-Policy"))
	}
	if sResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("unexpected X-Frame-Options: %q", sResp.Header.Get("X-Frame-Options"))
	}
	if sResp.Header.Get("Permissions-Policy") == "" {
		t.Fatal("expected Permissions-Policy header")
	}

	// Directory without index.html -> 404.
	dirResp, err := http.Get(ts.URL + "/subdir/")
	if err != nil {
		t.Fatal(err)
	}
	_ = dirResp.Body.Close()
	if dirResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for directory without index.html, got %d", dirResp.StatusCode)
	}

	// Dotfile -> 404.
	dotResp, err := http.Get(ts.URL + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	_ = dotResp.Body.Close()
	if dotResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for dotfile, got %d", dotResp.StatusCode)
	}
}

func TestBypassTokenRefundAndContentLengthPrecheckAndGet404Replay(t *testing.T) {
	const rawToken = "refund-bypass-token"
	tokenHash := sha256.Sum256([]byte(rawToken))

	srv, _ := setupTestServer(t, false)
	srv.bypass = NewBypassStore([]config.BypassTokenConfig{
		{HashHex: fmt.Sprintf("%x", tokenHash), Uses: 1, AllowDelete: false},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	var lookupKey, delToken [32]byte
	_, _ = rand.Read(lookupKey[:])
	_, _ = rand.Read(delToken[:])
	delHash := sha256.Sum256(delToken[:])
	keyB64 := base64.RawURLEncoding.EncodeToString(lookupKey[:])
	dhB64 := base64.RawURLEncoding.EncodeToString(delHash[:])

	// Exhaust writeSem -> POST returns 503 and REFUNDS bypass token.
	for i := 0; i < cap(srv.writeSem); i++ {
		srv.writeSem <- struct{}{}
	}
	req503, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("x")))
	req503.Header.Set(wire.HeaderKey, keyB64)
	req503.Header.Set(wire.HeaderDeleteHash, dhB64)
	req503.Header.Set(wire.HeaderBypass, rawToken)
	resp503, err := http.DefaultClient.Do(req503)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when writeSem full, got %d", resp503.StatusCode)
	}

	// Content-Length > maxAllowed returns 413 even while writeSem is full (and refunds token).
	req413, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader(make([]byte, 1025)))
	req413.Header.Set(wire.HeaderKey, keyB64)
	req413.Header.Set(wire.HeaderDeleteHash, dhB64)
	req413.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, lookupKey, 10, 4, time.Now().Unix()))
	resp413, err := http.DefaultClient.Do(req413)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp413.Body.Close()
	if resp413.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 before writeSem, got %d", resp413.StatusCode)
	}

	// Release writeSem -> refunded bypass token still has 1 use and succeeds!
	for i := 0; i < cap(srv.writeSem); i++ {
		<-srv.writeSem
	}
	reqOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("ok")))
	reqOK.Header.Set(wire.HeaderKey, keyB64)
	reqOK.Header.Set(wire.HeaderDeleteHash, dhB64)
	reqOK.Header.Set(wire.HeaderBypass, rawToken)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusCreated || respOK.Header.Get(wire.HeaderBypassRemaining) != "0" {
		t.Fatalf("expected 201 remaining=0 after refund, got %d remaining=%q", respOK.StatusCode, respOK.Header.Get(wire.HeaderBypassRemaining))
	}

	// Client-induced 409 conflict must NOT refund a spent bypass token.
	const rawToken2 = "no-refund-on-409-token"
	token2Hash := sha256.Sum256([]byte(rawToken2))
	srv.bypass = NewBypassStore([]config.BypassTokenConfig{
		{HashHex: fmt.Sprintf("%x", token2Hash), Uses: 1, AllowDelete: false},
	})
	req409, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("dup")))
	req409.Header.Set(wire.HeaderKey, keyB64) // already exists -> 409
	req409.Header.Set(wire.HeaderDeleteHash, dhB64)
	req409.Header.Set(wire.HeaderBypass, rawToken2)
	resp409, err := http.DefaultClient.Do(req409)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp409.Body.Close()
	if resp409.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate key, got %d", resp409.StatusCode)
	}
	// Token2 must now be exhausted (403), NOT refunded.
	var freshKey [32]byte
	_, _ = rand.Read(freshKey[:])
	reqExhausted, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("x")))
	reqExhausted.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(freshKey[:]))
	reqExhausted.Header.Set(wire.HeaderDeleteHash, dhB64)
	reqExhausted.Header.Set(wire.HeaderBypass, rawToken2)
	respExhausted, err := http.DefaultClient.Do(reqExhausted)
	if err != nil {
		t.Fatal(err)
	}
	_ = respExhausted.Body.Close()
	if respExhausted.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 (no refund after client 409), got %d", respExhausted.StatusCode)
	}

	// Per-IP concurrent write cap returns 503 when saturated.
	srv.ipWrites = &ipLimiter{limit: 1}
	srv.ipWrites.Acquire("127.0.0.1")
	reqIPCap, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("x")))
	reqIPCap.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(freshKey[:]))
	reqIPCap.Header.Set(wire.HeaderDeleteHash, dhB64)
	reqIPCap.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, freshKey, 10, 4, time.Now().Unix()))
	respIPCap, err := http.DefaultClient.Do(reqIPCap)
	srv.ipWrites.Release("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_ = respIPCap.Body.Close()
	if respIPCap.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when per-IP write cap saturated, got %d", respIPCap.StatusCode)
	}

	// GET 404 proof replay must return 403 on second attempt.
	var missingKey [32]byte
	_, _ = rand.Read(missingKey[:])
	missingPoW := solvePoWHeader(srv, "rocket", wire.PoWOpGet, missingKey, 10, 4, time.Now().Unix())
	for attempt := 1; attempt <= 2; attempt++ {
		gReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/ns/rocket/object", nil)
		gReq.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(missingKey[:]))
		gReq.Header.Set(wire.HeaderPoW, missingPoW)
		gResp, err := http.DefaultClient.Do(gReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = gResp.Body.Close()
		want := http.StatusNotFound
		if attempt == 2 {
			want = http.StatusForbidden
		}
		if gResp.StatusCode != want {
			t.Fatalf("GET 404 attempt %d: expected %d, got %d", attempt, want, gResp.StatusCode)
		}
	}
}

func TestSecurityHardeningHTTPAPI(t *testing.T) {
	t.Run("F01_OPRFInvalidInputDoesNotInsertReplay", func(t *testing.T) {
		srv, _ := setupTestServer(t, false)
		srv.cfg.OPRFPoWBits = 4
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		var zeroBody [wire.OPRFKeyBytes]byte
		keySlot := sha256.Sum256(zeroBody[:])
		now := time.Now().Unix()
		powHdr := solvePoWHeader(srv, oprfNamespace, wire.PoWOpOPRF, keySlot, wire.DefaultSmallBucket, 4, now)

		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oprf", bytes.NewReader(zeroBody[:]))
		req.Header.Set(wire.HeaderOPRFKeyID, srv.oprf.KeyID())
		req.Header.Set(wire.HeaderPoW, powHdr)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for out-of-range blinded input, got %d", resp.StatusCode)
		}
		if resp.Header.Get("Cache-Control") != "no-store, private" {
			t.Fatalf("expected no-store on /v1/oprf, got %q", resp.Header.Get("Cache-Control"))
		}

		// ReplayMap must remain untouched (proof not recorded).
		proof, err := wire.ParsePoWHeader(powHdr)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := crypto.VerifyPoW(crypto.NSHash(oprfNamespace), wire.PoWOpOPRF, keySlot, crypto.InstanceHash(srv.cfg.InstanceID), srv.powEpochTokens(now), proof, 4, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.replay.Check(proof.TimestampSec, wire.PoWOpOPRF, oprfNamespace, crypto.ReplayKey(digest), now); err != nil {
			t.Fatalf("invalid OPRF input must not record proof in ReplayMap, got %v", err)
		}
	})

	t.Run("F02_ClientIPTrustedProxyHeaders", func(t *testing.T) {
		srv, _ := setupTestServer(t, false)
		if srv.ipReads.limit != 0 || srv.ipWrites.limit != 0 {
			t.Fatalf("expected default per-IP limits to be 0 (disabled), got reads=%d writes=%d", srv.ipReads.limit, srv.ipWrites.limit)
		}

		// Configure CF-Connecting-IP trusted proxy.
		cfg := srv.cfg
		cfg.TrustedProxyCIDRs = []string{"10.0.0.0/8", "127.0.0.0/8"}
		cfg.TrustedProxyHeader = "CF-Connecting-IP"
		srvCF := NewServer(cfg, srv.secrets, srv.oprf, srv.store)

		// Untrusted RemoteAddr -> header ignored.
		reqUntrusted := httptest.NewRequest(http.MethodGet, "/v1/ns/rocket/object", nil)
		reqUntrusted.RemoteAddr = "203.0.113.5:12345"
		reqUntrusted.Header.Set("CF-Connecting-IP", "198.51.100.7")
		if got := srvCF.clientIP(reqUntrusted); got != "203.0.113.5" {
			t.Fatalf("untrusted proxy header must be ignored: got %q", got)
		}

		// Trusted RemoteAddr -> CF-Connecting-IP honored.
		reqTrusted := httptest.NewRequest(http.MethodGet, "/v1/ns/rocket/object", nil)
		reqTrusted.RemoteAddr = "10.1.2.3:54321"
		reqTrusted.Header.Set("CF-Connecting-IP", "198.51.100.7")
		if got := srvCF.clientIP(reqTrusted); got != "198.51.100.7" {
			t.Fatalf("trusted CF-Connecting-IP: got %q, want 198.51.100.7", got)
		}

		// X-Forwarded-For picks rightmost untrusted hop.
		cfg.TrustedProxyHeader = "X-Forwarded-For"
		srvXFF := NewServer(cfg, srv.secrets, srv.oprf, srv.store)
		reqXFF := httptest.NewRequest(http.MethodGet, "/v1/ns/rocket/object", nil)
		reqXFF.RemoteAddr = "127.0.0.1:9999"
		reqXFF.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.9, 10.2.3.4")
		if got := srvXFF.clientIP(reqXFF); got != "198.51.100.9" {
			t.Fatalf("trusted XFF rightmost untrusted hop: got %q, want 198.51.100.9", got)
		}

		// X-Real-IP from trusted proxy.
		cfg.TrustedProxyHeader = "X-Real-IP"
		srvReal := NewServer(cfg, srv.secrets, srv.oprf, srv.store)
		reqReal := httptest.NewRequest(http.MethodGet, "/v1/ns/rocket/object", nil)
		reqReal.RemoteAddr = "10.0.0.1:8080"
		reqReal.Header.Set("X-Real-IP", "198.51.100.42")
		if got := srvReal.clientIP(reqReal); got != "198.51.100.42" {
			t.Fatalf("trusted X-Real-IP: got %q, want 198.51.100.42", got)
		}
	})

	t.Run("F03_Chunked411_StreamBudgetCap_NoPrematurePoWBurn_ZeroByteStall", func(t *testing.T) {
		srv, _ := setupTestServer(t, false)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// StreamBudget caps overall duration at 10 minutes.
		_, _, overall := srv.streamBudget(97 * 1024 * 1024)
		if overall != 10*time.Minute {
			t.Fatalf("expected streamBudget cap of 10m, got %v", overall)
		}

		var lookupKey, delToken [32]byte
		_, _ = rand.Read(lookupKey[:])
		_, _ = rand.Read(delToken[:])
		dh := sha256.Sum256(delToken[:])
		keyB64 := base64.RawURLEncoding.EncodeToString(lookupKey[:])
		dhB64 := base64.RawURLEncoding.EncodeToString(dh[:])
		powHdr := solvePoWHeader(srv, "rocket", wire.PoWOpPost, lookupKey, 10, 4, time.Now().Unix())

		// Chunked upload (ContentLength == -1) -> 411 Length Required.
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte("chunked"))
			_ = pw.Close()
		}()
		req411, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", pr)
		req411.ContentLength = -1
		req411.Header.Set(wire.HeaderKey, keyB64)
		req411.Header.Set(wire.HeaderDeleteHash, dhB64)
		req411.Header.Set(wire.HeaderPoW, powHdr)
		resp411, err := http.DefaultClient.Do(req411)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp411.Body.Close()
		if resp411.StatusCode != http.StatusLengthRequired {
			t.Fatalf("expected 411 for chunked upload, got %d", resp411.StatusCode)
		}

		// Saturated writeSem -> 503 WITHOUT burning PoW; retrying same PoW after release succeeds (201).
		for i := 0; i < cap(srv.writeSem); i++ {
			srv.writeSem <- struct{}{}
		}
		req503, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("hello")))
		req503.Header.Set(wire.HeaderKey, keyB64)
		req503.Header.Set(wire.HeaderDeleteHash, dhB64)
		req503.Header.Set(wire.HeaderPoW, powHdr)
		resp503, err := http.DefaultClient.Do(req503)
		for i := 0; i < cap(srv.writeSem); i++ {
			<-srv.writeSem
		}
		if err != nil {
			t.Fatal(err)
		}
		_ = resp503.Body.Close()
		if resp503.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when writeSem full, got %d", resp503.StatusCode)
		}

		// Same PoW must still succeed now that writeSem is free.
		reqRetry, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("hello")))
		reqRetry.Header.Set(wire.HeaderKey, keyB64)
		reqRetry.Header.Set(wire.HeaderDeleteHash, dhB64)
		reqRetry.Header.Set(wire.HeaderPoW, powHdr)
		respRetry, err := http.DefaultClient.Do(reqRetry)
		if err != nil {
			t.Fatal(err)
		}
		_ = respRetry.Body.Close()
		if respRetry.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 on PoW retry after 503, got %d", respRetry.StatusCode)
		}

		// 0-byte stall must time out at streamGrace (150ms), not chunkTimeout (30s).
		srv.streamGrace = 150 * time.Millisecond
		var stallKey [32]byte
		_, _ = rand.Read(stallKey[:])
		stallPr, stallPw := io.Pipe()
		defer stallPw.Close()
		reqStall, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", stallPr)
		reqStall.ContentLength = 100
		reqStall.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(stallKey[:]))
		reqStall.Header.Set(wire.HeaderDeleteHash, dhB64)
		reqStall.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, stallKey, 10, 4, time.Now().Unix()))

		start := time.Now()
		respStall, err := http.DefaultClient.Do(reqStall)
		elapsed := time.Since(start)
		if err == nil {
			_ = respStall.Body.Close()
		}
		if elapsed > 3*time.Second {
			t.Fatalf("0-byte stall took %v, expected <= 3s (clamped to streamGrace=150ms)", elapsed)
		}
	})

	t.Run("F08_F19_Delete500AndPreCommit500BypassRefund", func(t *testing.T) {
		secrets, err := config.LoadSecrets(config.PersistEphemeral)
		if err != nil {
			t.Fatal(err)
		}
		oprfSrv, err := crypto.NewOPRFServer(secrets.OPRFKey)
		if err != nil {
			t.Fatal(err)
		}
		ns := config.DefaultRocketNamespace()
		ns.PoW = config.PoWConfig{GetBits: 0, PostBaseBits: 0, PostSizeStepBits: 0, DeleteBits: 0}
		const rawToken = "refund-on-commit-500"
		tokenHash := sha256.Sum256([]byte(rawToken))
		cfg := config.ServerConfig{
			DataDir:             t.TempDir(),
			InstanceID:          "test.rocket",
			PersistMode:         config.PersistDurable,
			MaxConcurrentReads:  8,
			MaxConcurrentWrites: 4,
			MaxConcurrentOPRF:   4,
			Namespaces:          map[string]config.NamespaceConfig{"rocket": ns},
			BypassTokens: []config.BypassTokenConfig{
				{HashHex: fmt.Sprintf("%x", tokenHash), Uses: 1, AllowDelete: true},
			},
		}
		st, err := store.NewShardedFSStore(cfg.DataDir, config.PersistDurable, false, cfg.Namespaces, secrets.ServerPepper)
		if err != nil {
			t.Fatal(err)
		}
		srv := NewServer(cfg, secrets, oprfSrv, st)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// Seed an object so Delete will try to append to WAL.
		var k1, k2, delTok [32]byte
		_, _ = rand.Read(k1[:])
		_, _ = rand.Read(k2[:])
		_, _ = rand.Read(delTok[:])
		dh := sha256.Sum256(delTok[:])
		reqSeed, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("seed")))
		reqSeed.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(k1[:]))
		reqSeed.Header.Set(wire.HeaderDeleteHash, base64.RawURLEncoding.EncodeToString(dh[:]))
		reqSeed.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpPost, k1, 10, 0, time.Now().Unix()))
		respSeed, err := http.DefaultClient.Do(reqSeed)
		if err != nil {
			t.Fatal(err)
		}
		_ = respSeed.Body.Close()
		if respSeed.StatusCode != http.StatusCreated {
			t.Fatalf("seed POST failed: %d", respSeed.StatusCode)
		}

		// Close store WAL to force Commit and Delete to fail with ErrWALClosed.
		_ = st.Close()

		// POST with bypass token fails at Commit -> 500 AND refunds bypass token!
		reqFail, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ns/rocket/object", bytes.NewReader([]byte("fail")))
		reqFail.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(k2[:]))
		reqFail.Header.Set(wire.HeaderDeleteHash, base64.RawURLEncoding.EncodeToString(dh[:]))
		reqFail.Header.Set(wire.HeaderBypass, rawToken)
		respFail, err := http.DefaultClient.Do(reqFail)
		if err != nil {
			t.Fatal(err)
		}
		_ = respFail.Body.Close()
		if respFail.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected 500 when WAL closed on Commit, got %d", respFail.StatusCode)
		}
		// Verify bypass token was refunded (still has 1 use).
		if rem, err := srv.bypass.Spend(rawToken, false, time.Now().Unix()); err != nil || rem != 0 {
			t.Fatalf("expected bypass token to be refunded on pre-commit 500, got rem=%d err=%v", rem, err)
		}

		// DELETE fails with 500 when WAL is closed.
		reqDel, _ := http.NewRequest(http.MethodDelete, ts.URL+"/v1/ns/rocket/object", nil)
		reqDel.Header.Set(wire.HeaderKey, base64.RawURLEncoding.EncodeToString(k1[:]))
		reqDel.Header.Set(wire.HeaderDeleteToken, base64.RawURLEncoding.EncodeToString(delTok[:]))
		reqDel.Header.Set(wire.HeaderPoW, solvePoWHeader(srv, "rocket", wire.PoWOpDelete, k1, 10, 0, time.Now().Unix()))
		respDel, err := http.DefaultClient.Do(reqDel)
		if err != nil {
			t.Fatal(err)
		}
		_ = respDel.Body.Close()
		if respDel.StatusCode != http.StatusInternalServerError {
			t.Fatalf("expected 500 on Delete WAL failure, got %d", respDel.StatusCode)
		}
	})
}
