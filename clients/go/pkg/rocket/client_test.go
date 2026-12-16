package rocket

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

var testPoWEpochB64 = base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})

func TestClientEndToEndMockServer(t *testing.T) {
	priv, keyID, nB64, proofs := makeTestOPRFKey(t)

	var mu sync.Mutex
	objects := make(map[string][]byte)
	deleteHashes := make(map[string]string)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/ns/rocket/params", func(w http.ResponseWriter, r *http.Request) {
		resp := ParamsResponse{
			Version:    6,
			InstanceID: "test.rocket.local",
			ServerTime: time.Now().Unix(),
			PoWEpoch:   testPoWEpochB64,
			OPRF: OPRFParams{
				Alg:          "rsa-3072-fdh-hkdf-sha256",
				KeyID:        keyID,
				NB64:         nB64,
				E:            OPRFExponent,
				CoprimeProof: proofs,
				PoWBits:      0,
			},
			Namespace: NamespacePolicy{
				Name:              "rocket",
				MaxObjectBytes:    101711872,
				MinTTLSec:         60,
				MaxTTLSec:         604800,
				RequireDeleteHash: true,
				PoW: PoWPolicy{
					GetBits:          8,
					PostBaseBits:     8,
					PostSizeStepBits: 1,
					DeleteBits:       8,
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("POST /v1/oprf", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-KV-OPRF-Key-ID") != keyID {
			http.Error(w, "stale key id", http.StatusConflict)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != OPRFKeyBytes {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		b := new(big.Int).SetBytes(body)
		sBlind := new(big.Int).Exp(b, priv.D, priv.N)
		var out [OPRFKeyBytes]byte
		sBlind.FillBytes(out[:])
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(out[:])
	})

	mux.HandleFunc("POST /v1/ns/rocket/object", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-KV-Key")
		delHash := r.Header.Get("X-KV-Delete-Hash")
		if key == "" || delHash == "" || r.Header.Get("X-KV-PoW") == "" {
			http.Error(w, "missing headers", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		mu.Lock()
		objects[key] = body
		deleteHashes[key] = delHash
		mu.Unlock()
		w.Header().Set("X-KV-Expires-At", "1797267600")
		w.WriteHeader(http.StatusCreated)
	})

	mux.HandleFunc("GET /v1/ns/rocket/object", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-KV-Key")
		if key == "" || r.Header.Get("X-KV-PoW") == "" {
			http.Error(w, "missing headers", http.StatusBadRequest)
			return
		}
		mu.Lock()
		body, ok := objects[key]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		// Note: GET intentionally does NOT set X-KV-Expires-At.
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	})

	mux.HandleFunc("DELETE /v1/ns/rocket/object", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-KV-Key")
		tok := r.Header.Get("X-KV-Delete-Token")
		if key == "" || tok == "" || r.Header.Get("X-KV-PoW") == "" {
			http.Error(w, "missing headers", http.StatusBadRequest)
			return
		}
		mu.Lock()
		delete(objects, key)
		delete(deleteHashes, key)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Ensure rsa.PrivateKey is used cleanly (suppress unused import if any).
	_ = rsa.ErrDecryption
	_ = rand.Reader

	client := NewClient(srv.URL)
	ctx := t.Context()

	shareID, exp, err := client.CreateEnvelope(ctx, "rocket", "", Envelope{
		Type: EnvelopeTypeURL,
		URL:  "https://rocket.example.com/secret",
	}, 3600)
	if err != nil {
		t.Fatalf("CreateEnvelope: %v", err)
	}
	if exp != 1797267600 {
		t.Fatalf("expected expires_at 1797267600, got %d", exp)
	}

	got, err := client.GetEnvelope(ctx, "rocket", shareID)
	if err != nil {
		t.Fatalf("GetEnvelope: %v", err)
	}
	if got.Type != EnvelopeTypeURL || got.URL != "https://rocket.example.com/secret" {
		t.Fatalf("unexpected envelope: %+v", got)
	}

	if err := client.DeleteShare(ctx, "rocket", shareID); err != nil {
		t.Fatalf("DeleteShare: %v", err)
	}
	if _, err := client.GetEnvelope(ctx, "rocket", shareID); err == nil {
		t.Fatal("expected 404 after DeleteShare")
	}
}

func TestGetParamsNamespaceMismatchRejected(t *testing.T) {
	_, keyID, nB64, proofs := makeTestOPRFKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := ParamsResponse{
			Version:    6,
			InstanceID: "test.rocket.local",
			ServerTime: time.Now().Unix(),
			PoWEpoch:   testPoWEpochB64,
			OPRF: OPRFParams{
				Alg:          "rsa-3072-fdh-hkdf-sha256",
				KeyID:        keyID,
				NB64:         nB64,
				E:            OPRFExponent,
				CoprimeProof: proofs,
			},
			Namespace: NamespacePolicy{
				Name: "evil-other-ns",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	client := NewClient(srv.URL)
	if _, err := client.GetParams(t.Context(), "rocket"); err == nil {
		t.Fatal("expected error on mismatched namespace in params")
	}
}

func TestGetParamsInstanceIDValidationAndObjectCeiling(t *testing.T) {
	_, keyID, nB64, proofs := makeTestOPRFKey(t)

	// 1. Empty / whitespace instance_id rejected.
	for _, id := range []string{"", "   \t\n"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp := ParamsResponse{
				Version:    6,
				InstanceID: id,
				ServerTime: time.Now().Unix(),
				OPRF: OPRFParams{
					Alg:          "rsa-3072-fdh-hkdf-sha256",
					KeyID:        keyID,
					NB64:         nB64,
					E:            OPRFExponent,
					CoprimeProof: proofs,
				},
				Namespace: NamespacePolicy{Name: "rocket"},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		client := NewClient(srv.URL)
		if _, err := client.GetParams(t.Context(), "rocket"); err == nil {
			t.Fatalf("expected error for empty/whitespace instance_id %q", id)
		}
		srv.Close()
	}

	// 2. ExpectedInstanceID mismatch rejected, match accepted.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/ns/rocket/object" {
			// Return 2048 bytes to test client MaxObjectBytes ceiling.
			_, _ = w.Write(make([]byte, 2048))
			return
		}
		resp := ParamsResponse{
			Version:    6,
			InstanceID: "real.rocket",
			ServerTime: time.Now().Unix(),
			PoWEpoch:   testPoWEpochB64,
			OPRF: OPRFParams{
				Alg:          "rsa-3072-fdh-hkdf-sha256",
				KeyID:        keyID,
				NB64:         nB64,
				E:            OPRFExponent,
				CoprimeProof: proofs,
			},
			Namespace: NamespacePolicy{
				Name:           "rocket",
				MaxObjectBytes: 1 << 40, // server claims huge limit
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	client := NewClient(srv.URL)
	client.ExpectedInstanceID = "other.rocket"
	if _, err := client.GetParams(t.Context(), "rocket"); err == nil {
		t.Fatal("expected error on ExpectedInstanceID mismatch")
	}

	client.ExpectedInstanceID = "real.rocket"
	client.MaxObjectBytes = 1024
	session, err := client.GetParams(t.Context(), "rocket")
	if err != nil {
		t.Fatalf("GetParams with matching ExpectedInstanceID: %v", err)
	}
	var keys Keys
	if _, err := client.GetObject(t.Context(), session, keys); err == nil {
		t.Fatal("expected GetObject to enforce hard client ceiling")
	}
}

func TestGetParamsPoWBitCap(t *testing.T) {
	_, keyID, nB64, proofs := makeTestOPRFKey(t)

	cases := []struct {
		name    string
		oprfBit int
		pow     PoWPolicy
		wantErr bool
	}{
		{"valid_at_cap", 30, PoWPolicy{GetBits: 30, PostBaseBits: 26, PostSizeStepBits: 1, DeleteBits: 30}, false},
		{"oprf_too_high", 31, PoWPolicy{}, true},
		{"get_too_high", 0, PoWPolicy{GetBits: 31}, true},
		{"post_base_too_high", 0, PoWPolicy{PostBaseBits: 31}, true},
		{"post_effective_too_high", 0, PoWPolicy{PostBaseBits: 28, PostSizeStepBits: 1}, true},
		{"delete_too_high", 0, PoWPolicy{DeleteBits: 31}, true},
		{"negative_bits", -1, PoWPolicy{}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				resp := ParamsResponse{
					Version:    6,
					InstanceID: "cap.rocket",
					ServerTime: time.Now().Unix(),
					PoWEpoch:   testPoWEpochB64,
					OPRF: OPRFParams{
						Alg:          "rsa-3072-fdh-hkdf-sha256",
						KeyID:        keyID,
						NB64:         nB64,
						E:            OPRFExponent,
						CoprimeProof: proofs,
						PoWBits:      tc.oprfBit,
					},
					Namespace: NamespacePolicy{
						Name: "rocket",
						PoW:  tc.pow,
					},
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(resp)
			}))
			defer srv.Close()

			client := NewClient(srv.URL)
			_, err := client.GetParams(t.Context(), "rocket")
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestGetParamsPoWEpochValidation(t *testing.T) {
	_, keyID, nB64, proofs := makeTestOPRFKey(t)
	badEpochs := []string{
		"",
		"short",
		testPoWEpochB64 + "==",
		"AAAAAAAAAAAAAAAAAAAAA!", // invalid base64url char
		"AAAAAAAAAAAAAAAAAAAAAB", // non-zero trailing unused bits (non-canonical)
	}
	for _, bad := range badEpochs {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp := ParamsResponse{
				Version:    6,
				InstanceID: "rkt.one",
				ServerTime: time.Now().Unix(),
				PoWEpoch:   bad,
				OPRF: OPRFParams{
					Alg:          "rsa-3072-fdh-hkdf-sha256",
					KeyID:        keyID,
					NB64:         nB64,
					E:            OPRFExponent,
					CoprimeProof: proofs,
				},
				Namespace: NamespacePolicy{Name: "rocket"},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}))
		client := NewClient(srv.URL)
		if _, err := client.GetParams(t.Context(), "rocket"); err == nil {
			t.Fatalf("expected error for invalid pow_epoch %q", bad)
		}
		srv.Close()
	}
}
