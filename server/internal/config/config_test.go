package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromEnvDefaults(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("PERSIST_MODE", "")
	t.Setenv("NAMESPACES_JSON", "")
	t.Setenv("NAMESPACES_FILE", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	if cfg.PersistMode != PersistEphemeral {
		t.Fatalf("expected ephemeral mode, got %s", cfg.PersistMode)
	}
	if cfg.InstanceID != "rkt.one" {
		t.Fatalf("expected default instance_id rkt.one, got %q", cfg.InstanceID)
	}
	ns, ok := cfg.Namespaces["rocket"]
	if !ok {
		t.Fatal("expected default rocket namespace")
	}
	if ns.MaxObjectBytes != 101711872 || ns.MinTTLSec != 60 || ns.MaxTTLSec != 604800 ||
		ns.AllowPut || !ns.DeleteTombstone || ns.MaxTombstoneTTLSec != 43200 || !ns.RequireDeleteHash {
		t.Fatalf("unexpected rocket defaults: %+v", ns)
	}
}

func TestLoadFromEnvNamespacesJSON(t *testing.T) {
	t.Setenv("NAMESPACES_JSON", `[{"name":"kv","max_object_bytes":1024,"max_objects":10,"quota_bytes":40960,"min_ttl_sec":10,"max_ttl_sec":100,"allow_put":true,"delete_tombstone":false,"max_tombstone_ttl_sec":0,"require_delete_hash":false,"pow":{"get_bits":0,"post_base_bits":0,"post_size_step_bits":0,"delete_bits":0}}]`)
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	ns, ok := cfg.Namespaces["kv"]
	if !ok || !ns.AllowPut || ns.MaxObjectBytes != 1024 {
		t.Fatalf("unexpected parsed namespace: %+v", ns)
	}
}

func TestLoadSecretsEphemeralAndDurable(t *testing.T) {
	t.Setenv("SERVER_PEPPER", "")
	t.Setenv("SSE_MASTER_KEY", "")
	t.Setenv("OPRF_RSA_KEY", "")

	// Durable must fail fast when secrets are missing.
	if _, err := LoadSecrets(PersistDurable); err == nil {
		t.Fatal("expected durable LoadSecrets to fail when secrets are missing")
	}

	// Ephemeral generates valid secrets in RAM.
	eph, err := LoadSecrets(PersistEphemeral)
	if err != nil {
		t.Fatalf("ephemeral LoadSecrets: %v", err)
	}
	if err := ValidateOPRFKey(eph.OPRFKey); err != nil {
		t.Fatalf("ephemeral RSA key invalid: %v", err)
	}

	// Durable succeeds with valid env/file secrets.
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	pemPath := filepath.Join(t.TempDir(), "oprf.pem")
	if err := os.WriteFile(pemPath, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var k1, k2 [32]byte
	_, _ = rand.Read(k1[:])
	_, _ = rand.Read(k2[:])

	t.Setenv("SERVER_PEPPER", hex.EncodeToString(k1[:]))
	t.Setenv("SSE_MASTER_KEY", base64.RawURLEncoding.EncodeToString(k2[:]))
	t.Setenv("OPRF_RSA_KEY_FILE", pemPath)

	dur, err := LoadSecrets(PersistDurable)
	if err != nil {
		t.Fatalf("durable LoadSecrets: %v", err)
	}
	if dur.ServerPepper != k1 || dur.SSEMasterKey != k2 {
		t.Fatal("loaded symmetric keys mismatch")
	}
}

func TestLoadStaticDirAndBypassTokens(t *testing.T) {
	t.Setenv("STATIC_DIR", "/tmp/rocket-static")
	t.Setenv("BYPASS_TOKENS_JSON", `[{"hash_hex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","uses":5,"expires_at":1893456000,"allow_delete":true}]`)

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	if cfg.StaticDir != "/tmp/rocket-static" {
		t.Fatalf("unexpected StaticDir: %q", cfg.StaticDir)
	}
	if len(cfg.BypassTokens) != 1 || cfg.BypassTokens[0].Uses != 5 || !cfg.BypassTokens[0].AllowDelete {
		t.Fatalf("unexpected BypassTokens: %+v", cfg.BypassTokens)
	}
}

func TestLoadFromConfigFileAndEnvOverrides(t *testing.T) {
	cfgJSON := `{
		"listen_addr": ":9090",
		"static_dir": "/srv/web",
		"instance_id": "file.rocket",
		"oprf_pow_bits": 12,
		"cors_origins": ["https://a.example"],
		"namespaces": [
			{"name":"custom","max_object_bytes":2048,"max_objects":50,"quota_bytes":102400,"min_ttl_sec":30,"max_ttl_sec":300,"allow_put":true,"delete_tombstone":false,"max_tombstone_ttl_sec":0,"require_delete_hash":false,"pow":{"get_bits":0,"post_base_bits":0,"post_size_step_bits":0,"delete_bits":0}}
		],
		"bypass_tokens": [
			{"hash_hex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","uses":3,"allow_delete":false}
		]
	}`
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Partial CONFIG_FILE keeps defaults for omitted fields (DataDir, MaxConcurrentReads, etc.).
	t.Setenv("CONFIG_FILE", cfgPath)
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("STATIC_DIR", "")
	t.Setenv("NAMESPACES_JSON", "")
	t.Setenv("BYPASS_TOKENS_JSON", "")

	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv with CONFIG_FILE: %v", err)
	}
	if cfg.ListenAddr != ":9090" || cfg.StaticDir != "/srv/web" || cfg.InstanceID != "file.rocket" || cfg.OPRFPoWBits != 12 {
		t.Fatalf("unexpected CONFIG_FILE values: %+v", cfg)
	}
	if cfg.DataDir != "./data" || cfg.MaxConcurrentReads != 64 || cfg.PersistMode != PersistEphemeral {
		t.Fatalf("expected omitted fields to keep defaults: %+v", cfg)
	}
	if _, ok := cfg.Namespaces["custom"]; !ok {
		t.Fatal("expected custom namespace from CONFIG_FILE")
	}
	if len(cfg.BypassTokens) != 1 || cfg.BypassTokens[0].Uses != 3 {
		t.Fatalf("unexpected bypass tokens from CONFIG_FILE: %+v", cfg.BypassTokens)
	}

	// Explicit env vars override CONFIG_FILE.
	t.Setenv("LISTEN_ADDR", ":7070")
	t.Setenv("CORS_ORIGINS", "https://override.example")
	cfg2, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv with env overrides: %v", err)
	}
	if cfg2.ListenAddr != ":7070" {
		t.Fatalf("expected env LISTEN_ADDR override :7070, got %q", cfg2.ListenAddr)
	}
	if len(cfg2.CORSOrigins) != 1 || cfg2.CORSOrigins[0] != "https://override.example" {
		t.Fatalf("expected env CORS_ORIGINS override, got %v", cfg2.CORSOrigins)
	}
}

func TestLoadFromEnvRejectsUnparsableVars(t *testing.T) {
	badVars := []struct {
		key string
		val string
	}{
		{"FORCE_EPHEMERAL_WIPE", "notabool"},
		{"OPRF_POW_BITS", "abc"},
		{"MAX_CONCURRENT_READS", "nope"},
		{"MAX_CONCURRENT_WRITES", "3.14"},
		{"MAX_CONCURRENT_OPRF", "xyz"},
	}
	for _, tc := range badVars {
		t.Run(tc.key, func(t *testing.T) {
			t.Setenv(tc.key, tc.val)
			if _, err := LoadFromEnv(); err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}

func TestValidateNamespaceBoundsAndOddModulus(t *testing.T) {
	ns := DefaultRocketNamespace()
	ns.MaxTTLSec = MaxAllowedTTLSec + 1
	if err := ValidateNamespace(ns); err == nil {
		t.Fatal("expected error for max_ttl_sec > MaxAllowedTTLSec")
	}

	ns = DefaultRocketNamespace()
	ns.MaxTombstoneTTLSec = MaxAllowedTTLSec + 1
	if err := ValidateNamespace(ns); err == nil {
		t.Fatal("expected error for max_tombstone_ttl_sec > MaxAllowedTTLSec")
	}

	ns = DefaultRocketNamespace()
	ns.PoW.GetBits = MaxPoWBits + 1
	if err := ValidateNamespace(ns); err == nil {
		t.Fatal("expected error for get_bits > MaxPoWBits")
	}

	ns = DefaultRocketNamespace()
	ns.PoW.PostBaseBits = 60
	ns.PoW.PostSizeStepBits = 2
	if err := ValidateNamespace(ns); err == nil {
		t.Fatal("expected error for effective POST PoW bits > MaxPoWBits")
	}

	// Even RSA modulus must be rejected by ValidateOPRFKey.
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	evenKey := *key
	evenKey.N = new(big.Int).Set(key.N)
	evenKey.N.SetBit(evenKey.N, 0, 0)
	if err := ValidateOPRFKey(&evenKey); err == nil {
		t.Fatal("expected error for even RSA modulus")
	}
}

func TestTrustedProxyAndIPLimiterConfig(t *testing.T) {
	// Defaults: per-IP limiting disabled (0), no trusted proxies.
	cfg, err := LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv defaults: %v", err)
	}
	if cfg.MaxIPReads != 0 || cfg.MaxIPWrites != 0 || len(cfg.TrustedProxyCIDRs) != 0 || cfg.TrustedProxyHeader != "" {
		t.Fatalf("unexpected default IP/proxy config: %+v", cfg)
	}

	// File config + env override.
	cfgJSON := `{
		"max_ip_reads": 16,
		"max_ip_writes": 8,
		"trusted_proxy_cidrs": ["127.0.0.0/8", "10.0.0.0/8"],
		"trusted_proxy_header": "x-forwarded-for"
	}`
	cfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_FILE", cfgPath)
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv file: %v", err)
	}
	if cfg.MaxIPReads != 16 || cfg.MaxIPWrites != 8 || len(cfg.TrustedProxyCIDRs) != 2 || cfg.TrustedProxyHeader != "X-Forwarded-For" {
		t.Fatalf("unexpected file IP/proxy config: %+v", cfg)
	}

	// Env override.
	t.Setenv("MAX_IP_READS", "32")
	t.Setenv("MAX_IP_WRITES", "12")
	t.Setenv("TRUSTED_PROXY_CIDRS", "172.16.0.0/12, ::1/128")
	t.Setenv("TRUSTED_PROXY_HEADER", "cf-connecting-ip")
	cfg, err = LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv env override: %v", err)
	}
	if cfg.MaxIPReads != 32 || cfg.MaxIPWrites != 12 || len(cfg.TrustedProxyCIDRs) != 2 || cfg.TrustedProxyHeader != "CF-Connecting-IP" {
		t.Fatalf("unexpected env IP/proxy config: %+v", cfg)
	}

	// Validation errors.
	t.Run("negative_max_ip_reads", func(t *testing.T) {
		t.Setenv("MAX_IP_READS", "-1")
		if _, err := LoadFromEnv(); err == nil {
			t.Fatal("expected error for negative MAX_IP_READS")
		}
	})
	t.Run("invalid_cidr", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXY_CIDRS", "not-a-cidr")
		if _, err := LoadFromEnv(); err == nil {
			t.Fatal("expected error for invalid TRUSTED_PROXY_CIDRS")
		}
	})
	t.Run("invalid_header", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXY_HEADER", "X-Custom-IP")
		if _, err := LoadFromEnv(); err == nil {
			t.Fatal("expected error for invalid TRUSTED_PROXY_HEADER")
		}
	})
}
