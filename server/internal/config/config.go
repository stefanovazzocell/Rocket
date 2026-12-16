// Package config loads and validates server, namespace, and secret configuration.
package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// PersistMode controls how the server stores keys and object metadata.
type PersistMode string

const (
	PersistEphemeral PersistMode = "ephemeral"
	PersistDurable   PersistMode = "durable"
)

// PoWConfig defines Hashcash difficulty parameters for a namespace.
type PoWConfig struct {
	GetBits          int `json:"get_bits"`
	PostBaseBits     int `json:"post_base_bits"`
	PostSizeStepBits int `json:"post_size_step_bits"`
	DeleteBits       int `json:"delete_bits"`
}

// NamespaceConfig defines limits, PoW difficulties, and TTL policies for a namespace.
type NamespaceConfig struct {
	Name               string    `json:"name"`
	MaxObjectBytes     int64     `json:"max_object_bytes"`
	MaxObjects         int64     `json:"max_objects"`
	QuotaBytes         int64     `json:"quota_bytes"`
	MinTTLSec          int64     `json:"min_ttl_sec"`
	MaxTTLSec          int64     `json:"max_ttl_sec"`
	AllowPut           bool      `json:"allow_put"`
	DeleteTombstone    bool      `json:"delete_tombstone"`
	MaxTombstoneTTLSec int64     `json:"max_tombstone_ttl_sec"`
	RequireDeleteHash  bool      `json:"require_delete_hash"`
	PoW                PoWConfig `json:"pow"`
}

// DefaultRocketNamespace returns the default configuration for the "rocket" namespace.
func DefaultRocketNamespace() NamespaceConfig {
	return NamespaceConfig{
		Name:               "rocket",
		MaxObjectBytes:     101711872,   // 97 MiB
		MaxObjects:         100000,      // 100k objects + tombstones
		QuotaBytes:         10737418240, // 10 GiB
		MinTTLSec:          60,
		MaxTTLSec:          604800, // 7 days
		AllowPut:           false,
		DeleteTombstone:    true,
		MaxTombstoneTTLSec: 43200, // 12 hours
		RequireDeleteHash:  true,
		PoW: PoWConfig{
			GetBits:          16,
			PostBaseBits:     18,
			PostSizeStepBits: 1,
			DeleteBits:       24,
		},
	}
}

// BypassTokenConfig defines a fixed-use PoW bypass token entry.
type BypassTokenConfig struct {
	HashHex     string `json:"hash_hex"`
	Uses        int64  `json:"uses"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
	AllowDelete bool   `json:"allow_delete"`
}

// ServerConfig holds top-level server runtime configuration.
type ServerConfig struct {
	ListenAddr          string
	DataDir             string
	StaticDir           string
	InstanceID          string
	PersistMode         PersistMode
	ForceEphemeralWipe  bool
	CORSOrigins         []string
	OPRFPoWBits         int
	MaxConcurrentReads  int
	MaxConcurrentWrites int
	MaxConcurrentOPRF   int
	MaxIPReads          int
	MaxIPWrites         int
	TrustedProxyCIDRs   []string
	TrustedProxyHeader  string
	Namespaces          map[string]NamespaceConfig
	BypassTokens        []BypassTokenConfig
}

// Secrets holds cryptographic keys required by the server.
type Secrets struct {
	ServerPepper [32]byte
	SSEMasterKey [32]byte
	OPRFKey      *rsa.PrivateKey
}

// LoadFromEnv loads ServerConfig using precedence: defaults -> CONFIG_FILE -> environment variables.
func LoadFromEnv() (ServerConfig, error) {
	cfg := ServerConfig{
		ListenAddr:          ":8080",
		DataDir:             "./data",
		InstanceID:          "rocket.local",
		PersistMode:         PersistEphemeral,
		OPRFPoWBits:         0,
		MaxConcurrentReads:  64,
		MaxConcurrentWrites: 32,
		MaxConcurrentOPRF:   32,
		Namespaces:          make(map[string]NamespaceConfig),
	}

	var fileNamespacesRaw string
	if cfgPath := strings.TrimSpace(os.Getenv("CONFIG_FILE")); cfgPath != "" {
		var err error
		fileNamespacesRaw, err = applyConfigFile(&cfg, cfgPath)
		if err != nil {
			return ServerConfig{}, err
		}
	}

	if v, ok := lookupNonEmpty("LISTEN_ADDR"); ok {
		cfg.ListenAddr = v
	}
	if v, ok := lookupNonEmpty("DATA_DIR"); ok {
		cfg.DataDir = v
	}
	if v, ok := lookupNonEmpty("STATIC_DIR"); ok {
		cfg.StaticDir = v
	}
	if v, ok := lookupNonEmpty("INSTANCE_ID"); ok {
		cfg.InstanceID = v
	}
	if v, ok := lookupNonEmpty("PERSIST_MODE"); ok {
		cfg.PersistMode = PersistMode(strings.ToLower(v))
	}
	if v, ok := lookupNonEmpty("FORCE_EPHEMERAL_WIPE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid FORCE_EPHEMERAL_WIPE %q: %w", v, err)
		}
		cfg.ForceEphemeralWipe = b
	}
	if v, ok := lookupNonEmpty("OPRF_POW_BITS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid OPRF_POW_BITS %q: %w", v, err)
		}
		cfg.OPRFPoWBits = n
	}
	if v, ok := lookupNonEmpty("MAX_CONCURRENT_READS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid MAX_CONCURRENT_READS %q: %w", v, err)
		}
		cfg.MaxConcurrentReads = n
	}
	if v, ok := lookupNonEmpty("MAX_CONCURRENT_WRITES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid MAX_CONCURRENT_WRITES %q: %w", v, err)
		}
		cfg.MaxConcurrentWrites = n
	}
	if v, ok := lookupNonEmpty("MAX_CONCURRENT_OPRF"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid MAX_CONCURRENT_OPRF %q: %w", v, err)
		}
		cfg.MaxConcurrentOPRF = n
	}
	if v, ok := lookupNonEmpty("MAX_IP_READS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid MAX_IP_READS %q: %w", v, err)
		}
		cfg.MaxIPReads = n
	}
	if v, ok := lookupNonEmpty("MAX_IP_WRITES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return ServerConfig{}, fmt.Errorf("invalid MAX_IP_WRITES %q: %w", v, err)
		}
		cfg.MaxIPWrites = n
	}
	if rawCIDRs, ok := lookupNonEmpty("TRUSTED_PROXY_CIDRS"); ok {
		cfg.TrustedProxyCIDRs = nil
		for _, c := range strings.Split(rawCIDRs, ",") {
			if trimmed := strings.TrimSpace(c); trimmed != "" {
				cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, trimmed)
			}
		}
	}
	if v, ok := lookupNonEmpty("TRUSTED_PROXY_HEADER"); ok {
		cfg.TrustedProxyHeader = v
	}

	if cfg.PersistMode != PersistEphemeral && cfg.PersistMode != PersistDurable {
		return ServerConfig{}, fmt.Errorf("invalid PERSIST_MODE %q: must be ephemeral or durable", cfg.PersistMode)
	}
	if cfg.OPRFPoWBits < 0 || cfg.OPRFPoWBits > 64 {
		return ServerConfig{}, fmt.Errorf("invalid OPRF_POW_BITS %d", cfg.OPRFPoWBits)
	}
	if cfg.MaxConcurrentReads <= 0 || cfg.MaxConcurrentWrites <= 0 || cfg.MaxConcurrentOPRF <= 0 {
		return ServerConfig{}, errors.New("concurrency limits must be positive")
	}
	if cfg.MaxIPReads < 0 || cfg.MaxIPWrites < 0 {
		return ServerConfig{}, errors.New("per-IP concurrency limits cannot be negative")
	}
	for _, rawCIDR := range cfg.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR)); err != nil {
			return ServerConfig{}, fmt.Errorf("invalid trusted_proxy_cidrs entry %q: %w", rawCIDR, err)
		}
	}
	if cfg.TrustedProxyHeader != "" {
		canon, ok := CanonicalTrustedProxyHeader(cfg.TrustedProxyHeader)
		if !ok {
			return ServerConfig{}, fmt.Errorf("invalid trusted_proxy_header %q: must be CF-Connecting-IP, X-Real-IP, or X-Forwarded-For", cfg.TrustedProxyHeader)
		}
		cfg.TrustedProxyHeader = canon
	}

	if rawOrigins, ok := lookupNonEmpty("CORS_ORIGINS"); ok {
		cfg.CORSOrigins = nil
		for _, o := range strings.Split(rawOrigins, ",") {
			if trimmed := strings.TrimSpace(o); trimmed != "" {
				cfg.CORSOrigins = append(cfg.CORSOrigins, trimmed)
			}
		}
	}

	if err := loadNamespaces(&cfg, fileNamespacesRaw); err != nil {
		return ServerConfig{}, err
	}
	if err := loadBypassTokens(&cfg); err != nil {
		return ServerConfig{}, err
	}

	return cfg, nil
}

type fileConfig struct {
	ListenAddr          *string             `json:"listen_addr"`
	DataDir             *string             `json:"data_dir"`
	StaticDir           *string             `json:"static_dir"`
	InstanceID          *string             `json:"instance_id"`
	PersistMode         *string             `json:"persist_mode"`
	ForceEphemeralWipe  *bool               `json:"force_ephemeral_wipe"`
	CORSOrigins         []string            `json:"cors_origins"`
	OPRFPoWBits         *int                `json:"oprf_pow_bits"`
	MaxConcurrentReads  *int                `json:"max_concurrent_reads"`
	MaxConcurrentWrites *int                `json:"max_concurrent_writes"`
	MaxConcurrentOPRF   *int                `json:"max_concurrent_oprf"`
	MaxIPReads          *int                `json:"max_ip_reads"`
	MaxIPWrites         *int                `json:"max_ip_writes"`
	TrustedProxyCIDRs   []string            `json:"trusted_proxy_cidrs"`
	TrustedProxyHeader  *string             `json:"trusted_proxy_header"`
	Namespaces          json.RawMessage     `json:"namespaces"`
	BypassTokens        []BypassTokenConfig `json:"bypass_tokens"`
}

func applyConfigFile(cfg *ServerConfig, path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read CONFIG_FILE: %w", err)
	}
	var fc fileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return "", fmt.Errorf("parse CONFIG_FILE: %w", err)
	}
	if fc.ListenAddr != nil {
		cfg.ListenAddr = *fc.ListenAddr
	}
	if fc.DataDir != nil {
		cfg.DataDir = *fc.DataDir
	}
	if fc.StaticDir != nil {
		cfg.StaticDir = *fc.StaticDir
	}
	if fc.InstanceID != nil {
		cfg.InstanceID = *fc.InstanceID
	}
	if fc.PersistMode != nil {
		cfg.PersistMode = PersistMode(strings.ToLower(*fc.PersistMode))
	}
	if fc.ForceEphemeralWipe != nil {
		cfg.ForceEphemeralWipe = *fc.ForceEphemeralWipe
	}
	if fc.CORSOrigins != nil {
		cfg.CORSOrigins = fc.CORSOrigins
	}
	if fc.OPRFPoWBits != nil {
		cfg.OPRFPoWBits = *fc.OPRFPoWBits
	}
	if fc.MaxConcurrentReads != nil {
		cfg.MaxConcurrentReads = *fc.MaxConcurrentReads
	}
	if fc.MaxConcurrentWrites != nil {
		cfg.MaxConcurrentWrites = *fc.MaxConcurrentWrites
	}
	if fc.MaxConcurrentOPRF != nil {
		cfg.MaxConcurrentOPRF = *fc.MaxConcurrentOPRF
	}
	if fc.MaxIPReads != nil {
		cfg.MaxIPReads = *fc.MaxIPReads
	}
	if fc.MaxIPWrites != nil {
		cfg.MaxIPWrites = *fc.MaxIPWrites
	}
	if fc.TrustedProxyCIDRs != nil {
		cfg.TrustedProxyCIDRs = fc.TrustedProxyCIDRs
	}
	if fc.TrustedProxyHeader != nil {
		cfg.TrustedProxyHeader = strings.TrimSpace(*fc.TrustedProxyHeader)
	}
	if len(fc.BypassTokens) > 0 {
		cfg.BypassTokens = fc.BypassTokens
	}
	nsRaw := strings.TrimSpace(string(fc.Namespaces))
	if nsRaw == "null" {
		nsRaw = ""
	}
	return nsRaw, nil
}

// CanonicalTrustedProxyHeader validates and canonicalizes a trusted proxy header name.
func CanonicalTrustedProxyHeader(header string) (string, bool) {
	switch {
	case strings.EqualFold(header, "CF-Connecting-IP"):
		return "CF-Connecting-IP", true
	case strings.EqualFold(header, "X-Real-IP"):
		return "X-Real-IP", true
	case strings.EqualFold(header, "X-Forwarded-For"):
		return "X-Forwarded-For", true
	default:
		return "", false
	}
}

func lookupNonEmpty(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func loadNamespaces(cfg *ServerConfig, fallbackRaw string) error {
	raw := strings.TrimSpace(os.Getenv("NAMESPACES_JSON"))
	if raw == "" {
		if path := strings.TrimSpace(os.Getenv("NAMESPACES_FILE")); path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read NAMESPACES_FILE: %w", err)
			}
			raw = strings.TrimSpace(string(data))
		}
	}
	if raw == "" {
		raw = fallbackRaw
	}

	if raw == "" {
		def := DefaultRocketNamespace()
		cfg.Namespaces[def.Name] = def
		return nil
	}

	var list []NamespaceConfig
	switch {
	case strings.HasPrefix(raw, "["):
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return fmt.Errorf("parse namespaces JSON array: %w", err)
		}
	case strings.HasPrefix(raw, "{"):
		var byName map[string]NamespaceConfig
		if err := json.Unmarshal([]byte(raw), &byName); err != nil {
			return fmt.Errorf("parse namespaces JSON map: %w", err)
		}
		for k, v := range byName {
			if v.Name == "" {
				v.Name = k
			}
			list = append(list, v)
		}
	default:
		return errors.New("namespaces JSON must be an array or object")
	}

	if len(list) == 0 {
		return errors.New("namespaces config cannot be empty")
	}

	for _, ns := range list {
		if err := ValidateNamespace(ns); err != nil {
			return fmt.Errorf("namespace %q: %w", ns.Name, err)
		}
		if _, exists := cfg.Namespaces[ns.Name]; exists {
			return fmt.Errorf("duplicate namespace %q", ns.Name)
		}
		cfg.Namespaces[ns.Name] = ns
	}
	return nil
}

const (
	// MaxAllowedTTLSec bounds max_ttl_sec and max_tombstone_ttl_sec (100 years)
	// so now + ttl and tombstone hour-ceiling rounding cannot overflow int64.
	MaxAllowedTTLSec int64 = 100 * 365 * 24 * 3600
	// MaxPoWBits is the maximum allowed PoW difficulty bit count.
	MaxPoWBits = 64
)

// ValidateNamespace checks that a NamespaceConfig has safe names and coherent bounds.
func ValidateNamespace(ns NamespaceConfig) error {
	if !IsValidNamespaceName(ns.Name) {
		return errors.New("invalid namespace name (must be 1..32 chars of [a-zA-Z0-9_-])")
	}
	if ns.MaxObjectBytes <= 0 {
		return errors.New("max_object_bytes must be positive")
	}
	if ns.MaxObjects <= 0 {
		return errors.New("max_objects must be positive")
	}
	if ns.QuotaBytes <= 0 {
		return errors.New("quota_bytes must be positive")
	}
	if ns.MinTTLSec <= 0 || ns.MaxTTLSec < ns.MinTTLSec {
		return errors.New("invalid TTL bounds")
	}
	if ns.MaxTTLSec > MaxAllowedTTLSec {
		return fmt.Errorf("max_ttl_sec %d exceeds maximum allowed %d", ns.MaxTTLSec, MaxAllowedTTLSec)
	}
	if ns.MaxTombstoneTTLSec < 0 {
		return errors.New("max_tombstone_ttl_sec cannot be negative")
	}
	if ns.MaxTombstoneTTLSec > MaxAllowedTTLSec {
		return fmt.Errorf("max_tombstone_ttl_sec %d exceeds maximum allowed %d", ns.MaxTombstoneTTLSec, MaxAllowedTTLSec)
	}
	if ns.PoW.GetBits < 0 || ns.PoW.PostBaseBits < 0 || ns.PoW.PostSizeStepBits < 0 || ns.PoW.DeleteBits < 0 {
		return errors.New("PoW bits cannot be negative")
	}
	if ns.PoW.GetBits > MaxPoWBits || ns.PoW.PostBaseBits > MaxPoWBits || ns.PoW.PostSizeStepBits > MaxPoWBits || ns.PoW.DeleteBits > MaxPoWBits {
		return fmt.Errorf("PoW bits cannot exceed %d", MaxPoWBits)
	}
	if ns.PoW.PostBaseBits+((27-18)/2)*ns.PoW.PostSizeStepBits > MaxPoWBits {
		return fmt.Errorf("maximum effective POST PoW bits cannot exceed %d", MaxPoWBits)
	}
	return nil
}

// IsValidNamespaceName reports whether name is a safe 1..32 character identifier.
func IsValidNamespaceName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func loadBypassTokens(cfg *ServerConfig) error {
	raw, ok, err := readEnvOrFile("BYPASS_TOKENS_JSON", "BYPASS_TOKENS_FILE")
	if err != nil {
		return err
	}
	if ok {
		var tokens []BypassTokenConfig
		if err := json.Unmarshal([]byte(raw), &tokens); err != nil {
			return fmt.Errorf("parse bypass tokens JSON: %w", err)
		}
		cfg.BypassTokens = tokens
	}
	for i, t := range cfg.BypassTokens {
		b, err := hex.DecodeString(t.HashHex)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("bypass token %d: hash_hex must be 64-char hex", i)
		}
		if t.Uses <= 0 {
			return fmt.Errorf("bypass token %d: uses must be positive", i)
		}
		if t.ExpiresAt < 0 {
			return fmt.Errorf("bypass token %d: expires_at cannot be negative", i)
		}
	}
	return nil
}

// LoadSecrets loads or generates server cryptographic secrets based on PersistMode.
// In durable mode, all secrets must be explicitly configured and valid.
// In ephemeral mode, missing secrets are generated randomly in RAM.
func LoadSecrets(mode PersistMode) (Secrets, error) {
	var s Secrets

	pepper, hasPepper, err := loadKey32("SERVER_PEPPER", "SERVER_PEPPER_FILE")
	if err != nil {
		return Secrets{}, fmt.Errorf("SERVER_PEPPER: %w", err)
	}
	if !hasPepper {
		if mode == PersistDurable {
			return Secrets{}, errors.New("SERVER_PEPPER is required in durable mode")
		}
		if _, err := rand.Read(pepper[:]); err != nil {
			return Secrets{}, fmt.Errorf("generate ephemeral SERVER_PEPPER: %w", err)
		}
	}
	s.ServerPepper = pepper

	sseKey, hasSSE, err := loadKey32("SSE_MASTER_KEY", "SSE_MASTER_KEY_FILE")
	if err != nil {
		return Secrets{}, fmt.Errorf("SSE_MASTER_KEY: %w", err)
	}
	if !hasSSE {
		if mode == PersistDurable {
			return Secrets{}, errors.New("SSE_MASTER_KEY is required in durable mode")
		}
		if _, err := rand.Read(sseKey[:]); err != nil {
			return Secrets{}, fmt.Errorf("generate ephemeral SSE_MASTER_KEY: %w", err)
		}
	}
	s.SSEMasterKey = sseKey

	rsaKey, hasRSA, err := loadRSAPrivateKey("OPRF_RSA_KEY", "OPRF_RSA_KEY_FILE")
	if err != nil {
		return Secrets{}, fmt.Errorf("OPRF_RSA_KEY: %w", err)
	}
	if !hasRSA {
		if mode == PersistDurable {
			return Secrets{}, errors.New("OPRF_RSA_KEY is required in durable mode")
		}
		rsaKey, err = rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return Secrets{}, fmt.Errorf("generate ephemeral RSA-3072 key: %w", err)
		}
	}
	if err := ValidateOPRFKey(rsaKey); err != nil {
		return Secrets{}, fmt.Errorf("OPRF_RSA_KEY validation: %w", err)
	}
	s.OPRFKey = rsaKey

	return s, nil
}

// ValidateOPRFKey ensures the RSA key is 3072-bit with e=65537 and passes rsa.PrivateKey.Validate().
func ValidateOPRFKey(key *rsa.PrivateKey) error {
	if key == nil {
		return errors.New("nil RSA key")
	}
	if err := key.Validate(); err != nil {
		return err
	}
	if key.N.BitLen() != 3072 {
		return fmt.Errorf("expected 3072-bit RSA modulus, got %d", key.N.BitLen())
	}
	if key.N.Bit(0) != 1 {
		return errors.New("RSA modulus must be odd")
	}
	if key.E != 65537 {
		return fmt.Errorf("expected RSA exponent 65537, got %d", key.E)
	}
	return nil
}

func loadKey32(envVar, fileEnvVar string) ([32]byte, bool, error) {
	var out [32]byte
	raw, ok, err := readEnvOrFile(envVar, fileEnvVar)
	if err != nil || !ok {
		return out, ok, err
	}

	// Support 64-char hex or 43/44-char base64url/base64.
	if len(raw) == 64 {
		b, err := hex.DecodeString(raw)
		if err == nil && len(b) == 32 {
			copy(out[:], b)
			return out, true, nil
		}
	}
	if b, err := base64.RawURLEncoding.Strict().DecodeString(raw); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out, true, nil
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(raw); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out, true, nil
	}
	return out, false, errors.New("must be 32 bytes encoded as 64-char hex or base64/base64url")
}

func loadRSAPrivateKey(envVar, fileEnvVar string) (*rsa.PrivateKey, bool, error) {
	raw, ok, err := readEnvOrFile(envVar, fileEnvVar)
	if err != nil || !ok {
		return nil, ok, err
	}

	// Allow escaped newlines in env vars.
	raw = strings.ReplaceAll(raw, `\n`, "\n")
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, false, errors.New("invalid PEM block")
	}

	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, true, nil
	}
	if kAny, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if k, ok := kAny.(*rsa.PrivateKey); ok {
			return k, true, nil
		}
		return nil, false, errors.New("PKCS8 key is not RSA")
	}
	return nil, false, errors.New("failed to parse RSA private key (PKCS1 or PKCS8)")
}

func readEnvOrFile(envVar, fileEnvVar string) (string, bool, error) {
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return v, true, nil
	}
	if p := strings.TrimSpace(os.Getenv(fileEnvVar)); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			return "", false, fmt.Errorf("read %s: %w", fileEnvVar, err)
		}
		v := strings.TrimSpace(string(data))
		if v == "" {
			return "", false, fmt.Errorf("%s is empty", fileEnvVar)
		}
		return v, true, nil
	}
	return "", false, nil
}
