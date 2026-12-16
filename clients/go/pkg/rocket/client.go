package rocket

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultNamespace          = "rocket"
	DefaultMaxObjectWireBytes = int64(1) << PoWMaxSizeBucket // 128 MiB
	DefaultMaxPoWBits         = 30
	MaxEnvelopeWireBytes      = HeaderSize + MaxPaddedPlaintextBytes + MaxChunks*(4+GCMTagSize)
	defaultUnpackTimeout      = 120 * time.Second
)

// APIError represents a non-2xx HTTP response from the rocket-kv server.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *APIError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("rocket: %s %s returned %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("rocket: %s %s returned %d", e.Method, e.Path, e.StatusCode)
}

// OPRFParams mirrors the oprf object in GET /v1/ns/{ns}/params.
type OPRFParams struct {
	Alg          string   `json:"alg"`
	KeyID        string   `json:"key_id"`
	NB64         string   `json:"n_b64"`
	E            int      `json:"e"`
	CoprimeProof []string `json:"coprime_proof"`
	PoWBits      int      `json:"pow_bits"`
}

// NamespacePolicy mirrors the namespace object in GET /v1/ns/{ns}/params.
type NamespacePolicy struct {
	Name               string    `json:"name"`
	MaxObjectBytes     int64     `json:"max_object_bytes"`
	MinTTLSec          int64     `json:"min_ttl_sec"`
	MaxTTLSec          int64     `json:"max_ttl_sec"`
	AllowPut           bool      `json:"allow_put"`
	DeleteTombstone    bool      `json:"delete_tombstone"`
	MaxTombstoneTTLSec int64     `json:"max_tombstone_ttl_sec"`
	RequireDeleteHash  bool      `json:"require_delete_hash"`
	PoW                PoWPolicy `json:"pow"`
}

// ParamsResponse mirrors GET /v1/ns/{ns}/params.
type ParamsResponse struct {
	Version    int             `json:"version"`
	InstanceID string          `json:"instance_id"`
	ServerTime int64           `json:"server_time"`
	PoWEpoch   string          `json:"pow_epoch"`
	OPRF       OPRFParams      `json:"oprf"`
	Namespace  NamespacePolicy `json:"namespace"`
}

// NamespaceSession holds validated params and clock offset for a namespace.
type NamespaceSession struct {
	Params      ParamsResponse
	OPRFKey     *OPRFKey
	PoWEpoch    [PoWEpochBytes]byte
	ClockOffset int64
}

// Now returns the server-synchronized Unix timestamp in seconds.
func (s *NamespaceSession) Now() int64 {
	return time.Now().Unix() + s.ClockOffset
}

// Client is a zero-dependency HTTP client for the Rocket 6.0.0 /v1 API.
type Client struct {
	BaseURL            string
	HTTPClient         *http.Client
	ExpectedInstanceID string
	MaxObjectBytes     int64
	MaxPoWBits         int
}

func (c *Client) maxPoWBits() int {
	if c.MaxPoWBits > 0 {
		return c.MaxPoWBits
	}
	return DefaultMaxPoWBits
}

// NewClient creates a Client targeting baseURL (e.g. "https://rocket.example.com").
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func readAPIError(req *http.Request, resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return &APIError{
		StatusCode: resp.StatusCode,
		Method:     req.Method,
		Path:       req.URL.Path,
		Body:       strings.TrimSpace(string(b)),
	}
}

// GetParams fetches and verifies GET /v1/ns/{ns}/params.
func (c *Client) GetParams(ctx context.Context, ns string) (*NamespaceSession, error) {
	if ns == "" {
		ns = DefaultNamespace
	}
	endpoint := fmt.Sprintf("%s/v1/ns/%s/params", c.BaseURL, url.PathEscape(ns))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, readAPIError(req, resp)
	}

	var params ParamsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&params); err != nil {
		return nil, fmt.Errorf("rocket: decode params: %w", err)
	}
	if params.Version != int(WireVersion) {
		return nil, fmt.Errorf("rocket: unsupported server version %d", params.Version)
	}
	if strings.TrimSpace(params.InstanceID) == "" {
		return nil, errors.New("rocket: server returned empty instance_id")
	}
	if c.ExpectedInstanceID != "" && params.InstanceID != c.ExpectedInstanceID {
		return nil, fmt.Errorf("rocket: server instance_id %q does not match expected %q", params.InstanceID, c.ExpectedInstanceID)
	}
	if params.Namespace.Name != ns {
		return nil, fmt.Errorf("rocket: server returned namespace %q, want %q", params.Namespace.Name, ns)
	}
	if params.OPRF.Alg != "rsa-3072-fdh-hkdf-sha256" {
		return nil, fmt.Errorf("rocket: unsupported OPRF alg %q", params.OPRF.Alg)
	}

	maxPoW := c.maxPoWBits()
	p := params.Namespace.PoW
	if params.OPRF.PoWBits < 0 || p.GetBits < 0 || p.PostBaseBits < 0 || p.PostSizeStepBits < 0 || p.DeleteBits < 0 {
		return nil, errors.New("rocket: server returned negative PoW bits")
	}
	maxPostBits := p.PostBaseBits + ((PoWMaxSizeBucket-18)/2)*p.PostSizeStepBits
	if params.OPRF.PoWBits > maxPoW || p.GetBits > maxPoW || p.PostBaseBits > maxPoW || p.PostSizeStepBits > maxPoW || p.DeleteBits > maxPoW || maxPostBits > maxPoW {
		return nil, fmt.Errorf("rocket: server PoW difficulty exceeds client maximum of %d bits", maxPoW)
	}

	if len(params.PoWEpoch) != PoWEpochB64Len {
		return nil, fmt.Errorf("rocket: invalid pow_epoch length %d (want %d)", len(params.PoWEpoch), PoWEpochB64Len)
	}
	rawEpoch, err := base64.RawURLEncoding.Strict().DecodeString(params.PoWEpoch)
	if err != nil || len(rawEpoch) != PoWEpochBytes {
		return nil, fmt.Errorf("rocket: invalid pow_epoch encoding")
	}
	var powEpoch [PoWEpochBytes]byte
	copy(powEpoch[:], rawEpoch)

	oprfKey, err := ParseAndVerifyOPRFKey(params.OPRF.KeyID, params.OPRF.NB64, params.OPRF.E, params.OPRF.CoprimeProof)
	if err != nil {
		return nil, err
	}

	return &NamespaceSession{
		Params:      params,
		OPRFKey:     oprfKey,
		PoWEpoch:    powEpoch,
		ClockOffset: params.ServerTime - time.Now().Unix(),
	}, nil
}

// EvaluateOPRF performs Blind RSA-3072 OPRF evaluation against POST /v1/oprf.
func (c *Client) EvaluateOPRF(ctx context.Context, session *NamespaceSession, pre [32]byte) ([OPRFKeyBytes]byte, error) {
	var out [OPRFKeyBytes]byte
	if session == nil || session.OPRFKey == nil {
		return out, errors.New("rocket: nil namespace session")
	}

	blindState, err := OPRFBlind(session.OPRFKey, pre, session.Params.InstanceID)
	if err != nil {
		return out, err
	}

	endpoint := c.BaseURL + "/v1/oprf"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(blindState.Blinded[:]))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-KV-OPRF-Key-ID", session.OPRFKey.KeyID)

	if session.Params.OPRF.PoWBits > 0 {
		keySlot := sha256.Sum256(blindState.Blinded[:])
		powHeader, err := SolvePoW(ctx, session.Params.Namespace.Name, PoWOpOPRF, keySlot, PoWMinSizeBucket, session.Params.OPRF.PoWBits, session.Params.InstanceID, session.PoWEpoch, session.Now)
		if err != nil {
			return out, err
		}
		req.Header.Set("X-KV-PoW", powHeader)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, readAPIError(req, resp)
	}

	sBlind, err := io.ReadAll(io.LimitReader(resp.Body, OPRFKeyBytes+1))
	if err != nil {
		return out, err
	}
	return blindState.Unblind(sBlind)
}

// DeriveShareKeys normalizes shareID, runs Argon2id, evaluates the OPRF, and derives all namespace subkeys.
func (c *Client) DeriveShareKeys(ctx context.Context, session *NamespaceSession, shareID string) (Keys, string, error) {
	var keys Keys
	norm, err := NormalizeShareID(shareID)
	if err != nil {
		return keys, "", err
	}
	pre, err := DerivePreKey(norm, session.Params.InstanceID)
	if err != nil {
		return keys, "", err
	}
	defer clear(pre[:])

	s, err := c.EvaluateOPRF(ctx, session, pre)
	if err != nil {
		return keys, "", err
	}
	defer clear(s[:])

	keys, err = DeriveKeys(pre, s, session.Params.InstanceID, session.Params.Namespace.Name)
	if err != nil {
		return keys, "", err
	}
	return keys, norm, nil
}

// CreateObject uploads an encrypted blob via POST /v1/ns/{ns}/object and returns X-KV-Expires-At.
func (c *Client) CreateObject(ctx context.Context, session *NamespaceSession, keys Keys, ciphertext []byte, ttlSec int64) (int64, error) {
	if session == nil {
		return 0, errors.New("rocket: nil namespace session")
	}
	ns := session.Params.Namespace.Name
	if session.Params.Namespace.MaxObjectBytes > 0 && int64(len(ciphertext)) > session.Params.Namespace.MaxObjectBytes {
		return 0, fmt.Errorf("rocket: ciphertext %d bytes exceeds namespace max_object_bytes %d", len(ciphertext), session.Params.Namespace.MaxObjectBytes)
	}

	bucket, err := SizeBucketForBytes(int64(len(ciphertext)))
	if err != nil {
		return 0, err
	}
	diff, err := session.Params.Namespace.PoW.Difficulty(PoWOpPost, bucket, session.Params.OPRF.PoWBits)
	if err != nil {
		return 0, err
	}
	powHeader, err := SolvePoW(ctx, ns, PoWOpPost, keys.LookupKey, bucket, diff, session.Params.InstanceID, session.PoWEpoch, session.Now)
	if err != nil {
		return 0, err
	}

	endpoint := fmt.Sprintf("%s/v1/ns/%s/object", c.BaseURL, url.PathEscape(ns))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(ciphertext))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-KV-Key", keys.LookupKeyB64())
	req.Header.Set("X-KV-PoW", powHeader)
	req.Header.Set("X-KV-Delete-Hash", keys.DeleteHashB64())
	if ttlSec > 0 {
		req.Header.Set("X-KV-TTL", strconv.FormatInt(ttlSec, 10))
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return 0, readAPIError(req, resp)
	}

	expStr := resp.Header.Get("X-KV-Expires-At")
	if expStr == "" {
		return 0, nil
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("rocket: invalid X-KV-Expires-At %q: %w", expStr, err)
	}
	return exp, nil
}

// PutObject creates or overwrites an encrypted blob via PUT /v1/ns/{ns}/object.
func (c *Client) PutObject(ctx context.Context, session *NamespaceSession, keys Keys, ciphertext []byte, ttlSec int64, includeDeleteToken bool) (created bool, expiresAt int64, err error) {
	if session == nil {
		return false, 0, errors.New("rocket: nil namespace session")
	}
	ns := session.Params.Namespace.Name
	if session.Params.Namespace.MaxObjectBytes > 0 && int64(len(ciphertext)) > session.Params.Namespace.MaxObjectBytes {
		return false, 0, fmt.Errorf("rocket: ciphertext %d bytes exceeds namespace max_object_bytes %d", len(ciphertext), session.Params.Namespace.MaxObjectBytes)
	}

	bucket, err := SizeBucketForBytes(int64(len(ciphertext)))
	if err != nil {
		return false, 0, err
	}
	diff, err := session.Params.Namespace.PoW.Difficulty(PoWOpPut, bucket, session.Params.OPRF.PoWBits)
	if err != nil {
		return false, 0, err
	}
	powHeader, err := SolvePoW(ctx, ns, PoWOpPut, keys.LookupKey, bucket, diff, session.Params.InstanceID, session.PoWEpoch, session.Now)
	if err != nil {
		return false, 0, err
	}

	endpoint := fmt.Sprintf("%s/v1/ns/%s/object", c.BaseURL, url.PathEscape(ns))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(ciphertext))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-KV-Key", keys.LookupKeyB64())
	req.Header.Set("X-KV-PoW", powHeader)
	req.Header.Set("X-KV-Delete-Hash", keys.DeleteHashB64())
	if includeDeleteToken {
		req.Header.Set("X-KV-Delete-Token", keys.DeleteTokenB64())
	}
	if ttlSec > 0 {
		req.Header.Set("X-KV-TTL", strconv.FormatInt(ttlSec, 10))
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return false, 0, readAPIError(req, resp)
	}

	created = resp.StatusCode == http.StatusCreated
	if expStr := resp.Header.Get("X-KV-Expires-At"); expStr != "" {
		exp, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			return created, 0, fmt.Errorf("rocket: invalid X-KV-Expires-At %q: %w", expStr, err)
		}
		expiresAt = exp
	}
	return created, expiresAt, nil
}

// GetObject downloads the encrypted blob via GET /v1/ns/{ns}/object.
// Note: GET responses intentionally omit X-KV-Expires-At.
func (c *Client) GetObject(ctx context.Context, session *NamespaceSession, keys Keys) ([]byte, error) {
	ceiling := DefaultMaxObjectWireBytes
	if c.MaxObjectBytes > 0 {
		ceiling = c.MaxObjectBytes
	}
	return c.getObjectCapped(ctx, session, keys, ceiling)
}

func (c *Client) getObjectCapped(ctx context.Context, session *NamespaceSession, keys Keys, hardCeiling int64) ([]byte, error) {
	if session == nil {
		return nil, errors.New("rocket: nil namespace session")
	}
	ns := session.Params.Namespace.Name
	diff, err := session.Params.Namespace.PoW.Difficulty(PoWOpGet, PoWMinSizeBucket, session.Params.OPRF.PoWBits)
	if err != nil {
		return nil, err
	}
	powHeader, err := SolvePoW(ctx, ns, PoWOpGet, keys.LookupKey, PoWMinSizeBucket, diff, session.Params.InstanceID, session.PoWEpoch, session.Now)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/v1/ns/%s/object", c.BaseURL, url.PathEscape(ns))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-KV-Key", keys.LookupKeyB64())
	req.Header.Set("X-KV-PoW", powHeader)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, readAPIError(req, resp)
	}

	maxBytes := session.Params.Namespace.MaxObjectBytes
	if maxBytes <= 0 || maxBytes > hardCeiling {
		maxBytes = hardCeiling
	}
	if maxBytes >= math.MaxInt64 {
		maxBytes = math.MaxInt64 - 1
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("rocket: downloaded object exceeds max_object_bytes %d", maxBytes)
	}
	return body, nil
}

// DeleteObject deletes an object via DELETE /v1/ns/{ns}/object.
func (c *Client) DeleteObject(ctx context.Context, session *NamespaceSession, keys Keys) error {
	if session == nil {
		return errors.New("rocket: nil namespace session")
	}
	ns := session.Params.Namespace.Name
	diff, err := session.Params.Namespace.PoW.Difficulty(PoWOpDelete, PoWMinSizeBucket, session.Params.OPRF.PoWBits)
	if err != nil {
		return err
	}
	powHeader, err := SolvePoW(ctx, ns, PoWOpDelete, keys.LookupKey, PoWMinSizeBucket, diff, session.Params.InstanceID, session.PoWEpoch, session.Now)
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/v1/ns/%s/object", c.BaseURL, url.PathEscape(ns))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-KV-Key", keys.LookupKeyB64())
	req.Header.Set("X-KV-PoW", powHeader)
	req.Header.Set("X-KV-Delete-Token", keys.DeleteTokenB64())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readAPIError(req, resp)
	}
	return nil
}

// CreateEnvelope packs, encrypts, and uploads a Rocket Envelope.
// If shareID is empty, a new 80-bit Crockford Base32 share ID is generated.
func (c *Client) CreateEnvelope(ctx context.Context, ns, shareID string, env Envelope, ttlSec int64) (string, int64, error) {
	if ns == "" {
		ns = DefaultNamespace
	}
	if shareID == "" {
		var err error
		shareID, err = GenerateShareID80()
		if err != nil {
			return "", 0, err
		}
	}

	session, err := c.GetParams(ctx, ns)
	if err != nil {
		return "", 0, err
	}
	keys, normID, err := c.DeriveShareKeys(ctx, session, shareID)
	if err != nil {
		return "", 0, err
	}

	padded, flags, err := PackEnvelope(env)
	if err != nil {
		return "", 0, err
	}
	wire, err := EncryptBlob(keys, session.Params.Namespace.Name, flags, padded)
	if err != nil {
		return "", 0, err
	}
	exp, err := c.CreateObject(ctx, session, keys, wire, ttlSec)
	if err != nil {
		return "", 0, err
	}
	return normID, exp, nil
}

// GetEnvelope fetches, verifies, decrypts, and unpacks a Rocket Envelope.
func (c *Client) GetEnvelope(ctx context.Context, ns, shareID string) (Envelope, error) {
	var env Envelope
	if ns == "" {
		ns = DefaultNamespace
	}
	session, err := c.GetParams(ctx, ns)
	if err != nil {
		return env, err
	}
	keys, _, err := c.DeriveShareKeys(ctx, session, shareID)
	if err != nil {
		return env, err
	}
	wire, err := c.getObjectCapped(ctx, session, keys, MaxEnvelopeWireBytes)
	if err != nil {
		return env, err
	}
	padded, flags, err := DecryptBlob(keys, session.Params.Namespace.Name, wire)
	if err != nil {
		return env, err
	}
	unpackCtx, cancel := context.WithTimeout(ctx, defaultUnpackTimeout)
	defer cancel()
	return UnpackEnvelopeContext(unpackCtx, padded, flags)
}

// DeleteShare derives keys for shareID and issues DELETE /v1/ns/{ns}/object.
func (c *Client) DeleteShare(ctx context.Context, ns, shareID string) error {
	if ns == "" {
		ns = DefaultNamespace
	}
	session, err := c.GetParams(ctx, ns)
	if err != nil {
		return err
	}
	keys, _, err := c.DeriveShareKeys(ctx, session, shareID)
	if err != nil {
		return err
	}
	return c.DeleteObject(ctx, session, keys)
}
