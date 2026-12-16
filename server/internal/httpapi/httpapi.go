// Package httpapi implements the /v1/* HTTP handlers, CORS, and streaming limits.
package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/crypto"
	"github.com/stefanovazzoler/rocket/server/internal/store"
	"github.com/stefanovazzoler/rocket/server/internal/wire"
)

const (
	streamBufSize     = 64 * 1024
	chunkTimeout      = 30 * time.Second
	oprfReadTimeout   = 5 * time.Second
	streamGrace       = 10 * time.Second
	streamMinRate     = 32 * 1024 // 32 KiB/s
	maxStreamDuration = 10 * time.Minute
	oprfNamespace     = "_oprf"
	oprfAlgName       = "rsa-3072-fdh-hkdf-sha256"
	serverTimeStep    = 10
	serverJitter      = 5
	staticCSP         = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; img-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-src 'none'; media-src 'none'; font-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	apiCSP            = "default-src 'none'; frame-ancestors 'none'"
)

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	counts map[string]int
}

func (l *ipLimiter) Acquire(ip string) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts != nil && l.counts[ip] >= l.limit {
		return false
	}
	if l.counts == nil {
		l.counts = make(map[string]int)
	}
	l.counts[ip]++
	return true
}

func (l *ipLimiter) Release(ip string) {
	if l == nil || l.limit <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		return
	}
	if n := l.counts[ip] - 1; n > 0 {
		l.counts[ip] = n
	} else {
		delete(l.counts, ip)
		if len(l.counts) == 0 {
			l.counts = nil
		}
	}
}

func (s *Server) isTrustedProxy(addr netip.Addr) bool {
	if !addr.IsValid() || len(s.trustedProxyCIDRs) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range s.trustedProxyCIDRs {
		if pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	peerAddr = peerAddr.Unmap()
	if s.trustedProxyHeader == "" || !s.isTrustedProxy(peerAddr) {
		return peerAddr.String()
	}

	switch s.trustedProxyHeader {
	case "CF-Connecting-IP", "X-Real-IP":
		if val := strings.TrimSpace(r.Header.Get(s.trustedProxyHeader)); val != "" {
			if addr, err := netip.ParseAddr(val); err == nil {
				return addr.Unmap().String()
			}
		}
		return peerAddr.String()
	case "X-Forwarded-For":
		var hops []string
		for _, hdr := range r.Header.Values("X-Forwarded-For") {
			for _, part := range strings.Split(hdr, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					hops = append(hops, trimmed)
				}
			}
		}
		var lastValid netip.Addr
		for i := len(hops) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(hops[i])
			if err != nil {
				return peerAddr.String()
			}
			addr = addr.Unmap()
			lastValid = addr
			if !s.isTrustedProxy(addr) {
				return addr.String()
			}
		}
		if lastValid.IsValid() {
			return lastValid.String()
		}
		return peerAddr.String()
	default:
		return peerAddr.String()
	}
}

// Server wires HTTP handlers to configuration, cryptography, and storage.
type Server struct {
	cfg                config.ServerConfig
	secrets            config.Secrets
	oprf               *crypto.OPRFServer
	store              *store.ShardedFSStore
	replay             *crypto.ReplayMap
	bypass             *BypassStore
	staticRoot         *os.Root
	readSem            chan struct{}
	writeSem           chan struct{}
	oprfSem            chan struct{}
	ipReads            *ipLimiter
	ipWrites           *ipLimiter
	trustedProxyCIDRs  []netip.Prefix
	trustedProxyHeader string
	origins            map[string]struct{}
	nowFunc            func() int64
	streamGrace        time.Duration
	streamMinRate      int64
}

// NewServer constructs an httpapi Server.
func NewServer(cfg config.ServerConfig, secrets config.Secrets, oprf *crypto.OPRFServer, st *store.ShardedFSStore) *Server {
	origins := make(map[string]struct{}, len(cfg.CORSOrigins))
	for _, o := range cfg.CORSOrigins {
		origins[o] = struct{}{}
	}
	oprfCap := cfg.MaxConcurrentOPRF
	if oprfCap <= 0 {
		oprfCap = 32
	}
	var trustedCIDRs []netip.Prefix
	for _, raw := range cfg.TrustedProxyCIDRs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			trustedCIDRs = append(trustedCIDRs, pfx)
		}
	}
	trustedHeader, _ := config.CanonicalTrustedProxyHeader(strings.TrimSpace(cfg.TrustedProxyHeader))
	return &Server{
		cfg:                cfg,
		secrets:            secrets,
		oprf:               oprf,
		store:              st,
		replay:             crypto.NewReplayMap(),
		bypass:             NewBypassStore(cfg.BypassTokens),
		readSem:            make(chan struct{}, cfg.MaxConcurrentReads),
		writeSem:           make(chan struct{}, cfg.MaxConcurrentWrites),
		oprfSem:            make(chan struct{}, oprfCap),
		ipReads:            &ipLimiter{limit: cfg.MaxIPReads},
		ipWrites:           &ipLimiter{limit: cfg.MaxIPWrites},
		trustedProxyCIDRs:  trustedCIDRs,
		trustedProxyHeader: trustedHeader,
		origins:            origins,
		nowFunc:            func() int64 { return time.Now().Unix() },
		streamGrace:        streamGrace,
		streamMinRate:      streamMinRate,
	}
}

// SetStaticRoot configures an *os.Root for serving static frontend assets on "/".
func (s *Server) SetStaticRoot(root *os.Root) {
	s.staticRoot = root
}

// Handler returns the configured http.Handler for all /v1/* routes and optional static frontend.
func (s *Server) Handler() http.Handler {
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /v1/ns/{ns}/params", s.handleParams)
	apiMux.HandleFunc("POST /v1/oprf", s.handleOPRF)
	apiMux.HandleFunc("GET /v1/ns/{ns}/object", s.handleGetObject)
	apiMux.HandleFunc("POST /v1/ns/{ns}/object", s.handlePostObject)
	apiMux.HandleFunc("PUT /v1/ns/{ns}/object", s.handlePutObject)
	apiMux.HandleFunc("DELETE /v1/ns/{ns}/object", s.handleDeleteObject)

	rootMux := http.NewServeMux()
	rootMux.Handle("/v1/", s.withGlobalHeaders(apiMux))
	if s.staticRoot != nil {
		rootMux.Handle("/", s.withStaticHeaders(safeStaticHandler(s.staticRoot.FS())))
	}
	return rootMux
}

func safeStaticHandler(fsys fs.FS) http.Handler {
	fileServer := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		if rel != "" {
			for _, seg := range strings.Split(rel, "/") {
				if strings.HasPrefix(seg, ".") {
					http.NotFound(w, r)
					return
				}
			}
			info, err := fs.Stat(fsys, rel)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			if info.IsDir() {
				if _, err := fs.Stat(fsys, path.Join(rel, "index.html")); err != nil {
					http.NotFound(w, r)
					return
				}
			}
		} else {
			if _, err := fs.Stat(fsys, "index.html"); err != nil {
				http.NotFound(w, r)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) withStaticHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", staticCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withGlobalHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store, private")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", apiCSP)
		h.Set("Referrer-Policy", "no-referrer")
		s.applyCORS(w, r)

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || len(s.origins) == 0 {
		return
	}
	h := w.Header()
	if _, wildcard := s.origins["*"]; wildcard {
		h.Set("Access-Control-Allow-Origin", "*")
	} else if _, ok := s.origins[origin]; ok {
		h.Add("Vary", "Origin")
		h.Set("Access-Control-Allow-Origin", origin)
	} else {
		return
	}
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type, X-KV-Key, X-KV-PoW, X-KV-TTL, X-KV-Delete-Hash, X-KV-Delete-Token, X-KV-OPRF-Key-ID, X-KV-Bypass")
	h.Set("Access-Control-Expose-Headers", "X-KV-Expires-At, X-KV-Bypass-Remaining, Content-Length")
	h.Set("Access-Control-Max-Age", "7200")
}

type paramsResponse struct {
	Version    int                   `json:"version"`
	InstanceID string                `json:"instance_id"`
	ServerTime int64                 `json:"server_time"`
	PoWEpoch   string                `json:"pow_epoch"`
	OPRF       oprfParamsPayload     `json:"oprf"`
	Namespace  namespaceParamsOutput `json:"namespace"`
}

type oprfParamsPayload struct {
	Alg          string   `json:"alg"`
	KeyID        string   `json:"key_id"`
	NB64         string   `json:"n_b64"`
	E            int      `json:"e"`
	CoprimeProof []string `json:"coprime_proof"`
	PoWBits      int      `json:"pow_bits"`
}

type namespaceParamsOutput struct {
	Name               string           `json:"name"`
	MaxObjectBytes     int64            `json:"max_object_bytes"`
	MinTTLSec          int64            `json:"min_ttl_sec"`
	MaxTTLSec          int64            `json:"max_ttl_sec"`
	AllowPut           bool             `json:"allow_put"`
	DeleteTombstone    bool             `json:"delete_tombstone"`
	MaxTombstoneTTLSec int64            `json:"max_tombstone_ttl_sec"`
	RequireDeleteHash  bool             `json:"require_delete_hash"`
	PoW                config.PoWConfig `json:"pow"`
}

func (s *Server) handleParams(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	nsCfg, ok := s.cfg.Namespaces[ns]
	if !ok {
		http.Error(w, "namespace not found", http.StatusNotFound)
		return
	}

	now := s.nowFunc()
	epochTok := crypto.PoWEpochToken(s.secrets.ServerPepper, s.cfg.InstanceID, crypto.PoWEpoch(now))
	resp := paramsResponse{
		Version:    int(wire.Version),
		InstanceID: s.cfg.InstanceID,
		ServerTime: jitteredRoundedTime(now),
		PoWEpoch:   base64.RawURLEncoding.EncodeToString(epochTok[:]),
		OPRF: oprfParamsPayload{
			Alg:          oprfAlgName,
			KeyID:        s.oprf.KeyID(),
			NB64:         s.oprf.NB64(),
			E:            s.oprf.E(),
			CoprimeProof: s.oprf.CoprimeProof(),
			PoWBits:      s.cfg.OPRFPoWBits,
		},
		Namespace: namespaceParamsOutput{
			Name:               nsCfg.Name,
			MaxObjectBytes:     nsCfg.MaxObjectBytes,
			MinTTLSec:          nsCfg.MinTTLSec,
			MaxTTLSec:          nsCfg.MaxTTLSec,
			AllowPut:           nsCfg.AllowPut,
			DeleteTombstone:    nsCfg.DeleteTombstone,
			MaxTombstoneTTLSec: nsCfg.MaxTombstoneTTLSec,
			RequireDeleteHash:  nsCfg.RequireDeleteHash,
			PoW:                nsCfg.PoW,
		},
	}

	w.Header().Set("Cache-Control", "public, max-age=10")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleOPRF(w http.ResponseWriter, r *http.Request) {
	keyID := r.Header.Get(wire.HeaderOPRFKeyID)
	if keyID == "" {
		http.Error(w, "missing X-KV-OPRF-Key-ID", http.StatusBadRequest)
		return
	}
	if keyID != s.oprf.KeyID() {
		http.Error(w, "stale X-KV-OPRF-Key-ID", http.StatusConflict)
		return
	}

	// Read the 384-byte body with a short deadline and verify PoW + replay check
	// BEFORE acquiring oprfSem to prevent Slowloris semaphore exhaustion.
	ctrl := http.NewResponseController(w)
	_ = ctrl.SetReadDeadline(time.Now().Add(oprfReadTimeout))
	limited := http.MaxBytesReader(w, r.Body, wire.OPRFKeyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil || len(body) != wire.OPRFKeyBytes {
		http.Error(w, "request body must be exact 384 bytes", http.StatusBadRequest)
		return
	}

	var blinded [wire.OPRFKeyBytes]byte
	copy(blinded[:], body)
	if err := s.oprf.ValidateBlindedInput(blinded); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var (
		hasPoW    bool
		powTS     int64
		replayKey uint64
		now       int64
	)
	if s.cfg.OPRFPoWBits > 0 {
		proof, err := wire.ParsePoWHeader(r.Header.Get(wire.HeaderPoW))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		keySlot := sha256.Sum256(body)
		now = s.nowFunc()
		digest, err := crypto.VerifyPoW(crypto.NSHash(oprfNamespace), wire.PoWOpOPRF, keySlot, crypto.InstanceHash(s.cfg.InstanceID), s.powEpochTokens(now), proof, s.cfg.OPRFPoWBits, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		powTS = proof.TimestampSec
		replayKey = crypto.ReplayKey(digest)
		if err := s.replay.Check(powTS, wire.PoWOpOPRF, oprfNamespace, replayKey, now); err != nil {
			s.writeReplayError(w, err)
			return
		}
		hasPoW = true
	}

	select {
	case s.oprfSem <- struct{}{}:
		defer func() { <-s.oprfSem }()
	default:
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	if hasPoW {
		if err := s.replay.CheckAndInsert(powTS, wire.PoWOpOPRF, oprfNamespace, replayKey, now); err != nil {
			s.writeReplayError(w, err)
			return
		}
	}

	evaluated, err := s.oprf.Evaluate(blinded)
	if err != nil {
		if errors.Is(err, crypto.ErrInvalidBlindedInput) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Error(w, "oprf evaluation failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(wire.OPRFKeyBytes))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(evaluated[:])
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	nsCfg, ok := s.cfg.Namespaces[ns]
	if !ok {
		http.Error(w, "namespace not found", http.StatusNotFound)
		return
	}

	lookupKey, err := wire.DecodeStrictKey32(r.Header.Get(wire.HeaderKey))
	if err != nil {
		http.Error(w, "invalid X-KV-Key", http.StatusBadRequest)
		return
	}
	proof, err := wire.ParsePoWHeader(r.Header.Get(wire.HeaderPoW))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	now := s.nowFunc()
	reqBits, err := crypto.RequiredPoWBits(nsCfg, s.cfg.OPRFPoWBits, wire.PoWOpGet, proof.SizeBucket)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	digest, err := crypto.VerifyPoW(crypto.NSHash(ns), wire.PoWOpGet, lookupKey, crypto.InstanceHash(s.cfg.InstanceID), s.powEpochTokens(now), proof, reqBits, now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	replayKey := crypto.ReplayKey(digest)
	if err := s.replay.Check(proof.TimestampSec, wire.PoWOpGet, ns, replayKey, now); err != nil {
		s.writeReplayError(w, err)
		return
	}

	ip := s.clientIP(r)
	if !s.ipReads.Acquire(ip) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.ipReads.Release(ip)

	select {
	case s.readSem <- struct{}{}:
		defer func() { <-s.readSem }()
	default:
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	dbKey := crypto.DBKey(s.secrets.ServerPepper, ns, lookupKey)
	rc, meta, err := s.store.Get(r.Context(), ns, dbKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUnknownNamespace) {
			if repErr := s.replay.CheckAndInsertGet404(proof.TimestampSec, ns, replayKey, now); repErr != nil {
				s.writeReplayError(w, repErr)
				return
			}
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	// Atomically check and insert into the GET replay map right after confirming
	// live object existence and before streaming.
	if err := s.replay.CheckAndInsert(proof.TimestampSec, wire.PoWOpGet, ns, replayKey, now); err != nil {
		s.writeReplayError(w, err)
		return
	}

	var sseHdr [wire.SSEHeaderBytes]byte
	if _, err := io.ReadFull(rc, sseHdr[:]); err != nil {
		http.Error(w, "corrupt object header", http.StatusInternalServerError)
		return
	}
	writeSalt, sseIV, err := crypto.ParseSSEHeader(sseHdr)
	if err != nil {
		http.Error(w, "corrupt object header", http.StatusInternalServerError)
		return
	}
	objKey, err := crypto.DeriveSSEKey(s.secrets.SSEMasterKey, writeSalt, ns, lookupKey)
	if err != nil {
		http.Error(w, "key derivation error", http.StatusInternalServerError)
		return
	}
	decReader, err := crypto.NewSSEStreamReader(rc, objKey, sseIV)
	if err != nil {
		http.Error(w, "stream cipher error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.WriteHeader(http.StatusOK)

	ctrl := http.NewResponseController(w)
	start := time.Now()
	grace, minRate, overall := s.streamBudget(meta.Size)
	overallDeadline := start.Add(overall)
	buf := make([]byte, streamBufSize)
	var sent int64
	for {
		n, readErr := decReader.Read(buf)
		if n > 0 {
			nowTime := time.Now()
			if nowTime.After(overallDeadline) || (sent == 0 && nowTime.After(start.Add(grace))) {
				return
			}
			deadline := minTime(nowTime.Add(chunkTimeout), overallDeadline)
			if sent == 0 {
				deadline = minTime(deadline, start.Add(grace))
			}
			_ = ctrl.SetWriteDeadline(deadline)
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			sent += int64(n)
			if elapsed := time.Since(start); elapsed > grace && float64(sent) < elapsed.Seconds()*float64(minRate) {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}

func (s *Server) handlePostObject(w http.ResponseWriter, r *http.Request) {
	s.handleWriteObject(w, r, false)
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request) {
	s.handleWriteObject(w, r, true)
}

func (s *Server) handleWriteObject(w http.ResponseWriter, r *http.Request, isPut bool) {
	ns := r.PathValue("ns")
	nsCfg, ok := s.cfg.Namespaces[ns]
	if !ok {
		http.Error(w, "namespace not found", http.StatusNotFound)
		return
	}
	if isPut && !nsCfg.AllowPut {
		http.Error(w, "PUT not allowed in namespace", http.StatusMethodNotAllowed)
		return
	}

	lookupKey, err := wire.DecodeStrictKey32(r.Header.Get(wire.HeaderKey))
	if err != nil {
		http.Error(w, "invalid X-KV-Key", http.StatusBadRequest)
		return
	}
	ttlSec, err := wire.ParseTTL(r.Header.Get(wire.HeaderTTL), nsCfg.MinTTLSec, nsCfg.MaxTTLSec)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var hasDeleteHash bool
	var deleteHash [32]byte
	if rawDH := r.Header.Get(wire.HeaderDeleteHash); rawDH != "" {
		deleteHash, err = wire.DecodeStrictKey32(rawDH)
		if err != nil {
			http.Error(w, "invalid X-KV-Delete-Hash", http.StatusBadRequest)
			return
		}
		hasDeleteHash = true
	} else if nsCfg.RequireDeleteHash {
		http.Error(w, "X-KV-Delete-Hash is required", http.StatusBadRequest)
		return
	}

	var deleteToken *[32]byte
	if isPut {
		if rawDT := r.Header.Get(wire.HeaderDeleteToken); rawDT != "" {
			dt, err := wire.DecodeStrictKey32(rawDT)
			if err != nil {
				http.Error(w, "invalid X-KV-Delete-Token", http.StatusBadRequest)
				return
			}
			deleteToken = &dt
		}
	}

	if r.ContentLength < 0 {
		http.Error(w, "Content-Length required", http.StatusLengthRequired)
		return
	}

	now := s.nowFunc()
	maxAllowed := nsCfg.MaxObjectBytes
	var bypassRemaining *int64
	var bypassSpentToken string
	var refundBypass bool
	defer func() {
		if bypassSpentToken != "" && refundBypass {
			s.bypass.Refund(bypassSpentToken)
		}
	}()

	var (
		hasPoW    bool
		powOp     byte
		powTS     int64
		replayKey uint64
	)

	if bypassToken := r.Header.Get(wire.HeaderBypass); bypassToken != "" {
		rem, err := s.bypass.Spend(bypassToken, false, now)
		if err != nil {
			http.Error(w, ErrBypassInvalid.Error(), http.StatusForbidden)
			return
		}
		bypassSpentToken = bypassToken
		bypassRemaining = &rem
	} else {
		proof, err := wire.ParsePoWHeader(r.Header.Get(wire.HeaderPoW))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		op := wire.PoWOpPost
		if isPut {
			op = wire.PoWOpPut
		}
		reqBits, err := crypto.RequiredPoWBits(nsCfg, s.cfg.OPRFPoWBits, op, proof.SizeBucket)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		digest, err := crypto.VerifyPoW(crypto.NSHash(ns), op, lookupKey, crypto.InstanceHash(s.cfg.InstanceID), s.powEpochTokens(now), proof, reqBits, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		powOp = op
		powTS = proof.TimestampSec
		replayKey = crypto.ReplayKey(digest)
		if err := s.replay.Check(powTS, powOp, ns, replayKey, now); err != nil {
			s.writeReplayError(w, err)
			return
		}
		hasPoW = true
		if bucketMax := int64(1) << proof.SizeBucket; bucketMax < maxAllowed {
			maxAllowed = bucketMax
		}
	}

	// Reject oversized Content-Length before acquiring writeSem, inserting replay, or reserving quota.
	if r.ContentLength > maxAllowed {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	dbKey := crypto.DBKey(s.secrets.ServerPepper, ns, lookupKey)

	ip := s.clientIP(r)
	if !s.ipWrites.Acquire(ip) {
		refundBypass = true
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.ipWrites.Release(ip)

	select {
	case s.writeSem <- struct{}{}:
		defer func() { <-s.writeSem }()
	default:
		refundBypass = true
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	if hasPoW {
		if err := s.replay.CheckAndInsert(powTS, powOp, ns, replayKey, now); err != nil {
			s.writeReplayError(w, err)
			return
		}
	}

	res, err := s.store.Reserve(r.Context(), ns, dbKey, r.ContentLength, isPut, deleteToken)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, store.ErrForbidden):
			http.Error(w, "invalid or missing X-KV-Delete-Token", http.StatusForbidden)
		case errors.Is(err, store.ErrInsufficientStorage):
			refundBypass = true
			http.Error(w, err.Error(), http.StatusInsufficientStorage)
		default:
			refundBypass = true
			http.Error(w, "storage error", http.StatusInternalServerError)
		}
		return
	}

	blobFile, blobRelPath, err := s.store.OpenBlobWriter(ns, res.FileID)
	if err != nil {
		refundBypass = true
		s.store.Abort(r.Context(), res)
		http.Error(w, "failed to open blob", http.StatusInternalServerError)
		return
	}

	var writeSalt [16]byte
	var sseIV [16]byte
	if _, err := rand.Read(writeSalt[:]); err != nil {
		refundBypass = true
		_ = blobFile.Close()
		s.store.Abort(r.Context(), res)
		http.Error(w, "rng error", http.StatusInternalServerError)
		return
	}
	if _, err := rand.Read(sseIV[:]); err != nil {
		refundBypass = true
		_ = blobFile.Close()
		s.store.Abort(r.Context(), res)
		http.Error(w, "rng error", http.StatusInternalServerError)
		return
	}

	sseHdr := crypto.BuildSSEHeader(writeSalt, sseIV)
	if _, err := blobFile.Write(sseHdr[:]); err != nil {
		refundBypass = true
		_ = blobFile.Close()
		s.store.Abort(r.Context(), res)
		http.Error(w, "write header failed", http.StatusInternalServerError)
		return
	}

	objKey, err := crypto.DeriveSSEKey(s.secrets.SSEMasterKey, writeSalt, ns, lookupKey)
	if err != nil {
		refundBypass = true
		_ = blobFile.Close()
		s.store.Abort(r.Context(), res)
		http.Error(w, "key derivation failed", http.StatusInternalServerError)
		return
	}

	limitedBody := http.MaxBytesReader(w, r.Body, r.ContentLength)
	encReader, err := crypto.NewSSEStreamReader(limitedBody, objKey, sseIV)
	if err != nil {
		refundBypass = true
		_ = blobFile.Close()
		s.store.Abort(r.Context(), res)
		http.Error(w, "stream cipher error", http.StatusInternalServerError)
		return
	}

	ctrl := http.NewResponseController(w)
	start := time.Now()
	grace, minRate, overall := s.streamBudget(r.ContentLength)
	overallDeadline := start.Add(overall)
	buf := make([]byte, streamBufSize)
	var written int64
	for {
		nowTime := time.Now()
		if nowTime.After(overallDeadline) || (written == 0 && nowTime.After(start.Add(grace))) {
			_ = blobFile.Close()
			s.store.Abort(r.Context(), res)
			http.Error(w, "request timeout", http.StatusRequestTimeout)
			return
		}
		deadline := minTime(nowTime.Add(chunkTimeout), overallDeadline)
		if written == 0 {
			deadline = minTime(deadline, start.Add(grace))
		}
		_ = ctrl.SetReadDeadline(deadline)
		n, readErr := encReader.Read(buf)
		if n > 0 {
			if _, writeErr := blobFile.Write(buf[:n]); writeErr != nil {
				refundBypass = true
				_ = blobFile.Close()
				s.store.Abort(r.Context(), res)
				http.Error(w, "write failed", http.StatusInternalServerError)
				return
			}
			written += int64(n)
			if elapsed := time.Since(start); elapsed > grace && float64(written) < elapsed.Seconds()*float64(minRate) {
				_ = blobFile.Close()
				s.store.Abort(r.Context(), res)
				http.Error(w, "request timeout", http.StatusRequestTimeout)
				return
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = blobFile.Close()
			s.store.Abort(r.Context(), res)
			var maxBytesErr *http.MaxBytesError
			if errors.As(readErr, &maxBytesErr) {
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
	}

	if s.cfg.PersistMode == config.PersistDurable {
		if err := blobFile.Sync(); err != nil {
			refundBypass = true
			_ = blobFile.Close()
			s.store.Abort(r.Context(), res)
			http.Error(w, "sync failed", http.StatusInternalServerError)
			return
		}
	}
	if err := blobFile.Close(); err != nil {
		refundBypass = true
		s.store.Abort(r.Context(), res)
		http.Error(w, "close failed", http.StatusInternalServerError)
		return
	}

	expiresAt := s.nowFunc() + ttlSec
	putRes, err := s.store.Commit(r.Context(), res, store.ObjectMeta{
		Size:          written,
		ExpiresAt:     expiresAt,
		HasDeleteHash: hasDeleteHash,
		DeleteHash:    deleteHash,
	}, blobRelPath)
	if err != nil {
		s.store.Abort(r.Context(), res)
		if errors.Is(err, store.ErrConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		refundBypass = true
		http.Error(w, "commit failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set(wire.HeaderExpiresAt, strconv.FormatInt(putRes.ExpiresAt, 10))
	if bypassRemaining != nil {
		w.Header().Set(wire.HeaderBypassRemaining, strconv.FormatInt(*bypassRemaining, 10))
	}
	if putRes.Created {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	nsCfg, ok := s.cfg.Namespaces[ns]
	if !ok {
		http.Error(w, "namespace not found", http.StatusNotFound)
		return
	}

	lookupKey, err := wire.DecodeStrictKey32(r.Header.Get(wire.HeaderKey))
	if err != nil {
		http.Error(w, "invalid X-KV-Key", http.StatusBadRequest)
		return
	}

	var deleteToken *[32]byte
	if rawDT := r.Header.Get(wire.HeaderDeleteToken); rawDT != "" {
		dt, err := wire.DecodeStrictKey32(rawDT)
		if err != nil {
			http.Error(w, "invalid X-KV-Delete-Token", http.StatusBadRequest)
			return
		}
		deleteToken = &dt
	}

	now := s.nowFunc()
	var bypassSpentToken string
	if bypassToken := r.Header.Get(wire.HeaderBypass); bypassToken != "" {
		rem, err := s.bypass.Spend(bypassToken, true, now)
		if err != nil {
			http.Error(w, ErrBypassInvalid.Error(), http.StatusForbidden)
			return
		}
		bypassSpentToken = bypassToken
		w.Header().Set(wire.HeaderBypassRemaining, strconv.FormatInt(rem, 10))
	} else {
		proof, err := wire.ParsePoWHeader(r.Header.Get(wire.HeaderPoW))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reqBits, err := crypto.RequiredPoWBits(nsCfg, s.cfg.OPRFPoWBits, wire.PoWOpDelete, proof.SizeBucket)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		digest, err := crypto.VerifyPoW(crypto.NSHash(ns), wire.PoWOpDelete, lookupKey, crypto.InstanceHash(s.cfg.InstanceID), s.powEpochTokens(now), proof, reqBits, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := s.replay.CheckAndInsert(proof.TimestampSec, wire.PoWOpDelete, ns, crypto.ReplayKey(digest), now); err != nil {
			s.writeReplayError(w, err)
			return
		}
	}

	dbKey := crypto.DBKey(s.secrets.ServerPepper, ns, lookupKey)
	if err := s.store.Delete(r.Context(), ns, dbKey, deleteToken); err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrForbidden) {
		if bypassSpentToken != "" {
			s.bypass.Refund(bypassSpentToken)
			w.Header().Del(wire.HeaderBypassRemaining)
		}
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) streamBudget(maxBytes int64) (grace time.Duration, minRate int64, overall time.Duration) {
	grace = s.streamGrace
	if grace <= 0 {
		grace = streamGrace
	}
	minRate = s.streamMinRate
	if minRate <= 0 {
		minRate = streamMinRate
	}
	extraSec := maxBytes / minRate
	overall = grace + time.Duration(extraSec)*time.Second
	if overall > maxStreamDuration {
		overall = maxStreamDuration
	}
	return grace, minRate, overall
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Server) powEpochTokens(now int64) [][wire.PoWEpochBytes]byte {
	return crypto.CandidatePoWEpochTokens(s.secrets.ServerPepper, s.cfg.InstanceID, now)
}

func (s *Server) writeReplayError(w http.ResponseWriter, err error) {
	if errors.Is(err, crypto.ErrReplayMapFull) {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	http.Error(w, err.Error(), http.StatusForbidden)
}

func jitteredRoundedTime(now int64) int64 {
	var b [1]byte
	const limit = 253 // 23 * 11, uniform mod 11 on [0..252]
	for {
		_, _ = rand.Read(b[:])
		if b[0] < limit {
			break
		}
	}
	jitter := int64(int(b[0])%(2*serverJitter+1)) - serverJitter
	t := now + jitter
	return ((t + serverTimeStep/2) / serverTimeStep) * serverTimeStep
}
