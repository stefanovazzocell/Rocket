// Package crypto provides server-side cryptographic primitives (Blind RSA-3072 OPRF,
// DBKey HMAC, SSE-CTR stream encryption, and Hashcash PoW verification with replay protection).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/wire"
)

const (
	oprfFdhBytes          = 400
	coprimeChallenges     = 9
	replayBucketCap       = 100000
	replayGet404BucketCap = 10000
	powWindowPastSec      = 300
	powWindowFutSec       = 30
)

var (
	ErrInvalidBlindedInput = errors.New("invalid blinded OPRF input")
	ErrOPRFFaultCheck      = errors.New("OPRF CRT fault check failed")
	ErrInvalidSSEHeader    = errors.New("invalid SSE header")
	ErrPoWExpired          = errors.New("PoW timestamp outside valid window")
	ErrPoWInsufficient     = errors.New("PoW does not meet required difficulty")
	ErrPoWInvalidBucket    = errors.New("invalid PoW size_bucket for operation")
	ErrPoWReplayed         = errors.New("PoW proof already used")
	ErrReplayMapFull       = errors.New("PoW replay map capacity exceeded")
)

var (
	bigOne = big.NewInt(1)
	bigTwo = big.NewInt(2)
)

// OPRFServer evaluates Blind RSA-3072 OPRF requests and provides public params.
type OPRFServer struct {
	key          *rsa.PrivateKey
	nBytes       [wire.OPRFKeyBytes]byte
	nB64         string
	keyID        string
	phiN         *big.Int
	eBig         *big.Int
	nMinus1      *big.Int
	nMinus3      *big.Int
	coprimeProof [coprimeChallenges]string
}

// NewOPRFServer validates key and precomputes the 9-challenge Fiat-Shamir coprimality proof.
func NewOPRFServer(key *rsa.PrivateKey) (*OPRFServer, error) {
	if err := config.ValidateOPRFKey(key); err != nil {
		return nil, err
	}
	if key.N.Bit(0) != 1 {
		return nil, errors.New("RSA modulus must be odd")
	}

	var nBytes [wire.OPRFKeyBytes]byte
	key.N.FillBytes(nBytes[:])

	sum := sha256.Sum256(nBytes[:])
	keyID := hex.EncodeToString(sum[:8])

	phiN := big.NewInt(1)
	for _, p := range key.Primes {
		pMinus1 := new(big.Int).Sub(p, bigOne)
		phiN.Mul(phiN, pMinus1)
	}

	srv := &OPRFServer{
		key:     key,
		nBytes:  nBytes,
		nB64:    base64.RawURLEncoding.EncodeToString(nBytes[:]),
		keyID:   keyID,
		phiN:    phiN,
		eBig:    big.NewInt(int64(key.E)),
		nMinus1: new(big.Int).Sub(key.N, bigOne),
		nMinus3: new(big.Int).Sub(key.N, big.NewInt(3)),
	}

	var buf [wire.OPRFKeyBytes]byte
	for j := 0; j < coprimeChallenges; j++ {
		fdhBytes, err := hkdf.Key(sha256.New, nBytes[:], []byte("rocket-v6-coprime"), string([]byte{byte(j)}), oprfFdhBytes)
		if err != nil {
			return nil, fmt.Errorf("derive coprime challenge %d: %w", j, err)
		}
		x := new(big.Int).SetBytes(fdhBytes)
		x.Mod(x, key.N)
		y := new(big.Int).Exp(x, key.D, key.N)
		y.FillBytes(buf[:])
		srv.coprimeProof[j] = base64.RawURLEncoding.EncodeToString(buf[:])
	}

	return srv, nil
}

// KeyID returns the 16-char hex identifier for the RSA modulus.
func (s *OPRFServer) KeyID() string { return s.keyID }

// NB64 returns the 512-char unpadded base64url encoding of the 384-byte modulus N.
func (s *OPRFServer) NB64() string { return s.nB64 }

// E returns the RSA public exponent (65537).
func (s *OPRFServer) E() int { return s.key.E }

// CoprimeProof returns the 9-challenge Fiat-Shamir coprimality proof strings.
func (s *OPRFServer) CoprimeProof() []string {
	out := make([]string, coprimeChallenges)
	copy(out, s.coprimeProof[:])
	return out
}

// ValidateBlindedInput verifies that 1 < OS2IP(blinded) < N - 1.
func (s *OPRFServer) ValidateBlindedInput(blinded [wire.OPRFKeyBytes]byte) error {
	b := new(big.Int).SetBytes(blinded[:])
	if b.Cmp(bigOne) <= 0 || b.Cmp(s.nMinus1) >= 0 {
		return ErrInvalidBlindedInput
	}
	return nil
}

// Evaluate computes s_blind = (b^d) mod N using base blinding, exponent blinding,
// and a CRT fault-attack check.
func (s *OPRFServer) Evaluate(blinded [wire.OPRFKeyBytes]byte) ([wire.OPRFKeyBytes]byte, error) {
	var out [wire.OPRFKeyBytes]byte
	b := new(big.Int).SetBytes(blinded[:])
	if b.Cmp(bigOne) <= 0 || b.Cmp(s.nMinus1) >= 0 {
		return out, ErrInvalidBlindedInput
	}

	k, kInv, err := s.sampleCoprimeBlinder()
	if err != nil {
		return out, err
	}

	jVal, err := samplePositiveUint64()
	if err != nil {
		return out, err
	}

	// d_blind = d + j * phi(N)
	dBlind := new(big.Int).SetUint64(jVal)
	dBlind.Mul(dBlind, s.phiN)
	dBlind.Add(dBlind, s.key.D)

	// b_blind = (b * k^e) mod N
	kPowE := new(big.Int).Exp(k, s.eBig, s.key.N)
	bBlind := new(big.Int).Mul(b, kPowE)
	bBlind.Mod(bBlind, s.key.N)

	// s_k = b_blind^d_blind mod N
	sK := new(big.Int).Exp(bBlind, dBlind, s.key.N)

	// CRT fault check: require (s_k^e mod N) == b_blind
	check := new(big.Int).Exp(sK, s.eBig, s.key.N)
	if check.Cmp(bBlind) != 0 {
		return out, ErrOPRFFaultCheck
	}

	// s_blind = (s_k * k^-1) mod N
	sBlind := new(big.Int).Mul(sK, kInv)
	sBlind.Mod(sBlind, s.key.N)
	sBlind.FillBytes(out[:])
	return out, nil
}

func (s *OPRFServer) sampleCoprimeBlinder() (k, kInv *big.Int, err error) {
	for {
		r, err := rand.Int(rand.Reader, s.nMinus3)
		if err != nil {
			return nil, nil, err
		}
		k = new(big.Int).Add(r, bigTwo) // [2, N-2]
		kInv = new(big.Int).ModInverse(k, s.key.N)
		if kInv != nil {
			return k, kInv, nil
		}
	}
}

func samplePositiveUint64() (uint64, error) {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(buf[:])
		if v != 0 {
			return v, nil
		}
	}
}

// DBKey computes HMAC-SHA256(server_pepper, ns || 0x00 || lookup_key).
func DBKey(serverPepper [32]byte, ns string, lookupKey [32]byte) [32]byte {
	mac := hmac.New(sha256.New, serverPepper[:])
	mac.Write([]byte(ns))
	mac.Write([]byte{0x00})
	mac.Write(lookupKey[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// PepperDeleteHash computes HMAC-SHA256(server_pepper, "rocket-v6-delhash:" || UTF8(ns) || 0x00 || clientDeleteHash[32]).
func PepperDeleteHash(serverPepper [32]byte, ns string, clientDeleteHash [32]byte) [32]byte {
	mac := hmac.New(sha256.New, serverPepper[:])
	mac.Write([]byte("rocket-v6-delhash:"))
	mac.Write([]byte(ns))
	mac.Write([]byte{0x00})
	mac.Write(clientDeleteHash[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// DeriveSSEKey derives the per-object AES-256-CTR key via HKDF-SHA256.
func DeriveSSEKey(masterKey [32]byte, writeSalt [16]byte, ns string, lookupKey [32]byte) ([32]byte, error) {
	var out [32]byte
	info := make([]byte, 0, len("rocket-v6-sse:")+len(ns)+1+len(lookupKey))
	info = append(info, "rocket-v6-sse:"...)
	info = append(info, ns...)
	info = append(info, 0x00)
	info = append(info, lookupKey[:]...)

	derived, err := hkdf.Key(sha256.New, masterKey[:], writeSalt[:], string(info), 32)
	if err != nil {
		return out, err
	}
	copy(out[:], derived)
	return out, nil
}

// BuildSSEHeader formats the 36-byte SSE header: "R6" || 0x06 || 0x00 || write_salt[16] || sse_iv[16].
func BuildSSEHeader(writeSalt [16]byte, sseIV [16]byte) [wire.SSEHeaderBytes]byte {
	var hdr [wire.SSEHeaderBytes]byte
	hdr[0] = wire.SSEMagic[0]
	hdr[1] = wire.SSEMagic[1]
	hdr[2] = wire.SSEVersion
	hdr[3] = 0x00
	copy(hdr[4:20], writeSalt[:])
	copy(hdr[20:36], sseIV[:])
	return hdr
}

// ParseSSEHeader validates and extracts write_salt and sse_iv from a 36-byte SSE header.
func ParseSSEHeader(hdr [wire.SSEHeaderBytes]byte) (writeSalt [16]byte, sseIV [16]byte, err error) {
	if hdr[0] != wire.SSEMagic[0] || hdr[1] != wire.SSEMagic[1] || hdr[2] != wire.SSEVersion || hdr[3] != 0x00 {
		return writeSalt, sseIV, ErrInvalidSSEHeader
	}
	copy(writeSalt[:], hdr[4:20])
	copy(sseIV[:], hdr[20:36])
	return writeSalt, sseIV, nil
}

// NewSSEStreamReader wraps r with AES-256-CTR encryption/decryption.
func NewSSEStreamReader(r io.Reader, objKey [32]byte, sseIV [16]byte) (io.Reader, error) {
	block, err := aes.NewCipher(objKey[:])
	if err != nil {
		return nil, err
	}
	stream := cipher.NewCTR(block, sseIV[:])
	return cipher.StreamReader{S: stream, R: r}, nil
}

// NSHash returns SHA-256(ns)[0:8].
func NSHash(ns string) [8]byte {
	sum := sha256.Sum256([]byte(ns))
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

// InstanceHash returns SHA-256(UTF8(instanceID))[0:8].
func InstanceHash(instanceID string) [8]byte {
	sum := sha256.Sum256([]byte(instanceID))
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

// PoWEpoch returns floor(ts / 300) for the given Unix timestamp.
func PoWEpoch(ts int64) int64 {
	return floorDiv(ts, wire.PoWEpochStepSec)
}

// PoWEpochToken computes HMAC-SHA256(serverPepper, "rocket-v6-pow-epoch:" || UTF8(instanceID) || 0x00 || uint64be(epoch))[0:16].
func PoWEpochToken(serverPepper [32]byte, instanceID string, epoch int64) [wire.PoWEpochBytes]byte {
	mac := hmac.New(sha256.New, serverPepper[:])
	mac.Write([]byte("rocket-v6-pow-epoch:"))
	mac.Write([]byte(instanceID))
	mac.Write([]byte{0x00})
	var epochBuf [8]byte
	binary.BigEndian.PutUint64(epochBuf[:], uint64(epoch))
	mac.Write(epochBuf[:])
	var out [wire.PoWEpochBytes]byte
	copy(out[:], mac.Sum(nil)[:wire.PoWEpochBytes])
	return out
}

// CandidatePoWEpochTokens returns the valid epoch tokens at verification time now:
// cur, cur-1, and cur+1 when now + powWindowFutSec >= (cur+1)*PoWEpochStepSec.
func CandidatePoWEpochTokens(serverPepper [32]byte, instanceID string, now int64) [][wire.PoWEpochBytes]byte {
	cur := PoWEpoch(now)
	tokens := make([][wire.PoWEpochBytes]byte, 0, 3)
	tokens = append(tokens, PoWEpochToken(serverPepper, instanceID, cur))
	tokens = append(tokens, PoWEpochToken(serverPepper, instanceID, cur-1))
	if now+powWindowFutSec >= (cur+1)*wire.PoWEpochStepSec {
		tokens = append(tokens, PoWEpochToken(serverPepper, instanceID, cur+1))
	}
	return tokens
}

func isValidPoWOp(op byte) bool {
	switch op {
	case wire.PoWOpOPRF, wire.PoWOpGet, wire.PoWOpPost, wire.PoWOpPut, wire.PoWOpDelete:
		return true
	default:
		return false
	}
}

// RequiredPoWBits computes the required Hashcash leading zero bits for an operation.
func RequiredPoWBits(nsCfg config.NamespaceConfig, oprfBits int, op byte, sizeBucket int) (int, error) {
	if !isValidPoWOp(op) {
		return 0, fmt.Errorf("unknown PoW op %q", op)
	}
	if sizeBucket < wire.MinSizeBucket || sizeBucket > wire.MaxSizeBucket {
		return 0, ErrPoWInvalidBucket
	}
	var bits int
	switch op {
	case wire.PoWOpOPRF:
		bits = oprfBits
	case wire.PoWOpGet:
		bits = nsCfg.PoW.GetBits
	case wire.PoWOpPost:
		if nsCfg.PoW.PostBaseBits < 0 || nsCfg.PoW.PostSizeStepBits < 0 {
			return 0, errors.New("negative PoW difficulty")
		}
		extra := 0
		if sizeBucket > 18 {
			extra = ((sizeBucket - 18) / 2) * nsCfg.PoW.PostSizeStepBits
		}
		bits = nsCfg.PoW.PostBaseBits + extra
	case wire.PoWOpPut:
		postBits, err := RequiredPoWBits(nsCfg, oprfBits, wire.PoWOpPost, sizeBucket)
		if err != nil {
			return 0, err
		}
		if nsCfg.PoW.DeleteBits < 0 {
			return 0, errors.New("negative PoW difficulty")
		}
		if nsCfg.PoW.DeleteBits > postBits {
			bits = nsCfg.PoW.DeleteBits
		} else {
			bits = postBits
		}
	case wire.PoWOpDelete:
		bits = nsCfg.PoW.DeleteBits
	}
	if bits < 0 {
		return 0, errors.New("negative PoW difficulty")
	}
	return bits, nil
}

// VerifyPoW checks the timestamp window, size bucket rule, and SHA-256 leading zero bits
// against any of the candidate epochTokens, returning the matching digest for ReplayKey.
func VerifyPoW(nsHash [8]byte, op byte, keySlot [32]byte, instanceHash [8]byte, epochTokens [][wire.PoWEpochBytes]byte, proof wire.PoWProof, requiredBits int, now int64) ([32]byte, error) {
	var digest [32]byte
	if !isValidPoWOp(op) {
		return digest, fmt.Errorf("unknown PoW op %q", op)
	}
	if requiredBits < 0 {
		return digest, errors.New("requiredBits cannot be negative")
	}
	if len(epochTokens) == 0 {
		return digest, errors.New("no candidate PoW epoch tokens")
	}
	if proof.SizeBucket < wire.MinSizeBucket || proof.SizeBucket > wire.MaxSizeBucket {
		return digest, ErrPoWInvalidBucket
	}
	if proof.TimestampSec < now-powWindowPastSec || proof.TimestampSec > now+powWindowFutSec {
		return digest, ErrPoWExpired
	}
	if op == wire.PoWOpGet || op == wire.PoWOpDelete || op == wire.PoWOpOPRF {
		if proof.SizeBucket != wire.DefaultSmallBucket {
			return digest, ErrPoWInvalidBucket
		}
	}

	var input [wire.PoWInputLen]byte
	for _, tok := range epochTokens {
		wire.PackPoWInput(&input, nsHash, op, keySlot, uint64(proof.TimestampSec), uint8(proof.SizeBucket), instanceHash, tok, proof.Nonce)
		d := sha256.Sum256(input[:])
		if HasLeadingZeroBits(d, requiredBits) {
			return d, nil
		}
	}
	return digest, ErrPoWInsufficient
}

// HasLeadingZeroBits reports whether digest starts with at least bits zero bits.
func HasLeadingZeroBits(digest [32]byte, bits int) bool {
	if bits <= 0 {
		return true
	}
	if bits > 256 {
		return false
	}
	fullBytes := bits / 8
	for i := 0; i < fullBytes; i++ {
		if digest[i] != 0 {
			return false
		}
	}
	rem := bits % 8
	if rem > 0 {
		mask := byte(0xFF << (8 - rem))
		if digest[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

// ReplayKey extracts uint64(H[24:32]) from a valid PoW digest.
func ReplayKey(digest [32]byte) uint64 {
	return binary.BigEndian.Uint64(digest[24:32])
}

type replayPartition struct {
	minute int64
	op     byte
	ns     string
}

type replayBucket struct {
	set  map[uint64]struct{}
	ring []uint64
	head int
}

func (b *replayBucket) has(key uint64) bool {
	if b == nil || b.set == nil {
		return false
	}
	_, ok := b.set[key]
	return ok
}

func (b *replayBucket) insertEvicting(key uint64, capacity int) {
	if b.set == nil {
		b.set = make(map[uint64]struct{})
	}
	if len(b.ring) < capacity {
		b.ring = append(b.ring, key)
		b.set[key] = struct{}{}
		return
	}
	old := b.ring[b.head]
	delete(b.set, old)
	b.ring[b.head] = key
	b.head = (b.head + 1) % capacity
	b.set[key] = struct{}{}
}

// ReplayMap tracks seen PoW proofs across 1-minute buckets partitioned by (minute, op, ns)
// covering [now-300, now+30]. All operations degrade gracefully by evicting
// the oldest entry in their bounded per-minute ring rather than returning ErrReplayMapFull.
// When idle, all maps stay nil to minimize memory usage.
type ReplayMap struct {
	mu            sync.Mutex
	buckets       map[replayPartition]*replayBucket
	get404Buckets map[replayPartition]*replayBucket
	bucketCap     int
	get404Cap     int
}

// NewReplayMap creates an empty ReplayMap with nil backing maps.
func NewReplayMap() *ReplayMap {
	return &ReplayMap{
		bucketCap: replayBucketCap,
		get404Cap: replayGet404BucketCap,
	}
}

func (r *ReplayMap) capLimit() int {
	if r.bucketCap <= 0 {
		return replayBucketCap
	}
	return r.bucketCap
}

func (r *ReplayMap) get404CapLimit() int {
	if r.get404Cap <= 0 {
		return replayGet404BucketCap
	}
	return r.get404Cap
}

func isEvictingPoWOp(op byte) bool {
	return op == wire.PoWOpOPRF || op == wire.PoWOpGet || op == wire.PoWOpPost || op == wire.PoWOpPut || op == wire.PoWOpDelete
}

// Check verifies that key has not been seen in its (minute, op, ns) partition and,
// for non-evicting operations, that the partition has capacity.
func (r *ReplayMap) Check(ts int64, op byte, ns string, key uint64, now int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.pruneLocked(now)
	part := replayPartition{minute: floorDiv60(ts), op: op, ns: ns}
	if op == wire.PoWOpGet && r.get404Buckets != nil {
		if b404 := r.get404Buckets[part]; b404.has(key) {
			return ErrPoWReplayed
		}
	}
	if r.buckets == nil {
		return nil
	}
	b := r.buckets[part]
	if b == nil {
		return nil
	}
	if b.has(key) {
		return ErrPoWReplayed
	}
	if !isEvictingPoWOp(op) && len(b.set) >= r.capLimit() {
		return ErrReplayMapFull
	}
	return nil
}

// Insert records key in its (minute, op, ns) partition, returning an error if already seen
// or (for non-GET operations) full.
func (r *ReplayMap) Insert(ts int64, op byte, ns string, key uint64, now int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.insertLocked(ts, op, ns, key, now)
}

// CheckAndInsert atomically checks and records key in its (minute, op, ns) partition.
func (r *ReplayMap) CheckAndInsert(ts int64, op byte, ns string, key uint64, now int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.insertLocked(ts, op, ns, key, now)
}

// CheckAndInsertGet404 atomically checks and records a GET 404 proof in a separate
// bounded per-minute (minute, ns) ring map, evicting the oldest entry at cap and never
// returning ErrReplayMapFull.
func (r *ReplayMap) CheckAndInsertGet404(ts int64, ns string, key uint64, now int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.pruneLocked(now)
	part := replayPartition{minute: floorDiv60(ts), op: wire.PoWOpGet, ns: ns}
	if r.buckets != nil {
		if b := r.buckets[part]; b.has(key) {
			return ErrPoWReplayed
		}
	}
	if r.get404Buckets == nil {
		r.get404Buckets = make(map[replayPartition]*replayBucket)
	}
	b := r.get404Buckets[part]
	if b == nil {
		b = &replayBucket{}
		r.get404Buckets[part] = b
	}
	if b.has(key) {
		return ErrPoWReplayed
	}
	b.insertEvicting(key, r.get404CapLimit())
	return nil
}

func (r *ReplayMap) insertLocked(ts int64, op byte, ns string, key uint64, now int64) error {
	r.pruneLocked(now)
	part := replayPartition{minute: floorDiv60(ts), op: op, ns: ns}
	if op == wire.PoWOpGet && r.get404Buckets != nil {
		if b404 := r.get404Buckets[part]; b404.has(key) {
			return ErrPoWReplayed
		}
	}
	if r.buckets == nil {
		r.buckets = make(map[replayPartition]*replayBucket)
	}
	b := r.buckets[part]
	if b == nil {
		b = &replayBucket{set: make(map[uint64]struct{})}
		r.buckets[part] = b
	}
	if b.has(key) {
		return ErrPoWReplayed
	}
	if isEvictingPoWOp(op) {
		b.insertEvicting(key, r.capLimit())
		return nil
	}
	if len(b.set) >= r.capLimit() {
		return ErrReplayMapFull
	}
	b.set[key] = struct{}{}
	return nil
}

func (r *ReplayMap) pruneLocked(now int64) {
	minMinute := floorDiv60(now - powWindowPastSec)
	if r.buckets != nil {
		for p := range r.buckets {
			if p.minute < minMinute {
				delete(r.buckets, p)
			}
		}
		if len(r.buckets) == 0 {
			r.buckets = nil
		}
	}
	if r.get404Buckets != nil {
		for p := range r.get404Buckets {
			if p.minute < minMinute {
				delete(r.get404Buckets, p)
			}
		}
		if len(r.get404Buckets) == 0 {
			r.get404Buckets = nil
		}
	}
}

func floorDiv(a, d int64) int64 {
	q := a / d
	if a < 0 && a%d != 0 {
		q--
	}
	return q
}

func floorDiv60(ts int64) int64 {
	return floorDiv(ts, 60)
}
