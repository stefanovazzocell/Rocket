package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"math/big"
	"sync"
	"testing"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/wire"
)

var (
	testRSAOnce sync.Once
	testRSAKey  *rsa.PrivateKey
)

func getTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testRSAOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			panic(err)
		}
		testRSAKey = k
	})
	return testRSAKey
}

func TestOPRFCoprimeProofAndEvaluate(t *testing.T) {
	key := getTestRSAKey(t)
	srv, err := NewOPRFServer(key)
	if err != nil {
		t.Fatalf("NewOPRFServer: %v", err)
	}

	nBytes, err := base64.RawURLEncoding.Strict().DecodeString(srv.NB64())
	if err != nil || len(nBytes) != 384 {
		t.Fatalf("bad n_b64: len=%d err=%v", len(nBytes), err)
	}
	N := new(big.Int).SetBytes(nBytes)
	eBig := big.NewInt(int64(srv.E()))

	// Verify 9-challenge Fiat-Shamir coprimality proof.
	proof := srv.CoprimeProof()
	for j, yB64 := range proof {
		yBytes, err := base64.RawURLEncoding.Strict().DecodeString(yB64)
		if err != nil || len(yBytes) != 384 {
			t.Fatalf("bad y_%d: %v", j, err)
		}
		fdh, err := hkdf.Key(sha256.New, nBytes, []byte("rocket-v6-coprime"), string([]byte{byte(j)}), oprfFdhBytes)
		if err != nil {
			t.Fatal(err)
		}
		x := new(big.Int).SetBytes(fdh)
		x.Mod(x, N)
		y := new(big.Int).SetBytes(yBytes)
		lhs := new(big.Int).Exp(y, eBig, N)
		if lhs.Cmp(x) != 0 {
			t.Fatalf("coprime proof %d mismatch", j)
		}
	}

	// Full blind -> evaluate -> unblind -> verify roundtrip.
	h := big.NewInt(123456789)
	r := big.NewInt(987654321)
	rInv := new(big.Int).ModInverse(r, N)
	b := new(big.Int).Mul(h, new(big.Int).Exp(r, eBig, N))
	b.Mod(b, N)

	var bBuf [384]byte
	b.FillBytes(bBuf[:])
	sBlindBytes, err := srv.Evaluate(bBuf)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	sBlind := new(big.Int).SetBytes(sBlindBytes[:])
	s := new(big.Int).Mul(sBlind, rInv)
	s.Mod(s, N)

	if new(big.Int).Exp(s, eBig, N).Cmp(h) != 0 {
		t.Fatal("unblinded OPRF verification failed")
	}

	// Invalid inputs (0, 1) must fail.
	var zero [384]byte
	if _, err := srv.Evaluate(zero); err != ErrInvalidBlindedInput {
		t.Fatalf("expected ErrInvalidBlindedInput for 0, got %v", err)
	}
	zero[383] = 1
	if _, err := srv.Evaluate(zero); err != ErrInvalidBlindedInput {
		t.Fatalf("expected ErrInvalidBlindedInput for 1, got %v", err)
	}
}

func TestSSERoundtrip(t *testing.T) {
	var master [32]byte
	var salt, iv [16]byte
	var lookup [32]byte
	_, _ = rand.Read(master[:])
	_, _ = rand.Read(salt[:])
	_, _ = rand.Read(iv[:])
	_, _ = rand.Read(lookup[:])

	hdr := BuildSSEHeader(salt, iv)
	gotSalt, gotIV, err := ParseSSEHeader(hdr)
	if err != nil || gotSalt != salt || gotIV != iv {
		t.Fatalf("ParseSSEHeader mismatch: %v", err)
	}

	objKey, err := DeriveSSEKey(master, gotSalt, "rocket", lookup)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte("rocket-v6-sse-payload-"), 1024)
	encR, err := NewSSEStreamReader(bytes.NewReader(plaintext), objKey, gotIV)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := io.ReadAll(encR)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext")
	}

	decR, err := NewSSEStreamReader(bytes.NewReader(ciphertext), objKey, gotIV)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := io.ReadAll(decR)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recovered, plaintext) {
		t.Fatal("SSE roundtrip mismatch")
	}
}

func TestPoWAndReplayMap(t *testing.T) {
	nsCfg := config.DefaultRocketNamespace()
	nsCfg.PoW.GetBits = 8
	nsHash := NSHash("rocket")
	instHash := InstanceHash("rkt.one")
	var pepper [32]byte
	pepper[0] = 0x42
	var keySlot [32]byte
	now := int64(1797264000)
	epochs := CandidatePoWEpochTokens(pepper, "rkt.one", now)

	// Solve an 8-bit GET PoW.
	var proof wire.PoWProof
	proof.TimestampSec = now
	proof.SizeBucket = wire.DefaultSmallBucket
	var digest [32]byte
	for nonce := uint64(0); ; nonce++ {
		proof.Nonce = nonce
		d, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHash, epochs, proof, 8, now)
		if err == nil {
			digest = d
			break
		}
	}

	rm := NewReplayMap()
	rk := ReplayKey(digest)
	if err := rm.CheckAndInsert(proof.TimestampSec, wire.PoWOpGet, "rocket", rk, now); err != nil {
		t.Fatalf("first CheckAndInsert: %v", err)
	}
	if err := rm.CheckAndInsert(proof.TimestampSec, wire.PoWOpGet, "rocket", rk, now); err != ErrPoWReplayed {
		t.Fatalf("expected ErrPoWReplayed, got %v", err)
	}

	// Still retained within 300s window (at now+299).
	if err := rm.Check(proof.TimestampSec, wire.PoWOpGet, "rocket", rk, now+299); err != ErrPoWReplayed {
		t.Fatalf("expected proof still retained at now+299, got %v", err)
	}

	// Advancing time past 300s window prunes buckets back to nil.
	if err := rm.Check(now+420, wire.PoWOpGet, "rocket", rk, now+420); err != nil {
		t.Fatalf("Check after prune: %v", err)
	}
	if rm.buckets != nil {
		t.Fatal("expected idle ReplayMap buckets to be nil")
	}
}

func TestReplayMapPartitioningAndGetDegradation(t *testing.T) {
	rm := NewReplayMap()
	rm.bucketCap = 4
	rm.get404Cap = 3
	now := int64(1797264000)

	// Fill GET bucket for "rocket" past cap: must evict oldest and never return ErrReplayMapFull.
	for i := uint64(1); i <= 6; i++ {
		if err := rm.CheckAndInsert(now, wire.PoWOpGet, "rocket", i, now); err != nil {
			t.Fatalf("GET CheckAndInsert(%d): unexpected err %v", i, err)
		}
	}
	// Key 6 is still present (replayed); key 1 was evicted.
	if err := rm.CheckAndInsert(now, wire.PoWOpGet, "rocket", 6, now); err != ErrPoWReplayed {
		t.Fatalf("expected ErrPoWReplayed for recent GET key, got %v", err)
	}
	if err := rm.CheckAndInsert(now, wire.PoWOpGet, "rocket", 1, now); err != nil {
		t.Fatalf("expected evicted GET key 1 to be accepted again, got %v", err)
	}

	// POST, DELETE, PUT, and OPRF all degrade via bounded ring eviction (never ErrReplayMapFull).
	for _, op := range []byte{wire.PoWOpPost, wire.PoWOpDelete, wire.PoWOpPut, wire.PoWOpOPRF} {
		for i := uint64(1); i <= 6; i++ {
			if err := rm.CheckAndInsert(now, op, "rocket", i, now); err != nil {
				t.Fatalf("op=%c CheckAndInsert(%d): unexpected err %v", op, i, err)
			}
		}
		if err := rm.CheckAndInsert(now, op, "rocket", 6, now); err != ErrPoWReplayed {
			t.Fatalf("op=%c expected ErrPoWReplayed for recent key, got %v", op, err)
		}
		if err := rm.CheckAndInsert(now, op, "rocket", 1, now); err != nil {
			t.Fatalf("op=%c expected evicted key 1 to be accepted again, got %v", op, err)
		}
	}
	// Another namespace PUT is unaffected.
	if err := rm.CheckAndInsert(now, wire.PoWOpPut, "other", 1, now); err != nil {
		t.Fatalf("PUT in other namespace starved: %v", err)
	}

	// GET 404 proofs tracked in separate bounded ring, rejecting replay and evicting oldest.
	if err := rm.CheckAndInsertGet404(now, "rocket", 100, now); err != nil {
		t.Fatalf("first Get404: %v", err)
	}
	if err := rm.CheckAndInsertGet404(now, "rocket", 100, now); err != ErrPoWReplayed {
		t.Fatalf("expected ErrPoWReplayed on 404 replay, got %v", err)
	}
	// Cross-replay from 404 to live GET must also be rejected.
	if err := rm.CheckAndInsert(now, wire.PoWOpGet, "rocket", 100, now); err != ErrPoWReplayed {
		t.Fatalf("expected ErrPoWReplayed on 404->live cross-replay, got %v", err)
	}
	for i := uint64(101); i <= 105; i++ {
		if err := rm.CheckAndInsertGet404(now, "rocket", i, now); err != nil {
			t.Fatalf("Get404(%d) should evict without ErrReplayMapFull, got %v", i, err)
		}
	}

	// Prune clears both live and 404 maps (past 300s window).
	if err := rm.Check(now+420, wire.PoWOpGet, "rocket", 105, now+420); err != nil {
		t.Fatalf("Check after prune: %v", err)
	}
	if rm.buckets != nil || rm.get404Buckets != nil {
		t.Fatal("expected both replay maps to be nil after pruning")
	}
}

func TestPoWDefensiveBounds(t *testing.T) {
	nsCfg := config.DefaultRocketNamespace()
	nsHash := NSHash("rocket")
	instHash := InstanceHash("rkt.one")
	var pepper [32]byte
	var keySlot [32]byte
	now := int64(1797264000)
	epochs := CandidatePoWEpochTokens(pepper, "rkt.one", now)

	if _, err := RequiredPoWBits(nsCfg, 0, 'X', 10); err == nil {
		t.Fatal("expected error for invalid op in RequiredPoWBits")
	}
	if _, err := RequiredPoWBits(nsCfg, 0, wire.PoWOpPost, 9); err == nil {
		t.Fatal("expected error for sizeBucket < MinSizeBucket")
	}
	if _, err := RequiredPoWBits(nsCfg, 0, wire.PoWOpPost, 28); err == nil {
		t.Fatal("expected error for sizeBucket > MaxSizeBucket")
	}

	validProof := wire.PoWProof{TimestampSec: now, SizeBucket: 10, Nonce: 0}
	if _, err := VerifyPoW(nsHash, 'X', keySlot, instHash, epochs, validProof, 0, now); err == nil {
		t.Fatal("expected error for invalid op in VerifyPoW")
	}
	if _, err := VerifyPoW(nsHash, wire.PoWOpPost, keySlot, instHash, epochs, validProof, -1, now); err == nil {
		t.Fatal("expected error for negative requiredBits in VerifyPoW")
	}
	if _, err := VerifyPoW(nsHash, wire.PoWOpPost, keySlot, instHash, nil, validProof, 0, now); err == nil {
		t.Fatal("expected error for empty epochTokens in VerifyPoW")
	}
	badBucket := wire.PoWProof{TimestampSec: now, SizeBucket: 99, Nonce: 0}
	if _, err := VerifyPoW(nsHash, wire.PoWOpPost, keySlot, instHash, epochs, badBucket, 0, now); err != ErrPoWInvalidBucket {
		t.Fatalf("expected ErrPoWInvalidBucket, got %v", err)
	}
}

func TestPoWEpochTokenAndInstanceBinding(t *testing.T) {
	var pepper, otherPepper [32]byte
	pepper[0] = 0x11
	otherPepper[0] = 0x22
	nsHash := NSHash("rocket")
	instA := "rkt.one"
	instB := "other.example"
	instHashA := InstanceHash(instA)
	instHashB := InstanceHash(instB)
	var keySlot [32]byte
	keySlot[0] = 0x77

	// Epoch boundary: 1797264000 is divisible by 300 (epoch 5990880).
	base := int64(1797264000)
	if base%wire.PoWEpochStepSec != 0 {
		t.Fatalf("test base %d not aligned to 300s", base)
	}
	// Floor division check on negative timestamps.
	if PoWEpoch(-1) != -1 || PoWEpoch(-300) != -1 || PoWEpoch(-301) != -2 {
		t.Fatalf("unexpected negative PoWEpoch: -1->%d -300->%d -301->%d", PoWEpoch(-1), PoWEpoch(-300), PoWEpoch(-301))
	}

	solveWith := func(ts int64, instHash [8]byte, tok [wire.PoWEpochBytes]byte, bits int) wire.PoWProof {
		for nonce := uint64(0); ; nonce++ {
			p := wire.PoWProof{TimestampSec: ts, SizeBucket: 10, Nonce: nonce}
			if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHash, [][wire.PoWEpochBytes]byte{tok}, p, bits, ts); err == nil {
				return p
			}
		}
	}

	// 1. Solve at end of epoch cur-1 (base - 10s), verify at base + 250s (within 300s window, previous epoch accepted).
	prevEpoch := PoWEpoch(base - 10)
	prevTok := PoWEpochToken(pepper, instA, prevEpoch)
	proofPrev := solveWith(base-10, instHashA, prevTok, 10)

	nowAfterRoll := base + 250 // diff = 260s <= 300s
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashA, CandidatePoWEpochTokens(pepper, instA, nowAfterRoll), proofPrev, 10, nowAfterRoll); err != nil {
		t.Fatalf("expected previous-epoch proof within 300s window to succeed, got %v", err)
	}

	// 2. Cross-instance rejection (same pepper, different instance_id).
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashB, CandidatePoWEpochTokens(pepper, instB, nowAfterRoll), proofPrev, 10, nowAfterRoll); err != ErrPoWInsufficient {
		t.Fatalf("expected ErrPoWInsufficient for cross-instance proof, got %v", err)
	}

	// 3. Wrong-epoch / wrong-pepper rejection.
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashA, CandidatePoWEpochTokens(otherPepper, instA, nowAfterRoll), proofPrev, 10, nowAfterRoll); err != ErrPoWInsufficient {
		t.Fatalf("expected ErrPoWInsufficient for wrong-epoch token, got %v", err)
	}
	staleEpochTok := PoWEpochToken(pepper, instA, PoWEpoch(base)-2)
	proofStaleEpoch := solveWith(base, instHashA, staleEpochTok, 10)
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashA, CandidatePoWEpochTokens(pepper, instA, base+10), proofStaleEpoch, 10, base+10); err != ErrPoWInsufficient {
		t.Fatalf("expected ErrPoWInsufficient for cur-2 epoch token, got %v", err)
	}

	// 4. >300s expiry rejection (base - 10 verified at base + 291 -> 301s old -> ErrPoWExpired).
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashA, CandidatePoWEpochTokens(pepper, instA, base+291), proofPrev, 10, base+291); err != ErrPoWExpired {
		t.Fatalf("expected ErrPoWExpired at 301s age, got %v", err)
	}

	// 5. Future +30s lookahead includes cur+1 when now + 30 >= (cur+1)*300.
	if got := len(CandidatePoWEpochTokens(pepper, instA, base+269)); got != 2 {
		t.Fatalf("expected 2 candidate epochs at base+269, got %d", got)
	}
	if got := len(CandidatePoWEpochTokens(pepper, instA, base+270)); got != 3 {
		t.Fatalf("expected 3 candidate epochs at base+270, got %d", got)
	}
	nextTok := PoWEpochToken(pepper, instA, PoWEpoch(base)+1)
	proofNext := solveWith(base+300, instHashA, nextTok, 10)
	if _, err := VerifyPoW(nsHash, wire.PoWOpGet, keySlot, instHashA, CandidatePoWEpochTokens(pepper, instA, base+275), proofNext, 10, base+275); err != nil {
		t.Fatalf("expected cur+1 epoch proof within +30s clock skew to succeed, got %v", err)
	}
}

func BenchmarkOPRFEvaluate(b *testing.B) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		b.Fatal(err)
	}
	srv, err := NewOPRFServer(key)
	if err != nil {
		b.Fatal(err)
	}
	var blinded [384]byte
	blinded[383] = 42
	for b.Loop() {
		if _, err := srv.Evaluate(blinded); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSSEStream1MiB(b *testing.B) {
	var key [32]byte
	var iv [16]byte
	data := make([]byte, 1<<20)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r, err := NewSSEStreamReader(bytes.NewReader(data), key, iv)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, r); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzParseSSEHeader(f *testing.F) {
	var salt, iv [16]byte
	hdr := BuildSSEHeader(salt, iv)
	f.Add(hdr[:])
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != wire.SSEHeaderBytes {
			return
		}
		var b [wire.SSEHeaderBytes]byte
		copy(b[:], data)
		_, _, _ = ParseSSEHeader(b)
	})
}
