package rocket

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"time"
)

const (
	PoWInputLen      = 95
	PoWEpochBytes    = 16
	PoWEpochB64Len   = 22
	PoWMinSizeBucket = 10
	PoWMaxSizeBucket = 27

	PoWOpGet    byte = 'G'
	PoWOpPost   byte = 'P'
	PoWOpPut    byte = 'U'
	PoWOpDelete byte = 'D'
	PoWOpOPRF   byte = 'O'
)

// PoWPolicy mirrors the namespace pow difficulty parameters from /v1/ns/{ns}/params.
type PoWPolicy struct {
	GetBits          int `json:"get_bits"`
	PostBaseBits     int `json:"post_base_bits"`
	PostSizeStepBits int `json:"post_size_step_bits"`
	DeleteBits       int `json:"delete_bits"`
}

// SizeBucketForBytes returns the smallest size_bucket in [10..27] such that bodyBytes <= 2^size_bucket.
func SizeBucketForBytes(bodyBytes int64) (int, error) {
	if bodyBytes < 0 {
		return 0, errors.New("rocket: negative body length")
	}
	if bodyBytes > (1 << PoWMaxSizeBucket) {
		return 0, fmt.Errorf("rocket: body length %d exceeds max size bucket 2^%d", bodyBytes, PoWMaxSizeBucket)
	}
	if bodyBytes <= (1 << PoWMinSizeBucket) {
		return PoWMinSizeBucket, nil
	}
	b := bits.Len64(uint64(bodyBytes - 1))
	if b < PoWMinSizeBucket {
		b = PoWMinSizeBucket
	}
	return b, nil
}

// PostDifficulty computes the exact POST PoW difficulty in leading zero bits:
// post_base_bits + max(0, (size_bucket - 18) / 2) * post_size_step_bits.
func (p PoWPolicy) PostDifficulty(sizeBucket int) (int, error) {
	if sizeBucket < PoWMinSizeBucket || sizeBucket > PoWMaxSizeBucket {
		return 0, fmt.Errorf("rocket: size_bucket %d out of range [%d..%d]", sizeBucket, PoWMinSizeBucket, PoWMaxSizeBucket)
	}
	extra := 0
	if sizeBucket > 18 {
		extra = (sizeBucket - 18) / 2
	}
	return p.PostBaseBits + extra*p.PostSizeStepBits, nil
}

// Difficulty returns the required PoW difficulty in bits for the given operation.
func (p PoWPolicy) Difficulty(op byte, sizeBucket int, oprfPoWBits int) (int, error) {
	switch op {
	case PoWOpGet:
		return p.GetBits, nil
	case PoWOpPost:
		return p.PostDifficulty(sizeBucket)
	case PoWOpPut:
		postBits, err := p.PostDifficulty(sizeBucket)
		if err != nil {
			return 0, err
		}
		if p.DeleteBits > postBits {
			return p.DeleteBits, nil
		}
		return postBits, nil
	case PoWOpDelete:
		return p.DeleteBits, nil
	case PoWOpOPRF:
		return oprfPoWBits, nil
	default:
		return 0, fmt.Errorf("rocket: unknown PoW op %q", op)
	}
}

// BuildPoWInput constructs the 95-byte Hashcash challenge input.
func BuildPoWInput(ns string, op byte, keySlot [32]byte, timestampSec int64, sizeBucket int, instanceID string, powEpoch [PoWEpochBytes]byte, nonce uint64) ([PoWInputLen]byte, error) {
	var buf [PoWInputLen]byte
	if sizeBucket < PoWMinSizeBucket || sizeBucket > PoWMaxSizeBucket {
		return buf, fmt.Errorf("rocket: size_bucket %d out of range [%d..%d]", sizeBucket, PoWMinSizeBucket, PoWMaxSizeBucket)
	}
	targetNS := ns
	if op == PoWOpOPRF {
		targetNS = "_oprf"
	}
	nsSum := sha256.Sum256([]byte(targetNS))
	instSum := sha256.Sum256([]byte(instanceID))

	copy(buf[0:13], "rocket-v6-pow")
	copy(buf[13:21], nsSum[:8])
	buf[21] = op
	copy(buf[22:54], keySlot[:])
	binary.BigEndian.PutUint64(buf[54:62], uint64(timestampSec))
	buf[62] = byte(sizeBucket)
	copy(buf[63:71], instSum[:8])
	copy(buf[71:87], powEpoch[:])
	binary.BigEndian.PutUint64(buf[87:95], nonce)
	return buf, nil
}

// LeadingZeroBits counts the leading zero bits of a 32-byte SHA-256 digest.
func LeadingZeroBits(sum [32]byte) int {
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}

// FormatPoWHeader formats the X-KV-PoW header value: <timestamp_sec>.<size_bucket>.<nonce_hex>.
func FormatPoWHeader(timestampSec int64, sizeBucket int, nonce uint64) string {
	return fmt.Sprintf("%d.%d.%x", timestampSec, sizeBucket, nonce)
}

// SolvePoW finds a nonce whose 95-byte Hashcash SHA-256 digest has at least difficultyBits leading zero bits.
// nowFn supplies the current server-synced Unix timestamp in seconds (if nil, time.Now().Unix() is used).
func SolvePoW(ctx context.Context, ns string, op byte, keySlot [32]byte, sizeBucket, difficultyBits int, instanceID string, powEpoch [PoWEpochBytes]byte, nowFn func() int64) (string, error) {
	if difficultyBits < 0 || difficultyBits > 256 {
		return "", fmt.Errorf("rocket: invalid PoW difficulty %d", difficultyBits)
	}
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().Unix() }
	}

	ts := nowFn()
	buf, err := BuildPoWInput(ns, op, keySlot, ts, sizeBucket, instanceID, powEpoch, 0)
	if err != nil {
		return "", err
	}

	// Start from a random 64-bit nonce to avoid collisions across concurrent clients.
	var randBuf [8]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return "", err
	}
	nonce := binary.BigEndian.Uint64(randBuf[:])

	if difficultyBits == 0 {
		return FormatPoWHeader(ts, sizeBucket, nonce), nil
	}

	lastRefresh := time.Now()
	const checkInterval = 1 << 16

	for iter := uint64(0); ; iter++ {
		if iter&(checkInterval-1) == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if time.Since(lastRefresh) >= 30*time.Second {
				ts = nowFn()
				binary.BigEndian.PutUint64(buf[54:62], uint64(ts))
				lastRefresh = time.Now()
			}
		}

		binary.BigEndian.PutUint64(buf[87:95], nonce)
		sum := sha256.Sum256(buf[:])
		if LeadingZeroBits(sum) >= difficultyBits {
			return FormatPoWHeader(ts, sizeBucket, nonce), nil
		}
		nonce++
	}
}
