// Package wire defines HTTP header names, wire format sizes, PoW packing, and strict header parsers.
package wire

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Version is the Rocket 6.0.0 wire format version byte.
const Version byte = 0x06

// HTTP header names used by the /v1/* API.
const (
	HeaderKey             = "X-KV-Key"
	HeaderPoW             = "X-KV-PoW"
	HeaderTTL             = "X-KV-TTL"
	HeaderDeleteHash      = "X-KV-Delete-Hash"
	HeaderDeleteToken     = "X-KV-Delete-Token"
	HeaderOPRFKeyID       = "X-KV-OPRF-Key-ID"
	HeaderExpiresAt       = "X-KV-Expires-At"
	HeaderBypass          = "X-KV-Bypass"
	HeaderBypassRemaining = "X-KV-Bypass-Remaining"
)

// Proof-of-Work operation codes, bounds, and input layout.
const (
	PoWOpOPRF   byte = 'O'
	PoWOpGet    byte = 'G'
	PoWOpPost   byte = 'P'
	PoWOpPut    byte = 'U'
	PoWOpDelete byte = 'D'

	MinSizeBucket      = 10
	MaxSizeBucket      = 27
	DefaultSmallBucket = 10

	PoWPrefix       = "rocket-v6-pow"
	PoWInputLen     = 95
	PoWEpochBytes   = 16
	PoWEpochB64Len  = 22
	PoWEpochStepSec = 300
)

// Wire format constants.
const (
	ClientHeaderBytes = 114
	SSEHeaderBytes    = 36
	SSEMagic          = "R6"
	SSEVersion        = Version
	OPRFKeyBytes      = 384
	OPRFKeyIDHexLen   = 16
	StrictKeyB64Len   = 43
)

// PoWProof represents a parsed X-KV-PoW header.
type PoWProof struct {
	TimestampSec int64
	SizeBucket   int
	Nonce        uint64
}

// DecodeStrictKey32 decodes an exact 43-character unpadded base64url string into 32 bytes.
func DecodeStrictKey32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != StrictKeyB64Len {
		return out, fmt.Errorf("expected %d-char base64url key, got %d", StrictKeyB64Len, len(s))
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid strict base64url: %w", err)
	}
	if len(b) != 32 {
		return out, fmt.Errorf("expected 32 decoded bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}

// ParsePoWHeader parses X-KV-PoW matching ^\d+\.\d+\.[0-9a-f]{1,16}$ with size_bucket in [10..27].
func ParsePoWHeader(s string) (PoWProof, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return PoWProof{}, errors.New("X-KV-PoW must have 3 dot-separated parts")
	}
	tsStr, bucketStr, nonceHex := parts[0], parts[1], parts[2]
	if !isASCIIAllDigits(tsStr) || !isASCIIAllDigits(bucketStr) {
		return PoWProof{}, errors.New("X-KV-PoW timestamp and size_bucket must be decimal digits")
	}
	if len(nonceHex) < 1 || len(nonceHex) > 16 || !isLowerHex(nonceHex) {
		return PoWProof{}, errors.New("X-KV-PoW nonce must be 1..16 lowercase hex chars")
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return PoWProof{}, fmt.Errorf("invalid PoW timestamp: %w", err)
	}
	bucket, err := strconv.Atoi(bucketStr)
	if err != nil || bucket < MinSizeBucket || bucket > MaxSizeBucket {
		return PoWProof{}, fmt.Errorf("size_bucket must be in [%d..%d]", MinSizeBucket, MaxSizeBucket)
	}
	nonce, err := strconv.ParseUint(nonceHex, 16, 64)
	if err != nil {
		return PoWProof{}, fmt.Errorf("invalid PoW nonce: %w", err)
	}

	return PoWProof{
		TimestampSec: ts,
		SizeBucket:   bucket,
		Nonce:        nonce,
	}, nil
}

// PackPoWInput writes the 95-byte Hashcash preimage into dst.
func PackPoWInput(dst *[PoWInputLen]byte, nsHash [8]byte, op byte, keySlot [32]byte, timestampSec uint64, sizeBucket uint8, instanceHash [8]byte, powEpoch [PoWEpochBytes]byte, nonce uint64) {
	copy(dst[0:13], PoWPrefix)
	copy(dst[13:21], nsHash[:])
	dst[21] = op
	copy(dst[22:54], keySlot[:])
	binary.BigEndian.PutUint64(dst[54:62], timestampSec)
	dst[62] = sizeBucket
	copy(dst[63:71], instanceHash[:])
	copy(dst[71:87], powEpoch[:])
	binary.BigEndian.PutUint64(dst[87:95], nonce)
}

// ParseTTL parses X-KV-TTL and clamps it to [minTTL, maxTTL].
// An empty string returns maxTTL. Non-numeric, zero, or negative values return an error.
func ParseTTL(raw string, minTTL, maxTTL int64) (int64, error) {
	if raw == "" {
		return maxTTL, nil
	}
	if !isASCIIAllDigits(raw) {
		return 0, errors.New("X-KV-TTL must be a positive integer")
	}
	ttl, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ttl <= 0 {
		return 0, errors.New("X-KV-TTL must be a positive integer")
	}
	if ttl < minTTL {
		return minTTL, nil
	}
	if ttl > maxTTL {
		return maxTTL, nil
	}
	return ttl, nil
}

func isASCIIAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
