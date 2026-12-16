package wire

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func TestDecodeStrictKey32(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i)
	}
	valid := base64.RawURLEncoding.EncodeToString(raw[:])
	got, err := DecodeStrictKey32(valid)
	if err != nil {
		t.Fatalf("DecodeStrictKey32 valid: %v", err)
	}
	if got != raw {
		t.Fatal("decoded key mismatch")
	}

	invalidCases := []string{
		"",
		valid[:42],
		valid + "=",
		"+" + valid[1:],
		valid[:42] + "/",
	}
	for _, tc := range invalidCases {
		if _, err := DecodeStrictKey32(tc); err == nil {
			t.Fatalf("expected error for %q", tc)
		}
	}
}

func TestParsePoWHeader(t *testing.T) {
	p, err := ParsePoWHeader("1797264000.18.0a1b2c3d")
	if err != nil {
		t.Fatalf("ParsePoWHeader: %v", err)
	}
	if p.TimestampSec != 1797264000 || p.SizeBucket != 18 || p.Nonce != 0x0a1b2c3d {
		t.Fatalf("unexpected PoWProof: %+v", p)
	}

	bad := []string{
		"",
		"1797264000.9.ff",                 // bucket < 10
		"1797264000.28.ff",                // bucket > 27
		"1797264000.10.FF",                // uppercase hex
		"1797264000.10.",                  // empty nonce
		"1797264000.10.0123456789abcdef0", // > 16 hex chars
		"-1.10.ff",                        // negative ts
	}
	for _, tc := range bad {
		if _, err := ParsePoWHeader(tc); err == nil {
			t.Fatalf("expected error for %q", tc)
		}
	}
}

func TestParseTTL(t *testing.T) {
	if ttl, err := ParseTTL("", 60, 600); err != nil || ttl != 600 {
		t.Fatalf("empty TTL: got (%d, %v)", ttl, err)
	}
	if ttl, err := ParseTTL("10", 60, 600); err != nil || ttl != 60 {
		t.Fatalf("clamp min TTL: got (%d, %v)", ttl, err)
	}
	if ttl, err := ParseTTL("9999", 60, 600); err != nil || ttl != 600 {
		t.Fatalf("clamp max TTL: got (%d, %v)", ttl, err)
	}
	for _, bad := range []string{"0", "-5", "abc", "12.5"} {
		if _, err := ParseTTL(bad, 60, 600); err == nil {
			t.Fatalf("expected error for TTL %q", bad)
		}
	}
}

func TestPackPoWInput(t *testing.T) {
	var dst [PoWInputLen]byte
	var nsHash [8]byte
	var keySlot [32]byte
	var instanceHash [8]byte
	var powEpoch [PoWEpochBytes]byte
	nsHash[0] = 0xAA
	keySlot[31] = 0xBB
	instanceHash[0] = 0xCC
	instanceHash[7] = 0xDD
	powEpoch[0] = 0xEE
	powEpoch[15] = 0xFF
	PackPoWInput(&dst, nsHash, PoWOpPost, keySlot, 12345, 20, instanceHash, powEpoch, 99)

	if len(dst) != 95 {
		t.Fatalf("unexpected PoWInputLen: %d", len(dst))
	}
	if string(dst[0:13]) != PoWPrefix {
		t.Fatalf("bad prefix: %q", dst[0:13])
	}
	if dst[13] != 0xAA || dst[21] != PoWOpPost || dst[53] != 0xBB || dst[62] != 20 {
		t.Fatal("packed field mismatch")
	}
	if dst[63] != 0xCC || dst[70] != 0xDD || dst[71] != 0xEE || dst[86] != 0xFF {
		t.Fatal("packed instanceHash/powEpoch mismatch")
	}
	if binary.BigEndian.Uint64(dst[54:62]) != 12345 || binary.BigEndian.Uint64(dst[87:95]) != 99 {
		t.Fatal("packed uint64 mismatch")
	}
}

func FuzzParsePoWHeader(f *testing.F) {
	f.Add("1797264000.10.0")
	f.Add("1797264000.27.ffffffffffffffff")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePoWHeader(s)
		if err == nil {
			if p.SizeBucket < MinSizeBucket || p.SizeBucket > MaxSizeBucket {
				t.Fatalf("bucket out of range: %d", p.SizeBucket)
			}
		}
	})
}

func FuzzDecodeStrictKey32(f *testing.F) {
	f.Add("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = DecodeStrictKey32(s)
	})
}
