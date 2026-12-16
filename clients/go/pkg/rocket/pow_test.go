package rocket

import (
	"context"
	"crypto/sha256"
	"strconv"
	"strings"
	"testing"
)

func TestSizeBucketAndDifficulty(t *testing.T) {
	cases := []struct {
		bytes int64
		want  int
	}{
		{0, 10},
		{1, 10},
		{1024, 10},
		{1025, 11},
		{256 * 1024, 18},
		{256*1024 + 1, 19},
		{96 * 1024 * 1024, 27},
		{128 * 1024 * 1024, 27},
	}
	for _, tc := range cases {
		got, err := SizeBucketForBytes(tc.bytes)
		if err != nil {
			t.Fatalf("SizeBucketForBytes(%d): %v", tc.bytes, err)
		}
		if got != tc.want {
			t.Fatalf("SizeBucketForBytes(%d) = %d, want %d", tc.bytes, got, tc.want)
		}
	}

	policy := PoWPolicy{
		GetBits:          16,
		PostBaseBits:     18,
		PostSizeStepBits: 1,
		DeleteBits:       24,
	}
	diffTests := []struct {
		bucket int
		want   int
	}{
		{10, 18},
		{18, 18},
		{19, 18},
		{20, 19},
		{22, 20},
		{24, 21},
		{26, 22},
		{27, 22},
	}
	for _, tc := range diffTests {
		got, err := policy.PostDifficulty(tc.bucket)
		if err != nil {
			t.Fatalf("PostDifficulty(%d): %v", tc.bucket, err)
		}
		if got != tc.want {
			t.Fatalf("PostDifficulty(%d) = %d, want %d", tc.bucket, got, tc.want)
		}
	}
}

func TestSolvePoW(t *testing.T) {
	var keySlot [32]byte
	keySlot[0] = 0x42
	var powEpoch [PoWEpochBytes]byte
	for i := range powEpoch {
		powEpoch[i] = byte(i + 1)
	}
	fixedNow := func() int64 { return 1797264000 }

	hdr, err := SolvePoW(context.Background(), "rocket", PoWOpGet, keySlot, 10, 12, "rkt.one", powEpoch, fixedNow)
	if err != nil {
		t.Fatalf("SolvePoW: %v", err)
	}
	parts := strings.Split(hdr, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected PoW header %q", hdr)
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ts != 1797264000 {
		t.Fatalf("unexpected timestamp in %q", hdr)
	}
	bucket, err := strconv.Atoi(parts[1])
	if err != nil || bucket != 10 {
		t.Fatalf("unexpected bucket in %q", hdr)
	}
	nonce, err := strconv.ParseUint(parts[2], 16, 64)
	if err != nil {
		t.Fatalf("unexpected nonce in %q", hdr)
	}

	input, err := BuildPoWInput("rocket", PoWOpGet, keySlot, ts, bucket, "rkt.one", powEpoch, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(input) != 95 {
		t.Fatalf("expected 95-byte PoW input, got %d", len(input))
	}
	sum := sha256.Sum256(input[:])
	if LeadingZeroBits(sum) < 12 {
		t.Fatalf("expected >= 12 leading zero bits, got %d", LeadingZeroBits(sum))
	}
}
