package rocket

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func testKeys(t *testing.T, ns string) Keys {
	t.Helper()
	var pre [32]byte
	var oprfS [OPRFKeyBytes]byte
	if _, err := rand.Read(pre[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(oprfS[:]); err != nil {
		t.Fatal(err)
	}
	k, err := DeriveKeys(pre, oprfS, "rocket.example.com", ns)
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}
	return k
}

func TestEncryptDecryptSingleAndMultiChunk(t *testing.T) {
	keys := testKeys(t, "rocket")

	// Single chunk (4096 B).
	pt1 := make([]byte, 4096)
	if _, err := rand.Read(pt1); err != nil {
		t.Fatal(err)
	}
	wire1, err := EncryptBlob(keys, "rocket", FlagDeflateRaw, pt1)
	if err != nil {
		t.Fatalf("EncryptBlob 4KiB: %v", err)
	}
	if len(wire1) != HeaderSize+4+len(pt1)+GCMTagSize {
		t.Fatalf("unexpected wire length %d", len(wire1))
	}
	got1, flags1, err := DecryptBlob(keys, "rocket", wire1)
	if err != nil {
		t.Fatalf("DecryptBlob 4KiB: %v", err)
	}
	if flags1 != FlagDeflateRaw || !bytes.Equal(got1, pt1) {
		t.Fatal("4KiB decrypt mismatch")
	}

	// Multi-chunk (16 MiB + 100 B -> 2 chunks).
	pt2 := make([]byte, ChunkSize+100)
	pt2[0] = 0xAA
	pt2[ChunkSize] = 0xBB
	wire2, err := EncryptBlob(keys, "rocket", 0x00, pt2)
	if err != nil {
		t.Fatalf("EncryptBlob 16MiB+100: %v", err)
	}
	if binary.BigEndian.Uint32(wire2[30:34]) != 2 {
		t.Fatalf("expected 2 chunks, got %d", binary.BigEndian.Uint32(wire2[30:34]))
	}
	got2, flags2, err := DecryptBlob(keys, "rocket", wire2)
	if err != nil {
		t.Fatalf("DecryptBlob 16MiB+100: %v", err)
	}
	if flags2 != 0 || !bytes.Equal(got2, pt2) {
		t.Fatal("multi-chunk decrypt mismatch")
	}
}

func TestDecryptInvariants(t *testing.T) {
	keys := testKeys(t, "rocket")
	pt := make([]byte, 4096)
	wire, err := EncryptBlob(keys, "rocket", 0, pt)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong namespace fails key commitment.
	if _, _, err := DecryptBlob(keys, "other", wire); err == nil {
		t.Fatal("expected error for wrong namespace")
	}

	// Trailing bytes rejected.
	withTrailing := append(append([]byte(nil), wire...), 0x00)
	if _, _, err := DecryptBlob(keys, "rocket", withTrailing); err == nil {
		t.Fatal("expected error for trailing bytes")
	}

	// Invalid version rejected.
	badVer := append([]byte(nil), wire...)
	badVer[0] = 0x05
	if _, _, err := DecryptBlob(keys, "rocket", badVer); err == nil {
		t.Fatal("expected error for invalid version")
	}

	// Invalid flags rejected.
	badFlags := append([]byte(nil), wire...)
	badFlags[1] = 0x02
	if _, _, err := DecryptBlob(keys, "rocket", badFlags); err == nil {
		t.Fatal("expected error for invalid flags")
	}
}
