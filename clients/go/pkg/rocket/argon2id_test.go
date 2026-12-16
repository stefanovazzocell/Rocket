package rocket

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestArgon2idRFC9106Section53(t *testing.T) {
	// RFC 9106 Section 5.3: Argon2id test vector
	// t = 3, p = 4, m = 32 KiB, keyLen = 32
	// P = 0x01 * 32, S = 0x02 * 16, K = 0x03 * 8, X = 0x04 * 12
	password := bytes.Repeat([]byte{0x01}, 32)
	salt := bytes.Repeat([]byte{0x02}, 16)
	secret := bytes.Repeat([]byte{0x03}, 8)
	assocData := bytes.Repeat([]byte{0x04}, 12)

	got, err := argon2idFull(password, salt, secret, assocData, 3, 32, 4, 32)
	if err != nil {
		t.Fatalf("argon2idFull failed: %v", err)
	}

	wantHex := "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
	gotHex := hex.EncodeToString(got)
	if gotHex != wantHex {
		t.Fatalf("RFC 9106 §5.3 mismatch:\n got: %s\nwant: %s", gotHex, wantHex)
	}
}

func TestDerivePreKey(t *testing.T) {
	k1, err := DerivePreKey("ABCD-EFGH-JKMN-PQRS", "rocket.example.com")
	if err != nil {
		t.Fatalf("DerivePreKey failed: %v", err)
	}
	k2, err := DerivePreKey("ABCD-EFGH-JKMN-PQRS", "rocket.example.com")
	if err != nil {
		t.Fatalf("DerivePreKey failed: %v", err)
	}
	if k1 != k2 {
		t.Fatal("DerivePreKey is not deterministic")
	}
	k3, err := DerivePreKey("ABCD-EFGH-JKMN-PQRS", "other.example.com")
	if err != nil {
		t.Fatalf("DerivePreKey failed: %v", err)
	}
	if k1 == k3 {
		t.Fatal("DerivePreKey did not isolate instance_id")
	}
}
