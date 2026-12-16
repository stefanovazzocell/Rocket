package rocket

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"testing"
)

func makeTestOPRFKey(t *testing.T) (*rsa.PrivateKey, string, string, []string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(3072): %v", err)
	}
	var nBytes [OPRFKeyBytes]byte
	priv.N.FillBytes(nBytes[:])
	nB64 := base64.RawURLEncoding.EncodeToString(nBytes[:])
	sum := sha256.Sum256(nBytes[:])
	keyID := hex.EncodeToString(sum[:8])

	proofs := make([]string, OPRFCoprimeRuns)
	salt := []byte("rocket-v6-coprime")
	for j := range OPRFCoprimeRuns {
		xBytes, err := hkdf.Key(sha256.New, nBytes[:], salt, string([]byte{byte(j)}), oprfFDHBytes)
		if err != nil {
			t.Fatalf("hkdf: %v", err)
		}
		x := new(big.Int).SetBytes(xBytes)
		x.Mod(x, priv.N)
		y := new(big.Int).Exp(x, priv.D, priv.N)
		var yBuf [OPRFKeyBytes]byte
		y.FillBytes(yBuf[:])
		proofs[j] = base64.RawURLEncoding.EncodeToString(yBuf[:])
	}
	return priv, keyID, nB64, proofs
}

func TestOPRFRoundTripAndProofs(t *testing.T) {
	priv, keyID, nB64, proofs := makeTestOPRFKey(t)

	key, err := ParseAndVerifyOPRFKey(keyID, nB64, OPRFExponent, proofs)
	if err != nil {
		t.Fatalf("ParseAndVerifyOPRFKey failed: %v", err)
	}

	// Reject empty and mismatched key_id.
	if _, err := ParseAndVerifyOPRFKey("", nB64, OPRFExponent, proofs); err == nil {
		t.Fatal("expected error for empty key_id")
	}
	if _, err := ParseAndVerifyOPRFKey("0000000000000000", nB64, OPRFExponent, proofs); err == nil {
		t.Fatal("expected error for mismatched key_id")
	}

	// Reject modulus with small odd prime factor (3 * odd 3071-bit integer).
	badN := new(big.Int).Lsh(bigOne, 3071)
	badN.Add(badN, big.NewInt(1)) // 2^3071 + 1 is divisible by 3 (since 2^odd ≡ 2 mod 3)
	var badNBytes [OPRFKeyBytes]byte
	badN.FillBytes(badNBytes[:])
	badNB64 := base64.RawURLEncoding.EncodeToString(badNBytes[:])
	badSum := sha256.Sum256(badNBytes[:])
	badKeyID := hex.EncodeToString(badSum[:8])
	if _, err := ParseAndVerifyOPRFKey(badKeyID, badNB64, OPRFExponent, proofs); err == nil {
		t.Fatal("expected error for modulus divisible by small prime 3")
	}

	// Reject bad exponent.
	if _, err := ParseAndVerifyOPRFKey(keyID, nB64, 3, proofs); err == nil {
		t.Fatal("expected error for e=3")
	}

	// Reject tampered coprime proof.
	badProofs := append([]string(nil), proofs...)
	badProofs[0] = proofs[1]
	if _, err := ParseAndVerifyOPRFKey(keyID, nB64, OPRFExponent, badProofs); err == nil {
		t.Fatal("expected error for tampered coprime proof")
	}

	var pre [32]byte
	if _, err := rand.Read(pre[:]); err != nil {
		t.Fatal(err)
	}
	st, err := OPRFBlind(key, pre, "rocket.example.com")
	if err != nil {
		t.Fatalf("OPRFBlind: %v", err)
	}

	// Simulate server evaluation: s_blind = b^d mod N.
	b := new(big.Int).SetBytes(st.Blinded[:])
	sBlind := new(big.Int).Exp(b, priv.D, priv.N)
	var sBlindBytes [OPRFKeyBytes]byte
	sBlind.FillBytes(sBlindBytes[:])

	sBytes, err := st.Unblind(sBlindBytes[:])
	if err != nil {
		t.Fatalf("Unblind: %v", err)
	}

	// Verify deterministic s = h^d mod N.
	expectedS := new(big.Int).Exp(st.H, priv.D, priv.N)
	var expectedSBytes [OPRFKeyBytes]byte
	expectedS.FillBytes(expectedSBytes[:])
	if sBytes != expectedSBytes {
		t.Fatal("unblinded OPRF output does not match h^d mod N")
	}

	// Reject tampered server response.
	sBlindBytes[0] ^= 0x01
	if _, err := st.Unblind(sBlindBytes[:]); err == nil {
		t.Fatal("expected error for tampered OPRF response")
	}
}
