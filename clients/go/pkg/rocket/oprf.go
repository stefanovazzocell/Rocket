package rocket

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
)

const (
	OPRFKeyBytes       = 384
	OPRFExponent       = 65537
	OPRFCoprimeRuns    = 9
	oprfFDHBytes       = 400
	oprfFDHMaxRetries  = 16
	smallPrimeCheckMax = 4096
)

var (
	bigOne = big.NewInt(1)
	bigTwo = big.NewInt(2)
	bigE   = big.NewInt(OPRFExponent)

	smallOddPrimorialOnce sync.Once
	smallOddPrimorialVal  *big.Int
)

func smallOddPrimorial() *big.Int {
	smallOddPrimorialOnce.Do(func() {
		sieve := make([]bool, smallPrimeCheckMax+1)
		prod := big.NewInt(1)
		for p := 2; p <= smallPrimeCheckMax; p++ {
			if sieve[p] {
				continue
			}
			for m := p * p; m <= smallPrimeCheckMax; m += p {
				sieve[m] = true
			}
			if p > 2 {
				prod.Mul(prod, big.NewInt(int64(p)))
			}
		}
		smallOddPrimorialVal = prod
	})
	return smallOddPrimorialVal
}

// OPRFKey holds a validated RSA-3072 OPRF public key.
type OPRFKey struct {
	KeyID  string
	N      *big.Int
	NBytes [OPRFKeyBytes]byte
	E      int
}

// ParseAndVerifyOPRFKey decodes nB64 and the 9-challenge Fiat-Shamir coprimality proof,
// validates 2^3071 <= N < 2^3072, odd N, e == 65537, and verifies y_j^e mod N == x_j for j=0..8.
func ParseAndVerifyOPRFKey(keyID, nB64 string, e int, coprimeProof []string) (*OPRFKey, error) {
	if e != OPRFExponent {
		return nil, fmt.Errorf("rocket: unsupported OPRF exponent %d (want %d)", e, OPRFExponent)
	}
	if len(coprimeProof) != OPRFCoprimeRuns {
		return nil, fmt.Errorf("rocket: expected %d coprimality proofs, got %d", OPRFCoprimeRuns, len(coprimeProof))
	}

	nRaw, err := base64.RawURLEncoding.Strict().DecodeString(nB64)
	if err != nil {
		return nil, fmt.Errorf("rocket: invalid base64url OPRF modulus: %w", err)
	}
	if len(nRaw) != OPRFKeyBytes {
		return nil, fmt.Errorf("rocket: OPRF modulus must be %d bytes, got %d", OPRFKeyBytes, len(nRaw))
	}

	n := new(big.Int).SetBytes(nRaw)
	if n.BitLen() != OPRFKeyBytes*8 {
		return nil, errors.New("rocket: OPRF modulus is not 3072 bits")
	}
	if n.Bit(0) != 1 {
		return nil, errors.New("rocket: OPRF modulus must be odd")
	}
	if new(big.Int).GCD(nil, nil, n, smallOddPrimorial()).Cmp(bigOne) != 0 {
		return nil, errors.New("rocket: OPRF modulus has a small prime factor")
	}

	var nBytes [OPRFKeyBytes]byte
	copy(nBytes[:], nRaw)

	if keyID == "" {
		return nil, errors.New("rocket: missing OPRF key_id")
	}
	sum := sha256.Sum256(nBytes[:])
	expectedKeyID := hex.EncodeToString(sum[:8])
	if keyID != expectedKeyID {
		return nil, fmt.Errorf("rocket: OPRF key_id %q does not match modulus digest %q", keyID, expectedKeyID)
	}

	// Verify 9-challenge Fiat-Shamir coprimality proof.
	salt := []byte("rocket-v6-coprime")
	for j := range OPRFCoprimeRuns {
		yRaw, err := base64.RawURLEncoding.Strict().DecodeString(coprimeProof[j])
		if err != nil {
			return nil, fmt.Errorf("rocket: invalid base64url coprime proof[%d]: %w", j, err)
		}
		if len(yRaw) != OPRFKeyBytes {
			return nil, fmt.Errorf("rocket: coprime proof[%d] must be %d bytes, got %d", j, OPRFKeyBytes, len(yRaw))
		}
		y := new(big.Int).SetBytes(yRaw)
		if y.Cmp(n) >= 0 {
			return nil, fmt.Errorf("rocket: coprime proof[%d] out of range", j)
		}

		xBytes, err := hkdf.Key(sha256.New, nBytes[:], salt, string([]byte{byte(j)}), oprfFDHBytes)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xBytes)
		x.Mod(x, n)

		got := new(big.Int).Exp(y, bigE, n)
		if got.Cmp(x) != 0 {
			return nil, fmt.Errorf("rocket: coprime proof[%d] verification failed", j)
		}
	}

	return &OPRFKey{
		KeyID:  keyID,
		N:      n,
		NBytes: nBytes,
		E:      e,
	}, nil
}

// OPRFBlindState holds the blinded OPRF request and client secret state needed for unblinding.
type OPRFBlindState struct {
	Key     *OPRFKey
	H       *big.Int
	R       *big.Int
	Blinded [OPRFKeyBytes]byte
}

// OPRFFullDomainHash computes h = OS2IP(HKDF-SHA256(pre, "rocket-v6-oprf-fdh:"||instanceID, info, 400)) mod N
// with deterministic hash-and-retry (ctr == 0 uses exact I2OSP(N,384); ctr >= 1 appends uint32be(ctr) up to 16 retries)
// until 1 < h < N-1 and gcd(h, N) == 1.
func OPRFFullDomainHash(key *OPRFKey, pre [32]byte, instanceID string) (*big.Int, error) {
	if key == nil || key.N == nil {
		return nil, errors.New("rocket: nil OPRF key")
	}
	salt := []byte("rocket-v6-oprf-fdh:" + instanceID)
	nMinus1 := new(big.Int).Sub(key.N, bigOne)

	var retryInfo [OPRFKeyBytes + 4]byte
	copy(retryInfo[:OPRFKeyBytes], key.NBytes[:])

	for ctr := uint32(0); ctr < oprfFDHMaxRetries; ctr++ {
		var info string
		if ctr == 0 {
			info = string(key.NBytes[:])
		} else {
			binary.BigEndian.PutUint32(retryInfo[OPRFKeyBytes:], ctr)
			info = string(retryInfo[:])
		}
		fdhBytes, err := hkdf.Key(sha256.New, pre[:], salt, info, oprfFDHBytes)
		if err != nil {
			return nil, err
		}
		h := new(big.Int).SetBytes(fdhBytes)
		h.Mod(h, key.N)

		if h.Cmp(bigOne) <= 0 || h.Cmp(nMinus1) >= 0 {
			continue
		}
		if new(big.Int).GCD(nil, nil, h, key.N).Cmp(bigOne) != 0 {
			continue
		}
		return h, nil
	}
	return nil, errors.New("rocket: OPRF FDH failed to find valid group element after retries")
}

// OPRFBlind samples r in [2, N-2] coprime to N and computes b = h * r^e mod N.
func OPRFBlind(key *OPRFKey, pre [32]byte, instanceID string) (*OPRFBlindState, error) {
	h, err := OPRFFullDomainHash(key, pre, instanceID)
	if err != nil {
		return nil, err
	}

	// Sample uniform r in [2, N-2], i.e., 2 + rand.Int([0, N-3)).
	limit := new(big.Int).Sub(key.N, big.NewInt(3))
	var r *big.Int
	for {
		cand, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		cand.Add(cand, bigTwo)
		if new(big.Int).GCD(nil, nil, cand, key.N).Cmp(bigOne) == 0 {
			r = cand
			break
		}
	}

	rPowE := new(big.Int).Exp(r, bigE, key.N)
	b := new(big.Int).Mul(h, rPowE)
	b.Mod(b, key.N)

	state := &OPRFBlindState{
		Key: key,
		H:   h,
		R:   r,
	}
	b.FillBytes(state.Blinded[:])
	return state, nil
}

// Unblind verifies the server's 384-byte blinded evaluation, unblinds s = s_blind * r^-1 mod N,
// verifies s^e mod N == h, and returns I2OSP(s, 384).
func (st *OPRFBlindState) Unblind(sBlindBytes []byte) ([OPRFKeyBytes]byte, error) {
	var out [OPRFKeyBytes]byte
	if st == nil || st.Key == nil || st.Key.N == nil || st.H == nil || st.R == nil {
		return out, errors.New("rocket: invalid OPRF blind state")
	}
	if len(sBlindBytes) != OPRFKeyBytes {
		return out, fmt.Errorf("rocket: OPRF response must be %d bytes, got %d", OPRFKeyBytes, len(sBlindBytes))
	}

	sBlind := new(big.Int).SetBytes(sBlindBytes)
	nMinus1 := new(big.Int).Sub(st.Key.N, bigOne)
	if sBlind.Cmp(bigOne) <= 0 || sBlind.Cmp(nMinus1) >= 0 {
		return out, errors.New("rocket: OPRF response out of range")
	}

	rInv := new(big.Int).ModInverse(st.R, st.Key.N)
	if rInv == nil {
		return out, errors.New("rocket: OPRF blinding factor has no inverse")
	}

	s := new(big.Int).Mul(sBlind, rInv)
	s.Mod(s, st.Key.N)

	check := new(big.Int).Exp(s, bigE, st.Key.N)
	if check.Cmp(st.H) != 0 {
		return out, errors.New("rocket: OPRF unblinded signature verification failed")
	}

	s.FillBytes(out[:])
	return out, nil
}
