package rocket

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	WireVersion   byte = 0x06
	HeaderSize         = 114
	ChunkSize          = 16 * 1024 * 1024 // 16 MiB
	MaxChunks          = 6
	GCMTagSize         = 16
	DEKSize            = 32
	BlobSaltSize       = 16
	WrapNonceSize      = 12
)

// Keys holds the namespace-isolated Rocket 6.0.0 client keys.
type Keys struct {
	Master      [32]byte
	LookupKey   [32]byte
	KEK         [32]byte
	KCommit     [32]byte
	DeleteToken [32]byte
	DeleteHash  [32]byte
}

// LookupKeyB64 returns the 43-char unpadded base64url encoding of LookupKey.
func (k Keys) LookupKeyB64() string {
	return base64.RawURLEncoding.EncodeToString(k.LookupKey[:])
}

// DeleteTokenB64 returns the 43-char unpadded base64url encoding of DeleteToken.
func (k Keys) DeleteTokenB64() string {
	return base64.RawURLEncoding.EncodeToString(k.DeleteToken[:])
}

// DeleteHashB64 returns the 43-char unpadded base64url encoding of DeleteHash.
func (k Keys) DeleteHashB64() string {
	return base64.RawURLEncoding.EncodeToString(k.DeleteHash[:])
}

// DeriveKeys computes the namespace-isolated master key and all subkeys from pre and the OPRF output s.
func DeriveKeys(pre [32]byte, oprfS [OPRFKeyBytes]byte, instanceID, ns string) (Keys, error) {
	var keys Keys

	oprfHash := sha256.Sum256(oprfS[:])
	var ikm [64]byte
	copy(ikm[:32], pre[:])
	copy(ikm[32:], oprfHash[:])
	defer clear(ikm[:])

	masterSlice, err := hkdf.Key(sha256.New, ikm[:], []byte("rocket-v6-master:"+instanceID), "v6:"+ns, 32)
	if err != nil {
		return keys, err
	}
	copy(keys.Master[:], masterSlice)
	clear(masterSlice)

	deriveSub := func(info string, dst *[32]byte) error {
		b, err := hkdf.Key(sha256.New, keys.Master[:], nil, info, 32)
		if err != nil {
			return err
		}
		copy(dst[:], b)
		clear(b)
		return nil
	}

	if err := deriveSub("rocket-v6-lookup:"+ns, &keys.LookupKey); err != nil {
		return keys, err
	}
	if err := deriveSub("rocket-v6-kek:"+ns, &keys.KEK); err != nil {
		return keys, err
	}
	if err := deriveSub("rocket-v6-commit:"+ns, &keys.KCommit); err != nil {
		return keys, err
	}
	if err := deriveSub("rocket-v6-delete:"+ns, &keys.DeleteToken); err != nil {
		return keys, err
	}
	keys.DeleteHash = sha256.Sum256(keys.DeleteToken[:])
	return keys, nil
}

func buildWrapAAD(flags byte, nsHash [8]byte, lookupKey [32]byte, blobSalt [BlobSaltSize]byte, totalChunks uint32) [62]byte {
	var aad [62]byte
	aad[0] = WireVersion
	aad[1] = flags
	copy(aad[2:10], nsHash[:])
	copy(aad[10:42], lookupKey[:])
	copy(aad[42:58], blobSalt[:])
	binary.BigEndian.PutUint32(aad[58:62], totalChunks)
	return aad
}

func buildKeyCommit(kCommit [32]byte, nsHash [8]byte, lookupKey [32]byte, blobSalt [BlobSaltSize]byte, wrapNonce [WrapNonceSize]byte, flags byte, totalChunks uint32, wrappedDEK []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("rocket-v6-cmt4:"))
	h.Write(kCommit[:])
	h.Write(nsHash[:])
	h.Write(lookupKey[:])
	h.Write(blobSalt[:])
	h.Write(wrapNonce[:])
	h.Write([]byte{flags})
	var tcBuf [4]byte
	binary.BigEndian.PutUint32(tcBuf[:], totalChunks)
	h.Write(tcBuf[:])
	h.Write(wrappedDEK)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildChunkIV(chunkIdx uint32) [12]byte {
	var iv [12]byte
	binary.BigEndian.PutUint64(iv[4:12], uint64(chunkIdx))
	return iv
}

func buildChunkAAD(blobSalt [BlobSaltSize]byte, chunkIdx, isFinal uint32) [25]byte {
	var aad [25]byte
	aad[0] = WireVersion
	copy(aad[1:17], blobSalt[:])
	binary.BigEndian.PutUint32(aad[17:21], chunkIdx)
	binary.BigEndian.PutUint32(aad[21:25], isFinal)
	return aad
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptBlob encrypts padded plaintext into the 114-byte header + 16 MiB chunked AES-256-GCM wire format.
func EncryptBlob(keys Keys, ns string, flags byte, plaintext []byte) ([]byte, error) {
	if flags&^FlagDeflateRaw != 0 {
		return nil, fmt.Errorf("rocket: invalid flags 0x%02x", flags)
	}
	if len(plaintext) == 0 || len(plaintext) > MaxPaddedPlaintextBytes {
		return nil, fmt.Errorf("rocket: plaintext length %d out of range [1..%d]", len(plaintext), MaxPaddedPlaintextBytes)
	}

	totalChunks := uint32((len(plaintext) + ChunkSize - 1) / ChunkSize)
	if totalChunks < 1 || totalChunks > MaxChunks {
		return nil, fmt.Errorf("rocket: invalid chunk count %d", totalChunks)
	}

	var dek [DEKSize]byte
	var blobSalt [BlobSaltSize]byte
	var wrapNonce [WrapNonceSize]byte
	if _, err := rand.Read(dek[:]); err != nil {
		return nil, err
	}
	defer clear(dek[:])
	if _, err := rand.Read(blobSalt[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(wrapNonce[:]); err != nil {
		return nil, err
	}

	nsSum := sha256.Sum256([]byte(ns))
	var nsHash [8]byte
	copy(nsHash[:], nsSum[:8])

	kekGCM, err := newAESGCM(keys.KEK[:])
	if err != nil {
		return nil, err
	}
	wrapAAD := buildWrapAAD(flags, nsHash, keys.LookupKey, blobSalt, totalChunks)
	wrappedDEK := kekGCM.Seal(nil, wrapNonce[:], dek[:], wrapAAD[:])
	keyCommit := buildKeyCommit(keys.KCommit, nsHash, keys.LookupKey, blobSalt, wrapNonce, flags, totalChunks, wrappedDEK)

	dekGCM, err := newAESGCM(dek[:])
	if err != nil {
		return nil, err
	}

	totalWireLen := HeaderSize + len(plaintext) + int(totalChunks)*(4+GCMTagSize)
	out := make([]byte, HeaderSize, totalWireLen)
	out[0] = WireVersion
	out[1] = flags
	copy(out[2:18], blobSalt[:])
	copy(out[18:30], wrapNonce[:])
	binary.BigEndian.PutUint32(out[30:34], totalChunks)
	copy(out[34:66], keyCommit[:])
	copy(out[66:114], wrappedDEK)

	for i := range totalChunks {
		start := int(i) * ChunkSize
		end := start + ChunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}
		seg := plaintext[start:end]
		var isFinal uint32
		if i == totalChunks-1 {
			isFinal = 1
		}
		iv := buildChunkIV(i)
		aad := buildChunkAAD(blobSalt, i, isFinal)

		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(seg)))
		out = append(out, lenBuf[:]...)
		out = dekGCM.Seal(out, iv[:], seg, aad[:])
	}

	return out, nil
}

// DecryptBlob verifies the 114-byte header, CMT-4 key commitment (constant-time),
// unwraps the DEK, and decrypts all 16 MiB chunks with strict length and trailing-byte checks.
func DecryptBlob(keys Keys, ns string, wire []byte) (plaintext []byte, flags byte, err error) {
	if len(wire) < HeaderSize {
		return nil, 0, errors.New("rocket: ciphertext shorter than 114-byte header")
	}
	if wire[0] != WireVersion {
		return nil, 0, fmt.Errorf("rocket: unsupported wire version 0x%02x", wire[0])
	}
	flags = wire[1]
	if flags&^FlagDeflateRaw != 0 {
		return nil, 0, fmt.Errorf("rocket: invalid header flags 0x%02x", flags)
	}

	var blobSalt [BlobSaltSize]byte
	var wrapNonce [WrapNonceSize]byte
	copy(blobSalt[:], wire[2:18])
	copy(wrapNonce[:], wire[18:30])
	totalChunks := binary.BigEndian.Uint32(wire[30:34])
	if totalChunks < 1 || totalChunks > MaxChunks {
		return nil, 0, fmt.Errorf("rocket: invalid total_chunks %d", totalChunks)
	}

	gotCommit := wire[34:66]
	wrappedDEK := wire[66:114]

	nsSum := sha256.Sum256([]byte(ns))
	var nsHash [8]byte
	copy(nsHash[:], nsSum[:8])

	// Verify CMT-4 key commitment in constant time BEFORE any AES-GCM decrypt.
	expectedCommit := buildKeyCommit(keys.KCommit, nsHash, keys.LookupKey, blobSalt, wrapNonce, flags, totalChunks, wrappedDEK)
	if subtle.ConstantTimeCompare(gotCommit, expectedCommit[:]) != 1 {
		return nil, 0, errors.New("rocket: key commitment mismatch")
	}

	kekGCM, err := newAESGCM(keys.KEK[:])
	if err != nil {
		return nil, 0, err
	}
	wrapAAD := buildWrapAAD(flags, nsHash, keys.LookupKey, blobSalt, totalChunks)
	dek, err := kekGCM.Open(nil, wrapNonce[:], wrappedDEK, wrapAAD[:])
	if err != nil {
		return nil, 0, fmt.Errorf("rocket: DEK unwrap failed: %w", err)
	}
	defer clear(dek)

	dekGCM, err := newAESGCM(dek)
	if err != nil {
		return nil, 0, err
	}

	pos := HeaderSize
	var out []byte
	for i := range totalChunks {
		if len(wire)-pos < 4 {
			return nil, 0, fmt.Errorf("rocket: truncated chunk[%d] length", i)
		}
		ptLen := binary.BigEndian.Uint32(wire[pos : pos+4])
		pos += 4

		// Reject oversized chunk length before allocating memory.
		if ptLen > ChunkSize {
			return nil, 0, fmt.Errorf("rocket: chunk[%d] length %d exceeds 16 MiB", i, ptLen)
		}
		if i < totalChunks-1 && ptLen != ChunkSize {
			return nil, 0, fmt.Errorf("rocket: non-final chunk[%d] length %d != 16 MiB", i, ptLen)
		}

		ctLen := int(ptLen) + GCMTagSize
		if len(wire)-pos < ctLen {
			return nil, 0, fmt.Errorf("rocket: truncated chunk[%d] ciphertext", i)
		}

		var isFinal uint32
		if i == totalChunks-1 {
			isFinal = 1
		}
		iv := buildChunkIV(i)
		aad := buildChunkAAD(blobSalt, i, isFinal)

		seg, err := dekGCM.Open(nil, iv[:], wire[pos:pos+ctLen], aad[:])
		if err != nil {
			return nil, 0, fmt.Errorf("rocket: chunk[%d] decryption failed: %w", i, err)
		}
		pos += ctLen
		out = append(out, seg...)
	}

	if pos != len(wire) {
		return nil, 0, fmt.Errorf("rocket: %d trailing bytes after final chunk", len(wire)-pos)
	}

	return out, flags, nil
}
