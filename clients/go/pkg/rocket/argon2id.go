package rocket

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	argon2Version  = 0x13
	argon2TypeID   = 2
	argon2SyncPts  = 4
	argon2BlockLen = 1024
	argon2Words    = 128
)

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blake2bSigma = [12][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

func rotr64(x uint64, n uint) uint64 {
	return (x >> n) | (x << (64 - n))
}

func blake2bG(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] = v[a] + v[b] + x
	v[d] = rotr64(v[d]^v[a], 32)
	v[c] = v[c] + v[d]
	v[b] = rotr64(v[b]^v[c], 24)
	v[a] = v[a] + v[b] + y
	v[d] = rotr64(v[d]^v[a], 16)
	v[c] = v[c] + v[d]
	v[b] = rotr64(v[b]^v[c], 63)
}

func blake2bCompress(h *[8]uint64, block *[128]byte, t0, t1 uint64, final bool) {
	var m [16]uint64
	for i := range 16 {
		m[i] = binary.LittleEndian.Uint64(block[i*8 : i*8+8])
	}

	var v [16]uint64
	copy(v[:8], h[:])
	copy(v[8:], blake2bIV[:])
	v[12] ^= t0
	v[13] ^= t1
	if final {
		v[14] = ^v[14]
	}

	for r := range 12 {
		s := &blake2bSigma[r]
		blake2bG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		blake2bG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		blake2bG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		blake2bG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		blake2bG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		blake2bG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		blake2bG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		blake2bG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}

	for i := range 8 {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// blake2bHash computes an unkeyed BLAKE2b digest of length outLen (1..64) over msgs.
func blake2bHash(outLen int, msgs ...[]byte) []byte {
	h := blake2bIV
	h[0] ^= 0x01010000 ^ uint64(outLen)

	var buf [128]byte
	bufLen := 0
	var t0, t1 uint64

	addBytes := func(p []byte) {
		for len(p) > 0 {
			if bufLen == 128 {
				t0 += 128
				if t0 < 128 {
					t1++
				}
				blake2bCompress(&h, &buf, t0, t1, false)
				bufLen = 0
			}
			n := copy(buf[bufLen:], p)
			bufLen += n
			p = p[n:]
		}
	}

	for _, m := range msgs {
		addBytes(m)
	}

	t0 += uint64(bufLen)
	if t0 < uint64(bufLen) {
		t1++
	}
	clear(buf[bufLen:])
	blake2bCompress(&h, &buf, t0, t1, true)

	var full [64]byte
	for i := range 8 {
		binary.LittleEndian.PutUint64(full[i*8:i*8+8], h[i])
	}
	out := make([]byte, outLen)
	copy(out, full[:outLen])
	return out
}

// argon2HPrime implements the RFC 9106 Section 3.3 variable-length hash function H'.
func argon2HPrime(outLen int, inputs ...[]byte) []byte {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(outLen))

	if outLen <= 64 {
		all := make([][]byte, 0, len(inputs)+1)
		all = append(all, lenBuf[:])
		all = append(all, inputs...)
		return blake2bHash(outLen, all...)
	}

	out := make([]byte, outLen)
	all := make([][]byte, 0, len(inputs)+1)
	all = append(all, lenBuf[:])
	all = append(all, inputs...)
	v := blake2bHash(64, all...)
	copy(out[:32], v[:32])

	pos := 32
	rem := outLen - 32
	for rem > 64 {
		v = blake2bHash(64, v)
		copy(out[pos:pos+32], v[:32])
		pos += 32
		rem -= 32
	}
	last := blake2bHash(rem, v)
	copy(out[pos:], last)
	return out
}

type argon2Block [argon2Words]uint64

func fBlaMka(x, y uint64) uint64 {
	m := uint64(uint32(x)) * uint64(uint32(y))
	return x + y + 2*m
}

func argon2GBody(v *[16]uint64) {
	p := func(a, b, c, d int) {
		v[a] = fBlaMka(v[a], v[b])
		v[d] = rotr64(v[d]^v[a], 32)
		v[c] = fBlaMka(v[c], v[d])
		v[b] = rotr64(v[b]^v[c], 24)
		v[a] = fBlaMka(v[a], v[b])
		v[d] = rotr64(v[d]^v[a], 16)
		v[c] = fBlaMka(v[c], v[d])
		v[b] = rotr64(v[b]^v[c], 63)
	}
	p(0, 4, 8, 12)
	p(1, 5, 9, 13)
	p(2, 6, 10, 14)
	p(3, 7, 11, 15)
	p(0, 5, 10, 15)
	p(1, 6, 11, 12)
	p(2, 7, 8, 13)
	p(3, 4, 9, 14)
}

// argon2Compress computes G(x, y) and either writes or XORs it into dst.
func argon2Compress(dst, x, y *argon2Block, xorDst bool) {
	var r, z argon2Block
	for i := range argon2Words {
		r[i] = x[i] ^ y[i]
		z[i] = r[i]
	}

	var v [16]uint64
	// Apply P to the 8 rows.
	for row := range 8 {
		base := row * 16
		copy(v[:], z[base:base+16])
		argon2GBody(&v)
		copy(z[base:base+16], v[:])
	}
	// Apply P to the 8 columns.
	for col := range 8 {
		c := col * 2
		for row := range 8 {
			v[row*2] = z[row*16+c]
			v[row*2+1] = z[row*16+c+1]
		}
		argon2GBody(&v)
		for row := range 8 {
			z[row*16+c] = v[row*2]
			z[row*16+c+1] = v[row*2+1]
		}
	}

	if xorDst {
		for i := range argon2Words {
			dst[i] ^= z[i] ^ r[i]
		}
	} else {
		for i := range argon2Words {
			dst[i] = z[i] ^ r[i]
		}
	}
}

func indexAlpha(pass, slice, index, segLen, laneLen uint32, j1 uint32, sameLane bool) uint32 {
	var refAreaSize uint32
	if pass == 0 {
		if slice == 0 {
			refAreaSize = index - 1
		} else if sameLane {
			refAreaSize = slice*segLen + index - 1
		} else {
			refAreaSize = slice * segLen
			if index == 0 {
				refAreaSize--
			}
		}
	} else {
		if sameLane {
			refAreaSize = laneLen - segLen + index - 1
		} else {
			refAreaSize = laneLen - segLen
			if index == 0 {
				refAreaSize--
			}
		}
	}

	rel := uint64(j1)
	rel = (rel * rel) >> 32
	rel = uint64(refAreaSize) - 1 - ((uint64(refAreaSize) * rel) >> 32)

	var startPos uint32
	if pass != 0 && slice != argon2SyncPts-1 {
		startPos = (slice + 1) * segLen
	}
	return (startPos + uint32(rel)) % laneLen
}

// Argon2id derives a key of length keyLen using RFC 9106 Argon2id (version 0x13).
// timeCost is t (>= 1), memoryKiB is m (>= 8*threads), threads is p (>= 1).
func Argon2id(password, salt []byte, timeCost, memoryKiB uint32, threads uint8, keyLen uint32) ([]byte, error) {
	return argon2idFull(password, salt, nil, nil, timeCost, memoryKiB, threads, keyLen)
}

func argon2idFull(password, salt, secret, assocData []byte, timeCost, memoryKiB uint32, threads uint8, keyLen uint32) ([]byte, error) {
	if timeCost < 1 {
		return nil, errors.New("rocket: argon2id timeCost must be >= 1")
	}
	if threads < 1 {
		return nil, errors.New("rocket: argon2id threads must be >= 1")
	}
	if keyLen < 4 {
		return nil, errors.New("rocket: argon2id keyLen must be >= 4")
	}
	p := uint32(threads)
	if memoryKiB < 8*p {
		return nil, errors.New("rocket: argon2id memoryKiB must be >= 8*threads")
	}

	memBlocks := (memoryKiB / (argon2SyncPts * p)) * (argon2SyncPts * p)
	laneLen := memBlocks / p
	segLen := laneLen / argon2SyncPts

	// H_0 = BLAKE2b-64(p, T, m, t, v, y, len(P), P, len(S), S, len(K), K, len(X), X)
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], p)
	binary.LittleEndian.PutUint32(hdr[4:8], keyLen)
	binary.LittleEndian.PutUint32(hdr[8:12], memoryKiB)
	binary.LittleEndian.PutUint32(hdr[12:16], timeCost)
	binary.LittleEndian.PutUint32(hdr[16:20], argon2Version)
	binary.LittleEndian.PutUint32(hdr[20:24], argon2TypeID)

	var pLen, sLen, kLen, xLen [4]byte
	binary.LittleEndian.PutUint32(pLen[:], uint32(len(password)))
	binary.LittleEndian.PutUint32(sLen[:], uint32(len(salt)))
	binary.LittleEndian.PutUint32(kLen[:], uint32(len(secret)))
	binary.LittleEndian.PutUint32(xLen[:], uint32(len(assocData)))

	h0 := blake2bHash(64,
		hdr[:],
		pLen[:], password,
		sLen[:], salt,
		kLen[:], secret,
		xLen[:], assocData,
	)

	mem := make([]argon2Block, memBlocks)

	// Initialize first two blocks of each lane.
	var idxBuf, laneBuf [4]byte
	for lane := range p {
		binary.LittleEndian.PutUint32(laneBuf[:], lane)
		for j := range uint32(2) {
			binary.LittleEndian.PutUint32(idxBuf[:], j)
			blkBytes := argon2HPrime(argon2BlockLen, h0, idxBuf[:], laneBuf[:])
			blk := &mem[lane*laneLen+j]
			for w := range argon2Words {
				blk[w] = binary.LittleEndian.Uint64(blkBytes[w*8 : w*8+8])
			}
		}
	}

	var zeroBlock, addrInput, addrTmp, addrBlock argon2Block
	for pass := range timeCost {
		for slice := range uint32(argon2SyncPts) {
			dataIndependent := pass == 0 && slice < 2
			for lane := range p {
				var startIdx uint32
				if pass == 0 && slice == 0 {
					startIdx = 2
				}
				var addrCounter uint64
				if dataIndependent {
					addrInput = argon2Block{
						uint64(pass),
						uint64(lane),
						uint64(slice),
						uint64(memBlocks),
						uint64(timeCost),
						uint64(argon2TypeID),
						0,
					}
					if startIdx == 2 {
						// Counter 1 will be generated on index 2 (since 2 % 128 != 0, trigger at start).
						addrCounter = 1
						addrInput[6] = addrCounter
						argon2Compress(&addrTmp, &zeroBlock, &addrInput, false)
						argon2Compress(&addrBlock, &zeroBlock, &addrTmp, false)
					}
				}

				for idx := startIdx; idx < segLen; idx++ {
					curr := lane*laneLen + slice*segLen + idx
					var prev uint32
					if curr%laneLen == 0 {
						prev = curr + laneLen - 1
					} else {
						prev = curr - 1
					}

					var j1, j2 uint32
					if dataIndependent {
						if idx%argon2Words == 0 {
							addrCounter++
							addrInput[6] = addrCounter
							argon2Compress(&addrTmp, &zeroBlock, &addrInput, false)
							argon2Compress(&addrBlock, &zeroBlock, &addrTmp, false)
						}
						word := addrBlock[idx%argon2Words]
						j1 = uint32(word)
						j2 = uint32(word >> 32)
					} else {
						word := mem[prev][0]
						j1 = uint32(word)
						j2 = uint32(word >> 32)
					}

					refLane := j2 % p
					if pass == 0 && slice == 0 {
						refLane = lane
					}
					refIdx := indexAlpha(pass, slice, idx, segLen, laneLen, j1, refLane == lane)
					argon2Compress(&mem[curr], &mem[prev], &mem[refLane*laneLen+refIdx], pass != 0)
				}
			}
		}
	}

	// Finalize: XOR last block of each lane.
	var finalBlock argon2Block
	for lane := range p {
		last := &mem[lane*laneLen+laneLen-1]
		for w := range argon2Words {
			finalBlock[w] ^= last[w]
		}
	}
	var finalBytes [argon2BlockLen]byte
	for w := range argon2Words {
		binary.LittleEndian.PutUint64(finalBytes[w*8:w*8+8], finalBlock[w])
	}
	out := argon2HPrime(int(keyLen), finalBytes[:])

	clear(mem)
	clear(finalBlock[:])
	clear(finalBytes[:])
	return out, nil
}

// DerivePreKey derives Rocket's 32-byte pre-OPRF key using Argon2id
// with kdf_salt = SHA-256("rocket-v6-kdf:" || instanceID)[0:16].
func DerivePreKey(normalizedShareID, instanceID string) ([32]byte, error) {
	var out [32]byte
	saltSum := sha256.Sum256([]byte("rocket-v6-kdf:" + instanceID))
	raw, err := Argon2id([]byte(normalizedShareID), saltSum[:16], 3, 65536, 1, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	clear(raw)
	return out, nil
}
