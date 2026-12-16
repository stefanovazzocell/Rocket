package rocket

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
)

const (
	EnvelopeTypeURL     byte = 1
	EnvelopeTypeMessage byte = 2

	FlagDeflateRaw byte = 0x01

	MaxPaddedPlaintextBytes = 96 * 1024 * 1024  // 96 MiB
	MaxDecompressedBytes    = 128 * 1024 * 1024 // 128 MiB
	MinPadmeTotal           = 4096
)

// Attachment represents a file attachment in a Type 2 Rocket envelope.
type Attachment struct {
	Name string
	Data []byte
}

// Envelope represents a decoded Rocket inner plaintext payload.
type Envelope struct {
	Type        byte
	URL         string
	Message     string
	Attachments []Attachment
}

// Padme rounds n up using the Padmé padding algorithm (at most ~12% overhead).
func Padme(n uint64) uint64 {
	if n <= 1 {
		return n
	}
	e := uint(bits.Len64(n) - 1)
	if e == 0 {
		return n
	}
	s := uint(bits.Len(e)) // floor(log2(e)) + 1
	if e <= s {
		return n
	}
	lastBits := e - s
	bitMask := (uint64(1) << lastBits) - 1
	return (n + bitMask) &^ bitMask
}

// MarshalEnvelope serializes a Type 1 (URL) or Type 2 (Message + Attachments) envelope.
func MarshalEnvelope(env Envelope) ([]byte, error) {
	switch env.Type {
	case EnvelopeTypeURL:
		urlBytes := []byte(env.URL)
		if uint64(len(urlBytes)) > math.MaxUint32 {
			return nil, errors.New("rocket: URL exceeds uint32 length limit")
		}
		out := make([]byte, 1+4+len(urlBytes))
		out[0] = EnvelopeTypeURL
		binary.BigEndian.PutUint32(out[1:5], uint32(len(urlBytes)))
		copy(out[5:], urlBytes)
		return out, nil

	case EnvelopeTypeMessage:
		if len(env.Attachments) > 0xFFFF {
			return nil, errors.New("rocket: too many attachments")
		}
		msgBytes := []byte(env.Message)
		if uint64(len(msgBytes)) > math.MaxUint32 {
			return nil, errors.New("rocket: message exceeds uint32 length limit")
		}
		total := uint64(1) + 4 + uint64(len(msgBytes)) + 2
		for _, att := range env.Attachments {
			if len(att.Name) > 0xFFFF {
				return nil, fmt.Errorf("rocket: attachment name %q too long", att.Name)
			}
			add := uint64(2) + uint64(len(att.Name)) + 8 + uint64(len(att.Data))
			if total > math.MaxInt-add {
				return nil, errors.New("rocket: envelope size overflow")
			}
			total += add
		}
		out := make([]byte, int(total))
		pos := 0
		out[pos] = EnvelopeTypeMessage
		pos++
		binary.BigEndian.PutUint32(out[pos:pos+4], uint32(len(msgBytes)))
		pos += 4
		pos += copy(out[pos:], msgBytes)
		binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(env.Attachments)))
		pos += 2
		for _, att := range env.Attachments {
			nameBytes := []byte(att.Name)
			binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(nameBytes)))
			pos += 2
			pos += copy(out[pos:], nameBytes)
			binary.BigEndian.PutUint64(out[pos:pos+8], uint64(len(att.Data)))
			pos += 8
			pos += copy(out[pos:], att.Data)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("rocket: unknown envelope type %d", env.Type)
	}
}

// UnmarshalEnvelope parses a Type 1 or Type 2 Rocket inner envelope, rejecting truncated or trailing data.
func UnmarshalEnvelope(raw []byte) (Envelope, error) {
	var env Envelope
	if len(raw) < 1 {
		return env, errors.New("rocket: empty envelope")
	}
	env.Type = raw[0]
	pos := 1

	switch env.Type {
	case EnvelopeTypeURL:
		if len(raw) < pos+4 {
			return env, errors.New("rocket: truncated URL envelope")
		}
		urlLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if urlLen < 0 || len(raw)-pos != urlLen {
			return env, errors.New("rocket: invalid URL envelope length")
		}
		env.URL = string(raw[pos : pos+urlLen])
		return env, nil

	case EnvelopeTypeMessage:
		if len(raw) < pos+4 {
			return env, errors.New("rocket: truncated message envelope")
		}
		msgLen := binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
		if uint64(len(raw)-pos) < uint64(msgLen)+2 {
			return env, errors.New("rocket: truncated message body")
		}
		env.Message = string(raw[pos : pos+int(msgLen)])
		pos += int(msgLen)

		attCount := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if attCount > 0 {
			env.Attachments = make([]Attachment, 0, attCount)
		}
		for range attCount {
			if len(raw)-pos < 2 {
				return env, errors.New("rocket: truncated attachment name length")
			}
			nameLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
			pos += 2
			if len(raw)-pos < nameLen+8 {
				return env, errors.New("rocket: truncated attachment header")
			}
			name := string(raw[pos : pos+nameLen])
			pos += nameLen
			dataLen := binary.BigEndian.Uint64(raw[pos : pos+8])
			pos += 8
			if dataLen > uint64(len(raw)-pos) {
				return env, errors.New("rocket: truncated attachment data")
			}
			data := make([]byte, int(dataLen))
			copy(data, raw[pos:pos+int(dataLen)])
			pos += int(dataLen)
			env.Attachments = append(env.Attachments, Attachment{Name: name, Data: data})
		}
		if pos != len(raw) {
			return env, errors.New("rocket: trailing bytes in message envelope")
		}
		return env, nil

	default:
		return env, fmt.Errorf("rocket: unknown envelope type %d", env.Type)
	}
}

// PackEnvelope serializes env, applies continuous deflate-raw compression if smaller,
// prepends the 8-byte inner_stream_len, and pads with zeros to max(4096, Padme(8 + len(stream))).
func PackEnvelope(env Envelope) (padded []byte, flags byte, err error) {
	raw, err := MarshalEnvelope(env)
	if err != nil {
		return nil, 0, err
	}
	if len(raw) > MaxDecompressedBytes {
		return nil, 0, fmt.Errorf("rocket: envelope size %d exceeds 128 MiB limit", len(raw))
	}

	var compBuf bytes.Buffer
	zw, err := flate.NewWriter(&compBuf, flate.DefaultCompression)
	if err != nil {
		return nil, 0, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}

	stream := raw
	if compBuf.Len() < len(raw) {
		stream = compBuf.Bytes()
		flags = FlagDeflateRaw
	}

	unpaddedLen := uint64(8) + uint64(len(stream))
	if unpaddedLen > MaxPaddedPlaintextBytes {
		return nil, 0, fmt.Errorf("rocket: payload size %d exceeds 96 MiB limit", unpaddedLen)
	}

	paddedTotal := Padme(unpaddedLen)
	if paddedTotal < MinPadmeTotal {
		paddedTotal = MinPadmeTotal
	}
	if paddedTotal > MaxPaddedPlaintextBytes {
		paddedTotal = MaxPaddedPlaintextBytes
	}

	out := make([]byte, paddedTotal)
	binary.BigEndian.PutUint64(out[0:8], uint64(len(stream)))
	copy(out[8:], stream)
	return out, flags, nil
}

// UnpackEnvelope strips Padmé padding, optionally inflates deflate-raw (capped at 128 MiB),
// and parses the inner Rocket envelope.
func UnpackEnvelope(padded []byte, flags byte) (Envelope, error) {
	return UnpackEnvelopeContext(context.Background(), padded, flags)
}

// UnpackEnvelopeContext strips and validates Padmé zero-padding, optionally inflates deflate-raw
// in bounded 64 KiB chunks (capped at 128 MiB with per-chunk ctx checks and no trailing bytes),
// and parses the inner Rocket envelope.
func UnpackEnvelopeContext(ctx context.Context, padded []byte, flags byte) (Envelope, error) {
	var env Envelope
	if flags&^FlagDeflateRaw != 0 {
		return env, fmt.Errorf("rocket: unsupported envelope flags 0x%02x", flags)
	}
	if len(padded) < 8 {
		return env, errors.New("rocket: truncated padded payload")
	}
	streamLen := binary.BigEndian.Uint64(padded[0:8])
	if streamLen > uint64(len(padded)-8) {
		return env, errors.New("rocket: inner_stream_len exceeds padded payload")
	}

	streamEnd := 8 + int(streamLen)
	for _, b := range padded[streamEnd:] {
		if b != 0 {
			return env, errors.New("rocket: non-zero Padme padding byte")
		}
	}

	stream := padded[8:streamEnd]
	if flags&FlagDeflateRaw != 0 {
		br := bytes.NewReader(stream)
		zr := flate.NewReader(br)
		defer zr.Close()

		const chunkSize = 64 * 1024
		buf := make([]byte, chunkSize)
		var decompressed []byte
		for {
			if err := ctx.Err(); err != nil {
				return env, fmt.Errorf("rocket: deflate-raw decompression canceled: %w", err)
			}
			n, readErr := zr.Read(buf)
			if n > 0 {
				need := len(decompressed) + n
				if need > MaxDecompressedBytes {
					return env, errors.New("rocket: decompressed payload exceeds 128 MiB limit")
				}
				if cap(decompressed) < need {
					newCap := cap(decompressed) * 2
					if newCap < need {
						newCap = need
					}
					if newCap > MaxDecompressedBytes {
						newCap = MaxDecompressedBytes
					}
					next := make([]byte, len(decompressed), newCap)
					copy(next, decompressed)
					decompressed = next
				}
				decompressed = append(decompressed, buf[:n]...)
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				return env, fmt.Errorf("rocket: deflate-raw decompression failed: %w", readErr)
			}
		}
		if err := zr.Close(); err != nil {
			return env, fmt.Errorf("rocket: deflate-raw close failed: %w", err)
		}
		if br.Len() != 0 {
			return env, errors.New("rocket: trailing bytes after deflate stream")
		}
		stream = decompressed
	}

	return UnmarshalEnvelope(stream)
}
