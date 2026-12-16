package rocket

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestPadme(t *testing.T) {
	if Padme(4096) != 4096 {
		t.Fatalf("Padme(4096) = %d, want 4096", Padme(4096))
	}
	if Padme(4097) != 4352 {
		t.Fatalf("Padme(4097) = %d, want 4352", Padme(4097))
	}
	for _, n := range []uint64{8, 100, 5000, 123456, 10_000_000} {
		p := Padme(n)
		if p < n {
			t.Fatalf("Padme(%d) = %d < n", n, p)
		}
		if float64(p-n)/float64(n) > 0.13 {
			t.Fatalf("Padme(%d) = %d exceeds ~12%% overhead", n, p)
		}
	}
}

func TestEnvelopePackUnpack(t *testing.T) {
	// Type 1: URL
	urlEnv := Envelope{
		Type: EnvelopeTypeURL,
		URL:  "https://example.com/path?a=1&b=2",
	}
	padded, flags, err := PackEnvelope(urlEnv)
	if err != nil {
		t.Fatalf("PackEnvelope URL: %v", err)
	}
	if len(padded) != MinPadmeTotal {
		t.Fatalf("expected padded length %d, got %d", MinPadmeTotal, len(padded))
	}
	gotURL, err := UnpackEnvelope(padded, flags)
	if err != nil {
		t.Fatalf("UnpackEnvelope URL: %v", err)
	}
	if gotURL.Type != EnvelopeTypeURL || gotURL.URL != urlEnv.URL {
		t.Fatalf("URL mismatch: got %+v, want %+v", gotURL, urlEnv)
	}

	// Type 2: Compressible message + attachment
	msgEnv := Envelope{
		Type:    EnvelopeTypeMessage,
		Message: string(bytes.Repeat([]byte("hello rocket "), 200)),
		Attachments: []Attachment{
			{Name: "notes.txt", Data: bytes.Repeat([]byte("A"), 1024)},
		},
	}
	padded, flags, err = PackEnvelope(msgEnv)
	if err != nil {
		t.Fatalf("PackEnvelope Message: %v", err)
	}
	if flags&FlagDeflateRaw == 0 {
		t.Fatal("expected FlagDeflateRaw to be set for compressible payload")
	}
	gotMsg, err := UnpackEnvelope(padded, flags)
	if err != nil {
		t.Fatalf("UnpackEnvelope Message: %v", err)
	}
	if gotMsg.Message != msgEnv.Message || len(gotMsg.Attachments) != 1 || !bytes.Equal(gotMsg.Attachments[0].Data, msgEnv.Attachments[0].Data) {
		t.Fatal("Message+Attachments round-trip mismatch")
	}

	// Incompressible random attachment should keep flags == 0x00.
	randData := make([]byte, 8192)
	if _, err := rand.Read(randData); err != nil {
		t.Fatal(err)
	}
	incompEnv := Envelope{
		Type:        EnvelopeTypeMessage,
		Attachments: []Attachment{{Name: "rand.bin", Data: randData}},
	}
	padded, flags, err = PackEnvelope(incompEnv)
	if err != nil {
		t.Fatal(err)
	}
	if flags != 0 {
		t.Fatalf("expected flags=0 for incompressible data, got 0x%02x", flags)
	}
	gotIncomp, err := UnpackEnvelope(padded, flags)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotIncomp.Attachments[0].Data, randData) {
		t.Fatal("incompressible attachment mismatch")
	}
}

func TestUnpackDecompressionLimit(t *testing.T) {
	// Compress 128 MiB + 1 KiB of zeros -> tiny deflate stream that exceeds MaxDecompressedBytes.
	var comp bytes.Buffer
	zw, err := flate.NewWriter(&comp, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 1024*1024)
	for range 129 {
		if _, err := zw.Write(zeros); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	padded := make([]byte, 8+comp.Len())
	binary.BigEndian.PutUint64(padded[:8], uint64(comp.Len()))
	copy(padded[8:], comp.Bytes())

	if _, err := UnpackEnvelope(padded, FlagDeflateRaw); err == nil {
		t.Fatal("expected error when decompressed payload exceeds 128 MiB")
	}
}

func TestUnpackHardeningPaddingTrailingAndContext(t *testing.T) {
	env := Envelope{
		Type:    EnvelopeTypeMessage,
		Message: string(bytes.Repeat([]byte("compress-me-please "), 50)),
	}
	padded, flags, err := PackEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if flags&FlagDeflateRaw == 0 {
		t.Fatal("expected compressed payload")
	}

	// 1. Non-zero Padmé padding byte must be rejected.
	badPad := append([]byte(nil), padded...)
	badPad[len(badPad)-1] = 0x01
	if _, err := UnpackEnvelope(badPad, flags); err == nil {
		t.Fatal("expected error on non-zero Padme padding byte")
	}

	// 2. Trailing unread bytes after deflate final block must be rejected.
	streamLen := binary.BigEndian.Uint64(padded[:8])
	trailing := make([]byte, 8+int(streamLen)+2)
	binary.BigEndian.PutUint64(trailing[:8], streamLen+2)
	copy(trailing[8:], padded[8:8+int(streamLen)])
	trailing[8+int(streamLen)] = 0xDE
	trailing[8+int(streamLen)+1] = 0xAD
	if _, err := UnpackEnvelope(trailing, FlagDeflateRaw); err == nil {
		t.Fatal("expected error on trailing bytes after deflate stream")
	}

	// 3. Canceled context must abort UnpackEnvelopeContext.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := UnpackEnvelopeContext(ctx, padded, flags); err == nil {
		t.Fatal("expected error on canceled context")
	}
}
