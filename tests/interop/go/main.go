package main

import (
	"bufio"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/stefanovazzoler/rocket/clients/go/pkg/rocket"
)

type batchReq struct {
	Op string `json:"op"`

	// Common hex fields
	DataHex string `json:"data_hex,omitempty"`

	// HKDF
	IKMHex  string `json:"ikm_hex,omitempty"`
	SaltHex string `json:"salt_hex,omitempty"`
	InfoHex string `json:"info_hex,omitempty"`
	Len     int    `json:"len,omitempty"`

	// Argon2id
	PasswordHex string `json:"password_hex,omitempty"`
	T           uint32 `json:"t,omitempty"`
	M           uint32 `json:"m,omitempty"`
	P           uint8  `json:"p,omitempty"`
	KeyLen      uint32 `json:"key_len,omitempty"`

	// ShareID
	ShareID string `json:"share_id,omitempty"`

	// Padme
	N uint64 `json:"n,omitempty"`

	// Envelope
	Type        byte            `json:"type,omitempty"`
	URL         string          `json:"url,omitempty"`
	Message     string          `json:"message,omitempty"`
	Attachments []attachmentDTO `json:"attachments"`
	PaddedHex   string          `json:"padded_hex,omitempty"`
	Flags       byte            `json:"flags,omitempty"`

	// Keys & Blob
	PreHex       string `json:"pre_hex,omitempty"`
	OPRFSHex     string `json:"oprf_s_hex,omitempty"`
	InstanceID   string `json:"instance_id,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	PlaintextHex string `json:"plaintext_hex,omitempty"`
	WireHex      string `json:"wire_hex,omitempty"`
	LookupKeyHex string `json:"lookup_key_hex,omitempty"`
	KEKHex       string `json:"kek_hex,omitempty"`
	KCommitHex   string `json:"kcommit_hex,omitempty"`

	// PoW
	BodyBytes    int64             `json:"body_bytes,omitempty"`
	PoWOp        string            `json:"pow_op,omitempty"`
	KeySlotHex   string            `json:"key_slot_hex,omitempty"`
	TimestampSec int64             `json:"timestamp_sec,omitempty"`
	SizeBucket   int               `json:"size_bucket,omitempty"`
	PoWEpochHex  string            `json:"pow_epoch_hex,omitempty"`
	Nonce        uint64            `json:"nonce,omitempty"`
	Policy       *rocket.PoWPolicy `json:"policy,omitempty"`
	OPRFPoWBits  int               `json:"oprf_pow_bits,omitempty"`
}

type attachmentDTO struct {
	Name    string `json:"name"`
	DataHex string `json:"data_hex"`
}

type batchResp struct {
	OK          bool            `json:"ok"`
	Error       string          `json:"error,omitempty"`
	Hex         string          `json:"hex,omitempty"`
	Normalized  string          `json:"normalized,omitempty"`
	PadmeSize   uint64          `json:"padme_size"`
	PaddedHex   string          `json:"padded_hex,omitempty"`
	Flags       byte            `json:"flags"`
	Type        byte            `json:"type"`
	URL         string          `json:"url,omitempty"`
	Message     string          `json:"message,omitempty"`
	Attachments []attachmentDTO `json:"attachments"`
	MasterHex   string          `json:"master_hex,omitempty"`
	LookupHex   string          `json:"lookup_hex,omitempty"`
	KEKHex      string          `json:"kek_hex,omitempty"`
	KCommitHex  string          `json:"kcommit_hex,omitempty"`
	DelTokHex   string          `json:"delete_token_hex,omitempty"`
	DelHashHex  string          `json:"delete_hash_hex,omitempty"`
	WireHex     string          `json:"wire_hex,omitempty"`
	PlainHex    string          `json:"plain_hex"`
	SizeBucket  int             `json:"size_bucket"`
	Difficulty  int             `json:"difficulty"`
	LeadingZero int             `json:"leading_zero"`
}

func mustHex(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func handleBatchLine(line []byte) batchResp {
	var req batchReq
	if err := json.Unmarshal(line, &req); err != nil {
		return batchResp{OK: false, Error: err.Error()}
	}
	switch req.Op {
	case "sha256":
		sum := sha256.Sum256(mustHex(req.DataHex))
		return batchResp{OK: true, Hex: hex.EncodeToString(sum[:])}

	case "hkdf_sha256":
		out, err := hkdf.Key(sha256.New, mustHex(req.IKMHex), mustHex(req.SaltHex), string(mustHex(req.InfoHex)), req.Len)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, Hex: hex.EncodeToString(out)}

	case "argon2id":
		out, err := rocket.Argon2id(mustHex(req.PasswordHex), mustHex(req.SaltHex), req.T, req.M, req.P, req.KeyLen)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, Hex: hex.EncodeToString(out)}

	case "normalize_share_id":
		norm, err := rocket.NormalizeShareID(req.ShareID)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, Normalized: norm}

	case "padme":
		return batchResp{OK: true, PadmeSize: rocket.Padme(req.N)}

	case "pack_envelope":
		atts := make([]rocket.Attachment, len(req.Attachments))
		for i, a := range req.Attachments {
			atts[i] = rocket.Attachment{Name: a.Name, Data: mustHex(a.DataHex)}
		}
		padded, flags, err := rocket.PackEnvelope(rocket.Envelope{
			Type:        req.Type,
			URL:         req.URL,
			Message:     req.Message,
			Attachments: atts,
		})
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, PaddedHex: hex.EncodeToString(padded), Flags: flags}

	case "unpack_envelope":
		env, err := rocket.UnpackEnvelope(mustHex(req.PaddedHex), req.Flags)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		atts := make([]attachmentDTO, len(env.Attachments))
		for i, a := range env.Attachments {
			atts[i] = attachmentDTO{Name: a.Name, DataHex: hex.EncodeToString(a.Data)}
		}
		return batchResp{
			OK:          true,
			Type:        env.Type,
			URL:         env.URL,
			Message:     env.Message,
			Attachments: atts,
		}

	case "derive_keys":
		var pre [32]byte
		var oprfS [rocket.OPRFKeyBytes]byte
		copy(pre[:], mustHex(req.PreHex))
		copy(oprfS[:], mustHex(req.OPRFSHex))
		keys, err := rocket.DeriveKeys(pre, oprfS, req.InstanceID, req.Namespace)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{
			OK:         true,
			MasterHex:  hex.EncodeToString(keys.Master[:]),
			LookupHex:  hex.EncodeToString(keys.LookupKey[:]),
			KEKHex:     hex.EncodeToString(keys.KEK[:]),
			KCommitHex: hex.EncodeToString(keys.KCommit[:]),
			DelTokHex:  hex.EncodeToString(keys.DeleteToken[:]),
			DelHashHex: hex.EncodeToString(keys.DeleteHash[:]),
		}

	case "encrypt_blob":
		var keys rocket.Keys
		copy(keys.LookupKey[:], mustHex(req.LookupKeyHex))
		copy(keys.KEK[:], mustHex(req.KEKHex))
		copy(keys.KCommit[:], mustHex(req.KCommitHex))
		wire, err := rocket.EncryptBlob(keys, req.Namespace, req.Flags, mustHex(req.PlaintextHex))
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, WireHex: hex.EncodeToString(wire)}

	case "decrypt_blob":
		var keys rocket.Keys
		copy(keys.LookupKey[:], mustHex(req.LookupKeyHex))
		copy(keys.KEK[:], mustHex(req.KEKHex))
		copy(keys.KCommit[:], mustHex(req.KCommitHex))
		plain, flags, err := rocket.DecryptBlob(keys, req.Namespace, mustHex(req.WireHex))
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		return batchResp{OK: true, PlainHex: hex.EncodeToString(plain), Flags: flags}

	case "pow_info":
		sb, err := rocket.SizeBucketForBytes(req.BodyBytes)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		var diff int
		if req.Policy != nil && len(req.PoWOp) == 1 {
			diff, err = req.Policy.Difficulty(req.PoWOp[0], sb, req.OPRFPoWBits)
			if err != nil {
				return batchResp{OK: false, Error: err.Error()}
			}
		}
		var keySlot [32]byte
		copy(keySlot[:], mustHex(req.KeySlotHex))
		var opByte byte = 'G'
		if len(req.PoWOp) == 1 {
			opByte = req.PoWOp[0]
		}
		var powEpoch [rocket.PoWEpochBytes]byte
		if req.PoWEpochHex != "" {
			rawEpoch := mustHex(req.PoWEpochHex)
			if len(rawEpoch) != rocket.PoWEpochBytes {
				return batchResp{OK: false, Error: "pow_epoch_hex must be 16 bytes"}
			}
			copy(powEpoch[:], rawEpoch)
		}
		in, err := rocket.BuildPoWInput(req.Namespace, opByte, keySlot, req.TimestampSec, req.SizeBucket, req.InstanceID, powEpoch, req.Nonce)
		if err != nil {
			return batchResp{OK: false, Error: err.Error()}
		}
		sum := sha256.Sum256(in[:])
		return batchResp{
			OK:          true,
			SizeBucket:  sb,
			Difficulty:  diff,
			Hex:         hex.EncodeToString(in[:]),
			LeadingZero: rocket.LeadingZeroBits(sum),
		}

	default:
		return batchResp{OK: false, Error: "unknown op: " + req.Op}
	}
}

func runBatch() {
	reader := bufio.NewReaderSize(os.Stdin, 64*1024*1024)
	writer := bufio.NewWriter(os.Stdout)
	defer writer.Flush()

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			resp := handleBatchLine(line)
			enc, mErr := json.Marshal(resp)
			if mErr != nil {
				panic(mErr)
			}
			writer.Write(enc)
			writer.WriteByte('\n')
			writer.Flush()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
	}
}

type e2ePayload struct {
	Type        byte   `json:"type"`
	URL         string `json:"url,omitempty"`
	Message     string `json:"message,omitempty"`
	Attachments []struct {
		Name    string `json:"name"`
		DataB64 string `json:"data_b64"`
	} `json:"attachments,omitempty"`
}

func runE2ECreate(args []string) {
	if len(args) != 5 {
		fmt.Fprintf(os.Stderr, "usage: e2e-create <baseURL> <ns> <shareID> <payloadJSONFile> <ttlSec>\n")
		os.Exit(2)
	}
	baseURL, ns, shareID, payloadFile, ttlStr := args[0], args[1], args[2], args[3], args[4]
	ttlSec, err := strconv.ParseInt(ttlStr, 10, 64)
	if err != nil {
		panic(err)
	}
	raw, err := os.ReadFile(payloadFile)
	if err != nil {
		panic(err)
	}
	var p e2ePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		panic(err)
	}
	env := rocket.Envelope{
		Type:    p.Type,
		URL:     p.URL,
		Message: p.Message,
	}
	for _, a := range p.Attachments {
		b, err := base64.StdEncoding.DecodeString(a.DataB64)
		if err != nil {
			panic(err)
		}
		env.Attachments = append(env.Attachments, rocket.Attachment{Name: a.Name, Data: b})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := rocket.NewClient(baseURL)
	normID, expiresAt, err := client.CreateEnvelope(ctx, ns, shareID, env, ttlSec)
	if err != nil {
		panic(err)
	}
	out, _ := json.Marshal(map[string]any{
		"share_id":   normID,
		"expires_at": expiresAt,
	})
	fmt.Println(string(out))
}

func runE2EGet(args []string) {
	if len(args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: e2e-get <baseURL> <ns> <shareID>\n")
		os.Exit(2)
	}
	baseURL, ns, shareID := args[0], args[1], args[2]
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := rocket.NewClient(baseURL)
	env, err := client.GetEnvelope(ctx, ns, shareID)
	if err != nil {
		panic(err)
	}
	resp := e2ePayload{
		Type:    env.Type,
		URL:     env.URL,
		Message: env.Message,
	}
	for _, a := range env.Attachments {
		resp.Attachments = append(resp.Attachments, struct {
			Name    string `json:"name"`
			DataB64 string `json:"data_b64"`
		}{
			Name:    a.Name,
			DataB64: base64.StdEncoding.EncodeToString(a.Data),
		})
	}
	out, _ := json.Marshal(resp)
	fmt.Println(string(out))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: rocket-interop-go <batch|e2e-create|e2e-get> ...\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "batch":
		runBatch()
	case "e2e-create":
		runE2ECreate(os.Args[2:])
	case "e2e-get":
		runE2EGet(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		os.Exit(2)
	}
}
