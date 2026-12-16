package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"

	"github.com/stefanovazzoler/rocket/server/internal/config"
)

var ErrBypassInvalid = errors.New("bypass_invalid")

type bypassEntry struct {
	remaining   int64
	expiresAt   int64
	allowDelete bool
}

// BypassStore tracks fixed-use PoW bypass tokens in memory.
// When no tokens are configured, entries remains nil (0 bytes overhead).
type BypassStore struct {
	mu      sync.Mutex
	entries map[[32]byte]*bypassEntry
}

// NewBypassStore initializes a BypassStore from config. Returns an empty nil-backed store if unconfigured.
func NewBypassStore(tokens []config.BypassTokenConfig) *BypassStore {
	if len(tokens) == 0 {
		return &BypassStore{}
	}
	entries := make(map[[32]byte]*bypassEntry, len(tokens))
	for _, t := range tokens {
		b, err := hex.DecodeString(t.HashHex)
		if err != nil || len(b) != 32 || t.Uses <= 0 {
			continue
		}
		var hash [32]byte
		copy(hash[:], b)
		entries[hash] = &bypassEntry{
			remaining:   t.Uses,
			expiresAt:   t.ExpiresAt,
			allowDelete: t.AllowDelete,
		}
	}
	if len(entries) == 0 {
		entries = nil
	}
	return &BypassStore{entries: entries}
}

// Spend validates token and atomically decrements its remaining uses.
func (b *BypassStore) Spend(token string, isDelete bool, now int64) (int64, error) {
	if b == nil || b.entries == nil || token == "" {
		return 0, ErrBypassInvalid
	}
	hash := sha256.Sum256([]byte(token))

	b.mu.Lock()
	defer b.mu.Unlock()

	e := b.entries[hash]
	if e == nil {
		return 0, ErrBypassInvalid
	}
	if e.expiresAt > 0 && now >= e.expiresAt {
		return 0, ErrBypassInvalid
	}
	if e.remaining <= 0 {
		return 0, ErrBypassInvalid
	}
	if isDelete && !e.allowDelete {
		return 0, ErrBypassInvalid
	}
	e.remaining--
	return e.remaining, nil
}

// Refund restores one use to a previously spent bypass token when a write fails before Commit.
func (b *BypassStore) Refund(token string) {
	if b == nil || b.entries == nil || token == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))

	b.mu.Lock()
	defer b.mu.Unlock()

	if e := b.entries[hash]; e != nil {
		e.remaining++
	}
}
