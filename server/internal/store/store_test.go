package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stefanovazzoler/rocket/server/internal/config"
)

func testNamespaces() map[string]config.NamespaceConfig {
	ns := config.DefaultRocketNamespace()
	ns.QuotaBytes = 1024 * 1024
	ns.MaxObjects = 100
	return map[string]config.NamespaceConfig{"rocket": ns}
}

func TestStoreLifecycleAndTombstones(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var testPepper [32]byte
	testPepper[0] = 0xAB
	st, err := NewShardedFSStore(dir, config.PersistEphemeral, false, testNamespaces(), testPepper)
	if err != nil {
		t.Fatalf("NewShardedFSStore: %v", err)
	}
	defer st.Close()

	var dbKey [32]byte
	dbKey[0] = 0x42
	var delToken [32]byte
	delToken[0] = 0x99
	delHash := sha256.Sum256(delToken[:])

	res, err := st.Reserve(ctx, "rocket", dbKey, 8192, false, nil)
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	stats := st.Stats(ctx, "rocket")
	if stats.InFlightBytes != 8192 {
		t.Fatalf("expected InFlightBytes=8192, got %d", stats.InFlightBytes)
	}

	// Duplicate Reserve while pending must fail with ErrConflict.
	if _, err := st.Reserve(ctx, "rocket", dbKey, 4096, false, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on pending key, got %v", err)
	}

	f, relPath, err := st.OpenBlobWriter("rocket", res.FileID)
	if err != nil {
		t.Fatalf("OpenBlobWriter: %v", err)
	}
	payload := []byte("encrypted-blob-data")
	if _, err := f.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	now := time.Now().Unix()
	putRes, err := st.Commit(ctx, res, ObjectMeta{
		Size:          int64(len(payload)),
		ExpiresAt:     now + 7200,
		HasDeleteHash: true,
		DeleteHash:    delHash,
	}, relPath)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if !putRes.Created {
		t.Fatal("expected Created=true")
	}

	// Small object bills at least 4096 bytes.
	stats = st.Stats(ctx, "rocket")
	if stats.LiveObjects != 1 || stats.BilledBytes != 4096 || stats.InFlightBytes != 0 {
		t.Fatalf("unexpected stats after commit: %+v", stats)
	}

	// Get returns exact payload.
	rc, meta, err := st.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) || meta.Size != int64(len(payload)) {
		t.Fatalf("Get mismatch: got %q meta %+v", got, meta)
	}

	// Wrong delete token -> ErrForbidden.
	var wrongToken [32]byte
	if err := st.Delete(ctx, "rocket", dbKey, &wrongToken); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}

	// Valid delete token -> creates tombstone, frees billed bytes, blocks Reserve and Get.
	if err := st.Delete(ctx, "rocket", dbKey, &delToken); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	stats = st.Stats(ctx, "rocket")
	if stats.LiveObjects != 0 || stats.TombstoneObjects != 1 || stats.BilledBytes != 0 {
		t.Fatalf("unexpected stats after delete: %+v", stats)
	}
	if _, _, err := st.Get(ctx, "rocket", dbKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	if _, err := st.Reserve(ctx, "rocket", dbKey, 4096, false, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on tombstoned key, got %v", err)
	}

	// Sweep far in future removes tombstone.
	removed, err := st.SweepExpired(ctx, now+100000)
	if err != nil || removed != 1 {
		t.Fatalf("SweepExpired: removed=%d err=%v", removed, err)
	}
	stats = st.Stats(ctx, "rocket")
	if stats.TombstoneObjects != 0 {
		t.Fatalf("expected 0 tombstones after sweep, got %d", stats.TombstoneObjects)
	}
}

func TestEphemeralRefusesMetaLogUnlessForced(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, walFileName), []byte("stub"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewShardedFSStore(dir, config.PersistEphemeral, false, testNamespaces(), [32]byte{}); !errors.Is(err, ErrEphemeralMetaExists) {
		t.Fatalf("expected ErrEphemeralMetaExists, got %v", err)
	}
	st, err := NewShardedFSStore(dir, config.PersistEphemeral, true, testNamespaces(), [32]byte{})
	if err != nil {
		t.Fatalf("expected forced ephemeral wipe to succeed: %v", err)
	}
	_ = st.Close()
}

func TestDurableWALReplayTruncationAndCompact(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	nsMap := testNamespaces()

	var testPepper [32]byte
	testPepper[0] = 0xCD
	st, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, testPepper)
	if err != nil {
		t.Fatalf("NewShardedFSStore durable: %v", err)
	}

	var dbKey [32]byte
	dbKey[0] = 7
	res, err := st.Reserve(ctx, "rocket", dbKey, 4096, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, rel, err := st.OpenBlobWriter("rocket", res.FileID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("durable-hello"))
	_ = f.Close()

	now := time.Now().Unix()
	if _, err := st.Commit(ctx, res, ObjectMeta{Size: 13, ExpiresAt: now + 3600}, rel); err != nil {
		t.Fatal(err)
	}

	// Compact concurrently with reads.
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 10; i++ {
			rc, _, gErr := st.Get(ctx, "rocket", dbKey)
			if gErr == nil {
				_ = rc.Close()
			}
		}
	})
	if err := st.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	wg.Wait()
	_ = st.Close()

	// Append a partial crash tail to meta.log and create an orphan blob.
	walPath := filepath.Join(dir, walFileName)
	wf, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wf.Write([]byte{1, 6, 'r', 'o', 'c'}) // truncated tail
	_ = wf.Close()

	orphanDir := filepath.Join(dir, "blobs", "rocket", "aa")
	_ = os.MkdirAll(orphanDir, 0o750)
	orphanFile := filepath.Join(orphanDir, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	_ = os.WriteFile(orphanFile, []byte("orphan"), 0o600)

	// Reopen: should truncate crash tail, sweep orphan, and keep committed object.
	st2, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, testPepper)
	if err != nil {
		t.Fatalf("reopen durable: %v", err)
	}
	defer st2.Close()

	if _, err := os.Stat(orphanFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphan file to be swept, stat err=%v", err)
	}
	rc, _, err := st2.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatalf("Get after durable replay: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "durable-hello" {
		t.Fatalf("unexpected data after replay: %q", got)
	}
}

func BenchmarkStoreReserveCommitGet(b *testing.B) {
	ctx := context.Background()
	nsMap := testNamespaces()
	ns := nsMap["rocket"]
	ns.MaxObjects = 1000000
	ns.QuotaBytes = 10 << 30
	nsMap["rocket"] = ns

	st, err := NewShardedFSStore(b.TempDir(), config.PersistEphemeral, false, nsMap, [32]byte{})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	exp := time.Now().Unix() + 3600
	i := 0
	for b.Loop() {
		var k [32]byte
		copy(k[:], fmt.Sprintf("key-%08d", i))
		i++
		res, err := st.Reserve(ctx, "rocket", k, 4096, false, nil)
		if err != nil {
			b.Fatal(err)
		}
		f, rel, err := st.OpenBlobWriter("rocket", res.FileID)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = f.Write([]byte("bench"))
		_ = f.Close()
		if _, err := st.Commit(ctx, res, ObjectMeta{Size: 5, ExpiresAt: exp}, rel); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzParseWALRecord(f *testing.F) {
	rec := walRecord{
		op:          walOpPut,
		ns:          "rocket",
		size:        128,
		billedBytes: 4096,
		expiresAt:   1797264000,
	}
	f.Add(encodeWALRecord(rec))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseWALRecord(bytes.NewReader(data))
	})
}

func TestAtomicPutOverwriteAndPepperedDeleteHash(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	nsMap := testNamespaces()
	ns := nsMap["rocket"]
	ns.AllowPut = true
	ns.RequireDeleteHash = true
	nsMap["rocket"] = ns

	var pepper [32]byte
	pepper[0] = 0x55
	st, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var dbKey, delToken [32]byte
	dbKey[0] = 0x11
	delToken[0] = 0x22
	delHash := sha256.Sum256(delToken[:])
	now := time.Now().Unix()

	// Create initial entry.
	res1, err := st.Reserve(ctx, "rocket", dbKey, 4096, true, nil)
	if err != nil {
		t.Fatalf("Reserve initial: %v", err)
	}
	f1, rel1, err := st.OpenBlobWriter("rocket", res1.FileID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f1.Write([]byte("version-1"))
	_ = f1.Close()
	if _, err := st.Commit(ctx, res1, ObjectMeta{Size: 9, ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: delHash}, rel1); err != nil {
		t.Fatal(err)
	}

	// Verify stored deleteHash in memory is peppered (not raw SHA-256).
	rc0, meta0, err := st.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = rc0.Close()
	if meta0.DeleteHash == delHash {
		t.Fatal("stored deleteHash must be peppered, not raw SHA-256")
	}

	// Overwrite with wrong token fails atomically in Reserve with ErrForbidden without mutating quota.
	var badToken [32]byte
	if _, err := st.Reserve(ctx, "rocket", dbKey, 4096, true, &badToken); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden on bad overwrite token, got %v", err)
	}
	if st.Stats(ctx, "rocket").InFlightBytes != 0 {
		t.Fatal("InFlightBytes must remain 0 after rejected Reserve")
	}

	// Overwrite with valid token keeps live entry readable during in-flight write and blocks concurrent Reserve.
	res2, err := st.Reserve(ctx, "rocket", dbKey, 4096, true, &delToken)
	if err != nil {
		t.Fatalf("Reserve overwrite: %v", err)
	}
	if _, err := st.Reserve(ctx, "rocket", dbKey, 4096, true, &delToken); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for second concurrent overwrite Reserve, got %v", err)
	}

	// Concurrent Get and Compact still see live v1.
	rc, _, err := st.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatalf("Get during in-flight overwrite: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "version-1" {
		t.Fatalf("expected version-1 during overwrite, got %q", got)
	}
	if err := st.Compact(); err != nil {
		t.Fatalf("Compact during in-flight overwrite: %v", err)
	}

	// Abort leaves live v1 intact.
	st.Abort(ctx, res2)
	rc, _, err = st.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatalf("Get after aborted overwrite: %v", err)
	}
	got, _ = io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "version-1" {
		t.Fatalf("expected version-1 after abort, got %q", got)
	}

	// Commit new overwrite swaps atomically to v2.
	res3, err := st.Reserve(ctx, "rocket", dbKey, 4096, true, &delToken)
	if err != nil {
		t.Fatalf("Reserve overwrite 2: %v", err)
	}
	f3, rel3, err := st.OpenBlobWriter("rocket", res3.FileID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f3.Write([]byte("version-2"))
	_ = f3.Close()
	putRes, err := st.Commit(ctx, res3, ObjectMeta{Size: 9, ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: delHash}, rel3)
	if err != nil {
		t.Fatal(err)
	}
	if putRes.Created {
		t.Fatal("expected Created=false on overwrite")
	}
	rc, _, err = st.Get(ctx, "rocket", dbKey)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "version-2" {
		t.Fatalf("expected version-2 after commit, got %q", got)
	}
}

func TestTombstoneCeilingRoundingAndWALCorruption(t *testing.T) {
	// Tombstone expiry must always round UP to an exact hour boundary and be > now.
	now := int64(1700000100) // not hour-aligned
	exp := computeTombstoneExpiry(now, now+10, 43200)
	if exp <= now || exp%3600 != 0 {
		t.Fatalf("expected ceiling hour-aligned expiry > %d, got %d", now, exp)
	}
	if computeTombstoneExpiry(now, now, 43200) != 0 {
		t.Fatal("expected 0 when remaining TTL <= 0")
	}

	// Unknown namespace directory must NOT be deleted by sweepOrphanBlobs.
	dir := t.TempDir()
	unknownDir := filepath.Join(dir, blobsDirName, "other_ns")
	if err := os.MkdirAll(unknownDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(unknownDir, "keepme")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := NewShardedFSStore(dir, config.PersistDurable, false, testNamespaces(), [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("unknown namespace dir should not be removed: %v", err)
	}

	// Write a record, close, corrupt CRC mid-log -> replayWAL must fail closed.
	var k1, k2 [32]byte
	k1[0] = 1
	k2[0] = 2
	for _, k := range [][32]byte{k1, k2} {
		res, err := st.Reserve(context.Background(), "rocket", k, 4096, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, rel, err := st.OpenBlobWriter("rocket", res.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("data"))
		_ = f.Close()
		if _, err := st.Commit(context.Background(), res, ObjectMeta{Size: 4, ExpiresAt: time.Now().Unix() + 3600}, rel); err != nil {
			t.Fatal(err)
		}
	}
	// appendWALLocked must fail closed when walFile is nil in durable mode.
	_ = st.Close()
	st.walMu.Lock()
	err = st.appendWALLocked(walRecord{op: walOpDelete, ns: "rocket", dbKey: k1})
	st.walMu.Unlock()
	if !errors.Is(err, ErrWALClosed) {
		t.Fatalf("expected ErrWALClosed, got %v", err)
	}

	walPath := filepath.Join(dir, walFileName)
	raw, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[20] ^= 0xFF // flip a bit inside record 1 (mid-log corruption)
	if err := os.WriteFile(walPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewShardedFSStore(dir, config.PersistDurable, false, testNamespaces(), [32]byte{}); err == nil {
		t.Fatal("expected NewShardedFSStore to fail closed on mid-log WAL CRC corruption")
	}
}

func TestUnknownNamespaceWALPreservedAcrossCompactionAndPutCommitRecheck(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var pepper [32]byte
	pepper[0] = 0x77

	nsRocket := config.DefaultRocketNamespace()
	nsRocket.AllowPut = true
	nsOther := config.DefaultRocketNamespace()
	nsOther.Name = "other"

	// 1. Create entries in both "rocket" and "other".
	st1, err := NewShardedFSStore(dir, config.PersistDurable, false, map[string]config.NamespaceConfig{
		"rocket": nsRocket,
		"other":  nsOther,
	}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	var otherKey, rocketKey, delToken [32]byte
	otherKey[0] = 0x0A
	rocketKey[0] = 0x0B
	delToken[0] = 0x0C
	delHash := sha256.Sum256(delToken[:])
	now := time.Now().Unix()

	for _, tc := range []struct {
		ns  string
		key [32]byte
		val string
	}{
		{"other", otherKey, "other-ns-value"},
		{"rocket", rocketKey, "rocket-v1"},
	} {
		res, err := st1.Reserve(ctx, tc.ns, tc.key, 4096, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, rel, err := st1.OpenBlobWriter(tc.ns, res.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(tc.val))
		_ = f.Close()
		if _, err := st1.Commit(ctx, res, ObjectMeta{Size: int64(len(tc.val)), ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: delHash}, rel); err != nil {
			t.Fatal(err)
		}
	}
	_ = st1.Close()

	// 2. Reopen with ONLY "rocket" configured and run Compact(): "other" WAL record must be preserved.
	st2, err := NewShardedFSStore(dir, config.PersistDurable, false, map[string]config.NamespaceConfig{
		"rocket": nsRocket,
	}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.Compact(); err != nil {
		t.Fatalf("Compact with unknown namespace present: %v", err)
	}

	// 3. PUT overwrite Commit re-check: start overwrite, delete key before Commit -> Commit must fail with ErrConflict and NOT resurrect tombstone.
	putRes, err := st2.Reserve(ctx, "rocket", rocketKey, 4096, true, &delToken)
	if err != nil {
		t.Fatalf("Reserve overwrite: %v", err)
	}
	fPut, relPut, err := st2.OpenBlobWriter("rocket", putRes.FileID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fPut.Write([]byte("rocket-v2-stale"))
	_ = fPut.Close()

	if err := st2.Delete(ctx, "rocket", rocketKey, &delToken); err != nil {
		t.Fatalf("Delete during in-flight PUT: %v", err)
	}
	if _, err := st2.Commit(ctx, putRes, ObjectMeta{Size: 15, ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: delHash}, relPut); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when committing PUT over deleted/tombstoned key, got %v", err)
	}
	if _, _, err := st2.Get(ctx, "rocket", rocketKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected key to remain tombstoned/not-found, got %v", err)
	}
	_ = st2.Close()

	// 4. Reopen with BOTH namespaces again -> "other" entry must still be live and readable!
	st3, err := NewShardedFSStore(dir, config.PersistDurable, false, map[string]config.NamespaceConfig{
		"rocket": nsRocket,
		"other":  nsOther,
	}, pepper)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	rc, _, err := st3.Get(ctx, "other", otherKey)
	if err != nil {
		t.Fatalf("expected unknown-namespace entry to survive compaction, got %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "other-ns-value" {
		t.Fatalf("unexpected preserved value: %q", got)
	}
}

func TestF08StoreWALCrashConsistency(t *testing.T) {
	ctx := context.Background()
	nsMap := testNamespaces()
	ns := nsMap["rocket"]
	ns.AllowPut = true
	nsMap["rocket"] = ns
	var pepper [32]byte
	pepper[0] = 0x33

	t.Run("SweepExpiredSkipsPendingKeys", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		var k, delTok [32]byte
		k[0] = 0x01
		delTok[0] = 0x02
		dh := sha256.Sum256(delTok[:])
		now := time.Now().Unix()

		// Create v1 expiring soon.
		res1, err := st.Reserve(ctx, "rocket", k, 4096, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		f1, rel1, err := st.OpenBlobWriter("rocket", res1.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f1.Write([]byte("v1"))
		_ = f1.Close()
		if _, err := st.Commit(ctx, res1, ObjectMeta{Size: 2, ExpiresAt: now + 60, HasDeleteHash: true, DeleteHash: dh}, rel1); err != nil {
			t.Fatal(err)
		}

		// Start overwriting PUT (key is now in sh.pending).
		res2, err := st.Reserve(ctx, "rocket", k, 4096, true, &delTok)
		if err != nil {
			t.Fatal(err)
		}
		f2, rel2, err := st.OpenBlobWriter("rocket", res2.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f2.Write([]byte("v2"))
		_ = f2.Close()

		// Sweep at future time past v1 expiry: must skip k because it is in sh.pending.
		removed, err := st.SweepExpired(ctx, now+120)
		if err != nil {
			t.Fatal(err)
		}
		if removed != 0 {
			t.Fatalf("expected SweepExpired to skip pending key, removed=%d", removed)
		}

		// Commit of v2 must succeed cleanly.
		if _, err := st.Commit(ctx, res2, ObjectMeta{Size: 2, ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: dh}, rel2); err != nil {
			t.Fatalf("Commit after skipped sweep failed: %v", err)
		}
		rc, _, err := st.Get(ctx, "rocket", k)
		if err != nil {
			t.Fatalf("Get v2: %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "v2" {
			t.Fatalf("expected v2, got %q", got)
		}
	})

	t.Run("ReplayWALTruncatesZeroAndCorruptTailButFailsMidLog", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
		if err != nil {
			t.Fatal(err)
		}

		var k1 [32]byte
		k1[0] = 0x10
		res, err := st.Reserve(ctx, "rocket", k1, 4096, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, rel, err := st.OpenBlobWriter("rocket", res.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("good-rec"))
		_ = f.Close()
		now := time.Now().Unix()
		if _, err := st.Commit(ctx, res, ObjectMeta{Size: 8, ExpiresAt: now + 3600}, rel); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		walPath := filepath.Join(dir, walFileName)
		origWAL, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatal(err)
		}

		// Case 1: All-zero tail (256 zero bytes) -> truncates cleanly.
		zeroTail := append(append([]byte(nil), origWAL...), make([]byte, 256)...)
		if err := os.WriteFile(walPath, zeroTail, 0o600); err != nil {
			t.Fatal(err)
		}
		st2, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
		if err != nil {
			t.Fatalf("expected all-zero WAL tail to truncate cleanly, got %v", err)
		}
		rc, _, err := st2.Get(ctx, "rocket", k1)
		if err != nil {
			t.Fatalf("Get after zero-tail recovery: %v", err)
		}
		_ = rc.Close()
		_ = st2.Close()

		// Case 2: Corrupt final record at EOF (bad CRC) -> truncates cleanly.
		badRec := encodeWALRecord(walRecord{op: walOpPut, ns: "rocket", size: 1, billedBytes: 4096, expiresAt: now + 3600})
		badRec[len(badRec)-1] ^= 0xFF // corrupt CRC
		corruptTail := append(append([]byte(nil), origWAL...), badRec...)
		if err := os.WriteFile(walPath, corruptTail, 0o600); err != nil {
			t.Fatal(err)
		}
		st3, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
		if err != nil {
			t.Fatalf("expected corrupt final WAL record to truncate cleanly, got %v", err)
		}
		rc, _, err = st3.Get(ctx, "rocket", k1)
		if err != nil {
			t.Fatalf("Get after corrupt-tail recovery: %v", err)
		}
		_ = rc.Close()
		_ = st3.Close()
	})

	t.Run("DeleteDoesNotMutateMemoryOnWALFailure", func(t *testing.T) {
		dir := t.TempDir()
		st, err := NewShardedFSStore(dir, config.PersistDurable, false, nsMap, pepper)
		if err != nil {
			t.Fatal(err)
		}

		var k, delTok [32]byte
		k[0] = 0x20
		delTok[0] = 0x21
		dh := sha256.Sum256(delTok[:])
		now := time.Now().Unix()

		res, err := st.Reserve(ctx, "rocket", k, 4096, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		f, rel, err := st.OpenBlobWriter("rocket", res.FileID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("keep-alive"))
		_ = f.Close()
		if _, err := st.Commit(ctx, res, ObjectMeta{Size: 10, ExpiresAt: now + 3600, HasDeleteHash: true, DeleteHash: dh}, rel); err != nil {
			t.Fatal(err)
		}

		// Close only walFile (keep root open) so appendAndSyncWALLocked fails with ErrWALClosed.
		st.walMu.Lock()
		_ = st.walFile.Close()
		st.walFile = nil
		st.walMu.Unlock()
		defer st.Close()

		if err := st.Delete(ctx, "rocket", k, &delTok); !errors.Is(err, ErrWALClosed) {
			t.Fatalf("expected ErrWALClosed on Delete, got %v", err)
		}

		// In-memory state, stats, and blob must remain completely intact!
		stats := st.Stats(ctx, "rocket")
		if stats.LiveObjects != 1 || stats.TombstoneObjects != 0 || stats.BilledBytes != 4096 {
			t.Fatalf("Delete mutated counters on WAL failure: %+v", stats)
		}
		rc, _, err := st.Get(ctx, "rocket", k)
		if err != nil {
			t.Fatalf("Delete removed entry/blob on WAL failure: %v", err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "keep-alive" {
			t.Fatalf("unexpected data after failed Delete: %q", got)
		}
	})
}
