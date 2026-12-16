// Package store implements the swappable Store interface and the default ShardedFSStore
// backed by *os.Root with 256 shards per namespace and optional CRC32 WAL persistence.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stefanovazzoler/rocket/server/internal/config"
	"github.com/stefanovazzoler/rocket/server/internal/crypto"
)

const (
	numShards         = 256
	minBilledBytes    = 4096
	tombstoneRoundSec = 3600
	walFileName       = "meta.log"
	walTempFileName   = "meta.log.tmp"
	blobsDirName      = "blobs"
	trashPrefix       = "blobs.trash."
)

var (
	ErrUnknownNamespace    = errors.New("unknown namespace")
	ErrNotFound            = errors.New("object not found")
	ErrConflict            = errors.New("object already exists or is tombstoned")
	ErrForbidden           = errors.New("forbidden")
	ErrInsufficientStorage = errors.New("namespace quota or object limit exceeded")
	ErrEphemeralMetaExists = errors.New("meta.log exists in ephemeral mode; set FORCE_EPHEMERAL_WIPE=true to override")
	ErrWALClosed           = errors.New("WAL file is not open")
)

// PutResult describes the outcome of committing an object to the store.
type PutResult struct {
	Created   bool
	ExpiresAt int64
}

// ObjectMeta holds metadata associated with a stored encrypted object.
type ObjectMeta struct {
	Size          int64
	BilledBytes   int64
	ExpiresAt     int64
	HasDeleteHash bool
	DeleteHash    [32]byte
}

// Reservation represents an in-flight write reservation before Commit or Abort.
type Reservation struct {
	Namespace   string
	DBKey       [32]byte
	FileID      [16]byte
	MaxBytes    int64
	BilledBytes int64
	overwriting bool
	oldEntry    *entry
}

// NamespaceStats reports current object and byte usage for a namespace.
type NamespaceStats struct {
	LiveObjects      int64
	TombstoneObjects int64
	BilledBytes      int64
	InFlightBytes    int64
}

// Store defines the swappable storage backend interface for Rocket 6.0.0.
type Store interface {
	Reserve(ctx context.Context, ns string, dbKey [32]byte, maxBytes int64, allowOverwrite bool, deleteToken *[32]byte) (Reservation, error)
	Commit(ctx context.Context, res Reservation, meta ObjectMeta, blobPath string) (PutResult, error)
	Abort(ctx context.Context, res Reservation)
	Get(ctx context.Context, ns string, dbKey [32]byte) (io.ReadCloser, ObjectMeta, error)
	Delete(ctx context.Context, ns string, dbKey [32]byte, deleteToken *[32]byte) error
	SweepExpired(ctx context.Context, now int64) (int, error)
	Stats(ctx context.Context, ns string) NamespaceStats
}

type entry struct {
	fileID        [16]byte
	size          int64
	billedBytes   int64
	expiresAt     int64
	hasDeleteHash bool
	deleteHash    [32]byte
	tombstone     bool
}

type shard struct {
	mu      sync.RWMutex
	entries map[[32]byte]entry
	pending map[[32]byte][16]byte
}

type nsState struct {
	cfg              config.NamespaceConfig
	shards           [numShards]shard
	quotaMu          sync.Mutex
	liveObjects      atomic.Int64
	tombstoneObjects atomic.Int64
	inFlightObjects  int64
	billedBytes      atomic.Int64
	inFlightBytes    atomic.Int64
}

// ShardedFSStore implements Store using *os.Root and 256-way sharded in-memory indexes.
type ShardedFSStore struct {
	root         *os.Root
	mode         config.PersistMode
	serverPepper [32]byte
	namespaces   map[string]*nsState
	totalEntries atomic.Int64

	walMu             sync.Mutex
	walFile           *os.File
	walOffset         int64
	walEntries        int64
	walOps            int64
	unknownWALRecords [][]byte
	compacting        atomic.Bool

	bgMu   sync.Mutex
	closed bool
	bgWG   sync.WaitGroup
}

// NewShardedFSStore initializes a ShardedFSStore rooted at dataDir.
func NewShardedFSStore(dataDir string, mode config.PersistMode, forceWipe bool, nsConfigs map[string]config.NamespaceConfig, serverPepper [32]byte) (*ShardedFSStore, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create DATA_DIR: %w", err)
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, fmt.Errorf("open root %s: %w", dataDir, err)
	}

	s := &ShardedFSStore{
		root:         root,
		mode:         mode,
		serverPepper: serverPepper,
		namespaces:   make(map[string]*nsState, len(nsConfigs)),
	}
	for name, cfg := range nsConfigs {
		s.namespaces[name] = &nsState{cfg: cfg}
	}

	if mode == config.PersistEphemeral {
		if err := s.initEphemeral(forceWipe); err != nil {
			_ = root.Close()
			return nil, err
		}
	} else {
		if err := s.initDurable(); err != nil {
			_ = root.Close()
			return nil, err
		}
	}

	if err := root.MkdirAll(blobsDirName, 0o750); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("create blobs dir: %w", err)
	}
	for name := range s.namespaces {
		if err := root.MkdirAll(path.Join(blobsDirName, name), 0o750); err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("create namespace blobs dir %s: %w", name, err)
		}
	}

	return s, nil
}

func (s *ShardedFSStore) initEphemeral(forceWipe bool) error {
	if _, err := s.root.Stat(walFileName); err == nil {
		if !forceWipe {
			return ErrEphemeralMetaExists
		}
		if err := s.root.Remove(walFileName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", walFileName, err)
		}
		_ = s.root.Remove(walTempFileName)
	}

	if _, err := s.root.Stat(blobsDirName); err == nil {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		trashName := trashPrefix + hex.EncodeToString(rnd[:])
		if err := s.root.Rename(blobsDirName, trashName); err != nil {
			return fmt.Errorf("rename blobs to trash: %w", err)
		}
	}

	// Sweep any leftover blobs.trash.* directories asynchronously.
	entries, err := os.ReadDir(s.root.Name())
	if err == nil {
		var trashDirs []string
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), trashPrefix) {
				trashDirs = append(trashDirs, e.Name())
			}
		}
		if len(trashDirs) > 0 {
			s.startBG(func() {
				for _, name := range trashDirs {
					_ = s.root.RemoveAll(name)
				}
			})
		}
	}
	return nil
}

func (s *ShardedFSStore) initDurable() error {
	if err := s.replayWAL(time.Now().Unix()); err != nil {
		return fmt.Errorf("replay WAL: %w", err)
	}
	if err := s.sweepOrphanBlobs(); err != nil {
		return fmt.Errorf("sweep orphan blobs: %w", err)
	}
	f, err := s.root.OpenFile(walFileName, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open WAL: %w", err)
	}
	s.walFile = f
	return nil
}

func (s *ShardedFSStore) startBG(fn func()) bool {
	s.bgMu.Lock()
	if s.closed {
		s.bgMu.Unlock()
		return false
	}
	s.bgWG.Add(1)
	s.bgMu.Unlock()
	go func() {
		defer s.bgWG.Done()
		fn()
	}()
	return true
}

// Close waits for background tasks and closes the WAL and root handle.
func (s *ShardedFSStore) Close() error {
	s.bgMu.Lock()
	s.closed = true
	s.bgMu.Unlock()
	s.bgWG.Wait()
	s.walMu.Lock()
	var walErr error
	if s.walFile != nil {
		walErr = s.walFile.Close()
		s.walFile = nil
	}
	s.walMu.Unlock()
	rootErr := s.root.Close()
	if walErr != nil {
		return walErr
	}
	return rootErr
}

// BlobRelPath returns the relative path within DATA_DIR for a namespace and fileID.
func BlobRelPath(ns string, fileID [16]byte) string {
	hexID := hex.EncodeToString(fileID[:])
	return path.Join(blobsDirName, ns, hexID[:2], hexID)
}

// OpenBlobWriter opens a new blob file for streaming writes inside *os.Root.
func (s *ShardedFSStore) OpenBlobWriter(ns string, fileID [16]byte) (*os.File, string, error) {
	if _, ok := s.namespaces[ns]; !ok {
		return nil, "", ErrUnknownNamespace
	}
	relPath := BlobRelPath(ns, fileID)
	dirPath := path.Dir(relPath)
	if err := s.root.MkdirAll(dirPath, 0o750); err != nil {
		return nil, "", err
	}
	f, err := s.root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return nil, "", err
	}
	return f, relPath, nil
}

// RemoveBlob removes a blob file relative to DATA_DIR, ignoring not-exist errors.
func (s *ShardedFSStore) RemoveBlob(relPath string) {
	if relPath == "" {
		return
	}
	_ = s.root.Remove(relPath)
}

// Reserve reserves quota and records an in-flight pending entry for dbKey without
// disturbing any live committed entry during an overwrite.
func (s *ShardedFSStore) Reserve(ctx context.Context, ns string, dbKey [32]byte, maxBytes int64, allowOverwrite bool, deleteToken *[32]byte) (Reservation, error) {
	nsSt, ok := s.namespaces[ns]
	if !ok {
		return Reservation{}, ErrUnknownNamespace
	}
	if err := ctx.Err(); err != nil {
		return Reservation{}, err
	}

	now := time.Now().Unix()
	reserveBilled := billingSize(maxBytes)

	sh := &nsSt.shards[dbKey[0]]
	sh.mu.Lock()

	var oldCopy *entry
	var expiredBlob string

	if sh.pending != nil {
		if _, inFlight := sh.pending[dbKey]; inFlight {
			sh.mu.Unlock()
			return Reservation{}, ErrConflict
		}
	}

	if sh.entries != nil {
		if existing, exists := sh.entries[dbKey]; exists {
			if existing.expiresAt <= now {
				if !existing.tombstone {
					expiredBlob = BlobRelPath(ns, existing.fileID)
					nsSt.liveObjects.Add(-1)
					nsSt.billedBytes.Add(-existing.billedBytes)
				} else {
					nsSt.tombstoneObjects.Add(-1)
				}
				s.totalEntries.Add(-1)
				delete(sh.entries, dbKey)
				if len(sh.entries) == 0 {
					sh.entries = nil
				}
			} else if existing.tombstone || !allowOverwrite {
				sh.mu.Unlock()
				return Reservation{}, ErrConflict
			} else {
				// Verify overwrite authorization atomically under sh.mu before mutating state/quota.
				if existing.hasDeleteHash {
					if deleteToken == nil || !verifyDeleteToken(s.serverPepper, ns, existing.deleteHash, *deleteToken) {
						sh.mu.Unlock()
						return Reservation{}, ErrForbidden
					}
				} else if nsSt.cfg.RequireDeleteHash {
					sh.mu.Unlock()
					return Reservation{}, ErrForbidden
				}
				cp := existing
				oldCopy = &cp
			}
		}
	}

	nsSt.quotaMu.Lock()
	if oldCopy == nil {
		curObjects := nsSt.liveObjects.Load() + nsSt.tombstoneObjects.Load() + nsSt.inFlightObjects
		if curObjects+1 > nsSt.cfg.MaxObjects {
			nsSt.quotaMu.Unlock()
			sh.mu.Unlock()
			if expiredBlob != "" {
				s.RemoveBlob(expiredBlob)
			}
			return Reservation{}, ErrInsufficientStorage
		}
	}
	curBytes := nsSt.billedBytes.Load() + nsSt.inFlightBytes.Load()
	if curBytes+reserveBilled > nsSt.cfg.QuotaBytes {
		nsSt.quotaMu.Unlock()
		sh.mu.Unlock()
		if expiredBlob != "" {
			s.RemoveBlob(expiredBlob)
		}
		return Reservation{}, ErrInsufficientStorage
	}
	if oldCopy == nil {
		nsSt.inFlightObjects++
	}
	nsSt.inFlightBytes.Add(reserveBilled)
	nsSt.quotaMu.Unlock()

	var fileID [16]byte
	if _, err := rand.Read(fileID[:]); err != nil {
		nsSt.quotaMu.Lock()
		if oldCopy == nil {
			nsSt.inFlightObjects--
		}
		nsSt.inFlightBytes.Add(-reserveBilled)
		nsSt.quotaMu.Unlock()
		sh.mu.Unlock()
		if expiredBlob != "" {
			s.RemoveBlob(expiredBlob)
		}
		return Reservation{}, err
	}

	if sh.pending == nil {
		sh.pending = make(map[[32]byte][16]byte)
	}
	sh.pending[dbKey] = fileID
	sh.mu.Unlock()

	if expiredBlob != "" {
		s.RemoveBlob(expiredBlob)
	}

	return Reservation{
		Namespace:   ns,
		DBKey:       dbKey,
		FileID:      fileID,
		MaxBytes:    maxBytes,
		BilledBytes: reserveBilled,
		overwriting: oldCopy != nil,
		oldEntry:    oldCopy,
	}, nil
}

// Commit finalizes a reserved write, updating metadata and durability WAL.
func (s *ShardedFSStore) Commit(ctx context.Context, res Reservation, meta ObjectMeta, blobPath string) (PutResult, error) {
	nsSt, ok := s.namespaces[res.Namespace]
	if !ok {
		return PutResult{}, ErrUnknownNamespace
	}

	billed := billingSize(meta.Size)
	var storedDeleteHash [32]byte
	if meta.HasDeleteHash {
		storedDeleteHash = crypto.PepperDeleteHash(s.serverPepper, res.Namespace, meta.DeleteHash)
	}
	newEntry := entry{
		fileID:        res.FileID,
		size:          meta.Size,
		billedBytes:   billed,
		expiresAt:     meta.ExpiresAt,
		hasDeleteHash: meta.HasDeleteHash,
		deleteHash:    storedDeleteHash,
	}

	sh := &nsSt.shards[res.DBKey[0]]

	if s.mode == config.PersistDurable {
		s.walMu.Lock()
	}

	// Re-verify overwrite target under walMu -> sh.mu before writing WAL so a slow PUT
	// cannot resurrect a deleted/tombstoned or already-replaced key.
	if res.overwriting {
		sh.mu.RLock()
		var okTarget bool
		if sh.entries != nil && res.oldEntry != nil {
			if cur, exists := sh.entries[res.DBKey]; exists && !cur.tombstone && cur.fileID == res.oldEntry.fileID {
				okTarget = true
			}
		}
		sh.mu.RUnlock()
		if !okTarget {
			if s.mode == config.PersistDurable {
				s.walMu.Unlock()
			}
			s.Abort(ctx, res)
			return PutResult{}, ErrConflict
		}
	}

	if s.mode == config.PersistDurable {
		if err := s.appendAndSyncWALLocked(walRecord{
			op:            walOpPut,
			ns:            res.Namespace,
			dbKey:         res.DBKey,
			fileID:        res.FileID,
			size:          meta.Size,
			billedBytes:   billed,
			expiresAt:     meta.ExpiresAt,
			hasDeleteHash: meta.HasDeleteHash,
			deleteHash:    storedDeleteHash,
		}); err != nil {
			s.walMu.Unlock()
			return PutResult{}, err
		}
	}

	sh.mu.Lock()
	if res.overwriting {
		var okTarget bool
		if sh.entries != nil && res.oldEntry != nil {
			if cur, exists := sh.entries[res.DBKey]; exists && !cur.tombstone && cur.fileID == res.oldEntry.fileID {
				okTarget = true
			}
		}
		if !okTarget {
			sh.mu.Unlock()
			if s.mode == config.PersistDurable {
				s.walMu.Unlock()
			}
			s.Abort(ctx, res)
			return PutResult{}, ErrConflict
		}
	}
	if sh.pending != nil {
		if fid, ok := sh.pending[res.DBKey]; ok && fid == res.FileID {
			delete(sh.pending, res.DBKey)
			if len(sh.pending) == 0 {
				sh.pending = nil
			}
		}
	}
	var oldLiveFileID [16]byte
	var hasOldLive bool
	var prevExisted bool
	var prevWasTomb bool
	var prevBilled int64
	if sh.entries != nil {
		if cur, exists := sh.entries[res.DBKey]; exists {
			prevExisted = true
			prevWasTomb = cur.tombstone
			prevBilled = cur.billedBytes
			if !cur.tombstone {
				oldLiveFileID = cur.fileID
				hasOldLive = true
			}
		}
	} else {
		sh.entries = make(map[[32]byte]entry)
	}
	sh.entries[res.DBKey] = newEntry
	sh.mu.Unlock()

	nsSt.quotaMu.Lock()
	if !res.overwriting {
		nsSt.inFlightObjects--
	}
	if prevExisted {
		if prevWasTomb {
			nsSt.tombstoneObjects.Add(-1)
			nsSt.liveObjects.Add(1)
		} else {
			nsSt.billedBytes.Add(-prevBilled)
		}
	} else {
		nsSt.liveObjects.Add(1)
		s.totalEntries.Add(1)
	}
	nsSt.inFlightBytes.Add(-res.BilledBytes)
	nsSt.billedBytes.Add(billed)
	nsSt.quotaMu.Unlock()

	if s.mode == config.PersistDurable {
		s.walMu.Unlock()
		s.maybeTriggerCompaction()
	}

	if hasOldLive {
		s.RemoveBlob(BlobRelPath(res.Namespace, oldLiveFileID))
	}

	return PutResult{
		Created:   !prevExisted,
		ExpiresAt: meta.ExpiresAt,
	}, nil
}

// Abort releases a pending reservation without disturbing any live committed entry.
func (s *ShardedFSStore) Abort(ctx context.Context, res Reservation) {
	nsSt, ok := s.namespaces[res.Namespace]
	if !ok {
		return
	}

	var aborted bool
	sh := &nsSt.shards[res.DBKey[0]]
	sh.mu.Lock()
	if sh.pending != nil {
		if fid, exists := sh.pending[res.DBKey]; exists && fid == res.FileID {
			delete(sh.pending, res.DBKey)
			if len(sh.pending) == 0 {
				sh.pending = nil
			}
			aborted = true
		}
	}
	sh.mu.Unlock()

	if aborted {
		nsSt.quotaMu.Lock()
		if !res.overwriting {
			nsSt.inFlightObjects--
		}
		nsSt.inFlightBytes.Add(-res.BilledBytes)
		nsSt.quotaMu.Unlock()
	}

	s.RemoveBlob(BlobRelPath(res.Namespace, res.FileID))
}

// Get opens the encrypted blob stream and returns its metadata if live.
func (s *ShardedFSStore) Get(ctx context.Context, ns string, dbKey [32]byte) (io.ReadCloser, ObjectMeta, error) {
	nsSt, ok := s.namespaces[ns]
	if !ok {
		return nil, ObjectMeta{}, ErrUnknownNamespace
	}
	if err := ctx.Err(); err != nil {
		return nil, ObjectMeta{}, err
	}

	now := time.Now().Unix()
	sh := &nsSt.shards[dbKey[0]]
	sh.mu.RLock()
	if sh.entries == nil {
		sh.mu.RUnlock()
		return nil, ObjectMeta{}, ErrNotFound
	}
	e, exists := sh.entries[dbKey]
	sh.mu.RUnlock()

	if !exists || e.tombstone {
		return nil, ObjectMeta{}, ErrNotFound
	}
	if e.expiresAt <= now {
		s.expireOne(ns, nsSt, dbKey, e.fileID, now)
		return nil, ObjectMeta{}, ErrNotFound
	}

	f, err := s.root.Open(BlobRelPath(ns, e.fileID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ObjectMeta{}, ErrNotFound
		}
		return nil, ObjectMeta{}, err
	}

	return f, ObjectMeta{
		Size:          e.size,
		BilledBytes:   e.billedBytes,
		ExpiresAt:     e.expiresAt,
		HasDeleteHash: e.hasDeleteHash,
		DeleteHash:    e.deleteHash,
	}, nil
}

// Delete verifies the delete token (when required) and removes or tombstones the object.
func (s *ShardedFSStore) Delete(ctx context.Context, ns string, dbKey [32]byte, deleteToken *[32]byte) error {
	nsSt, ok := s.namespaces[ns]
	if !ok {
		return ErrUnknownNamespace
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	now := time.Now().Unix()
	var walRec *walRecord
	if s.mode == config.PersistDurable {
		s.walMu.Lock()
	}

	sh := &nsSt.shards[dbKey[0]]
	sh.mu.Lock()
	if sh.entries == nil {
		sh.mu.Unlock()
		if s.mode == config.PersistDurable {
			s.walMu.Unlock()
		}
		return ErrNotFound
	}
	e, exists := sh.entries[dbKey]
	if !exists || e.tombstone {
		sh.mu.Unlock()
		if s.mode == config.PersistDurable {
			s.walMu.Unlock()
		}
		return ErrNotFound
	}
	if e.expiresAt <= now {
		if s.mode == config.PersistDurable {
			if err := s.appendAndSyncWALLocked(walRecord{op: walOpDelete, ns: ns, dbKey: dbKey}); err != nil {
				sh.mu.Unlock()
				s.walMu.Unlock()
				return err
			}
		}
		delete(sh.entries, dbKey)
		if len(sh.entries) == 0 {
			sh.entries = nil
		}
		sh.mu.Unlock()
		nsSt.liveObjects.Add(-1)
		nsSt.billedBytes.Add(-e.billedBytes)
		s.totalEntries.Add(-1)
		if s.mode == config.PersistDurable {
			s.walMu.Unlock()
		}
		s.RemoveBlob(BlobRelPath(ns, e.fileID))
		return ErrNotFound
	}

	if e.hasDeleteHash {
		if deleteToken == nil || !verifyDeleteToken(s.serverPepper, ns, e.deleteHash, *deleteToken) {
			sh.mu.Unlock()
			if s.mode == config.PersistDurable {
				s.walMu.Unlock()
			}
			return ErrForbidden
		}
	} else if nsSt.cfg.RequireDeleteHash {
		sh.mu.Unlock()
		if s.mode == config.PersistDurable {
			s.walMu.Unlock()
		}
		return ErrForbidden
	}

	var tombExp int64
	createTombstone := false
	if nsSt.cfg.DeleteTombstone && nsSt.cfg.MaxTombstoneTTLSec > 0 {
		tombExp = computeTombstoneExpiry(now, e.expiresAt, nsSt.cfg.MaxTombstoneTTLSec)
		if tombExp > now {
			createTombstone = true
		}
	}

	oldFileID := e.fileID
	oldBilled := e.billedBytes

	if s.mode == config.PersistDurable {
		if createTombstone {
			walRec = &walRecord{
				op:        walOpPut,
				ns:        ns,
				dbKey:     dbKey,
				expiresAt: tombExp,
				tombstone: true,
			}
		} else {
			walRec = &walRecord{
				op:    walOpDelete,
				ns:    ns,
				dbKey: dbKey,
			}
		}
		if err := s.appendAndSyncWALLocked(*walRec); err != nil {
			sh.mu.Unlock()
			s.walMu.Unlock()
			return err
		}
	}

	if createTombstone {
		sh.entries[dbKey] = entry{
			expiresAt:     tombExp,
			tombstone:     true,
			hasDeleteHash: false,
			deleteHash:    [32]byte{},
		}
		nsSt.liveObjects.Add(-1)
		nsSt.tombstoneObjects.Add(1)
		nsSt.billedBytes.Add(-oldBilled)
	} else {
		delete(sh.entries, dbKey)
		if len(sh.entries) == 0 {
			sh.entries = nil
		}
		nsSt.liveObjects.Add(-1)
		nsSt.billedBytes.Add(-oldBilled)
		s.totalEntries.Add(-1)
	}
	sh.mu.Unlock()

	if walRec != nil {
		s.walMu.Unlock()
		s.maybeTriggerCompaction()
	}

	s.RemoveBlob(BlobRelPath(ns, oldFileID))
	return nil
}

// SweepExpired removes expired live objects and tombstones across all namespaces.
// If totalEntries == 0, it returns immediately with zero locks and zero disk I/O.
func (s *ShardedFSStore) SweepExpired(ctx context.Context, now int64) (int, error) {
	if s.totalEntries.Load() == 0 {
		return 0, nil
	}

	type expiredItem struct {
		ns     string
		nsSt   *nsState
		dbKey  [32]byte
		rel    string
		isTomb bool
	}
	var removed int
	var toUnlink []expiredItem

	flush := func() {
		if len(toUnlink) == 0 {
			return
		}
		for _, item := range toUnlink {
			if !item.isTomb {
				s.RemoveBlob(item.rel)
			}
		}
		if s.mode == config.PersistDurable {
			s.walMu.Lock()
			appended := false
			for _, item := range toUnlink {
				// Re-verify under walMu -> sh.mu that (ns, dbKey) is still absent before
				// appending walOpDelete so a concurrent POST cannot be reordered behind it.
				sh := &item.nsSt.shards[item.dbKey[0]]
				sh.mu.RLock()
				stillAbsent := sh.entries == nil
				if !stillAbsent {
					_, exists := sh.entries[item.dbKey]
					stillAbsent = !exists
				}
				sh.mu.RUnlock()
				if stillAbsent {
					if err := s.appendWALLocked(walRecord{op: walOpDelete, ns: item.ns, dbKey: item.dbKey}); err == nil {
						appended = true
					}
				}
			}
			if appended && s.walFile != nil {
				_ = s.walFile.Sync()
			}
			s.walMu.Unlock()
			if appended {
				s.maybeTriggerCompaction()
			}
		}
	}

	for ns, nsSt := range s.namespaces {
		for i := 0; i < numShards; i++ {
			if ctx.Err() != nil {
				flush()
				return removed, ctx.Err()
			}
			sh := &nsSt.shards[i]
			sh.mu.Lock()
			if sh.entries != nil {
				for k, e := range sh.entries {
					if e.expiresAt > now {
						continue
					}
					if sh.pending != nil {
						if _, isPending := sh.pending[k]; isPending {
							continue
						}
					}
					if e.tombstone {
						nsSt.tombstoneObjects.Add(-1)
					} else {
						nsSt.liveObjects.Add(-1)
						nsSt.billedBytes.Add(-e.billedBytes)
					}
					s.totalEntries.Add(-1)
					delete(sh.entries, k)
					removed++
					toUnlink = append(toUnlink, expiredItem{
						ns:     ns,
						nsSt:   nsSt,
						dbKey:  k,
						rel:    BlobRelPath(ns, e.fileID),
						isTomb: e.tombstone,
					})
				}
				if len(sh.entries) == 0 {
					sh.entries = nil
				}
			}
			sh.mu.Unlock()
		}
	}

	flush()
	return removed, nil
}

// Stats returns current object and byte usage for ns.
func (s *ShardedFSStore) Stats(ctx context.Context, ns string) NamespaceStats {
	nsSt, ok := s.namespaces[ns]
	if !ok {
		return NamespaceStats{}
	}
	return NamespaceStats{
		LiveObjects:      nsSt.liveObjects.Load(),
		TombstoneObjects: nsSt.tombstoneObjects.Load(),
		BilledBytes:      nsSt.billedBytes.Load(),
		InFlightBytes:    nsSt.inFlightBytes.Load(),
	}
}

func (s *ShardedFSStore) expireOne(ns string, nsSt *nsState, dbKey [32]byte, fileID [16]byte, now int64) {
	if s.mode == config.PersistDurable {
		s.walMu.Lock()
	}
	sh := &nsSt.shards[dbKey[0]]
	sh.mu.Lock()
	var expired bool
	if sh.pending != nil {
		if _, isPending := sh.pending[dbKey]; isPending {
			sh.mu.Unlock()
			if s.mode == config.PersistDurable {
				s.walMu.Unlock()
			}
			return
		}
	}
	if sh.entries != nil {
		if e, exists := sh.entries[dbKey]; exists && !e.tombstone && e.fileID == fileID && e.expiresAt <= now {
			delete(sh.entries, dbKey)
			if len(sh.entries) == 0 {
				sh.entries = nil
			}
			nsSt.liveObjects.Add(-1)
			nsSt.billedBytes.Add(-e.billedBytes)
			s.totalEntries.Add(-1)
			expired = true
		}
	}
	sh.mu.Unlock()

	if s.mode == config.PersistDurable {
		if expired {
			_ = s.appendAndSyncWALLocked(walRecord{op: walOpDelete, ns: ns, dbKey: dbKey})
		}
		s.walMu.Unlock()
		if expired {
			s.maybeTriggerCompaction()
		}
	}
	if expired {
		s.RemoveBlob(BlobRelPath(ns, fileID))
	}
}

func billingSize(n int64) int64 {
	if n < minBilledBytes {
		return minBilledBytes
	}
	return n
}

func verifyDeleteToken(serverPepper [32]byte, ns string, expectedPepperedHash [32]byte, token [32]byte) bool {
	clientHash := sha256.Sum256(token[:])
	peppered := crypto.PepperDeleteHash(serverPepper, ns, clientHash)
	return subtle.ConstantTimeCompare(expectedPepperedHash[:], peppered[:]) == 1
}

// computeTombstoneExpiry returns now + min(remaining_ttl, max_tombstone_ttl_sec),
// rounded UP (ceiling) to the next hour boundary whenever rem > 0 && maxTombstoneTTL > 0.
func computeTombstoneExpiry(now, origExpiresAt, maxTombstoneTTL int64) int64 {
	rem := origExpiresAt - now
	if rem <= 0 || maxTombstoneTTL <= 0 {
		return 0
	}
	ttl := rem
	if maxTombstoneTTL < ttl {
		ttl = maxTombstoneTTL
	}
	target := now + ttl
	return ((target + tombstoneRoundSec - 1) / tombstoneRoundSec) * tombstoneRoundSec
}
