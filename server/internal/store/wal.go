package store

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"

	"github.com/stefanovazzoler/rocket/server/internal/config"
)

const (
	walOpPut    byte = 1
	walOpDelete byte = 2

	walFlagHasDeleteHash byte = 1 << 0
	walFlagTombstone     byte = 1 << 1

	// Fixed fields: op(1) + nsLen(1) + dbKey(32) + fileID(16) + size(8) + billed(8) + expiresAt(8) + flags(1) + deleteHash(32) + crc32(4) = 111
	walFixedSize = 111
)

var ErrInvalidWALRecord = errors.New("invalid WAL record")

type walRecord struct {
	op            byte
	ns            string
	dbKey         [32]byte
	fileID        [16]byte
	size          int64
	billedBytes   int64
	expiresAt     int64
	hasDeleteHash bool
	tombstone     bool
	deleteHash    [32]byte
}

func encodeWALRecord(rec walRecord) []byte {
	nsBytes := []byte(rec.ns)
	buf := make([]byte, walFixedSize+len(nsBytes))
	buf[0] = rec.op
	buf[1] = byte(len(nsBytes))
	off := 2
	copy(buf[off:], nsBytes)
	off += len(nsBytes)
	copy(buf[off:], rec.dbKey[:])
	off += 32
	copy(buf[off:], rec.fileID[:])
	off += 16
	binary.BigEndian.PutUint64(buf[off:], uint64(rec.size))
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(rec.billedBytes))
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(rec.expiresAt))
	off += 8
	var flags byte
	if rec.hasDeleteHash {
		flags |= walFlagHasDeleteHash
	}
	if rec.tombstone {
		flags |= walFlagTombstone
	}
	buf[off] = flags
	off++
	copy(buf[off:], rec.deleteHash[:])
	off += 32

	crc := crc32.ChecksumIEEE(buf[:off])
	binary.BigEndian.PutUint32(buf[off:], crc)
	return buf
}

// ParseWALRecord decodes a single CRC32-framed WAL record from r, returning the record
// and total bytes consumed.
func ParseWALRecord(r io.Reader) (walRecord, int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return walRecord{}, 0, err
	}
	op := hdr[0]
	nsLen := int(hdr[1])
	if (op != walOpPut && op != walOpDelete) || nsLen == 0 || nsLen > 32 {
		return walRecord{}, 0, ErrInvalidWALRecord
	}

	restLen := (walFixedSize - 2) + nsLen
	buf := make([]byte, 2+restLen)
	buf[0] = hdr[0]
	buf[1] = hdr[1]
	if _, err := io.ReadFull(r, buf[2:]); err != nil {
		return walRecord{}, 0, err
	}

	payloadEnd := len(buf) - 4
	expectedCRC := binary.BigEndian.Uint32(buf[payloadEnd:])
	actualCRC := crc32.ChecksumIEEE(buf[:payloadEnd])
	if expectedCRC != actualCRC {
		return walRecord{}, 0, ErrInvalidWALRecord
	}

	off := 2
	ns := string(buf[off : off+nsLen])
	off += nsLen

	var rec walRecord
	rec.op = op
	rec.ns = ns
	copy(rec.dbKey[:], buf[off:off+32])
	off += 32
	copy(rec.fileID[:], buf[off:off+16])
	off += 16
	rec.size = int64(binary.BigEndian.Uint64(buf[off : off+8]))
	off += 8
	rec.billedBytes = int64(binary.BigEndian.Uint64(buf[off : off+8]))
	off += 8
	rec.expiresAt = int64(binary.BigEndian.Uint64(buf[off : off+8]))
	off += 8
	flags := buf[off]
	off++
	rec.hasDeleteHash = (flags & walFlagHasDeleteHash) != 0
	rec.tombstone = (flags & walFlagTombstone) != 0
	copy(rec.deleteHash[:], buf[off:off+32])

	return rec, len(buf), nil
}

func (s *ShardedFSStore) appendWALLocked(rec walRecord) error {
	if s.walFile == nil {
		if s.mode == config.PersistDurable {
			return ErrWALClosed
		}
		return nil
	}
	raw := encodeWALRecord(rec)
	prevOff := s.walOffset
	n, err := s.walFile.Write(raw)
	if err != nil || n != len(raw) {
		_ = s.walFile.Truncate(prevOff)
		_, _ = s.walFile.Seek(prevOff, io.SeekStart)
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	s.walOffset += int64(n)
	s.walEntries++
	s.walOps++
	return nil
}

func (s *ShardedFSStore) appendAndSyncWALLocked(rec walRecord) error {
	prevOff := s.walOffset
	prevEntries := s.walEntries
	prevOps := s.walOps
	if err := s.appendWALLocked(rec); err != nil {
		return err
	}
	if s.walFile != nil {
		if err := s.walFile.Sync(); err != nil {
			_ = s.walFile.Truncate(prevOff)
			_, _ = s.walFile.Seek(prevOff, io.SeekStart)
			s.walOffset = prevOff
			s.walEntries = prevEntries
			s.walOps = prevOps
			return err
		}
	}
	return nil
}

const walMaxRecordSize = walFixedSize + 32

func isAllZeroRange(f *os.File, offset, length int64) bool {
	if length <= 0 {
		return true
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return false
	}
	var buf [4096]byte
	rem := length
	for rem > 0 {
		toRead := int64(len(buf))
		if rem < toRead {
			toRead = rem
		}
		n, err := io.ReadFull(f, buf[:toRead])
		if err != nil {
			return false
		}
		for i := 0; i < n; i++ {
			if buf[i] != 0 {
				return false
			}
		}
		rem -= int64(n)
	}
	return true
}

func isTailOnlyWALCorruption(f *os.File, validOffset, fileSize int64) bool {
	remLen := fileSize - validOffset
	if remLen <= 0 {
		return true
	}
	// All-zero tail (e.g. crash after pre-allocation / zero-extended block).
	if isAllZeroRange(f, validOffset, remLen) {
		return true
	}
	// At most one record remains at EOF (cannot be followed by another valid record).
	if remLen <= walMaxRecordSize {
		return true
	}
	// Corrupt final record followed exclusively by zero-filled tail bytes.
	if _, err := f.Seek(validOffset, io.SeekStart); err != nil {
		return false
	}
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	op := hdr[0]
	nsLen := int(hdr[1])
	if (op == walOpPut || op == walOpDelete) && nsLen > 0 && nsLen <= 32 {
		recLen := int64(walFixedSize + nsLen)
		if remLen > recLen && isAllZeroRange(f, validOffset+recLen, remLen-recLen) {
			return true
		}
	}
	return false
}

func (s *ShardedFSStore) replayWAL(now int64) error {
	f, err := s.root.OpenFile(walFileName, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	fileSize := info.Size()

	var validOffset int64
	br := bufio.NewReader(f)
	for {
		rec, n, err := ParseWALRecord(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				if validOffset < fileSize {
					log.Printf("warning: truncating incomplete WAL tail at offset %d (%d trailing bytes)", validOffset, fileSize-validOffset)
				}
				break
			}
			if isTailOnlyWALCorruption(f, validOffset, fileSize) {
				log.Printf("warning: truncating corrupt WAL tail at offset %d (%d trailing bytes): %v", validOffset, fileSize-validOffset, err)
				break
			}
			return fmt.Errorf("corrupt WAL at offset %d: %w", validOffset, err)
		}
		validOffset += int64(n)
		s.walEntries++
		s.applyWALRecord(rec, now)
	}

	if fileSize != validOffset {
		if err := f.Truncate(validOffset); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	s.walOffset = validOffset
	return nil
}

func (s *ShardedFSStore) applyWALRecord(rec walRecord, now int64) {
	nsSt, ok := s.namespaces[rec.ns]
	if !ok {
		// Preserve raw WAL records for namespaces not currently in config so
		// compaction never destroys another namespace's metadata.
		s.unknownWALRecords = append(s.unknownWALRecords, encodeWALRecord(rec))
		return
	}
	sh := &nsSt.shards[rec.dbKey[0]]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if sh.entries != nil {
		if prev, exists := sh.entries[rec.dbKey]; exists {
			if prev.tombstone {
				nsSt.tombstoneObjects.Add(-1)
			} else {
				nsSt.liveObjects.Add(-1)
				nsSt.billedBytes.Add(-prev.billedBytes)
			}
			s.totalEntries.Add(-1)
			delete(sh.entries, rec.dbKey)
		}
	}

	if rec.op == walOpDelete || rec.expiresAt <= now {
		if len(sh.entries) == 0 {
			sh.entries = nil
		}
		return
	}

	if sh.entries == nil {
		sh.entries = make(map[[32]byte]entry)
	}
	sh.entries[rec.dbKey] = entry{
		fileID:        rec.fileID,
		size:          rec.size,
		billedBytes:   rec.billedBytes,
		expiresAt:     rec.expiresAt,
		hasDeleteHash: rec.hasDeleteHash,
		deleteHash:    rec.deleteHash,
		tombstone:     rec.tombstone,
	}
	if rec.tombstone {
		nsSt.tombstoneObjects.Add(1)
	} else {
		nsSt.liveObjects.Add(1)
		nsSt.billedBytes.Add(rec.billedBytes)
	}
	s.totalEntries.Add(1)
}

func (s *ShardedFSStore) sweepOrphanBlobs() error {
	blobsRoot := filepath.Join(s.root.Name(), blobsDirName)
	nsDirs, err := os.ReadDir(blobsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	liveIDs := make(map[string]map[[16]byte]struct{}, len(s.namespaces))
	for ns, nsSt := range s.namespaces {
		ids := make(map[[16]byte]struct{})
		for i := 0; i < numShards; i++ {
			sh := &nsSt.shards[i]
			sh.mu.RLock()
			for _, e := range sh.entries {
				if !e.tombstone {
					ids[e.fileID] = struct{}{}
				}
			}
			sh.mu.RUnlock()
		}
		liveIDs[ns] = ids
	}

	for _, nsDir := range nsDirs {
		if !nsDir.IsDir() {
			continue
		}
		ns := nsDir.Name()
		nsLive, knownNS := liveIDs[ns]
		if !knownNS {
			log.Printf("warning: skipping unknown namespace directory %q during orphan blob sweep", ns)
			continue
		}
		h0Dirs, err := os.ReadDir(filepath.Join(blobsRoot, ns))
		if err != nil {
			continue
		}
		for _, h0Dir := range h0Dirs {
			if !h0Dir.IsDir() {
				continue
			}
			files, err := os.ReadDir(filepath.Join(blobsRoot, ns, h0Dir.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() {
					continue
				}
				rawID, decErr := hex.DecodeString(f.Name())
				var fid [16]byte
				keep := false
				if decErr == nil && len(rawID) == 16 {
					copy(fid[:], rawID)
					_, keep = nsLive[fid]
				}
				if !keep {
					_ = s.root.Remove(path.Join(blobsDirName, ns, h0Dir.Name(), f.Name()))
				}
			}
		}
	}
	return nil
}

func (s *ShardedFSStore) maybeTriggerCompaction() {
	if s.mode != config.PersistDurable {
		return
	}
	s.walMu.Lock()
	should := s.walEntries > 2*s.totalEntries.Load() && s.walOps >= 1000
	s.walMu.Unlock()
	if !should {
		return
	}
	if !s.compacting.CompareAndSwap(false, true) {
		return
	}
	started := s.startBG(func() {
		defer s.compacting.Store(false)
		if err := s.Compact(); err != nil {
			log.Printf("WAL compaction error: %v", err)
		}
	})
	if !started {
		s.compacting.Store(false)
	}
}

// MaybePeriodicCompact triggers a background compaction in durable mode whenever
// the WAL contains deleted or expired entries beyond the current live+tombstone count.
func (s *ShardedFSStore) MaybePeriodicCompact() {
	if s.mode != config.PersistDurable {
		return
	}
	s.walMu.Lock()
	should := s.walEntries > s.totalEntries.Load()+int64(len(s.unknownWALRecords))
	s.walMu.Unlock()
	if !should {
		return
	}
	if !s.compacting.CompareAndSwap(false, true) {
		return
	}
	started := s.startBG(func() {
		defer s.compacting.Store(false)
		if err := s.Compact(); err != nil {
			log.Printf("periodic WAL compaction error: %v", err)
		}
	})
	if !started {
		s.compacting.Store(false)
	}
}

// Compact snapshots all live and tombstoned entries into a fresh meta.log,
// acquiring walMu first and locking shards 0..255 in order to prevent lock inversions.
func (s *ShardedFSStore) Compact() error {
	if s.mode != config.PersistDurable {
		return nil
	}

	s.walMu.Lock()
	defer s.walMu.Unlock()

	var snapshot []walRecord
	for ns, nsSt := range s.namespaces {
		for i := 0; i < numShards; i++ {
			sh := &nsSt.shards[i]
			sh.mu.Lock()
			if sh.entries != nil {
				shrunk := make(map[[32]byte]entry, len(sh.entries))
				for k, e := range sh.entries {
					shrunk[k] = e
					snapshot = append(snapshot, walRecord{
						op:            walOpPut,
						ns:            ns,
						dbKey:         k,
						fileID:        e.fileID,
						size:          e.size,
						billedBytes:   e.billedBytes,
						expiresAt:     e.expiresAt,
						hasDeleteHash: e.hasDeleteHash,
						tombstone:     e.tombstone,
						deleteHash:    e.deleteHash,
					})
				}
				if len(shrunk) == 0 {
					sh.entries = nil
				} else {
					sh.entries = shrunk
				}
			}
			sh.mu.Unlock()
		}
	}

	tmp, err := s.root.OpenFile(walTempFileName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return fmt.Errorf("create temp WAL: %w", err)
	}
	bw := bufio.NewWriter(tmp)
	var writtenBytes int64
	for _, rec := range snapshot {
		raw := encodeWALRecord(rec)
		n, err := bw.Write(raw)
		if err != nil {
			_ = tmp.Close()
			_ = s.root.Remove(walTempFileName)
			return err
		}
		writtenBytes += int64(n)
	}
	for _, raw := range s.unknownWALRecords {
		n, err := bw.Write(raw)
		if err != nil {
			_ = tmp.Close()
			_ = s.root.Remove(walTempFileName)
			return err
		}
		writtenBytes += int64(n)
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		_ = s.root.Remove(walTempFileName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = s.root.Remove(walTempFileName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = s.root.Remove(walTempFileName)
		return err
	}

	// Keep the old walFile open until Rename succeeds so a rename failure leaves WAL intact.
	if err := s.root.Rename(walTempFileName, walFileName); err != nil {
		_ = s.root.Remove(walTempFileName)
		return fmt.Errorf("rename compacted WAL: %w", err)
	}
	var dirSyncErr error
	if dir, err := s.root.Open("."); err == nil {
		if syncErr := dir.Sync(); syncErr != nil {
			dirSyncErr = fmt.Errorf("sync WAL directory after rename: %w", syncErr)
		}
		_ = dir.Close()
	} else {
		dirSyncErr = fmt.Errorf("open WAL directory after rename: %w", err)
	}
	newFile, err := s.root.OpenFile(walFileName, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o640)
	if err != nil {
		if s.walFile != nil {
			_ = s.walFile.Close()
			s.walFile = nil
		}
		log.Printf("error: failed to reopen WAL after compaction: %v", err)
		return fmt.Errorf("reopen WAL: %w", err)
	}
	if s.walFile != nil {
		_ = s.walFile.Close()
	}
	s.walFile = newFile
	s.walOffset = writtenBytes
	s.walEntries = int64(len(snapshot) + len(s.unknownWALRecords))
	s.walOps = 0
	return dirSyncErr
}
