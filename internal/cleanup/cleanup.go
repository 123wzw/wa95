package cleanup

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"privrelay/internal/handshake"
	"privrelay/internal/storage"
	"privrelay/pkg/logger"
)

var (
	ErrShredFailed   = errors.New("cleanup: shred operation failed")
	ErrModuleStopped = errors.New("cleanup: module stopped")
)

type DestroyReason string

const (
	ReasonTTLExpired    DestroyReason = "ttl_expired"
	ReasonBurnOnRead    DestroyReason = "burn_on_read"
	ReasonBurnOnAck     DestroyReason = "burn_on_ack"
	ReasonUserWipe      DestroyReason = "user_wipe"
	ReasonOrphanFile    DestroyReason = "orphan_file"
	ReasonShutdown      DestroyReason = "shutdown"
)

type Config struct {
	DefaultTTL              time.Duration `yaml:"default_ttl"`
	SweepInterval           time.Duration `yaml:"sweep_interval"`
	ShredPasses             int           `yaml:"shred_passes"`
	BatchSize               int           `yaml:"batch_size"`
	DataDir                 string        `yaml:"-"`

	TombstoneBacklogForce   int           `yaml:"-"`
	TombstoneMaxAge         time.Duration `yaml:"-"`
	TombstonePerBatchShred  int           `yaml:"-"`
	ShredYieldPerFile       time.Duration `yaml:"-"`
	AuditRingCapacity       int           `yaml:"-"`
}

const (
	DefaultTombstoneBacklogForce  = 10000
	DefaultTombstoneMaxAge        = 1 * time.Hour
	DefaultTombstonePerBatchShred = 50
	DefaultShredYieldPerFile      = 1 * time.Millisecond
	DefaultAuditRingCapacity      = 10000
)

type Tombstone struct {
	MsgID     string
	DiskPath  string
	SizeBytes int64
	Reason    DestroyReason
	QueuedAt  time.Time
	Tries     int
}

type AuditEntry struct {
	ShredAt    time.Time
	MsgID      string
	SizeBytes  int64
	Reason     DestroyReason
	Passes     int
	ShredDurMs int64
	Error      string `json:",omitempty"`
}

type ShredderStats struct {
	FilesShredded      uint64
	BytesErased        uint64
	PassesPerFile      int
	OrphansCollected   uint64
	TombstonesQueued   uint64
	TombstonesPending  int
	TombstonesDropped  uint64
	AuditEntriesTotal  uint64
}

type LoadSampler interface {
	SampleLoad() float64
	IsHighLoad() bool
}

type Module struct {
	cfg       Config
	storage   *storage.Engine
	handshake *handshake.Module
	load      LoadSampler

	mu       sync.Mutex
	wg       sync.WaitGroup
	stopCh   chan struct{}
	stopped  bool
	stats    ShredderStats

	tombsMu  sync.Mutex
	tombs    []Tombstone

	auditMu  sync.Mutex
	auditBuf []AuditEntry
	auditPos int
	auditLen int

	orphanDirs []string

	wakeCh   chan struct{}
}

func New(cfg Config, store *storage.Engine, hs *handshake.Module) *Module {
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = 60 * time.Second
	}
	if cfg.ShredPasses <= 0 {
		cfg.ShredPasses = 3
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 500
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 24 * time.Hour
	}
	if cfg.TombstoneBacklogForce <= 0 {
		cfg.TombstoneBacklogForce = DefaultTombstoneBacklogForce
	}
	if cfg.TombstoneMaxAge <= 0 {
		cfg.TombstoneMaxAge = DefaultTombstoneMaxAge
	}
	if cfg.TombstonePerBatchShred <= 0 {
		cfg.TombstonePerBatchShred = DefaultTombstonePerBatchShred
	}
	if cfg.ShredYieldPerFile <= 0 {
		cfg.ShredYieldPerFile = DefaultShredYieldPerFile
	}
	if cfg.AuditRingCapacity <= 0 {
		cfg.AuditRingCapacity = DefaultAuditRingCapacity
	}

	return &Module{
		cfg:       cfg,
		storage:   store,
		handshake: hs,
		stopCh:    make(chan struct{}),
		wakeCh:    make(chan struct{}, 1),
		orphanDirs: []string{cfg.DataDir},
		tombs:     make([]Tombstone, 0, 1024),
		auditBuf:  make([]AuditEntry, cfg.AuditRingCapacity),
	}
}

func (m *Module) AttachLoadSampler(ls LoadSampler) {
	m.load = ls
}

func mapDestroyReason(r storage.DestroyReason) DestroyReason {
	switch r {
	case storage.ReasonTTLExpired:
		return ReasonTTLExpired
	case storage.ReasonBurnOnRead:
		return ReasonBurnOnRead
	case storage.ReasonBurnOnAck:
		return ReasonBurnOnAck
	case storage.ReasonUserWipe:
		return ReasonUserWipe
	default:
		return ReasonTTLExpired
	}
}

func (m *Module) OnDestroy(msgID, diskPath string, sizeBytes int64, reason storage.DestroyReason) {
	m.EnqueueTombstone(msgID, diskPath, sizeBytes, mapDestroyReason(reason))
}

func (m *Module) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	m.wg.Add(3)
	go m.sweepLoop()
	go m.orphanLoop()
	go m.tombConsumeLoop()
	logger.Info("cleanup module started (interval=%s passes=%d batch=%d ttl=%s tombs_force=%d max_age=%s yield=%s)",
		m.cfg.SweepInterval, m.cfg.ShredPasses, m.cfg.BatchSize, m.cfg.DefaultTTL,
		m.cfg.TombstoneBacklogForce, m.cfg.TombstoneMaxAge, m.cfg.ShredYieldPerFile)
}

func (m *Module) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	close(m.stopCh)
	m.mu.Unlock()

	m.forceDrainRemaining(ReasonShutdown)
	m.wg.Wait()

	logger.Info("cleanup module stopped (shredded=%d bytes=%d queued=%d audit=%d)",
		m.stats.FilesShredded, m.stats.BytesErased,
		atomic.LoadUint64(&m.stats.TombstonesQueued),
		atomic.LoadUint64(&m.stats.AuditEntriesTotal))
}

func (m *Module) forceDrainRemaining(reason DestroyReason) {
	for {
		batch := m.takeTombs(500)
		if len(batch) == 0 {
			return
		}
		for _, t := range batch {
			_ = m.doPhysicalShred(t)
		}
	}
}

func (m *Module) EnqueueTombstone(msgID, diskPath string, sizeBytes int64, reason DestroyReason) {
	if diskPath == "" {
		return
	}
	if msgID == "" {
		msgID = "<unknown>"
	}

	t := Tombstone{
		MsgID:     msgID,
		DiskPath:  diskPath,
		SizeBytes: sizeBytes,
		Reason:    reason,
		QueuedAt:  time.Now(),
	}

	m.tombsMu.Lock()
	m.tombs = append(m.tombs, t)
	m.tombsMu.Unlock()

	atomic.AddUint64(&m.stats.TombstonesQueued, 1)

	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *Module) RecentAudit(n int) []AuditEntry {
	if n <= 0 {
		n = 50
	}
	m.auditMu.Lock()
	defer m.auditMu.Unlock()

	out := make([]AuditEntry, 0, n)
	pos := m.auditPos
	for i := 0; i < m.auditLen && i < n; i++ {
		pos--
		if pos < 0 {
			pos = len(m.auditBuf) - 1
		}
		out = append(out, m.auditBuf[pos])
	}
	return out
}

func (m *Module) Stats() ShredderStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.stats
	s.PassesPerFile = m.cfg.ShredPasses
	m.tombsMu.Lock()
	s.TombstonesPending = len(m.tombs)
	m.tombsMu.Unlock()
	return s
}

func (m *Module) sweepLoop() {
	defer m.wg.Done()

	ticker := time.NewTicker(m.cfg.SweepInterval)
	defer ticker.Stop()

	m.runSweepPass()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.runSweepPass()
		}
	}
}

func (m *Module) orphanLoop() {
	defer m.wg.Done()

	m.collectOrphans()

	ticker := time.NewTicker(m.cfg.SweepInterval * 3)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.collectOrphans()
		}
	}
}

func (m *Module) runSweepPass() {
	queued := 0
	destroyed := 0
	failed := 0

	for {
		batch := m.storage.ListExpired(time.Now(), m.cfg.BatchSize)
		if len(batch) == 0 {
			break
		}
		for _, env := range batch {
			if env.DiskPath == "" {
				continue
			}
			m.EnqueueTombstone(env.MsgID, env.DiskPath, 0, ReasonTTLExpired)
			queued++
			if err := m.storage.Destroy(env.MsgID); err != nil {
				failed++
				continue
			}
			destroyed++
		}
		if len(batch) < m.cfg.BatchSize {
			break
		}
		select {
		case <-m.stopCh:
			return
		default:
		}
	}

	if queued > 0 || failed > 0 {
		logger.Info("cleanup: sweep pass queued_tombs=%d destroyed_idx=%d failed=%d",
			queued, destroyed, failed)
	}
}

func (m *Module) collectOrphans() {
	for _, dir := range m.orphanDirs {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		collected := m.walkAndQueueOrphans(dir)
		if collected > 0 {
			logger.Info("cleanup: orphan sweep queued=%d from=%s", collected, dir)
		}
	}
}

func (m *Module) walkAndQueueOrphans(root string) int {
	cutoff := time.Now().Add(-m.cfg.DefaultTTL - time.Hour)
	collected := 0

	_ = filepath.Walk(root, func(path string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if filepath.Ext(path) != ".msg" {
			return nil
		}
		if info.ModTime().After(cutoff) {
			return nil
		}

		msgID := filepath.Base(path)
		msgID = msgID[:len(msgID)-len(".msg")]

		_, gerr := m.storage.Get(msgID)
		if gerr == nil {
			return nil
		}

		m.EnqueueTombstone(msgID, path, info.Size(), ReasonOrphanFile)
		collected++
		return nil
	})

	return collected
}

func (m *Module) ShredMessage(env *storage.Envelope) error {
	if env == nil {
		return nil
	}
	reason := ReasonTTLExpired
	if env.InMemory {
		reason = ReasonBurnOnRead
	}
	size := int64(0)
	if env.DiskPath != "" {
		if info, err := os.Stat(env.DiskPath); err == nil {
			size = info.Size()
		}
	}
	m.EnqueueTombstone(env.MsgID, env.DiskPath, size, reason)
	return nil
}

func (m *Module) ShredFile(path string) error {
	info, err := os.Stat(path)
	size := int64(0)
	if err == nil {
		size = info.Size()
	}
	m.EnqueueTombstone("<file>", path, size, ReasonUserWipe)
	return nil
}

func (m *Module) tombConsumeLoop() {
	defer m.wg.Done()

	ticker := time.NewTicker(m.cfg.SweepInterval / 2)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-m.wakeCh:
			m.attemptConsume()
		case <-ticker.C:
			m.attemptConsume()
		}
	}
}

func (m *Module) attemptConsume() {
	if m.shouldForceShred() {
		logger.Debug("cleanup: forcing tombstone consumption")
		m.consumeBatch(m.cfg.TombstonePerBatchShred * 4)
		return
	}
	if m.isHighLoad() {
		return
	}
	m.consumeBatch(m.cfg.TombstonePerBatchShred)
}

func (m *Module) shouldForceShred() bool {
	m.tombsMu.Lock()
	defer m.tombsMu.Unlock()
	if len(m.tombs) >= m.cfg.TombstoneBacklogForce {
		return true
	}
	if len(m.tombs) == 0 {
		return false
	}
	oldest := m.tombs[0].QueuedAt
	if time.Since(oldest) > m.cfg.TombstoneMaxAge {
		return true
	}
	return false
}

func (m *Module) isHighLoad() bool {
	if m.load == nil {
		return false
	}
	return m.load.IsHighLoad()
}

func (m *Module) consumeBatch(n int) {
	batch := m.takeTombs(n)
	if len(batch) == 0 {
		return
	}

	start := time.Now()
	success := 0
	failed := 0
	bytesShredded := int64(0)

	for i, t := range batch {
		select {
		case <-m.stopCh:
			return
		default:
		}

		if i > 0 && m.isHighLoad() && !m.shouldForceShred() {
			m.putBackTombs(batch[i:])
			break
		}

		startOne := time.Now()
		err := m.doPhysicalShred(t)
		durMs := time.Since(startOne).Milliseconds()

		var errStr string
		if err != nil {
			failed++
			errStr = err.Error()
			if t.Tries < 3 {
				m.tombsMu.Lock()
				t.Tries++
				m.tombs = append(m.tombs, t)
				m.tombsMu.Unlock()
			} else {
				atomic.AddUint64(&m.stats.TombstonesDropped, 1)
				logger.Error("cleanup: tombstone dropped after 3 tries msg=%s err=%v",
					logger.RedactID(t.MsgID), err)
			}
		} else {
			success++
			bytesShredded += t.SizeBytes
		}

		m.appendAudit(AuditEntry{
			ShredAt:    startOne,
			MsgID:      t.MsgID,
			SizeBytes:  t.SizeBytes,
			Reason:     t.Reason,
			Passes:     m.cfg.ShredPasses,
			ShredDurMs: durMs,
			Error:      errStr,
		})

		if m.cfg.ShredYieldPerFile > 0 {
			time.Sleep(m.cfg.ShredYieldPerFile)
		}
	}

	m.mu.Lock()
	m.stats.FilesShredded += uint64(success)
	m.stats.BytesErased += uint64(bytesShredded)
	m.mu.Unlock()

	if success > 0 || failed > 0 {
		logger.Info("[AUDIT cleanup_batch] count=%d bytes=%d failed=%d dur_ms=%d yield=%s",
			success, bytesShredded, failed, time.Since(start).Milliseconds(),
			m.cfg.ShredYieldPerFile)
	}
}

func (m *Module) takeTombs(n int) []Tombstone {
	m.tombsMu.Lock()
	defer m.tombsMu.Unlock()
	if len(m.tombs) == 0 {
		return nil
	}
	if n >= len(m.tombs) {
		out := m.tombs
		m.tombs = m.tombs[:0]
		return out
	}
	out := make([]Tombstone, n)
	copy(out, m.tombs[:n])
	copy(m.tombs, m.tombs[n:])
	m.tombs = m.tombs[:len(m.tombs)-n]
	return out
}

func (m *Module) putBackTombs(t []Tombstone) {
	if len(t) == 0 {
		return
	}
	m.tombsMu.Lock()
	m.tombs = append(t, m.tombs...)
	m.tombsMu.Unlock()
}

func (m *Module) doPhysicalShred(t Tombstone) error {
	if t.DiskPath == "" {
		return nil
	}
	start := time.Now()
	err := ShredFile(t.DiskPath, m.cfg.ShredPasses)
	dur := time.Since(start)
	if t.SizeBytes <= 0 {
		if info, serr := os.Stat(t.DiskPath); serr == nil {
			t.SizeBytes = info.Size()
		}
	}
	if err == nil {
		atomic.AddUint64(&m.stats.FilesShredded, 1)
		atomic.AddUint64(&m.stats.BytesErased, uint64(t.SizeBytes))
		if t.Reason == ReasonOrphanFile {
			atomic.AddUint64(&m.stats.OrphansCollected, 1)
		}
		m.appendAudit(AuditEntry{
			ShredAt:    start,
			MsgID:      t.MsgID,
			SizeBytes:  t.SizeBytes,
			Reason:     t.Reason,
			Passes:     m.cfg.ShredPasses,
			ShredDurMs: dur.Milliseconds(),
		})
	} else {
		atomic.AddUint64(&m.stats.FilesShredded, 1)
		if t.Reason == ReasonOrphanFile {
			atomic.AddUint64(&m.stats.OrphansCollected, 1)
		}
		m.appendAudit(AuditEntry{
			ShredAt:    start,
			MsgID:      t.MsgID,
			SizeBytes:  t.SizeBytes,
			Reason:     t.Reason,
			Passes:     m.cfg.ShredPasses,
			ShredDurMs: dur.Milliseconds(),
			Error:      err.Error(),
		})
	}
	return err
}

func (m *Module) appendAudit(e AuditEntry) {
	if e.MsgID != "" && e.MsgID != "<unknown>" && e.MsgID != "<file>" {
		e.MsgID = logger.RedactID(e.MsgID)
	}

	m.auditMu.Lock()
	m.auditBuf[m.auditPos] = e
	m.auditPos = (m.auditPos + 1) % len(m.auditBuf)
	if m.auditLen < len(m.auditBuf) {
		m.auditLen++
	}
	m.auditMu.Unlock()
	atomic.AddUint64(&m.stats.AuditEntriesTotal, 1)
}

func ShredFile(path string, passes int) error {
	if passes <= 0 {
		passes = 3
	}

	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("shred: stat: %w", err)
	}
	size := info.Size()

	if err := overwritePass(path, size, passZeros); err != nil {
		return err
	}
	if passes >= 2 {
		if err := overwritePass(path, size, passOnes); err != nil {
			return err
		}
	}
	if passes >= 3 {
		if err := overwritePass(path, size, passRandom); err != nil {
			return err
		}
	}
	for i := 3; i < passes; i++ {
		if err := overwritePass(path, size, passRandom); err != nil {
			return err
		}
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		_ = f.Truncate(0)
		_ = f.Sync()
		_ = f.Close()
	}

	dir := filepath.Dir(path)
	randomName := randName()
	tmp := filepath.Join(dir, randomName)
	if err := os.Rename(path, tmp); err == nil {
		path = tmp
	}

	return os.Remove(path)
}

func overwritePass(path string, size int64, fn func([]byte)) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("shred: open: %w", err)
	}
	defer f.Close()

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("shred: seek: %w", err)
	}

	buf := make([]byte, 64*1024)
	remaining := size
	for remaining > 0 {
		writeLen := int64(len(buf))
		if remaining < writeLen {
			writeLen = remaining
		}
		fn(buf[:writeLen])
		if _, werr := f.Write(buf[:writeLen]); werr != nil {
			return fmt.Errorf("shred: write: %w", werr)
		}
		remaining -= writeLen
	}
	_ = f.Sync()

	for i := range buf {
		buf[i] = 0
	}
	return nil
}

func passZeros(b []byte) { for i := range b { b[i] = 0x00 } }
func passOnes(b []byte)  { for i := range b { b[i] = 0xFF } }
func passRandom(b []byte) { _, _ = rand.Read(b) }

func randName() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return fmt.Sprintf(".shred_%x", buf)
}
