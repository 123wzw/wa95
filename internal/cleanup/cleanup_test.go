package cleanup

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"privrelay/internal/handshake"
	"privrelay/internal/storage"
)

func makeTestFile(t *testing.T, dir, name string, size int64) (string, []byte) {
	t.Helper()
	path := filepath.Join(dir, name)
	data := make([]byte, size)
	_, _ = rand.Read(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path, data
}

func TestShredFileDestroysContent(t *testing.T) {
	dir := t.TempDir()
	path, original := makeTestFile(t, dir, "secret.msg", 4096)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 4096 {
		t.Fatalf("size mismatch")
	}

	if err := ShredFile(path, 3); err != nil {
		t.Fatalf("shred: %v", err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should have been removed")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		remaining, rerr := os.ReadFile(p)
		if rerr == nil && bytes.Contains(remaining, original[:16]) {
			t.Fatalf("content fragments remain in %s", p)
		}
	}
}

func TestShredFileSmall(t *testing.T) {
	dir := t.TempDir()
	path, _ := makeTestFile(t, dir, "tiny.msg", 32)
	if err := ShredFile(path, 4); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("should be gone")
	}
}

func TestModuleSweep(t *testing.T) {
	dataDir := t.TempDir()

	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 100,
		FsyncOnWrite:   false,
		DefaultTTL:     300 * time.Millisecond,
	}
	store := storage.New(storeCfg)
	if err := store.Open(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	hsCfg := handshake.Config{MaxStateTTL: time.Second}
	hs := handshake.New(hsCfg)
	hs.Start()
	defer hs.Stop()

	cl := New(Config{
		DefaultTTL:    200 * time.Millisecond,
		SweepInterval: 100 * time.Millisecond,
		ShredPasses:   2,
		BatchSize:     10,
		DataDir:       dataDir,
	}, store, hs)

	expiredIDs := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		env, err := store.Store(&storage.Envelope{
			SenderID:    "a",
			RecipientID: "b",
			Ciphertext:  []byte("dead-message"),
			TTL:         1,
		})
		if err != nil {
			t.Fatal(err)
		}
		expiredIDs = append(expiredIDs, env.MsgID)
	}

	for i := 0; i < 3; i++ {
		_, err := store.Store(&storage.Envelope{
			SenderID:    "c",
			RecipientID: "d",
			Ciphertext:  []byte("alive-message"),
			TTL:         999999,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(600 * time.Millisecond)

	cl.Start()
	time.Sleep(500 * time.Millisecond)
	cl.Stop()

	stats := cl.Stats()
	if stats.FilesShredded < 5 {
		t.Fatalf("expected at least 5 shredded, got %d", stats.FilesShredded)
	}

	total, _, _, _ := store.Stats()
	if total > 3 {
		t.Fatalf("expected at most 3 messages remaining, got %d", total)
	}
}

func TestOrphanCollection(t *testing.T) {
	dataDir := t.TempDir()

	subDir := filepath.Join(dataDir, "aaaa", "orphan-user")
	_ = os.MkdirAll(subDir, 0o700)
	orphanPath := filepath.Join(subDir, "deadbeef1234.msg")
	orphanData := bytes.Repeat([]byte("leftover"), 128)
	if err := os.WriteFile(orphanPath, orphanData, 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(orphanPath, oldTime, oldTime)

	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 10,
		FsyncOnWrite:   false,
		DefaultTTL:     time.Hour,
	}
	store := storage.New(storeCfg)
	_ = store.Open()
	defer store.Close()

	hs := handshake.New(handshake.Config{MaxStateTTL: time.Minute})
	hs.Start()
	defer hs.Stop()

	cl := New(Config{
		DefaultTTL:    time.Hour,
		SweepInterval: 50 * time.Millisecond,
		ShredPasses:   2,
		BatchSize:     10,
		DataDir:       dataDir,
	}, store, hs)

	cl.Start()
	time.Sleep(400 * time.Millisecond)
	cl.Stop()

	stats := cl.Stats()
	if stats.OrphansCollected < 1 {
		t.Fatalf("expected orphan collected >=1, got %d", stats.OrphansCollected)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("orphan should be removed")
	}
}

type fakeHighLoad struct{}

func (fakeHighLoad) SampleLoad() float64  { return 0.99 }
func (fakeHighLoad) IsHighLoad() bool     { return true }

type fakeLowLoad struct{}

func (fakeLowLoad) SampleLoad() float64  { return 0.05 }
func (fakeLowLoad) IsHighLoad() bool     { return false }

func TestTombstoneEnqueueNonBlocking(t *testing.T) {
	dataDir := t.TempDir()
	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 10,
		DefaultTTL:     time.Hour,
	}
	store := storage.New(storeCfg)
	_ = store.Open()
	defer store.Close()

	hs := handshake.New(handshake.Config{MaxStateTTL: time.Minute})
	hs.Start()
	defer hs.Stop()

	cl := New(Config{
		DefaultTTL:            time.Hour,
		SweepInterval:         time.Hour,
		ShredPasses:           1,
		BatchSize:             50,
		DataDir:               dataDir,
		ShredYieldPerFile:     time.Microsecond,
		TombstoneBacklogForce: 100000,
		TombstoneMaxAge:       time.Hour,
	}, store, hs)

	cl.AttachLoadSampler(fakeHighLoad{})
	cl.Start()

	path, _ := makeTestFile(t, dataDir, "dummy.txt", 64)
	start := time.Now()
	N := 10000
	for i := 0; i < N; i++ {
		cl.EnqueueTombstone("0123456789abcdef0123456789abcdef", path, 64, ReasonBurnOnRead)
	}
	elapsed := time.Since(start)

	if elapsed > 500*time.Millisecond {
		t.Fatalf("enqueue 10k should be fast, took %s", elapsed)
	}
	stats := cl.Stats()
	if stats.TombstonesQueued != uint64(N) {
		t.Fatalf("expected queued=%d got %d", N, stats.TombstonesQueued)
	}
	cl.Stop()
}

func TestTombstoneAuditTrailRedacted(t *testing.T) {
	dataDir := t.TempDir()
	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 10,
		DefaultTTL:     time.Hour,
	}
	store := storage.New(storeCfg)
	_ = store.Open()
	defer store.Close()

	hs := handshake.New(handshake.Config{MaxStateTTL: time.Minute})
	hs.Start()
	defer hs.Stop()

	cl := New(Config{
		DefaultTTL:            time.Hour,
		SweepInterval:         time.Hour,
		ShredPasses:           2,
		BatchSize:             50,
		DataDir:               dataDir,
		ShredYieldPerFile:     time.Microsecond,
		TombstoneBacklogForce: 100,
		TombstoneMaxAge:       time.Hour,
	}, store, hs)

	cl.AttachLoadSampler(fakeLowLoad{})
	cl.Start()

	files := make([]string, 0, 3)
	ids := []string{
		"0123456789abcdef0123456789abcdef0000",
		"deadbeefdeadbeefdeadbeefdeadbeef0001",
		"cafebabecafebabecafebabecafebabe0002",
	}
	reasons := []DestroyReason{ReasonBurnOnRead, ReasonBurnOnAck, ReasonTTLExpired}
	for i := 0; i < 3; i++ {
		path, _ := makeTestFile(t, dataDir, "file"+string(rune('0'+i))+".msg", 128)
		files = append(files, path)
		cl.EnqueueTombstone(ids[i], path, 128, reasons[i])
	}

	time.Sleep(300 * time.Millisecond)
	cl.Stop()

	audits := cl.RecentAudit(10)
	if len(audits) < 3 {
		t.Fatalf("expected >=3 audits, got %d", len(audits))
	}
	seen := map[string]bool{}
	for _, a := range audits {
		if a.Reason != ReasonBurnOnRead &&
			a.Reason != ReasonBurnOnAck &&
			a.Reason != ReasonTTLExpired {
			continue
		}
		seen[string(a.Reason)] = true
		if a.MsgID == ids[0] || a.MsgID == ids[1] || a.MsgID == ids[2] {
			t.Fatalf("audit MsgID should be redacted, got %q", a.MsgID)
		}
		if len(a.MsgID) < 8 {
			t.Fatalf("redacted id too short: %q", a.MsgID)
		}
		if a.SizeBytes != 128 {
			t.Fatalf("expected size=128, got %d", a.SizeBytes)
		}
		if a.Passes != 2 {
			t.Fatalf("expected passes=2, got %d", a.Passes)
		}
	}
	if len(seen) < 3 {
		t.Fatalf("expected all 3 reasons present, got %v", seen)
	}
	for _, p := range files {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("file %s should be removed", p)
		}
	}
}

func TestTombstoneForceBacklog(t *testing.T) {
	dataDir := t.TempDir()
	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 10,
		DefaultTTL:     time.Hour,
	}
	store := storage.New(storeCfg)
	_ = store.Open()
	defer store.Close()

	hs := handshake.New(handshake.Config{MaxStateTTL: time.Minute})
	hs.Start()
	defer hs.Stop()

	forceLimit := 30
	cl := New(Config{
		DefaultTTL:            time.Hour,
		SweepInterval:         time.Hour,
		ShredPasses:           1,
		BatchSize:             20,
		DataDir:               dataDir,
		ShredYieldPerFile:     10 * time.Microsecond,
		TombstoneBacklogForce: forceLimit,
		TombstoneMaxAge:       time.Hour,
	}, store, hs)

	cl.AttachLoadSampler(fakeHighLoad{})
	cl.Start()

	paths := make([]string, 0, forceLimit+5)
	for i := 0; i < forceLimit+5; i++ {
		p, _ := makeTestFile(t, dataDir, "f"+string(rune('A'+i%26))+"_"+string(rune('0'+i/26))+".msg", 64)
		paths = append(paths, p)
		cl.EnqueueTombstone("aaaa"+string(rune('0'+i/10))+string(rune('0'+i%10))+"bbbbccccdddd", p, 64, ReasonBurnOnRead)
	}

	time.Sleep(600 * time.Millisecond)
	cl.Stop()

	gone := 0
	for _, p := range paths {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			gone++
		}
	}
	if gone < forceLimit {
		t.Fatalf("force backlog should have shredded at least %d, only %d gone", forceLimit, gone)
	}
}

func TestTombstoneHighLoadPauses(t *testing.T) {
	dataDir := t.TempDir()
	storeCfg := storage.Config{
		DataDir:        dataDir,
		MaxMemoryQueue: 10,
		DefaultTTL:     time.Hour,
	}
	store := storage.New(storeCfg)
	_ = store.Open()
	defer store.Close()

	hs := handshake.New(handshake.Config{MaxStateTTL: time.Minute})
	hs.Start()
	defer hs.Stop()

	cl := New(Config{
		DefaultTTL:            time.Hour,
		SweepInterval:         time.Hour,
		ShredPasses:           1,
		BatchSize:             10,
		DataDir:               dataDir,
		ShredYieldPerFile:     time.Microsecond,
		TombstoneBacklogForce: 100000,
		TombstoneMaxAge:       time.Hour,
	}, store, hs)

	cl.AttachLoadSampler(fakeHighLoad{})
	cl.Start()

	paths := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		p, _ := makeTestFile(t, dataDir, "paused_"+string(rune('0'+i))+".msg", 64)
		paths = append(paths, p)
		cl.EnqueueTombstone("abcd"+string(rune('0'+i))+"0123456789abcdef", p, 64, ReasonBurnOnRead)
	}

	time.Sleep(300 * time.Millisecond)

	stillThere := 0
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			stillThere++
		}
	}
	if stillThere < 8 {
		t.Fatalf("high load should pause shredding, only %d of 10 remain", stillThere)
	}

	cl.Stop()

	gone := 0
	for _, p := range paths {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			gone++
		}
	}
	if gone != 10 {
		t.Fatalf("after Stop force drain all 10 should be gone, got %d", gone)
	}
}
