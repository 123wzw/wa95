package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{
		DataDir:        dir,
		MaxMemoryQueue: 8,
		FsyncOnWrite:   false,
		DefaultTTL:     2 * time.Second,
	}
	e := New(cfg)
	if err := e.Open(); err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e, dir
}

func TestStoreAndDequeue(t *testing.T) {
	e, _ := setupEngine(t)

	ct := []byte("super-secret-ciphertext-bytes")
	env, err := e.Store(&Envelope{
		SenderID:    "alice",
		RecipientID: "bob",
		Ciphertext:  ct,
		Flags:       FlagNone,
		TTL:         3600,
	})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if env.MsgID == "" {
		t.Fatal("empty msgid")
	}
	if env.ExpiresAt.IsZero() {
		t.Fatal("expires_at not set")
	}

	msgs, err := e.DequeueForUser("bob", 10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1, got %d", len(msgs))
	}
	if !bytes.Equal(msgs[0].Ciphertext, ct) {
		t.Fatal("ciphertext mismatch")
	}
	if msgs[0].SenderID != "alice" {
		t.Fatal("sender mismatch")
	}

	msgs2, _ := e.DequeueForUser("bob", 10)
	if len(msgs2) != 0 {
		t.Fatalf("expected empty after dequeue, got %d", len(msgs2))
	}
}

func TestBurnOnRead(t *testing.T) {
	e, dir := setupEngine(t)

	ct := []byte("burn-after-reading")
	env, err := e.Store(&Envelope{
		SenderID:    "a",
		RecipientID: "b",
		Ciphertext:  ct,
		Flags:       FlagBurnOnRead,
		TTL:         3600,
	})
	if err != nil {
		t.Fatal(err)
	}

	safePrefix := "0000"
	if len(env.RecipientID) >= 4 {
		safePrefix = env.RecipientID[:4]
	}
	path := filepath.Join(dir, safePrefix, env.RecipientID, env.MsgID+".msg")
	if _, staterr := os.Stat(path); staterr != nil {
		t.Fatalf("file not on disk: %v", staterr)
	}

	_, err = e.DequeueForUser("b", 10)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(500 * time.Millisecond)

	if _, staterr := os.Stat(path); !os.IsNotExist(staterr) {
		t.Fatalf("burned file should not exist: %v", staterr)
	}

	_, err = e.Get(env.MsgID)
	if err == nil {
		t.Fatal("expected not found after burn")
	}
}

func TestAckWithBurn(t *testing.T) {
	e, _ := setupEngine(t)

	env, _ := e.Store(&Envelope{
		SenderID:    "a",
		RecipientID: "b",
		Ciphertext:  []byte("x"),
		Flags:       FlagBurnOnAck,
		TTL:         3600,
	})

	burned, err := e.Ack(env.MsgID)
	if err != nil {
		t.Fatal(err)
	}
	if !burned {
		t.Fatal("expected burned=true")
	}
	_, err = e.Get(env.MsgID)
	if err == nil {
		t.Fatal("expected gone after ack burn")
	}
}

func TestExpiredListing(t *testing.T) {
	e, _ := setupEngine(t)

	for i := 0; i < 5; i++ {
		_, err := e.Store(&Envelope{
			SenderID:    "a",
			RecipientID: "b",
			Ciphertext:  []byte("old"),
			TTL:         1,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 3; i++ {
		_, err := e.Store(&Envelope{
			SenderID:    "a",
			RecipientID: "c",
			Ciphertext:  []byte("fresh"),
			TTL:         3600,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(2 * time.Second)

	expired := e.ListExpired(time.Now(), 100)
	if len(expired) < 5 {
		t.Fatalf("expected at least 5 expired, got %d", len(expired))
	}
}

func TestWipeUser(t *testing.T) {
	e, _ := setupEngine(t)

	for i := 0; i < 4; i++ {
		_, _ = e.Store(&Envelope{
			SenderID:    "alice",
			RecipientID: "bob",
			Ciphertext:  []byte("m"),
			TTL:         3600,
		})
	}
	_, _ = e.Store(&Envelope{
		SenderID:    "carol",
		RecipientID: "dave",
		Ciphertext:  []byte("other"),
		TTL:         3600,
	})

	n := e.WipeUser("alice")
	if n != 4 {
		t.Fatalf("expected 4 wiped, got %d", n)
	}

	total, _, _, _ := e.Stats()
	if total != 1 {
		t.Fatalf("expected 1 remaining, got %d", total)
	}
}

func TestStatsMemoryVsDisk(t *testing.T) {
	cfg := Config{
		DataDir:        t.TempDir(),
		MaxMemoryQueue: 2,
		FsyncOnWrite:   false,
		DefaultTTL:     time.Hour,
	}
	e := New(cfg)
	_ = e.Open()
	defer e.Close()

	for i := 0; i < 5; i++ {
		_, _ = e.Store(&Envelope{
			SenderID:    "a",
			RecipientID: "b",
			Ciphertext:  []byte("payload"),
			TTL:         3600,
		})
	}

	total, disk, mem, _ := e.Stats()
	if total != 5 {
		t.Fatalf("total 5, got %d", total)
	}
	if mem != 2 {
		t.Fatalf("mem 2, got %d", mem)
	}
	if disk != 3 {
		t.Fatalf("disk 3, got %d", disk)
	}
}

func TestPeekDoesNotConsume(t *testing.T) {
	e, _ := setupEngine(t)
	_, _ = e.Store(&Envelope{
		SenderID: "a", RecipientID: "b", Ciphertext: []byte("p"), TTL: 3600,
	})
	peeked := e.PeekForUser("b", 10)
	if len(peeked) != 1 {
		t.Fatalf("peek 1, got %d", len(peeked))
	}
	peeked2 := e.PeekForUser("b", 10)
	if len(peeked2) != 1 {
		t.Fatalf("peek should not consume, got %d", len(peeked2))
	}
}

func TestOversizedCiphertextRejected(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		DataDir:           dir,
		MaxMemoryQueue:    8,
		DefaultTTL:        time.Hour,
		MaxCiphertextSize: 1024,
		MaxOuterTagSize:   32,
	}
	e := New(cfg)
	_ = e.Open()
	defer e.Close()

	bigCT := make([]byte, 2048)
	for i := range bigCT {
		bigCT[i] = 0xAB
	}

	_, err := e.Store(&Envelope{
		SenderID:    "a",
		RecipientID: "b",
		Ciphertext:  bigCT,
		TTL:         3600,
	})
	if err == nil {
		t.Fatal("expected ErrCiphertextTooBig for oversized ciphertext, got nil")
	}
	if err != ErrCiphertextTooBig {
		t.Fatalf("expected ErrCiphertextTooBig, got: %v", err)
	}
	total, _, _, _ := e.Stats()
	if total != 0 {
		t.Fatalf("expected 0 messages after rejection, got %d", total)
	}
}

func TestOversizedTagRejected(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		DataDir:           dir,
		MaxMemoryQueue:    8,
		DefaultTTL:        time.Hour,
		MaxCiphertextSize: 8192,
		MaxOuterTagSize:   32,
	}
	e := New(cfg)
	_ = e.Open()
	defer e.Close()

	tag := make([]byte, 64)
	_, err := e.Store(&Envelope{
		SenderID:    "a",
		RecipientID: "b",
		Ciphertext:  []byte("ok"),
		OuterTag:    tag,
		TTL:         3600,
	})
	if err != ErrTagTooBig {
		t.Fatalf("expected ErrTagTooBig, got %v", err)
	}
}

func TestOversizedUserIDRejected(t *testing.T) {
	e, _ := setupEngine(t)

	longID := make([]byte, DefaultMaxUserIDLen+1)
	for i := range longID {
		longID[i] = 'x'
	}

	_, err := e.Store(&Envelope{
		SenderID:    string(longID),
		RecipientID: "b",
		Ciphertext:  []byte("ok"),
		TTL:         3600,
	})
	if err != ErrFieldTooLong {
		t.Fatalf("expected ErrFieldTooLong for sender, got %v", err)
	}

	_, err = e.Store(&Envelope{
		SenderID:    "a",
		RecipientID: string(longID),
		Ciphertext:  []byte("ok"),
		TTL:         3600,
	})
	if err != ErrFieldTooLong {
		t.Fatalf("expected ErrFieldTooLong for recipient, got %v", err)
	}
}

