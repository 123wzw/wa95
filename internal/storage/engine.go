package storage

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"privrelay/pkg/logger"
)

var (
	ErrMessageNotFound  = errors.New("storage: message not found")
	ErrStorageClosed    = errors.New("storage: engine closed")
	ErrInvalidMessage   = errors.New("storage: invalid message")
	ErrQueueFull        = errors.New("storage: memory queue full")
	ErrCiphertextTooBig = errors.New("storage: ciphertext exceeds size limit")
	ErrTagTooBig        = errors.New("storage: outer tag exceeds size limit")
	ErrFieldTooLong     = errors.New("storage: field exceeds length limit")
)

const (
	DefaultMaxCiphertext = 8 * 1024 * 1024
	DefaultMaxOuterTag   = 256
	DefaultMaxUserIDLen  = 256
	DefaultMaxMsgIDLen   = 128
)

type Config struct {
	DataDir            string        `yaml:"data_dir"`
	MaxMemoryQueue     int           `yaml:"max_memory_queue_size"`
	FsyncOnWrite       bool          `yaml:"fsync_on_write"`
	DefaultTTL         time.Duration `yaml:"-"`
	MaxCiphertextSize  int           `yaml:"max_ciphertext_size"`
	MaxOuterTagSize    int           `yaml:"max_outer_tag_size"`
	MaxEnvelopeJSONSize int          `yaml:"max_envelope_json_size"`
}

type Flags uint8

const (
	FlagNone        Flags = 0
	FlagBurnOnRead  Flags = 1 << 0
	FlagBurnOnAck   Flags = 1 << 1
)

type Envelope struct {
	MsgID       string    `json:"msg_id"`
	SenderID    string    `json:"sender_id"`
	RecipientID string    `json:"recipient_id"`
	Ciphertext  []byte    `json:"ciphertext"`
	OuterTag    []byte    `json:"outer_tag,omitempty"`
	Flags       Flags     `json:"flags"`
	TTL         int64     `json:"ttl_seconds"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Delivered   bool      `json:"-"`
	DiskPath    string    `json:"-"`
	InMemory    bool      `json:"-"`
}

func (e *Envelope) IsExpired() bool {
	return time.Now().After(e.ExpiresAt)
}

func (e *Envelope) BurnOnRead() bool {
	return e.Flags&FlagBurnOnRead != 0
}

type DestroyReason string

const (
	ReasonTTLExpired DestroyReason = "ttl_expired"
	ReasonBurnOnRead DestroyReason = "burn_on_read"
	ReasonBurnOnAck  DestroyReason = "burn_on_ack"
	ReasonUserWipe   DestroyReason = "user_wipe"
)

type DestroyHook interface {
	OnDestroy(msgID, diskPath string, sizeBytes int64, reason DestroyReason)
}

type Engine struct {
	mu         sync.RWMutex
	cfg        Config
	queues     map[string][]*Envelope
	index      map[string]*Envelope
	bySender   map[string]map[string]struct{}
	totalMem   int
	closed     bool
	dirCreated bool
	destroyHook DestroyHook
}

func New(cfg Config) *Engine {
	if cfg.MaxMemoryQueue <= 0 {
		cfg.MaxMemoryQueue = 10000
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "./data/messages"
	}
	if cfg.MaxCiphertextSize <= 0 {
		cfg.MaxCiphertextSize = DefaultMaxCiphertext
	}
	if cfg.MaxOuterTagSize <= 0 {
		cfg.MaxOuterTagSize = DefaultMaxOuterTag
	}
	return &Engine{
		cfg:      cfg,
		queues:   make(map[string][]*Envelope),
		index:    make(map[string]*Envelope),
		bySender: make(map[string]map[string]struct{}),
	}
}

func GenerateMsgID() string {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		panic("storage: crypto/rand failure: " + err.Error())
	}
	return hex.EncodeToString(buf)
}

func (e *Engine) SetDestroyHook(hook DestroyHook) {
	e.mu.Lock()
	e.destroyHook = hook
	e.mu.Unlock()
}

func (e *Engine) HookDestroyReason(env *Envelope, defReason DestroyReason) DestroyReason {
	if env.BurnOnRead() && env.Delivered {
		return ReasonBurnOnRead
	}
	if env.Flags&FlagBurnOnAck != 0 {
		return ReasonBurnOnAck
	}
	return defReason
}

func (e *Engine) Open() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := os.MkdirAll(e.cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("storage: mkdir %w", err)
	}
	e.dirCreated = true
	logger.Info("storage engine opened (data_dir=%s, max_mem=%d)", e.cfg.DataDir, e.cfg.MaxMemoryQueue)
	return nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	count := 0
	for id, env := range e.index {
		if env.InMemory {
			zeroBytes(env.Ciphertext)
			zeroBytes(env.OuterTag)
		}
		delete(e.index, id)
		count++
	}
	e.queues = make(map[string][]*Envelope)
	logger.Info("storage engine closed, wiped %d in-memory references", count)
	return nil
}

func (e *Engine) Store(env *Envelope) (*Envelope, error) {
	if env == nil || env.RecipientID == "" || len(env.Ciphertext) == 0 {
		return nil, ErrInvalidMessage
	}

	if len(env.Ciphertext) > e.cfg.MaxCiphertextSize {
		return nil, ErrCiphertextTooBig
	}
	if len(env.OuterTag) > e.cfg.MaxOuterTagSize {
		return nil, ErrTagTooBig
	}
	if len(env.SenderID) > DefaultMaxUserIDLen {
		return nil, ErrFieldTooLong
	}
	if len(env.RecipientID) > DefaultMaxUserIDLen {
		return nil, ErrFieldTooLong
	}
	if len(env.MsgID) > DefaultMaxMsgIDLen {
		return nil, ErrFieldTooLong
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, ErrStorageClosed
	}

	if env.MsgID == "" {
		env.MsgID = GenerateMsgID()
	}
	env.CreatedAt = time.Now().UTC()

	if env.TTL <= 0 && e.cfg.DefaultTTL > 0 {
		env.TTL = int64(e.cfg.DefaultTTL.Seconds())
	}
	if env.TTL > 0 {
		env.ExpiresAt = env.CreatedAt.Add(time.Duration(env.TTL) * time.Second)
	}

	env.DiskPath = e.pathFor(env.RecipientID, env.MsgID)

	if err := os.MkdirAll(filepath.Dir(env.DiskPath), 0o700); err != nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("storage: mkdir recipient: %w", err)
	}

	data, err := json.Marshal(env)
	if err != nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("storage: marshal: %w", err)
	}

	f, err := os.OpenFile(env.DiskPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("storage: create: %w", err)
	}
	if _, werr := f.Write(data); werr != nil {
		f.Close()
		os.Remove(env.DiskPath)
		e.mu.Unlock()
		return nil, fmt.Errorf("storage: write: %w", werr)
	}
	if e.cfg.FsyncOnWrite {
		_ = f.Sync()
	}
	f.Close()
	zeroBytes(data)

	memEnv := &Envelope{
		MsgID:       env.MsgID,
		SenderID:    env.SenderID,
		RecipientID: env.RecipientID,
		Flags:       env.Flags,
		TTL:         env.TTL,
		CreatedAt:   env.CreatedAt,
		ExpiresAt:   env.ExpiresAt,
		DiskPath:    env.DiskPath,
		InMemory:    false,
	}

	if e.totalMem < e.cfg.MaxMemoryQueue {
		memEnv.Ciphertext = env.Ciphertext
		memEnv.OuterTag = env.OuterTag
		memEnv.InMemory = true
		e.totalMem++
	} else {
		memEnv.Ciphertext = nil
		memEnv.OuterTag = nil
	}

	e.index[memEnv.MsgID] = memEnv
	e.queues[memEnv.RecipientID] = append(e.queues[memEnv.RecipientID], memEnv)

	if _, ok := e.bySender[memEnv.SenderID]; !ok {
		e.bySender[memEnv.SenderID] = make(map[string]struct{})
	}
	e.bySender[memEnv.SenderID][memEnv.MsgID] = struct{}{}

	e.mu.Unlock()

	logger.Debug("storage: stored msg=%s to=%s size=%dB burn=%v ttl=%ds",
		logger.RedactID(memEnv.MsgID), logger.RedactID(memEnv.RecipientID),
		len(env.Ciphertext), memEnv.BurnOnRead(), env.TTL)

	return env, nil
}

func (e *Engine) DequeueForUser(recipientID string, limit int) ([]*Envelope, error) {
	if recipientID == "" {
		return nil, ErrInvalidMessage
	}
	if limit <= 0 {
		limit = 100
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, ErrStorageClosed
	}

	q, ok := e.queues[recipientID]
	if !ok || len(q) == 0 {
		e.mu.Unlock()
		return nil, nil
	}

	now := time.Now()
	result := make([]*Envelope, 0, limit)
	remaining := make([]*Envelope, 0, len(q))

	for _, env := range q {
		if now.After(env.ExpiresAt) && !env.ExpiresAt.IsZero() {
			continue
		}
		if len(result) < limit {
			full, err := e.materializeLocked(env)
			if err == nil {
				result = append(result, full)
				continue
			}
		}
		remaining = append(remaining, env)
	}

	if len(remaining) == 0 {
		delete(e.queues, recipientID)
	} else {
		e.queues[recipientID] = remaining
	}

	for _, env := range result {
		env.Delivered = true
		if env.BurnOnRead() {
			e.queueBurnLocked(env)
		}
	}

	e.mu.Unlock()

	logger.Debug("storage: dequeued for=%s count=%d",
		logger.RedactID(recipientID), len(result))
	return result, nil
}

func (e *Engine) PeekForUser(recipientID string, limit int) []*Envelope {
	e.mu.RLock()
	defer e.mu.RUnlock()

	q, ok := e.queues[recipientID]
	if !ok || len(q) == 0 {
		return nil
	}

	now := time.Now()
	result := make([]*Envelope, 0, limit)
	for _, env := range q {
		if len(result) >= limit {
			break
		}
		if !env.ExpiresAt.IsZero() && now.After(env.ExpiresAt) {
			continue
		}
		result = append(result, &Envelope{
			MsgID:       env.MsgID,
			SenderID:    env.SenderID,
			RecipientID: env.RecipientID,
			Flags:       env.Flags,
			TTL:         env.TTL,
			CreatedAt:   env.CreatedAt,
			ExpiresAt:   env.ExpiresAt,
		})
	}
	return result
}

func (e *Engine) Ack(msgID string) (burned bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	env, ok := e.index[msgID]
	if !ok {
		return false, ErrMessageNotFound
	}

	burn := env.BurnOnRead() || (env.Flags&FlagBurnOnAck != 0)
	if burn {
		e.destroyLocked(env, ReasonBurnOnAck)
		return true, nil
	}
	return false, nil
}

func (e *Engine) Get(msgID string) (*Envelope, error) {
	e.mu.RLock()
	env, ok := e.index[msgID]
	e.mu.RUnlock()
	if !ok {
		return nil, ErrMessageNotFound
	}
	if env.IsExpired() {
		return nil, ErrMessageNotFound
	}
	e.mu.Lock()
	full, err := e.materializeLocked(env)
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return full, nil
}

func (e *Engine) ListExpired(olderThan time.Time, batch int) []*Envelope {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make([]*Envelope, 0, batch)
	for _, env := range e.index {
		if len(result) >= batch {
			break
		}
		if !env.ExpiresAt.IsZero() && env.ExpiresAt.Before(olderThan) {
			result = append(result, &Envelope{
				MsgID:     env.MsgID,
				DiskPath:  env.DiskPath,
				ExpiresAt: env.ExpiresAt,
				InMemory:  env.InMemory,
			})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ExpiresAt.Before(result[j].ExpiresAt)
	})
	return result
}

func (e *Engine) Destroy(msgID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	env, ok := e.index[msgID]
	if !ok {
		return ErrMessageNotFound
	}
	e.destroyLocked(env, ReasonTTLExpired)
	return nil
}

func (e *Engine) WipeUser(userID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	count := 0
	if set, ok := e.bySender[userID]; ok {
		for id := range set {
			if env, ok2 := e.index[id]; ok2 {
				e.destroyLocked(env, ReasonUserWipe)
				count++
			}
		}
	}
	if q, ok := e.queues[userID]; ok {
		for _, env := range q {
			if _, ok2 := e.index[env.MsgID]; ok2 {
				e.destroyLocked(env, ReasonUserWipe)
				count++
			}
		}
	}
	logger.Debug("storage: wiped user=%s messages=%d",
		logger.RedactID(userID), count)
	return count
}

func (e *Engine) Stats() (total, onDisk, inMem, queuedUsers int) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	total = len(e.index)
	for _, env := range e.index {
		if env.InMemory {
			inMem++
		} else {
			onDisk++
		}
	}
	queuedUsers = len(e.queues)
	return
}

func (e *Engine) materializeLocked(env *Envelope) (*Envelope, error) {
	if env.InMemory && len(env.Ciphertext) > 0 {
		return &Envelope{
			MsgID:       env.MsgID,
			SenderID:    env.SenderID,
			RecipientID: env.RecipientID,
			Ciphertext:  env.Ciphertext,
			OuterTag:    env.OuterTag,
			Flags:       env.Flags,
			TTL:         env.TTL,
			CreatedAt:   env.CreatedAt,
			ExpiresAt:   env.ExpiresAt,
			Delivered:   env.Delivered,
		}, nil
	}

	data, err := os.ReadFile(env.DiskPath)
	if err != nil {
		return nil, fmt.Errorf("storage: read: %w", err)
	}
	defer zeroBytes(data)

	var loaded Envelope
	if err := json.Unmarshal(data, &loaded); err != nil {
		return nil, fmt.Errorf("storage: unmarshal: %w", err)
	}
	loaded.DiskPath = env.DiskPath
	return &loaded, nil
}

func (e *Engine) destroyLocked(env *Envelope, reason DestroyReason) {
	actualReason := e.HookDestroyReason(env, reason)

	if env.InMemory {
		if idx, ok := e.index[env.MsgID]; ok {
			zeroBytes(idx.Ciphertext)
			zeroBytes(idx.OuterTag)
			idx.Ciphertext = nil
			idx.OuterTag = nil
		}
		e.totalMem--
		if e.totalMem < 0 {
			e.totalMem = 0
		}
	}

	if env.DiskPath != "" {
		if e.destroyHook != nil {
			size := int64(0)
			if info, err := os.Stat(env.DiskPath); err == nil {
				size = info.Size()
			}
			e.destroyHook.OnDestroy(env.MsgID, env.DiskPath, size, actualReason)
		} else {
			_ = os.Remove(env.DiskPath)
		}
	}

	if set, ok := e.bySender[env.SenderID]; ok {
		delete(set, env.MsgID)
		if len(set) == 0 {
			delete(e.bySender, env.SenderID)
		}
	}

	if q, ok := e.queues[env.RecipientID]; ok {
		for i, m := range q {
			if m.MsgID == env.MsgID {
				e.queues[env.RecipientID] = append(q[:i], q[i+1:]...)
				break
			}
		}
		if len(e.queues[env.RecipientID]) == 0 {
			delete(e.queues, env.RecipientID)
		}
	}

	delete(e.index, env.MsgID)
}

func (e *Engine) queueBurnLocked(env *Envelope) {
	go func(id string) {
		time.Sleep(100 * time.Millisecond)
		_ = e.Destroy(id)
	}(env.MsgID)
}

func (e *Engine) pathFor(recipientID, msgID string) string {
	var safe string
	if len(recipientID) >= 4 {
		safe = recipientID[:4]
	} else {
		safe = "0000"
	}
	return filepath.Join(e.cfg.DataDir, safe, recipientID, msgID+".msg")
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
