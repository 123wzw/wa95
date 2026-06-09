package handshake

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"privrelay/pkg/logger"
)

var (
	ErrHandshakeNotFound   = errors.New("handshake: state not found or expired")
	ErrHandshakeClosed     = errors.New("handshake: module closed")
	ErrInvalidTarget       = errors.New("handshake: invalid target id")
	ErrPayloadTooBig       = errors.New("handshake: payload exceeds size limit")
	ErrTooManyHandshakes   = errors.New("handshake: initiator exceeded concurrent handshake limit")
	ErrFieldTooLong        = errors.New("handshake: field length exceeds limit")
)

const (
	DefaultMaxPayloadSize     = 65536
	DefaultMaxHandshakesPer   = 256
	DefaultMaxUserIDLen       = 256
	DefaultMaxHandshakeIDLen  = 128
)

type Config struct {
	MaxStateTTL           time.Duration `yaml:"max_state_ttl"`
	EphemeralKeyRotation  time.Duration `yaml:"ephemeral_key_rotation"`
	MaxPayloadSize        int           `yaml:"max_payload_size"`
	MaxHandshakesPerUser  int           `yaml:"max_handshakes_per_initiator"`
}

type State int

const (
	StateInitiated State = iota
	StateResponded
	StateCompleted
	StateExpired
)

func (s State) String() string {
	switch s {
	case StateInitiated:
		return "initiated"
	case StateResponded:
		return "responded"
	case StateCompleted:
		return "completed"
	case StateExpired:
		return "expired"
	default:
		return "unknown"
	}
}

type HandshakeInit struct {
	HandshakeID string `json:"handshake_id"`
	InitiatorID string `json:"initiator_id"`
	TargetID    string `json:"target_id"`
	Payload     []byte `json:"payload"`
}

type HandshakeResp struct {
	HandshakeID string `json:"handshake_id"`
	ResponderID string `json:"responder_id"`
	Payload     []byte `json:"payload"`
}

type stateRecord struct {
	id          string
	initiatorID string
	targetID    string
	initPayload []byte
	respPayload []byte
	state       State
	createdAt   time.Time
	updatedAt   time.Time
}

type Module struct {
	mu      sync.RWMutex
	states  map[string]*stateRecord
	byUser  map[string]map[string]struct{}
	cfg     Config
	closed  bool
	closeCh chan struct{}
}

func New(cfg Config) *Module {
	if cfg.MaxStateTTL <= 0 {
		cfg.MaxStateTTL = 120 * time.Second
	}
	if cfg.MaxPayloadSize <= 0 {
		cfg.MaxPayloadSize = DefaultMaxPayloadSize
	}
	if cfg.MaxHandshakesPerUser <= 0 {
		cfg.MaxHandshakesPerUser = DefaultMaxHandshakesPer
	}
	return &Module{
		states:  make(map[string]*stateRecord),
		byUser:  make(map[string]map[string]struct{}),
		cfg:     cfg,
		closeCh: make(chan struct{}),
	}
}

func GenerateID() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		panic("handshake: crypto/rand failure: " + err.Error())
	}
	return hex.EncodeToString(buf)
}

func (m *Module) Start() {
	go m.expiryLoop()
	logger.Info("handshake module started (max_ttl=%s)", m.cfg.MaxStateTTL)
}

func (m *Module) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	close(m.closeCh)
	m.wipeAllLocked()
	logger.Info("handshake module stopped, all states wiped")
}

func (m *Module) SubmitInit(init_ *HandshakeInit) (*HandshakeInit, error) {
	if init_.TargetID == "" || init_.InitiatorID == "" {
		return nil, ErrInvalidTarget
	}
	if len(init_.Payload) > m.cfg.MaxPayloadSize {
		return nil, ErrPayloadTooBig
	}
	if len(init_.InitiatorID) > DefaultMaxUserIDLen {
		return nil, ErrFieldTooLong
	}
	if len(init_.TargetID) > DefaultMaxUserIDLen {
		return nil, ErrFieldTooLong
	}
	if len(init_.HandshakeID) > DefaultMaxHandshakeIDLen {
		return nil, ErrFieldTooLong
	}

	if init_.HandshakeID == "" {
		init_.HandshakeID = GenerateID()
	}

	rec := &stateRecord{
		id:          init_.HandshakeID,
		initiatorID: init_.InitiatorID,
		targetID:    init_.TargetID,
		initPayload: init_.Payload,
		state:       StateInitiated,
		createdAt:   time.Now(),
		updatedAt:   time.Now(),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrHandshakeClosed
	}

	initSet, ok := m.byUser[rec.initiatorID]
	if ok && len(initSet) >= m.cfg.MaxHandshakesPerUser {
		m.mu.Unlock()
		logger.Warn("handshake: initiator=%s exceeded max concurrent handshakes=%d",
			logger.RedactID(rec.initiatorID), m.cfg.MaxHandshakesPerUser)
		return nil, ErrTooManyHandshakes
	}

	m.states[rec.id] = rec

	if _, ok := m.byUser[rec.targetID]; !ok {
		m.byUser[rec.targetID] = make(map[string]struct{})
	}
	m.byUser[rec.targetID][rec.id] = struct{}{}

	if _, ok := m.byUser[rec.initiatorID]; !ok {
		m.byUser[rec.initiatorID] = make(map[string]struct{})
	}
	m.byUser[rec.initiatorID][rec.id] = struct{}{}
	m.mu.Unlock()

	logger.Debug("handshake init submitted id=%s initiator=%s target=%s",
		logger.RedactID(rec.id), logger.RedactID(rec.initiatorID), logger.RedactID(rec.targetID))

	return init_, nil
}

func (m *Module) SubmitResp(resp *HandshakeResp) (*HandshakeResp, string, error) {
	if len(resp.Payload) > m.cfg.MaxPayloadSize {
		return nil, "", ErrPayloadTooBig
	}
	if len(resp.HandshakeID) > DefaultMaxHandshakeIDLen {
		return nil, "", ErrFieldTooLong
	}
	if len(resp.ResponderID) > DefaultMaxUserIDLen {
		return nil, "", ErrFieldTooLong
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, "", ErrHandshakeClosed
	}

	rec, ok := m.states[resp.HandshakeID]
	if !ok {
		return nil, "", ErrHandshakeNotFound
	}

	if rec.state != StateInitiated && rec.state != StateResponded {
		return nil, "", ErrHandshakeNotFound
	}

	rec.respPayload = resp.Payload
	rec.state = StateResponded
	rec.updatedAt = time.Now()
	rec.respPayload = resp.Payload

	initiatorID := rec.initiatorID

	logger.Debug("handshake response submitted id=%s -> initiator=%s",
		logger.RedactID(rec.id), logger.RedactID(initiatorID))

	return resp, initiatorID, nil
}

func (m *Module) Complete(handshakeID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.states[handshakeID]
	if !ok {
		return
	}
	rec.state = StateCompleted
	rec.updatedAt = time.Now()
	go m.wipeAfter(handshakeID, 5*time.Second)
}

func (m *Module) GetPendingForUser(userID string) []*HandshakeInit {
	m.mu.RLock()
	defer m.mu.RUnlock()

	set, ok := m.byUser[userID]
	if !ok {
		return nil
	}

	var result []*HandshakeInit
	now := time.Now()
	for id := range set {
		rec, ok := m.states[id]
		if !ok {
			continue
		}
		if rec.state != StateInitiated {
			continue
		}
		if rec.targetID != userID {
			continue
		}
		if now.Sub(rec.createdAt) > m.cfg.MaxStateTTL {
			continue
		}
		result = append(result, &HandshakeInit{
			HandshakeID: rec.id,
			InitiatorID: rec.initiatorID,
			TargetID:    rec.targetID,
			Payload:     rec.initPayload,
		})
	}
	return result
}

func (m *Module) GetResponse(handshakeID string) (*HandshakeResp, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	rec, ok := m.states[handshakeID]
	if !ok {
		return nil, "", ErrHandshakeNotFound
	}
	if rec.state != StateResponded {
		return nil, "", ErrHandshakeNotFound
	}
	return &HandshakeResp{
		HandshakeID: rec.id,
		ResponderID: rec.targetID,
		Payload:     rec.respPayload,
	}, rec.initiatorID, nil
}

func (m *Module) expiryLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.closeCh:
			return
		case <-ticker.C:
			m.sweepExpired()
		}
	}
}

func (m *Module) sweepExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	expired := make([]string, 0)

	for id, rec := range m.states {
		age := now.Sub(rec.updatedAt)
		if rec.state == StateCompleted && age > 5*time.Second {
			expired = append(expired, id)
			continue
		}
		if now.Sub(rec.createdAt) > m.cfg.MaxStateTTL {
			rec.state = StateExpired
			expired = append(expired, id)
		}
	}

	for _, id := range expired {
		m.wipeLocked(id)
	}

	if len(expired) > 0 {
		logger.Debug("handshake sweep: wiped %d expired/completed states", len(expired))
	}
}

func (m *Module) wipeAfter(id string, d time.Duration) {
	time.Sleep(d)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wipeLocked(id)
}

func (m *Module) wipeLocked(id string) {
	rec, ok := m.states[id]
	if !ok {
		return
	}

	if rec.initPayload != nil {
		zeroBytes(rec.initPayload)
	}
	if rec.respPayload != nil {
		zeroBytes(rec.respPayload)
	}

	if set, ok := m.byUser[rec.initiatorID]; ok {
		delete(set, id)
		if len(set) == 0 {
			delete(m.byUser, rec.initiatorID)
		}
	}
	if set, ok := m.byUser[rec.targetID]; ok {
		delete(set, id)
		if len(set) == 0 {
			delete(m.byUser, rec.targetID)
		}
	}

	delete(m.states, id)
}

func (m *Module) wipeAllLocked() {
	for id := range m.states {
		m.wipeLocked(id)
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (m *Module) WipeUser(userID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	set, ok := m.byUser[userID]
	if !ok {
		return 0
	}
	count := len(set)
	for id := range set {
		m.wipeLocked(id)
	}
	logger.Debug("handshake: wiped user=%s states=%d", logger.RedactID(userID), count)
	return count
}

func (m *Module) Stats() (total, initiated, responded, completed int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	total = len(m.states)
	for _, r := range m.states {
		switch r.state {
		case StateInitiated:
			initiated++
		case StateResponded:
			responded++
		case StateCompleted:
			completed++
		}
	}
	return
}
