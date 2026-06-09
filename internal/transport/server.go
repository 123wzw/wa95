package transport

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"privrelay/internal/cleanup"
	"privrelay/internal/handshake"
	"privrelay/internal/storage"
	"privrelay/pkg/logger"
)

var (
	ErrUnauthenticated   = errors.New("transport: connection not authenticated")
	ErrServerClosed      = errors.New("transport: server closed")
	ErrRateLimit         = errors.New("transport: rate limited")
	ErrOversized         = errors.New("transport: message exceeds size limit")
	ErrTooManyConns      = errors.New("transport: too many concurrent connections")
	ErrInvalidFieldLen   = errors.New("transport: field length invalid")
)

type Config struct {
	ListenAddr            string        `yaml:"listen_addr"`
	WSPath                string        `yaml:"ws_path"`
	ReadTimeout           time.Duration `yaml:"read_timeout"`
	WriteTimeout          time.Duration `yaml:"write_timeout"`
	MaxMessageSize        int64         `yaml:"max_message_size"`
	MaxConcurrentConns    int           `yaml:"max_concurrent_connections"`
	RateLimitTokens       int           `yaml:"rate_limit_tokens"`
	RateLimitRefillPerSec int           `yaml:"rate_limit_refill_per_sec"`
	MaxUserIDLength       int           `yaml:"max_user_id_length"`
	MaxTokenLength        int           `yaml:"max_token_length"`
	MaxMsgIDsPerAck       int           `yaml:"max_msg_ids_per_ack"`
	MaxCiphertextSize     int           `yaml:"-"`
	MaxOuterTagSize       int           `yaml:"-"`
	MaxHandshakePayload   int           `yaml:"-"`
}

const (
	DefaultMaxMessageSize  int64 = 10 * 1024 * 1024
	DefaultMaxConcurrent   int   = 10000
	DefaultRateTokens      int   = 100
	DefaultRateRefill      int   = 50
	DefaultMaxUserIDLen    int   = 256
	DefaultMaxTokenLen     int   = 1024
	DefaultMaxMsgIDsPerAck int   = 200
	DefaultMaxCiphertext   int   = 8 * 1024 * 1024
	DefaultMaxOuterTag     int   = 256
	DefaultMaxHSPayload    int   = 65536
)

type MsgType string

const (
	TypeAuth            MsgType = "auth"
	TypeSend            MsgType = "send"
	TypeAck             MsgType = "ack"
	TypeHandshakeInit   MsgType = "handshake_init"
	TypeHandshakeResp   MsgType = "handshake_resp"
	TypeHandshakeDone   MsgType = "handshake_complete"
	TypePing            MsgType = "ping"
	TypeWelcome         MsgType = "welcome"
	TypeMessage         MsgType = "message"
	TypeDelivered       MsgType = "delivered"
	TypeBurned          MsgType = "burned"
	TypeHandshakePush   MsgType = "handshake_init_push"
	TypeHandshakeRespPush MsgType = "handshake_resp_push"
	TypeError           MsgType = "error"
	TypePong            MsgType = "pong"
)

type WireMsg struct {
	Type      MsgType         `json:"type"`
	ID        string          `json:"id,omitempty"`
	UserID    string          `json:"user_id,omitempty"`
	Token     string          `json:"token,omitempty"`
	To        string          `json:"to,omitempty"`
	Ciphertext []byte         `json:"ciphertext,omitempty"`
	OuterTag  []byte          `json:"outer_tag,omitempty"`
	Flags     storage.Flags   `json:"flags,omitempty"`
	TTL       int64           `json:"ttl,omitempty"`
	MsgIDs    []string        `json:"msg_ids,omitempty"`
	TargetID  string          `json:"target_id,omitempty"`
	HandshakeID string        `json:"handshake_id,omitempty"`
	Payload   []byte          `json:"payload,omitempty"`
	Envelope  *storage.Envelope `json:"envelope,omitempty"`
	Code      string          `json:"code,omitempty"`
	Message   string          `json:"message,omitempty"`
	Delivered bool            `json:"delivered,omitempty"`
	Burned    bool            `json:"burned,omitempty"`
}

type connCtx struct {
	mu         sync.Mutex
	conn       *websocket.Conn
	userID     string
	auth       bool
	writeCh    chan WireMsg
	closeOnce  sync.Once
	closed     bool
	cancelPing context.CancelFunc

	rlTokens   int64
	rlLast     time.Time
	rlMax      int64
	rlRefill   int64
}

type Server struct {
	cfg       Config
	storage   *storage.Engine
	handshake *handshake.Module
	cleanup   *cleanup.Module

	upgrader  websocket.Upgrader

	mu        sync.RWMutex
	users     map[string]map[*connCtx]struct{}
	conns     map[*connCtx]struct{}
	connCount int64
	closed    bool
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func New(cfg Config, store *storage.Engine, hs *handshake.Module, cl *cleanup.Module) *Server {
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 30 * time.Second
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxMessageSize
	}
	if cfg.MaxConcurrentConns <= 0 {
		cfg.MaxConcurrentConns = DefaultMaxConcurrent
	}
	if cfg.RateLimitTokens <= 0 {
		cfg.RateLimitTokens = DefaultRateTokens
	}
	if cfg.RateLimitRefillPerSec <= 0 {
		cfg.RateLimitRefillPerSec = DefaultRateRefill
	}
	if cfg.MaxUserIDLength <= 0 {
		cfg.MaxUserIDLength = DefaultMaxUserIDLen
	}
	if cfg.MaxTokenLength <= 0 {
		cfg.MaxTokenLength = DefaultMaxTokenLen
	}
	if cfg.MaxMsgIDsPerAck <= 0 {
		cfg.MaxMsgIDsPerAck = DefaultMaxMsgIDsPerAck
	}
	if cfg.MaxCiphertextSize <= 0 {
		cfg.MaxCiphertextSize = DefaultMaxCiphertext
	}
	if cfg.MaxOuterTagSize <= 0 {
		cfg.MaxOuterTagSize = DefaultMaxOuterTag
	}
	if cfg.MaxHandshakePayload <= 0 {
		cfg.MaxHandshakePayload = DefaultMaxHSPayload
	}

	return &Server{
		cfg:       cfg,
		storage:   store,
		handshake: hs,
		cleanup:   cl,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  65536,
			WriteBufferSize: 65536,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
		users:  make(map[string]map[*connCtx]struct{}),
		conns:  make(map[*connCtx]struct{}),
		stopCh: make(chan struct{}),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(s.cfg.WSPath, s.handleWS)
	return mux
}

func (s *Server) Start() error {
	srv := &http.Server{
		Addr:    s.cfg.ListenAddr,
		Handler: s.Handler(),
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("transport server listening on %s (ws_path=%s)", s.cfg.ListenAddr, s.cfg.WSPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	<-s.stopCh
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.stopCh)
	conns := make([]*connCtx, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	for _, c := range conns {
		s.closeConn(c, "server_shutdown")
	}
	s.wg.Wait()
	logger.Info("transport server stopped")
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		http.Error(w, "closed", http.StatusServiceUnavailable)
		return
	}
	s.mu.RUnlock()

	if atomic.LoadInt64(&s.connCount) >= int64(s.cfg.MaxConcurrentConns) {
		logger.Warn("transport: rejecting new connection (at max=%d)", s.cfg.MaxConcurrentConns)
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}

	c, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		logger.Warn("transport: upgrade failed err=%v", err)
		return
	}

	c.SetReadLimit(s.cfg.MaxMessageSize)

	ctx := &connCtx{
		conn:     c,
		writeCh:  make(chan WireMsg, 256),
		rlTokens: int64(s.cfg.RateLimitTokens),
		rlMax:    int64(s.cfg.RateLimitTokens),
		rlRefill: int64(s.cfg.RateLimitRefillPerSec),
		rlLast:   time.Now(),
	}

	s.mu.Lock()
	s.conns[ctx] = struct{}{}
	s.mu.Unlock()
	atomic.AddInt64(&s.connCount, 1)

	s.wg.Add(1)
	go s.writer(ctx)
	go s.reader(ctx)
}

func (s *Server) reader(c *connCtx) {
	defer func() {
		s.closeConn(c, "reader_exit")
		s.wg.Done()
	}()

	for {
		if !s.rateLimitTake(c) {
			s.sendError(c, "", "rate_limited")
			logger.Debug("transport: rate limit triggered, closing conn")
			return
		}

		_ = c.conn.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout * 10))
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err,
				websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived) {
				logger.Debug("transport: read err=%v", err)
			}
			return
		}

		if int64(len(raw)) > s.cfg.MaxMessageSize {
			logger.Warn("transport: oversized raw frame len=%d, dropping", len(raw))
			s.sendError(c, "", "message_too_large")
			return
		}

		s.mu.RLock()
		closed := s.closed
		s.mu.RUnlock()
		if closed {
			return
		}

		var msg WireMsg
		if jerr := json.Unmarshal(raw, &msg); jerr != nil {
			s.sendError(c, "", "bad_json")
			continue
		}

		if verr := s.validateWireMsg(&msg); verr != nil {
			logger.Warn("transport: field validation failed: %v", verr)
			s.sendError(c, msg.ID, "bad_field_length")
			return
		}

		s.handleMsg(c, &msg)
	}
}

func (s *Server) rateLimitTake(c *connCtx) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(c.rlLast)
	if elapsed > 0 && c.rlRefill > 0 {
		add := int64(elapsed.Seconds() * float64(c.rlRefill))
		if add > 0 {
			c.rlTokens += add
			if c.rlTokens > c.rlMax {
				c.rlTokens = c.rlMax
			}
			c.rlLast = now
		}
	}

	if c.rlTokens <= 0 {
		return false
	}
	c.rlTokens--
	return true
}

func (s *Server) validateWireMsg(m *WireMsg) error {
	if len(m.ID) > 128 {
		return ErrInvalidFieldLen
	}
	if len(m.UserID) > s.cfg.MaxUserIDLength {
		return ErrInvalidFieldLen
	}
	if len(m.Token) > s.cfg.MaxTokenLength {
		return ErrInvalidFieldLen
	}
	if len(m.To) > s.cfg.MaxUserIDLength {
		return ErrInvalidFieldLen
	}
	if len(m.Ciphertext) > s.cfg.MaxCiphertextSize {
		return ErrInvalidFieldLen
	}
	if len(m.OuterTag) > s.cfg.MaxOuterTagSize {
		return ErrInvalidFieldLen
	}
	if len(m.MsgIDs) > s.cfg.MaxMsgIDsPerAck {
		return ErrInvalidFieldLen
	}
	for _, id := range m.MsgIDs {
		if len(id) > 128 {
			return ErrInvalidFieldLen
		}
	}
	if len(m.TargetID) > s.cfg.MaxUserIDLength {
		return ErrInvalidFieldLen
	}
	if len(m.HandshakeID) > 128 {
		return ErrInvalidFieldLen
	}
	if len(m.Payload) > s.cfg.MaxHandshakePayload {
		return ErrInvalidFieldLen
	}
	if len(m.Code) > 128 {
		return ErrInvalidFieldLen
	}
	if len(m.Message) > 1024 {
		return ErrInvalidFieldLen
	}
	return nil
}

func (s *Server) writer(c *connCtx) {
	defer func() {
		s.closeConn(c, "writer_exit")
	}()

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case msg, ok := <-c.writeCh:
			if !ok {
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
			data, err := json.Marshal(msg)
			if err != nil {
				return
			}
			if werr := c.conn.WriteMessage(websocket.TextMessage, data); werr != nil {
				return
			}
		case <-pingTicker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
			if werr := c.conn.WriteMessage(websocket.PingMessage, nil); werr != nil {
				return
			}
		}
	}
}

func (s *Server) handleMsg(c *connCtx, m *WireMsg) {
	switch m.Type {
	case TypeAuth:
		s.handleAuth(c, m)
	case TypePing:
		s.send(c, WireMsg{Type: TypePong, ID: m.ID})
	case TypeSend:
		s.handleSend(c, m)
	case TypeAck:
		s.handleAck(c, m)
	case TypeHandshakeInit:
		s.handleHandshakeInit(c, m)
	case TypeHandshakeResp:
		s.handleHandshakeResp(c, m)
	case TypeHandshakeDone:
		s.handleHandshakeDone(c, m)
	default:
		s.sendError(c, m.ID, "unknown_type")
	}
}

func (s *Server) handleAuth(c *connCtx, m *WireMsg) {
	if m.UserID == "" {
		s.sendError(c, m.ID, "missing_user_id")
		return
	}

	c.mu.Lock()
	c.userID = m.UserID
	c.auth = true
	c.mu.Unlock()

	s.mu.Lock()
	set, ok := s.users[m.UserID]
	if !ok {
		set = make(map[*connCtx]struct{})
		s.users[m.UserID] = set
	}
	set[c] = struct{}{}
	s.mu.Unlock()

	s.send(c, WireMsg{Type: TypeWelcome, ID: m.ID, UserID: m.UserID})

	logger.Info("transport: user online id=%s", logger.RedactID(m.UserID))

	s.wg.Add(1)
	go s.pushPendingForUser(m.UserID)
}

func (s *Server) handleSend(c *connCtx, m *WireMsg) {
	c.mu.Lock()
	auth := c.auth
	uid := c.userID
	c.mu.Unlock()
	if !auth {
		s.sendError(c, m.ID, "unauthenticated")
		return
	}
	if m.To == "" || len(m.Ciphertext) == 0 {
		s.sendError(c, m.ID, "bad_request")
		return
	}

	env := &storage.Envelope{
		SenderID:    uid,
		RecipientID: m.To,
		Ciphertext:  m.Ciphertext,
		OuterTag:    m.OuterTag,
		Flags:       m.Flags,
		TTL:         m.TTL,
	}
	stored, err := s.storage.Store(env)
	if err != nil {
		logger.Warn("transport: send failed err=%v", err)
		s.sendError(c, m.ID, "store_failed")
		return
	}

	s.send(c, WireMsg{
		Type: TypeDelivered, ID: m.ID, MsgIDs: []string{stored.MsgID}, Delivered: true,
	})

	s.tryDeliverNow(m.To, stored)
}

func (s *Server) handleAck(c *connCtx, m *WireMsg) {
	c.mu.Lock()
	auth := c.auth
	c.mu.Unlock()
	if !auth {
		s.sendError(c, m.ID, "unauthenticated")
		return
	}
	if len(m.MsgIDs) == 0 {
		return
	}

	burned := make([]string, 0, len(m.MsgIDs))
	for _, id := range m.MsgIDs {
		wasBurned, err := s.storage.Ack(id)
		if err != nil {
			continue
		}
		if wasBurned {
			burned = append(burned, id)
		}
	}
	if len(burned) > 0 {
		s.send(c, WireMsg{Type: TypeBurned, ID: m.ID, MsgIDs: burned, Burned: true})
	}
}

func (s *Server) handleHandshakeInit(c *connCtx, m *WireMsg) {
	c.mu.Lock()
	auth := c.auth
	uid := c.userID
	c.mu.Unlock()
	if !auth {
		s.sendError(c, m.ID, "unauthenticated")
		return
	}
	if m.TargetID == "" {
		s.sendError(c, m.ID, "bad_request")
		return
	}

	init := &handshake.HandshakeInit{
		HandshakeID: m.HandshakeID,
		InitiatorID: uid,
		TargetID:    m.TargetID,
		Payload:     m.Payload,
	}
	submitted, err := s.handshake.SubmitInit(init)
	if err != nil {
		s.sendError(c, m.ID, "handshake_failed")
		return
	}

	push := WireMsg{
		Type:        TypeHandshakePush,
		HandshakeID: submitted.HandshakeID,
		UserID:      submitted.InitiatorID,
		Payload:     submitted.Payload,
	}
	s.sendToUser(m.TargetID, push)
}

func (s *Server) handleHandshakeResp(c *connCtx, m *WireMsg) {
	c.mu.Lock()
	auth := c.auth
	uid := c.userID
	c.mu.Unlock()
	if !auth {
		s.sendError(c, m.ID, "unauthenticated")
		return
	}
	if m.HandshakeID == "" {
		s.sendError(c, m.ID, "bad_request")
		return
	}

	resp := &handshake.HandshakeResp{
		HandshakeID: m.HandshakeID,
		ResponderID: uid,
		Payload:     m.Payload,
	}
	_, initiator, err := s.handshake.SubmitResp(resp)
	if err != nil {
		s.sendError(c, m.ID, "handshake_failed")
		return
	}

	push := WireMsg{
		Type:        TypeHandshakeRespPush,
		HandshakeID: m.HandshakeID,
		UserID:      uid,
		Payload:     m.Payload,
	}
	s.sendToUser(initiator, push)
}

func (s *Server) handleHandshakeDone(c *connCtx, m *WireMsg) {
	if m.HandshakeID != "" {
		s.handshake.Complete(m.HandshakeID)
	}
}

func (s *Server) pushPendingForUser(userID string) {
	defer s.wg.Done()

	inits := s.handshake.GetPendingForUser(userID)
	for _, init := range inits {
		s.sendToUser(userID, WireMsg{
			Type:        TypeHandshakePush,
			HandshakeID: init.HandshakeID,
			UserID:      init.InitiatorID,
			Payload:     init.Payload,
		})
	}

	envs, err := s.storage.DequeueForUser(userID, 200)
	if err != nil || len(envs) == 0 {
		return
	}
	for _, env := range envs {
		msg := WireMsg{Type: TypeMessage, Envelope: env}
		if !s.sendToUser(userID, msg) {
			logger.Debug("transport: push to user=%s failed, requeue?", logger.RedactID(userID))
		}
	}
}

func (s *Server) tryDeliverNow(recipient string, env *storage.Envelope) {
	msg := WireMsg{Type: TypeMessage, Envelope: env}
	if s.sendToUser(recipient, msg) {
		envs, err := s.storage.DequeueForUser(recipient, 1)
		if err == nil && len(envs) > 0 {
			logger.Debug("transport: direct-delivery flushed id=%s", logger.RedactID(env.MsgID))
		}
	}
}

func (s *Server) sendToUser(userID string, msg WireMsg) bool {
	s.mu.RLock()
	set, ok := s.users[userID]
	if !ok || len(set) == 0 {
		s.mu.RUnlock()
		return false
	}
	targets := make([]*connCtx, 0, len(set))
	for c := range set {
		targets = append(targets, c)
	}
	s.mu.RUnlock()

	sent := false
	for _, c := range targets {
		if s.send(c, msg) {
			sent = true
		}
	}
	return sent
}

func (s *Server) send(c *connCtx, msg WireMsg) bool {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return false
	}
	select {
	case c.writeCh <- msg:
		return true
	default:
		go s.closeConn(c, "write_overflow")
		return false
	}
}

func (s *Server) sendError(c *connCtx, id, code string) {
	s.send(c, WireMsg{Type: TypeError, ID: id, Code: code})
}

func (s *Server) closeConn(c *connCtx, reason string) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		uid := c.userID
		c.mu.Unlock()

		s.mu.Lock()
		if uid != "" {
			if set, ok := s.users[uid]; ok {
				delete(set, c)
				if len(set) == 0 {
					delete(s.users, uid)
					logger.Info("transport: user offline id=%s", logger.RedactID(uid))
				}
			}
		}
		delete(s.conns, c)
		s.mu.Unlock()
		atomic.AddInt64(&s.connCount, -1)

		close(c.writeCh)
		_ = c.conn.Close()
		logger.Debug("transport: conn closed reason=%s", reason)
	})
}

func (s *Server) Stats() (onlineUsers, totalConns int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users), len(s.conns)
}

const highLoadThresholdRatio = 0.7

func (s *Server) SampleLoad() float64 {
	_, total := s.Stats()
	if s.cfg.MaxConcurrentConns <= 0 {
		return 0.0
	}
	ratio := float64(total) / float64(s.cfg.MaxConcurrentConns)
	if ratio > 1.0 {
		ratio = 1.0
	}
	return ratio
}

func (s *Server) IsHighLoad() bool {
	return s.SampleLoad() >= highLoadThresholdRatio
}

func randToken() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}
