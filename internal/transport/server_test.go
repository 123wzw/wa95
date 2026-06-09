package transport

import (
	"testing"
)

func setupServerForValidate(t *testing.T) *Server {
	t.Helper()
	cfg := Config{
		MaxMessageSize:        1 << 20,
		MaxConcurrentConns:    100,
		RateLimitTokens:       100,
		RateLimitRefillPerSec: 50,
		MaxUserIDLength:       64,
		MaxTokenLength:        128,
		MaxMsgIDsPerAck:       10,
		MaxCiphertextSize:     2048,
		MaxOuterTagSize:       32,
		MaxHandshakePayload:   256,
	}
	s := New(cfg, nil, nil, nil)
	t.Cleanup(func() { s.Stop() })
	return s
}

func TestValidateWireMsgNormal(t *testing.T) {
	s := setupServerForValidate(t)

	err := s.validateWireMsg(&WireMsg{
		ID:         "msg-1",
		UserID:     "alice",
		Token:      "token",
		To:         "bob",
		Ciphertext: []byte("encrypted-data"),
		OuterTag:   []byte("tag"),
		MsgIDs:     []string{"id1", "id2"},
		TargetID:   "bob",
		HandshakeID: "hs-123",
		Payload:    []byte("hs-payload"),
		Code:       "ok",
		Message:    "hello",
	})
	if err != nil {
		t.Fatalf("expected ok, got %v", err)
	}
}

func TestValidateWireMsgCiphertextTooBig(t *testing.T) {
	s := setupServerForValidate(t)

	big := make([]byte, 10000)
	err := s.validateWireMsg(&WireMsg{
		Ciphertext: big,
	})
	if err == nil {
		t.Fatal("expected error for oversized ciphertext")
	}
	if err != ErrInvalidFieldLen {
		t.Fatalf("expected ErrInvalidFieldLen, got %v", err)
	}
}

func TestValidateWireMsgTagTooBig(t *testing.T) {
	s := setupServerForValidate(t)

	tag := make([]byte, 64)
	err := s.validateWireMsg(&WireMsg{
		Ciphertext: []byte("ok"),
		OuterTag:   tag,
	})
	if err != ErrInvalidFieldLen {
		t.Fatalf("expected ErrInvalidFieldLen, got %v", err)
	}
}

func TestValidateWireMsgTooManyMsgIDs(t *testing.T) {
	s := setupServerForValidate(t)

	ids := make([]string, 20)
	for i := range ids {
		ids[i] = "id"
	}
	err := s.validateWireMsg(&WireMsg{
		Ciphertext: []byte("ok"),
		MsgIDs:     ids,
	})
	if err != ErrInvalidFieldLen {
		t.Fatalf("expected ErrInvalidFieldLen, got %v", err)
	}
}

func TestValidateWireMsgHSPayloadTooBig(t *testing.T) {
	s := setupServerForValidate(t)

	err := s.validateWireMsg(&WireMsg{
		Ciphertext: []byte("x"),
		Payload:    make([]byte, 1024),
	})
	if err != ErrInvalidFieldLen {
		t.Fatalf("expected ErrInvalidFieldLen, got %v", err)
	}
}

func TestValidateWireMsgUserIDTooLong(t *testing.T) {
	s := setupServerForValidate(t)

	long := make([]byte, 100)
	for i := range long {
		long[i] = 'x'
	}
	err := s.validateWireMsg(&WireMsg{
		UserID:     string(long),
		Ciphertext: []byte("x"),
	})
	if err != ErrInvalidFieldLen {
		t.Fatalf("expected ErrInvalidFieldLen, got %v", err)
	}
}

func TestValidateDefaultsApplied(t *testing.T) {
	s := New(Config{}, nil, nil, nil)
	t.Cleanup(func() { s.Stop() })

	if s.cfg.MaxMessageSize != DefaultMaxMessageSize {
		t.Fatalf("default max message size expected %d, got %d",
			DefaultMaxMessageSize, s.cfg.MaxMessageSize)
	}
	if s.cfg.MaxCiphertextSize != DefaultMaxCiphertext {
		t.Fatalf("default ciphertext size expected %d, got %d",
			DefaultMaxCiphertext, s.cfg.MaxCiphertextSize)
	}
	if s.cfg.MaxUserIDLength != DefaultMaxUserIDLen {
		t.Fatalf("default user id len expected %d, got %d",
			DefaultMaxUserIDLen, s.cfg.MaxUserIDLength)
	}
}
