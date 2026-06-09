package handshake

import (
	"testing"
	"time"
)

func TestHandshakeFlow(t *testing.T) {
	m := New(Config{MaxStateTTL: 2 * time.Second})
	m.Start()
	defer m.Stop()

	initPayload := []byte("hello-alice-ephemeral-pubkey")
	init := &HandshakeInit{
		InitiatorID: "alice",
		TargetID:    "bob",
		Payload:     initPayload,
	}

	submitted, err := m.SubmitInit(init)
	if err != nil {
		t.Fatalf("SubmitInit failed: %v", err)
	}
	if submitted.HandshakeID == "" {
		t.Fatal("handshake id empty")
	}

	pending := m.GetPendingForUser("bob")
	if len(pending) != 1 {
		t.Fatalf("bob pending expected 1, got %d", len(pending))
	}
	if pending[0].HandshakeID != submitted.HandshakeID {
		t.Fatal("pending id mismatch")
	}
	if string(pending[0].Payload) != string(initPayload) {
		t.Fatal("pending payload mismatch")
	}

	respPayload := []byte("hello-bob-response-encrypted")
	resp := &HandshakeResp{
		HandshakeID: submitted.HandshakeID,
		ResponderID: "bob",
		Payload:     respPayload,
	}

	_, initiator, err := m.SubmitResp(resp)
	if err != nil {
		t.Fatalf("SubmitResp failed: %v", err)
	}
	if initiator != "alice" {
		t.Fatalf("expected initiator alice, got %s", initiator)
	}

	gotResp, gotInit, err := m.GetResponse(submitted.HandshakeID)
	if err != nil {
		t.Fatalf("GetResponse failed: %v", err)
	}
	if gotInit != "alice" {
		t.Fatalf("expected alice, got %s", gotInit)
	}
	if string(gotResp.Payload) != string(respPayload) {
		t.Fatal("resp payload mismatch")
	}

	m.Complete(submitted.HandshakeID)
	time.Sleep(200 * time.Millisecond)

	_, _, err = m.GetResponse(submitted.HandshakeID)
	if err == nil {
		t.Fatal("expected error after complete")
	}
}

func TestHandshakeExpiry(t *testing.T) {
	m := New(Config{MaxStateTTL: 300 * time.Millisecond})
	m.Start()
	defer m.Stop()

	init := &HandshakeInit{
		InitiatorID: "u1",
		TargetID:    "u2",
		Payload:     []byte("x"),
	}
	submitted, _ := m.SubmitInit(init)

	_, initiated, _, _ := m.Stats()
	if initiated != 1 {
		t.Fatalf("expected 1 initiated, got %d", initiated)
	}

	time.Sleep(500 * time.Millisecond)
	time.Sleep(6 * time.Second)

	pending := m.GetPendingForUser("u2")
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending after expiry, got %d", len(pending))
	}

	_, _, err := m.GetResponse(submitted.HandshakeID)
	if err == nil {
		t.Fatal("expected not found for expired")
	}
}

func TestHandshakeWipeUser(t *testing.T) {
	m := New(Config{MaxStateTTL: time.Minute})
	m.Start()
	defer m.Stop()

	for i := 0; i < 3; i++ {
		m.SubmitInit(&HandshakeInit{
			InitiatorID: "alice", TargetID: "bob", Payload: []byte("p"),
		})
	}
	m.SubmitInit(&HandshakeInit{
		InitiatorID: "carol", TargetID: "dave", Payload: []byte("q"),
	})

	wiped := m.WipeUser("alice")
	if wiped != 3 {
		t.Fatalf("expected wipe 3, got %d", wiped)
	}
	total, _, _, _ := m.Stats()
	if total != 1 {
		t.Fatalf("expected 1 left, got %d", total)
	}
}

func TestGenerateID(t *testing.T) {
	set := make(map[string]struct{})
	for i := 0; i < 1000; i++ {
		id := GenerateID()
		if len(id) != 48 {
			t.Fatalf("expected 48 hex chars, got len=%d id=%s", len(id), id)
		}
		if _, ok := set[id]; ok {
			t.Fatalf("duplicate id %s", id)
		}
		set[id] = struct{}{}
	}
}

func TestOversizedPayloadRejected(t *testing.T) {
	m := New(Config{
		MaxStateTTL:      time.Minute,
		MaxPayloadSize:   256,
		MaxHandshakesPerUser: 100,
	})
	m.Start()
	defer m.Stop()

	bigPayload := make([]byte, 1024)

	_, err := m.SubmitInit(&HandshakeInit{
		InitiatorID: "alice",
		TargetID:    "bob",
		Payload:     bigPayload,
	})
	if err != ErrPayloadTooBig {
		t.Fatalf("SubmitInit expected ErrPayloadTooBig, got %v", err)
	}

	initID := GenerateID()
	_, err = m.SubmitInit(&HandshakeInit{
		HandshakeID: initID,
		InitiatorID: "alice",
		TargetID:    "bob",
		Payload:     []byte("small"),
	})
	if err != nil {
		t.Fatalf("small init should pass, got %v", err)
	}

	_, _, err = m.SubmitResp(&HandshakeResp{
		HandshakeID: initID,
		ResponderID: "bob",
		Payload:     bigPayload,
	})
	if err != ErrPayloadTooBig {
		t.Fatalf("SubmitResp expected ErrPayloadTooBig, got %v", err)
	}
}

func TestPerUserHandshakeLimit(t *testing.T) {
	limit := 3
	m := New(Config{
		MaxStateTTL:        time.Minute,
		MaxPayloadSize:     1024,
		MaxHandshakesPerUser: limit,
	})
	m.Start()
	defer m.Stop()

	for i := 0; i < limit; i++ {
		_, err := m.SubmitInit(&HandshakeInit{
			InitiatorID: "attacker",
			TargetID:    "victim",
			Payload:     []byte("hi"),
		})
		if err != nil {
			t.Fatalf("init %d failed: %v", i, err)
		}
	}

	_, err := m.SubmitInit(&HandshakeInit{
		InitiatorID: "attacker",
		TargetID:    "victim",
		Payload:     []byte("overflow"),
	})
	if err != ErrTooManyHandshakes {
		t.Fatalf("expected ErrTooManyHandshakes at limit+1, got %v", err)
	}

	_, err = m.SubmitInit(&HandshakeInit{
		InitiatorID: "other",
		TargetID:    "victim",
		Payload:     []byte("ok"),
	})
	if err != nil {
		t.Fatalf("different initiator should not be blocked, got %v", err)
	}
}

func TestHandshakeFieldLengthLimits(t *testing.T) {
	m := New(Config{MaxStateTTL: time.Minute})
	m.Start()
	defer m.Stop()

	longID := make([]byte, DefaultMaxUserIDLen+1)
	for i := range longID {
		longID[i] = 'u'
	}

	_, err := m.SubmitInit(&HandshakeInit{
		InitiatorID: string(longID),
		TargetID:    "bob",
		Payload:     []byte("x"),
	})
	if err != ErrFieldTooLong {
		t.Fatalf("expected ErrFieldTooLong for long initiator, got %v", err)
	}
}

