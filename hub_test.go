package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func dial(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.Dial(t.Context(), strings.Replace(url, "http", "ws", 1)+"/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func send(t *testing.T, c *websocket.Conn, op byte, parts ...[]byte) {
	t.Helper()
	m := append([]byte{op}, bytes.Join(parts, nil)...)
	if err := c.Write(t.Context(), websocket.MessageBinary, m); err != nil {
		t.Fatal(err)
	}
}

func recv(c *websocket.Conn, d time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_, m, err := c.Read(ctx)
	return m, err
}

func boxes(h *hub) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.boxes)
}

func waitBoxes(t *testing.T, h *hub, n int) {
	t.Helper()
	for range 200 {
		if boxes(h) == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("mailboxes = %d, want %d", boxes(h), n)
}

func TestMailboxesAreSharedOutWhenBusy(t *testing.T) {
	h := newHub(10, nil)
	h.many = 600
	ids := func(who byte, from, n int) []byte {
		b := make([]byte, n*idBytes)
		for i := range n {
			b[i*idBytes], b[i*idBytes+1], b[i*idBytes+2] = who, byte((from+i)>>8), byte(from+i)
		}
		return b
	}
	greedy := &client{subs: map[mailbox]struct{}{}}
	if !h.subscribe(greedy, ids(1, 0, 600)) {
		t.Fatal("refused while there was room")
	}
	if h.subscribe(greedy, ids(1, 600, 1)) {
		t.Fatal("one client took more than its share")
	}
	other := &client{subs: map[mailbox]struct{}{}}
	if !h.subscribe(other, ids(2, 0, busyMailboxes)) {
		t.Fatal("an ordinary client was refused")
	}
	h.unsubscribe(greedy, append(ids(1, 0, 600), ids(1, 0, 600)...))
	if h.held != busyMailboxes || len(h.boxes) != busyMailboxes {
		t.Fatalf("held = %d, boxes = %d", h.held, len(h.boxes))
	}
}

func TestForwardsOnlyToSubscribersAndForgets(t *testing.T) {
	h := newHub(10, nil)
	s := httptest.NewServer(handler(plainPath, h.serve))
	defer s.Close()
	a, b, c := dial(t, s.URL), dial(t, s.URL), dial(t, s.URL)
	id, other := bytes.Repeat([]byte{1}, idBytes), bytes.Repeat([]byte{2}, idBytes)
	frame := bytes.Repeat([]byte{9}, frameBytes)

	send(t, a, opFrame, id, frame) // Nobody listening: must not be stored.
	// A connection is handled in order, so once this subscription exists the
	// frame above has been processed.
	send(t, a, opSubscribe, bytes.Repeat([]byte{3}, idBytes))
	waitBoxes(t, h, 1)
	send(t, b, opSubscribe, id)
	send(t, c, opSubscribe, other)
	waitBoxes(t, h, 3)
	frame2 := bytes.Repeat([]byte{7}, frameBytes)
	send(t, a, opFrame, id, frame2)
	m, err := recv(b, 2*time.Second)
	if err != nil || !bytes.Equal(m[1:33], id) || !bytes.Equal(m[33:], frame2) {
		t.Fatalf("wrong delivery: %v", err)
	}
	if _, err := recv(c, 100*time.Millisecond); err == nil {
		t.Fatal("delivered to the wrong mailbox")
	}
	// The timed-out read above also closed c, leaving only a's mailbox.
	b.CloseNow()
	waitBoxes(t, h, 1)
}

func TestUnsubscribe(t *testing.T) {
	h := newHub(10, nil)
	s := httptest.NewServer(handler(plainPath, h.serve))
	defer s.Close()
	a := dial(t, s.URL)
	id := make([]byte, idBytes)
	send(t, a, opSubscribe, id)
	waitBoxes(t, h, 1)
	send(t, a, opUnsubscribe, id)
	waitBoxes(t, h, 0)
}

func TestRejectsMalformed(t *testing.T) {
	s := httptest.NewServer(handler(plainPath, newHub(10, nil).serve))
	defer s.Close()
	for name, m := range map[string][]byte{
		"unknown op":  {99},
		"short frame": append([]byte{opFrame}, make([]byte, 100)...),
		"partial id":  append([]byte{opSubscribe}, make([]byte, 31)...),
		"no ids":      {opSubscribe},
		"oversized":   make([]byte, 1+idBytes+frameBytes+1),
	} {
		c := dial(t, s.URL)
		c.Write(t.Context(), websocket.MessageBinary, m)
		if _, err := recv(c, 2*time.Second); websocket.CloseStatus(err) == -1 {
			t.Errorf("%s: not closed: %v", name, err)
		}
	}
}

func TestLimits(t *testing.T) {
	h := newHub(1, nil)
	s := httptest.NewServer(handler(plainPath, h.serve))
	defer s.Close()
	c := dial(t, s.URL)
	if _, _, err := websocket.Dial(t.Context(), strings.Replace(s.URL, "http", "ws", 1)+"/v1", nil); err == nil {
		t.Fatal("connection limit ignored")
	}
	id := make([]byte, idBytes)
	for range frameBurst * 3 {
		if c.Write(t.Context(), websocket.MessageBinary, append([]byte{opSubscribe}, id...)) != nil {
			break
		}
	}
	if _, err := recv(c, 2*time.Second); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("rate limit ignored: %v", err)
	}
}
