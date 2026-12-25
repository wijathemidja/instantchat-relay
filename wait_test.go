package main

import (
	"bytes"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func fill(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func keyOf(id, frame []byte) []byte {
	k := blake2b.Sum256(append(bytes.Clone(id), frame...))
	return k[:]
}

func held(h *hub) (int, int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.wait.items), len(h.wait.boxes), h.wait.day.Len() + h.wait.wk.Len()
}

func TestWaitsUntilConfirmedAndThenForgets(t *testing.T) {
	h := newHub(10, nil)
	s := httptest.NewServer(handler(plainPath, h.serve))
	defer s.Close()
	a := dial(t, s.URL)
	id := fill(1, idBytes)
	expect := func(m []byte, err error, op byte, rest ...[]byte) {
		t.Helper()
		if err != nil || m[0] != op || !bytes.Equal(m[1:], bytes.Join(rest, nil)) {
			t.Fatalf("wanted op %d, got %v %v", op, m[:min(len(m), 4)], err)
		}
	}
	send(t, a, opHello)
	m, err := recv(a, time.Second)
	expect(m, err, opHello, h.wait.run[:])
	for i := range byte(3) {
		op := byte(opStoreDay)
		if i == 1 {
			op = opStoreWeek
		}
		send(t, a, op, id, fill(i, frameBytes))
		m, err := recv(a, time.Second)
		expect(m, err, opStored, keyOf(id, fill(i, frameBytes)))
	}
	send(t, a, opStoreDay, id, fill(0, frameBytes)) // Again: kept once.
	m, err = recv(a, time.Second)
	expect(m, err, opStored, keyOf(id, fill(0, frameBytes)))
	if n, _, _ := held(h); n != 3 {
		t.Fatalf("holds %d", n)
	}

	// It takes the first and goes away: the others come again, in order.
	b := dial(t, s.URL)
	send(t, b, opSubscribe, id)
	for i := range byte(3) {
		m, err := recv(b, time.Second)
		expect(m, err, opStoreDay, id, fill(i, frameBytes))
	}
	send(t, b, opConfirm, keyOf(id, fill(0, frameBytes)))
	for n := 3; n != 2; n, _, _ = held(h) {
		time.Sleep(time.Millisecond)
	}
	b.CloseNow()
	b = dial(t, s.URL)
	send(t, b, opSubscribe, id)
	for _, i := range []byte{1, 2} {
		m, err := recv(b, time.Second)
		expect(m, err, opStoreDay, id, fill(i, frameBytes))
	}
	send(t, b, opConfirm, keyOf(id, fill(1, frameBytes)), keyOf(id, fill(2, frameBytes)), fill(9, idBytes))
	send(t, b, opHello)
	m, err = recv(b, time.Second)
	expect(m, err, opHello, h.wait.run[:])
	if n, boxes, ages := held(h); n+boxes+ages != 0 {
		t.Fatalf("still knows %d %d %d", n, boxes, ages)
	}
	// While it is there, it gets them at once.
	send(t, a, opStoreDay, id, fill(7, frameBytes))
	m, err = recv(b, time.Second)
	expect(m, err, opStoreDay, id, fill(7, frameBytes))
}

func TestManyWaitingAllArriveInOrder(t *testing.T) {
	h := newHub(10, nil)
	s := httptest.NewServer(handler(plainPath, h.serve))
	defer s.Close()
	sender := &client{out: make(chan []byte, 4096)}
	// Two mailboxes, filled in turn, far more than fits in one go.
	ids := [][]byte{fill(1, idBytes), fill(2, idBytes)}
	frame := func(i int) []byte {
		f := make([]byte, frameBytes)
		f[0], f[1] = byte(i>>8), byte(i)
		return f
	}
	const n = 700
	for i := range n {
		h.store(sender, false, append(bytes.Clone(ids[i%2]), frame(i)...))
	}
	b := dial(t, s.URL)
	send(t, b, opSubscribe, ids...)
	var keys []byte
	for i := range n {
		m, err := recv(b, 2*time.Second)
		if err != nil || !bytes.Equal(m[33:], frame(i)) {
			t.Fatalf("%d: %v", i, err)
		}
		keys = append(keys, keyOf(m[1:33], m[33:])...)
		if i%window == window-1 || i == n-1 {
			send(t, b, opConfirm, keys)
			keys = nil
		}
	}
}

func TestWaitingIsLimitedAndExpires(t *testing.T) {
	h := newHub(10, nil)
	now := time.Now()
	h.wait.now = func() time.Time { return now }
	h.wait.maxTotal = maxPerMailbox + 5
	c := &client{out: make(chan []byte, 5000)}
	put := func(box byte, i int, week bool) byte {
		b := append(fill(box, idBytes), make([]byte, frameBytes)...)
		b[idBytes], b[idBytes+1] = byte(i>>8), byte(i)
		h.store(c, week, b)
		return (<-c.out)[0]
	}
	for i := range maxPerMailbox {
		if put(1, i, i%2 == 0) != opStored {
			t.Fatal("refused too early")
		}
	}
	if put(1, maxPerMailbox, false) != opRefused {
		t.Fatal("one mailbox took too much")
	}
	for i := range 5 {
		put(2, i, false)
	}
	if put(3, 0, false) != opRefused {
		t.Fatal("took more than there is room for")
	}
	now = now.Add(24*time.Hour + time.Second)
	h.expire()
	if n, _, ages := held(h); n != maxPerMailbox/2 || ages != n {
		t.Fatalf("after a day: %d %d", n, ages)
	}
	now = now.Add(6 * 24 * time.Hour)
	h.expire()
	if n, boxes, ages := held(h); n+boxes+ages != 0 {
		t.Fatalf("after a week: %d %d %d", n, boxes, ages)
	}
}
