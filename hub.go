package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	idBytes    = 32
	frameBytes = 8192

	opSubscribe   = 1
	opUnsubscribe = 2
	opFrame       = 3
	opRegister    = 4
	opBell        = 5

	// Frames that wait for a phone that is away. See wait.go.
	opStoreDay  = 6 // also how they are handed over
	opStoreWeek = 7
	opConfirm   = 8
	opHello     = 9
	opStored    = 10
	opRefused   = 11

	maxIDsPerMessage = 128
	maxMailboxes     = 2048 // per connection
	busyMailboxes    = 512  // per connection, once the relay holds many
	manyMailboxes    = 1_000_000
	sendQueue        = 64 // frames; at most 512 KiB per connection
	framesPerSecond  = 40
	frameBurst       = 120
	writeTimeout     = 10 * time.Second
	pingInterval     = 30 * time.Second
)

type mailbox [idBytes]byte

type client struct {
	out  chan []byte
	subs map[mailbox]struct{} // guarded by hub.mu
	dev  *device              // guarded by pushes.mu
	// When the phone last sent something, in Unix nanoseconds.
	heard atomic.Int64

	queue       []*item // to hand over; guarded by hub.mu
	unconfirmed int     // guarded by hub.mu
}

// hub forwards frames between connected clients. A frame for a mailbox nobody
// is listening to is dropped, unless it was sent to wait there. It never logs
// ids, addresses or traffic. Push registrations and waiting frames are the only
// things remembered after a phone disconnects, and only in memory.
type hub struct {
	mu       sync.RWMutex
	boxes    map[mailbox]map[*client]struct{}
	clients  int
	held     int // mailboxes across all clients
	many     int // from this many on, each client may hold only a few
	maxConns int
	pushes   *pushes
	wait     *waiting
	key      *relayKey // nil for the plain protocol
}

func newHub(maxConns int, n notifier) *hub {
	return &hub{boxes: map[mailbox]map[*client]struct{}{}, many: manyMailboxes, maxConns: maxConns, pushes: newPushes(n), wait: newWaiting()}
}

func (h *hub) admit() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients >= h.maxConns {
		return false
	}
	h.clients++
	return true
}

func (h *hub) subscribe(c *client, ids []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	var added []mailbox
	for ; len(ids) > 0; ids = ids[idBytes:] {
		m := mailbox(ids[:idBytes])
		if _, ok := c.subs[m]; ok {
			continue
		}
		if len(c.subs) >= maxMailboxes || h.held >= h.many && len(c.subs) >= busyMailboxes {
			return false
		}
		c.subs[m] = struct{}{}
		h.held++
		if h.boxes[m] == nil {
			h.boxes[m] = map[*client]struct{}{}
		}
		h.boxes[m][c] = struct{}{}
		added = append(added, m)
	}
	h.offer(c, added)
	return true
}

func (h *hub) removeLocked(c *client, m mailbox) {
	if _, ok := c.subs[m]; !ok {
		return
	}
	delete(c.subs, m)
	h.held--
	if set := h.boxes[m]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(h.boxes, m)
		}
	}
}

func (h *hub) unsubscribe(c *client, ids []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ; len(ids) > 0; ids = ids[idBytes:] {
		h.removeLocked(c, mailbox(ids[:idBytes]))
	}
	c.queue = slices.DeleteFunc(c.queue, func(it *item) bool {
		_, ok := c.subs[it.box]
		return !ok
	})
}

func (h *hub) drop(c *client) {
	h.pushes.offline(c)
	h.mu.Lock()
	defer h.mu.Unlock()
	for m := range c.subs {
		h.removeLocked(c, m)
	}
	h.leave(c)
	h.clients--
}

func (h *hub) forward(from *client, msg []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.boxes[mailbox(msg[1:1+idBytes])] {
		if c == from {
			continue
		}
		select {
		case c.out <- msg:
		default: // Slow reader: drop rather than buffer.
		}
	}
}

// handle processes one client message; false means a protocol violation.
func (h *hub) handle(c *client, msg []byte) bool {
	if len(msg) == 0 {
		return false
	}
	body := msg[1:]
	switch msg[0] {
	case opSubscribe, opUnsubscribe, opConfirm:
		if len(body) == 0 || len(body)%idBytes != 0 || len(body) > maxIDsPerMessage*idBytes {
			return false
		}
		switch msg[0] {
		case opSubscribe:
			return h.subscribe(c, body)
		case opConfirm:
			h.confirm(body)
		default:
			h.unsubscribe(c, body)
		}
		return true
	case opFrame:
		if len(body) != idBytes+frameBytes {
			return false
		}
		h.forward(c, msg)
		return true
	case opStoreDay, opStoreWeek:
		if len(body) != idBytes+frameBytes {
			return false
		}
		h.store(c, msg[0] == opStoreWeek, body)
		return true
	case opHello:
		if len(body) != 0 {
			return false
		}
		reply(c, opHello, h.wait.run)
		return true
	case opRegister:
		return h.pushes.register(c, body)
	case opBell:
		if len(body) != idBytes {
			return false
		}
		h.pushes.ring(mailbox(body))
		return true
	}
	return false
}

func (h *hub) serve(w http.ResponseWriter, r *http.Request) {
	if !h.admit() {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	c := &client{out: make(chan []byte, sendQueue), subs: map[mailbox]struct{}{}}
	defer h.drop(c)

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var cn conn = plainConn{ws}
	if h.key == nil {
		ws.SetReadLimit(1 + idBytes + frameBytes)
	} else {
		ws.SetReadLimit(sealedBytes)
		if cn, err = h.key.accept(ctx, plainConn{ws}); err != nil {
			ws.Close(websocket.StatusPolicyViolation, "protocol")
			return
		}
	}

	go func() {
		defer cancel()
		ping := time.NewTicker(pingInterval)
		defer ping.Stop()
		for {
			var err error
			select {
			case <-ctx.Done():
				return
			case m := <-c.out:
				wctx, done := context.WithTimeout(ctx, writeTimeout)
				err = cn.write(wctx, m)
				done()
			case <-ping.C:
				wctx, done := context.WithTimeout(ctx, writeTimeout)
				err = ws.Ping(wctx)
				done()
			}
			if err != nil {
				return
			}
		}
	}()

	tokens, last := float64(frameBurst), time.Now()
	for {
		msg, err := cn.read(ctx)
		if err != nil {
			if errors.Is(err, errProtocol) {
				ws.Close(websocket.StatusPolicyViolation, "protocol")
			}
			return
		}
		now := time.Now()
		tokens = min(frameBurst, tokens+now.Sub(last).Seconds()*framesPerSecond)
		last = now
		if tokens < 1 {
			ws.Close(websocket.StatusPolicyViolation, "rate")
			return
		}
		tokens--
		c.heard.Store(now.UnixNano())
		if !h.handle(c, msg) {
			ws.Close(websocket.StatusPolicyViolation, "protocol")
			return
		}
	}
}
