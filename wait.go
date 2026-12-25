package main

import (
	"container/list"
	"crypto/rand"
	"slices"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	maxPerMailbox = 1024 // frames; a video takes about 520
	window        = 32   // sent to one phone and not yet confirmed
	bytesPerItem  = frameBytes + 400
)

// item is a frame waiting for a phone that is away.
type item struct {
	key   mailbox // hash of the message, which only its two ends can know
	box   mailbox
	msg   []byte
	seq   uint64
	until time.Time
	to    *client // who it was sent to, but has not confirmed it
	age   *list.Element
	gone  bool
}

// waiting holds frames until their phone confirms that it has saved them, or
// their time is up. It lives only in memory. A confirmed frame is dropped with
// everything that was known about it. Guarded by hub.mu.
type waiting struct {
	run      mailbox // new at every start, so phones notice that all was lost
	items    map[mailbox]*item
	boxes    map[mailbox][]*item
	day, wk  *list.List // oldest first
	seq      uint64
	maxTotal int
	now      func() time.Time
}

func newWaiting() *waiting {
	w := &waiting{items: map[mailbox]*item{}, boxes: map[mailbox][]*item{}, day: list.New(), wk: list.New(),
		maxTotal: 1024 * 1_000_000 / bytesPerItem, now: time.Now}
	rand.Read(w.run[:])
	return w
}

func reply(c *client, op byte, id mailbox) {
	select {
	case c.out <- append([]byte{op}, id[:]...):
	default: // The phone asks again when it hears nothing.
	}
}

// store keeps a frame until it is collected. body is the mailbox and the frame.
func (h *hub) store(c *client, week bool, body []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.wait
	key := mailbox(blake2b.Sum256(body))
	box := mailbox(body[:idBytes])
	if w.items[key] != nil {
		reply(c, opStored, key)
		return
	}
	if len(w.items) >= w.maxTotal || len(w.boxes[box]) >= maxPerMailbox {
		reply(c, opRefused, key)
		return
	}
	w.seq++
	it := &item{key: key, box: box, msg: append([]byte{opStoreDay}, body...), seq: w.seq, until: w.now().Add(24 * time.Hour)}
	l := w.day
	if week {
		l, it.until = w.wk, w.now().Add(7*24*time.Hour)
	}
	it.age = l.PushBack(it)
	w.items[key] = it
	w.boxes[box] = append(w.boxes[box], it)
	reply(c, opStored, key)
	for other := range h.boxes[box] {
		other.queue = append(other.queue, it)
		h.pump(other)
	}
}

// offer queues what waits in newly opened mailboxes, in the order it came.
func (h *hub) offer(c *client, boxes []mailbox) {
	n := len(c.queue)
	for _, m := range boxes {
		c.queue = append(c.queue, h.wait.boxes[m]...)
	}
	if len(c.queue) == n {
		return
	}
	slices.SortFunc(c.queue, func(a, b *item) int { return int(int64(a.seq) - int64(b.seq)) })
	h.pump(c)
}

// pump sends what is queued, a few at a time so that a slow phone loses none.
func (h *hub) pump(c *client) {
	for len(c.queue) > 0 && c.unconfirmed < window {
		it := c.queue[0]
		if !it.gone {
			select {
			case c.out <- it.msg:
			default:
				return
			}
			if it.to != nil {
				it.to.unconfirmed--
			}
			it.to = c
			c.unconfirmed++
		}
		c.queue[0] = nil
		c.queue = c.queue[1:]
	}
}

func (h *hub) forgetItem(it *item) {
	w := h.wait
	it.gone = true
	delete(w.items, it.key)
	w.day.Remove(it.age) // Does nothing on the list it is not in.
	w.wk.Remove(it.age)
	left := slices.DeleteFunc(w.boxes[it.box], func(o *item) bool { return o == it })
	if len(left) == 0 {
		delete(w.boxes, it.box)
	} else {
		w.boxes[it.box] = left
	}
	if c := it.to; c != nil {
		it.to = nil
		c.unconfirmed--
		h.pump(c)
	}
}

// confirm forgets frames that a phone has saved.
func (h *hub) confirm(keys []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ; len(keys) > 0; keys = keys[idBytes:] {
		if it := h.wait.items[mailbox(keys[:idBytes])]; it != nil {
			h.forgetItem(it)
		}
	}
}

// leave makes everything a phone did not confirm available again.
func (h *hub) leave(c *client) {
	if c.unconfirmed > 0 {
		for _, it := range h.wait.items {
			if it.to == c {
				it.to = nil
			}
		}
	}
	c.queue, c.unconfirmed = nil, 0
}

// expire forgets what nobody collected in time.
func (h *hub) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.wait.now()
	for _, l := range []*list.List{h.wait.day, h.wait.wk} {
		for e := l.Front(); e != nil && !e.Value.(*item).until.After(now); e = l.Front() {
			h.forgetItem(e.Value.(*item))
		}
	}
}
