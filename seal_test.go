package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func wsURL(s *httptest.Server) string { return "ws" + strings.TrimPrefix(s.URL, "http") }

func sealedRelay(t *testing.T) (*httptest.Server, *relayKey, *hub) {
	t.Helper()
	k, err := loadRelayKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHub(10, nil)
	h.key = k
	s := httptest.NewServer(handler(sealedPath, h.serve))
	t.Cleanup(s.Close)
	return s, k, h
}

func dialSealed(t *testing.T, url string, fp string) (*sealedConn, error) {
	t.Helper()
	ws, _, err := websocket.Dial(t.Context(), url, nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(sealedBytes)
	t.Cleanup(func() { ws.CloseNow() })
	return connect(t.Context(), plainConn{ws}, fp)
}

func exchange(t *testing.T, url string, fp string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, err := dialSealed(t, url, fp)
	if err != nil {
		t.Fatal(err)
	}
	b, err := dialSealed(t, url, fp)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, idBytes)
	rand.Read(id)
	b.write(ctx, append([]byte{opSubscribe}, id...))
	msg := append(append([]byte{opFrame}, id...), make([]byte, frameBytes)...)
	rand.Read(msg[1+idBytes:])
	time.Sleep(50 * time.Millisecond)
	for range 3 {
		if err := a.write(ctx, msg); err != nil {
			t.Fatal(err)
		}
		got, err := b.read(ctx)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatal("message lost or changed", err)
		}
	}
}

func TestSealedRelay(t *testing.T) {
	s, k, _ := sealedRelay(t)
	exchange(t, wsURL(s)+sealedPath, k.fingerprint())
}

func TestWrongRelayKeyIsRefused(t *testing.T) {
	s, _, _ := sealedRelay(t)
	_, other, _ := sealedRelay(t)
	if _, err := dialSealed(t, wsURL(s)+sealedPath, other.fingerprint()); err == nil {
		t.Fatal("accepted another relay")
	}
}

func TestSealedRelayRefusesPlain(t *testing.T) {
	s, _, _ := sealedRelay(t)
	if _, _, err := websocket.Dial(t.Context(), wsURL(s)+plainPath, nil); err == nil {
		t.Fatal("plain path is open")
	}
	ws, _, err := websocket.Dial(t.Context(), wsURL(s)+sealedPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	ws.Read(t.Context())
	ws.Write(t.Context(), websocket.MessageBinary, append([]byte{opSubscribe}, make([]byte, idBytes)...))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, _, err := ws.Read(ctx); err == nil {
		t.Fatal("kept a connection that skipped the handshake")
	}
}

func TestKeyFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "k")
	a, err := loadRelayKey(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadRelayKey(f)
	if err != nil || a.fingerprint() != b.fingerprint() {
		t.Fatal("key not kept", err)
	}
	if i, _ := os.Stat(f); i.Mode().Perm() != 0o600 {
		t.Fatal("key readable by others")
	}
}

// tap records what the front door can see.
type tap struct {
	mu    sync.Mutex
	inner http.Handler
	heads []string
}

func (p *tap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	for k, v := range r.Header {
		p.heads = append(p.heads, k+": "+strings.Join(v, ","))
	}
	p.mu.Unlock()
	p.inner.ServeHTTP(w, r)
}

func TestFrontDoor(t *testing.T) {
	k, _ := loadRelayKey(filepath.Join(t.TempDir(), "k"))
	h := newHub(10, nil)
	h.key = k
	seen := &tap{inner: handler(sealedPath, h.serve)}
	relay := httptest.NewServer(seen)
	defer relay.Close()
	f, err := newFront(wsURL(relay)+sealedPath, 10)
	if err != nil {
		t.Fatal(err)
	}
	door := httptest.NewServer(handler(sealedPath, f.serve))
	defer door.Close()
	exchange(t, wsURL(door)+sealedPath, k.fingerprint())
	for _, head := range seen.heads {
		if l := strings.ToLower(head); strings.Contains(l, "forward") || strings.Contains(l, "real-ip") || strings.Contains(l, "127.0.0.1") {
			t.Errorf("the relay learns about the client: %s", head)
		}
	}
}

func TestFrontClosesBothSides(t *testing.T) {
	s, k, h := sealedRelay(t)
	f, _ := newFront(wsURL(s)+sealedPath, 1)
	door := httptest.NewServer(handler(sealedPath, f.serve))
	defer door.Close()
	c, err := dialSealed(t, wsURL(door)+sealedPath, k.fingerprint())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := websocket.Dial(t.Context(), wsURL(door)+sealedPath, nil); err == nil {
		t.Fatal("over the connection limit")
	}
	c.ws.CloseNow()
	for range 100 {
		h.mu.Lock()
		n := h.clients
		h.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the relay still holds the connection")
}

func TestFrontTarget(t *testing.T) {
	for _, bad := range []string{"", "https://x/s1", "wss://x/v1", "wss:///s1"} {
		if _, err := newFront(bad, 1); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
