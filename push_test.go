package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fake struct {
	got chan string
	ok  bool
}

func (f *fake) notify(_ context.Context, t string) bool { f.got <- t; return f.ok }

func reg(replace byte, token string, ids ...[]byte) []byte {
	return append(append([]byte{replace, byte(len(token))}, token...), bytes.Join(ids, nil)...)
}

func none(t *testing.T, f *fake) {
	t.Helper()
	select {
	case <-f.got:
		t.Fatal("unexpected notification")
	case <-time.After(50 * time.Millisecond):
	}
}

func one(t *testing.T, f *fake, want string) {
	t.Helper()
	select {
	case got := <-f.got:
		if got != want {
			t.Fatal("wrong phone")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no notification")
	}
}

func TestPushOnlyWhenAway(t *testing.T) {
	f := &fake{got: make(chan string, 9), ok: true}
	p := newPushes(f)
	now := time.Now()
	p.now = func() time.Time { return now }
	p.awake = 20 * time.Millisecond
	tok := strings.Repeat("ab", 32)
	a, b := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	c := &client{}
	if !p.register(c, reg(1, tok, a, b)) {
		t.Fatal("refused")
	}
	c.heard.Store(time.Now().UnixNano())
	p.ring(mailbox(a))
	none(t, f) // The app is open.
	c.heard.Store(time.Now().Add(-time.Minute).UnixNano())
	p.ring(mailbox(a))
	p.ring(mailbox(a))
	one(t, f, tok) // Asleep without having said so.
	none(t, f)
	p.offline(c)
	p.ring(mailbox(a))
	one(t, f, tok)
	p.ring(mailbox(b))
	none(t, f) // Too soon after the last one.
	now = now.Add(time.Minute)
	p.ring(mailbox(bytes.Repeat([]byte{3}, 32)))
	none(t, f) // Unknown id.

	p.register(c, reg(1, tok, b)) // Replacing forgets a.
	p.offline(c)
	p.ring(mailbox(a))
	none(t, f)
	p.register(c, reg(1, tok)) // Turned off.
	if len(p.devices) != 0 || len(p.bells) != 0 {
		t.Fatal("not forgotten")
	}
	p.register(c, reg(1, tok, a))
	p.offline(c)
	now = now.Add(deviceTTL + time.Hour)
	p.sweep()
	if len(p.devices) != 0 {
		t.Fatal("not expired")
	}
}

func TestDeadTokenIsForgotten(t *testing.T) {
	f := &fake{got: make(chan string, 1), ok: false}
	p := newPushes(f)
	c := &client{}
	id := make([]byte, 32)
	p.register(c, reg(1, strings.Repeat("ab", 32), id))
	p.offline(c)
	p.ring(mailbox(id))
	<-f.got
	for range 100 {
		p.mu.Lock()
		n := len(p.devices)
		p.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("kept a dead token")
}

func TestRegisterRejectsBadInput(t *testing.T) {
	p := newPushes(&fake{})
	for _, b := range [][]byte{{}, {1}, {1, 200, 'a'}, reg(1, strings.Repeat("zz", 32)), reg(1, "ab"),
		reg(1, strings.Repeat("ab", 32), make([]byte, 31)), reg(1, "../../"+strings.Repeat("ab", 30))} {
		if p.register(&client{}, b) {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestAPNsRequest(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	file := filepath.Join(t.TempDir(), "k.p8")
	os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)

	status := http.StatusOK
	var fails atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apns-topic") == "com.other" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"reason":"DeviceTokenNotForTopic"}`)
			return
		}
		if r.ProtoMajor != 2 || r.URL.Path != "/3/device/abcd" || r.Header.Get("apns-topic") != "com.example" {
			t.Errorf("bad request %s %s", r.Proto, r.URL.Path)
		}
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("authorization"), "bearer "), ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			t.Error("bad signature")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != payload {
			t.Error("payload is not the fixed text")
		}
		if fails.Load() > 0 {
			fails.Add(-1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(status)
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	a, err := loadAPNs(file, "KEY", "TEAM", []string{"com.other", "com.example"}, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	a.http = s.Client()
	if !a.notify(t.Context(), "abcd") {
		t.Fatal("rejected a good token")
	}
	fails.Store(2)
	if !a.notify(t.Context(), "abcd") || fails.Load() != 0 {
		t.Fatal("did not try again")
	}
	status = http.StatusGone
	if a.notify(t.Context(), "abcd") {
		t.Fatal("kept a dead token")
	}
}

func TestFakePhonesCannotFillTheRelay(t *testing.T) {
	p := newPushes(&fake{})
	p.maxTotal = 2000
	token := func(i int) string { return fmt.Sprintf("%064x", i) }
	id := func(i, j int) []byte { b := sha256.Sum256([]byte(fmt.Sprint(i, ":", j))); return b[:] }
	check := func() {
		t.Helper()
		n := deviceCost * len(p.devices)
		for _, d := range p.devices {
			n += len(d.bells)
		}
		if n != p.total || n > p.maxTotal || p.age.Len() != len(p.devices) {
			t.Fatalf("count is off: %d held, %d counted", n, p.total)
		}
	}
	// One connection holds one phone, however many tokens it sends.
	c := &client{}
	for i := range 50 {
		p.register(c, reg(1, token(i), id(i, 0)))
		check()
	}
	if len(p.devices) != 1 {
		t.Fatal("one connection registered several phones")
	}
	// Many connections push out the oldest, never the newest.
	for i := range 300 {
		c := &client{}
		var ids [][]byte
		for j := range 100 {
			ids = append(ids, id(1000+i, j))
		}
		p.register(c, reg(1, token(1000+i), ids...))
		if i%2 == 0 {
			p.offline(c)
		}
		check()
		if p.devices[token(1000+i)] == nil {
			t.Fatal("a new phone was refused")
		}
	}
	// A phone that reconnects stays registered when the old connection ends.
	old, fresh := &client{}, &client{}
	p.register(old, reg(1, token(1), id(1, 1)))
	p.register(fresh, reg(0, token(1), id(1, 2)))
	p.offline(old)
	if d := p.devices[token(1)]; d == nil || d.online != fresh {
		t.Fatal("lost track of a reconnected phone")
	}
	check()
}
