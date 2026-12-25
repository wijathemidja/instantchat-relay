package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// front is the outer half of a split relay. It sees who connects but only
// carries sealed messages, while the relay behind it sees mailboxes but only
// this server's address. It adds no headers about the client and logs nothing.
type front struct {
	target   string
	maxConns int64
	conns    atomic.Int64
	client   *http.Client
}

func newFront(target string, maxConns int) (*front, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || u.Scheme != "wss" && u.Scheme != "ws" {
		return nil, errors.New("-front needs a relay address such as wss://relay.example.com/s1")
	}
	if !strings.HasSuffix(u.Path, sealedPath) {
		return nil, errors.New("-front must lead to a sealed relay, ending in " + sealedPath)
	}
	u.Fragment = ""
	return &front{target: u.String(), maxConns: int64(maxConns)}, nil
}

func (f *front) serve(w http.ResponseWriter, r *http.Request) {
	defer f.conns.Add(-1)
	if f.conns.Add(1) > f.maxConns {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	dctx, done := context.WithTimeout(r.Context(), writeTimeout)
	up, _, err := websocket.Dial(dctx, f.target, &websocket.DialOptions{
		HTTPClient: f.client, CompressionMode: websocket.CompressionDisabled})
	done()
	if err != nil {
		http.Error(w, "relay unavailable", http.StatusBadGateway)
		return
	}
	defer up.CloseNow()
	down, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer down.CloseNow()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	pipe := func(from, to *websocket.Conn) {
		defer cancel()
		from.SetReadLimit(sealedBytes)
		for {
			kind, m, err := from.Read(ctx)
			if err != nil || kind != websocket.MessageBinary {
				return
			}
			wctx, done := context.WithTimeout(ctx, writeTimeout)
			err = to.Write(wctx, kind, m)
			done()
			if err != nil {
				return
			}
		}
	}
	go pipe(down, up)
	go pipe(up, down)

	// Notices phones that vanished. The relay does the same towards us.
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			pctx, done := context.WithTimeout(ctx, writeTimeout)
			err := down.Ping(pctx)
			done()
			if err != nil {
				return
			}
		}
	}
}
