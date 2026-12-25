// Command relay forwards end-to-end encrypted frames between phones, and holds
// them for phones that are away.
// It keeps everything in memory, writes nothing to disk and has no accounts.
package main

import (
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// A relay speaks either the plain protocol, for home networks, or the sealed
// one, for everything that crosses the internet.
const plainPath, sealedPath = "/v1", "/s1"

func handler(path string, serve http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+path, serve)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})
	return mux
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "address to listen on")
	cert := flag.String("cert", "", "TLS certificate (omit behind a TLS proxy)")
	key := flag.String("key", "", "TLS private key")
	conns := flag.Int("max-conns", 10000, "maximum simultaneous connections")
	sealFile := flag.String("seal-key", "", "key file for sealed connections, created if missing")
	onionAddr := flag.String("onion-addr", "", "also listen here without TLS, for a Tor service on this machine")
	frontFor := flag.String("front", "", "be the front door for this sealed relay, e.g. wss://relay.example.com/s1")
	topics := flag.String("apns-topic", "com.wijathemidja.minute,com.wijathemidja.minutex,com.wijathemidja.vibeinstantchat", "bundle ids of the apps that may get notifications")
	pushMB := flag.Int("push-memory", 256, "most memory to use for notification sign-ups, in MB")
	waitMB := flag.Int("wait-memory", 1024, "most memory to use for messages to phones that are away, in MB")
	flag.Parse()
	out := log.New(os.Stderr, "", 0)

	if *frontFor != "" {
		f, err := newFront(*frontFor, *conns)
		if err != nil {
			out.Fatal(err)
		}
		out.Printf("instantchat front door on %s", *addr)
		listen(out, *addr, *cert, *key, handler(sealedPath, f.serve))
	}

	// Secrets come from the environment and a key file, never from flags.
	var n notifier
	if f := os.Getenv("VIBEINSTANTCHAT_APNS_KEY_FILE"); f != "" {
		a, err := loadAPNs(f, os.Getenv("VIBEINSTANTCHAT_APNS_KEY_ID"), os.Getenv("VIBEINSTANTCHAT_APNS_TEAM_ID"), strings.Split(*topics, ","), "https://api.push.apple.com")
		if err != nil {
			out.Fatal(err)
		}
		n = a
		out.Print("notifications on")
	}
	h := newHub(*conns, n)
	h.pushes.maxTotal = *pushMB * 1_000_000 / bytesPerBell
	h.wait.maxTotal = *waitMB * 1_000_000 / bytesPerItem
	go func() {
		for range time.Tick(time.Minute) {
			h.expire()
		}
	}()
	go func() {
		for range time.Tick(time.Hour) {
			h.pushes.sweep()
		}
	}()

	path := plainPath
	if *sealFile != "" {
		k, err := loadRelayKey(*sealFile)
		if err != nil {
			out.Fatal(err)
		}
		h.key, path = k, sealedPath
		out.Printf("add this to the end of the relay link: %s#%s", path, k.fingerprint())
	}
	serve := handler(path, h.serve)
	if *onionAddr != "" {
		if h.key == nil {
			out.Fatal("-onion-addr needs -seal-key")
		}
		go listen(out, *onionAddr, "", "", serve)
	}
	out.Printf("instantchat relay on %s", *addr)
	listen(out, *addr, *cert, *key, serve)
}

func listen(out *log.Logger, addr, cert, key string, h http.Handler) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// net/http logs client addresses on errors, so its log is discarded.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if cert != "" {
		out.Fatal(srv.ListenAndServeTLS(cert, key))
	}
	out.Fatal(srv.ListenAndServe())
}
