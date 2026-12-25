package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	// Per phone. A contact takes 32, or 64 while two secrets are in use.
	maxBells     = 64 * 128
	bytesPerBell = 200              // measured after heavy turnover
	deviceCost   = 8                // what an entry itself takes, counted in bells
	pushInterval = 20 * time.Second // per phone
	awakeWait    = 2 * time.Second  // for a sign of life from a connected phone
	deviceTTL    = 31 * 24 * time.Hour
	tryTimeout   = 3 * time.Second // per attempt to reach Apple
)

// device is a phone that wants notifications while it is away. It lives only
// in memory: after a restart, phones register again when next opened.
type device struct {
	token  string
	bells  map[mailbox]struct{}
	online *client
	seen   time.Time
	pushed time.Time
	asking bool // waiting for a sign of life
	age    *list.Element
}

type notifier interface {
	// notify reports whether the token is still valid.
	notify(ctx context.Context, token string) bool
}

type pushes struct {
	mu      sync.Mutex
	n       notifier
	devices map[string]*device
	bells   map[mailbox]*device
	now     func() time.Time
	awake   time.Duration

	// Memory is bounded: when full, the phone not heard from for longest goes.
	age      *list.List // newest first
	total    int
	maxTotal int
}

func newPushes(n notifier) *pushes {
	return &pushes{n: n, devices: map[string]*device{}, bells: map[mailbox]*device{}, now: time.Now, awake: awakeWait,
		age: list.New(), maxTotal: 256_000_000 / bytesPerBell}
}

func validToken(t []byte) bool {
	if len(t) < 64 || len(t) > 200 || len(t)%2 != 0 {
		return false
	}
	for _, c := range t {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (p *pushes) dropLocked(d *device) {
	for b := range d.bells {
		delete(p.bells, b)
	}
	delete(p.devices, d.token)
	p.age.Remove(d.age)
	p.total -= len(d.bells) + deviceCost
	if d.online != nil {
		d.online.dev = nil
	}
}

// makeRoomLocked forgets the longest unseen phones until n more bells fit.
func (p *pushes) makeRoomLocked(n int, keep *device) bool {
	for p.total+n > p.maxTotal {
		e := p.age.Back()
		if e == nil || e.Value.(*device) == keep {
			return false
		}
		p.dropLocked(e.Value.(*device))
	}
	return true
}

// register handles: replace flag, token length, token, ids.
func (p *pushes) register(c *client, body []byte) bool {
	if len(body) < 2 || len(body) < 2+int(body[1]) {
		return false
	}
	replace, token, ids := body[0] == 1, body[2:2+int(body[1])], body[2+int(body[1]):]
	if !validToken(token) || len(ids)%idBytes != 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n == nil {
		return true // This relay cannot send notifications.
	}
	// One phone per connection: a new token replaces the last one.
	if c.dev != nil && c.dev.token != string(token) {
		p.dropLocked(c.dev)
	}
	d := p.devices[string(token)]
	if d != nil && replace {
		p.dropLocked(d)
		d = nil
	}
	if d == nil {
		if len(ids) == 0 {
			return true
		}
		if !p.makeRoomLocked(deviceCost, nil) {
			return true
		}
		d = &device{token: string(token), bells: map[mailbox]struct{}{}}
		p.devices[d.token] = d
		d.age = p.age.PushFront(d)
		p.total += deviceCost
	}
	if d.online != nil {
		d.online.dev = nil
	}
	d.online, d.seen, c.dev = c, p.now(), d
	p.age.MoveToFront(d.age)
	for ; len(ids) > 0 && len(d.bells) < maxBells; ids = ids[idBytes:] {
		m := mailbox(ids[:idBytes])
		if p.bells[m] == nil {
			if !p.makeRoomLocked(1, d) {
				break
			}
			p.total++
			p.bells[m] = d
			d.bells[m] = struct{}{}
		}
	}
	return true
}

func (p *pushes) offline(c *client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.dev != nil {
		c.dev.online = nil
		c.dev.pushed = time.Time{} // One it got while open does not count.
		c.dev = nil
	}
}

// ring notifies a phone that is away. One that fell asleep without a goodbye
// seems connected for up to 40 seconds, so a phone that stays silent is notified
// too. iOS shows nothing if the app turns out to be open.
func (p *pushes) ring(id mailbox) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.bells[id]
	if d == nil || d.asking {
		return
	}
	if d.online == nil {
		p.pushLocked(d)
		return
	}
	d.asking = true
	// Its answer to the message itself may have come just before the bell.
	since := time.Now().Add(-time.Second).UnixNano()
	time.AfterFunc(p.awake, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		d.asking = false
		if p.devices[d.token] == d && (d.online == nil || d.online.heard.Load() < since) {
			p.pushLocked(d)
		}
	})
}

func (p *pushes) pushLocked(d *device) {
	now := p.now()
	if now.Sub(d.pushed) < pushInterval {
		return
	}
	d.pushed = now
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if !p.n.notify(ctx, d.token) {
			p.mu.Lock()
			if p.devices[d.token] == d {
				p.dropLocked(d)
			}
			p.mu.Unlock()
		}
	}()
}

func (p *pushes) sweep() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.devices {
		if d.online == nil && p.now().Sub(d.seen) > deviceTTL {
			p.dropLocked(d)
		}
	}
}

// apns talks to Apple. The notification says only that someone is waiting.
type apns struct {
	host, keyID, teamID string
	topics              []string
	key                 *ecdsa.PrivateKey
	http                *http.Client

	mu     sync.Mutex
	jwt    string
	issued time.Time
}

func loadAPNs(keyFile, keyID, teamID string, topics []string, host string) (*apns, error) {
	if keyID == "" || teamID == "" {
		return nil, errors.New("RELAY_APNS_KEY_ID and RELAY_APNS_TEAM_ID are required")
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("the APNs key is not a .p8 file")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the APNs key cannot be read")
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the APNs key has the wrong type")
	}
	return &apns{host: host, topics: topics, keyID: keyID, teamID: teamID, key: key,
		http: &http.Client{Timeout: 10 * time.Second}}, nil
}

// auth returns a signed token. Apple wants it reused for 20 to 60 minutes.
func (a *apns) auth() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jwt != "" && time.Since(a.issued) < 40*time.Minute {
		return a.jwt, nil
	}
	b64 := base64.RawURLEncoding.EncodeToString
	now := time.Now()
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": a.teamID, "iat": now.Unix()})
	msg := b64(head) + "." + b64(claims)
	sum := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt, a.issued = msg+"."+b64(sig), now
	return a.jwt, nil
}

// The phone adds the name of the app by itself.
const payload = `{"aps":{"alert":"Someone wants to talk.","sound":"default","interruption-level":"time-sensitive"}}`

// notify does not know which app a token belongs to, because phones do not say.
// Apple does, so it tries each app that shares this relay.
func (a *apns) notify(ctx context.Context, token string) bool {
	for _, topic := range a.topics {
		if valid, wrongApp := a.send(ctx, token, topic); !wrongApp {
			return valid
		}
	}
	return false
}

func (a *apns) send(ctx context.Context, token, topic string) (valid, wrongApp bool) {
	jwt, err := a.auth()
	if err != nil {
		return true, false
	}
	var res *http.Response
	for try := 0; ; try++ {
		tctx, done := context.WithTimeout(ctx, tryTimeout)
		defer done()
		req, err := http.NewRequestWithContext(tctx, http.MethodPost, a.host+"/3/device/"+token, bytes.NewReader([]byte(payload)))
		if err != nil {
			return true, false
		}
		req.Header.Set("authorization", "bearer "+jwt)
		req.Header.Set("apns-topic", topic)
		req.Header.Set("apns-push-type", "alert")
		req.Header.Set("apns-priority", "10")
		req.Header.Set("apns-collapse-id", "ring")
		// Pointless once the caller has given up.
		req.Header.Set("apns-expiration", fmt.Sprint(time.Now().Add(100*time.Second).Unix()))
		res, err = a.http.Do(req)
		if err == nil && res.StatusCode < 500 {
			break
		}
		if try == 2 || ctx.Err() != nil {
			if err == nil {
				break
			}
			fmt.Fprintln(os.Stderr, "apns: no answer")
			return true, false
		}
		if err == nil {
			res.Body.Close()
		}
		a.http.CloseIdleConnections() // The old one may have died quietly.
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return true, false
	}
	var e struct{ Reason string }
	json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
	if e.Reason == "DeviceTokenNotForTopic" {
		return true, true
	}
	// The reason is safe to log: it never contains the token.
	fmt.Fprintf(os.Stderr, "apns: %d %s\n", res.StatusCode, e.Reason)
	return res.StatusCode != http.StatusGone && e.Reason != "BadDeviceToken", false
}
