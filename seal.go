package main

import (
	"context"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

// The sealed layer hides mailboxes from whoever carries the traffic, such as
// the front door. Every sealed message has the same size.
//
//	relay -> phone: static ML-KEM-1024 key, pinned by hash in the relay link
//	phone -> relay: ciphertext to that key, fresh ML-KEM-1024 key
//	relay -> phone: ciphertext to the fresh key, proof of the derived key
//
// Mixing in the fresh key means that stealing the relay's key later does not
// open recorded traffic.
const (
	kemBytes         = mlkem.CiphertextSize1024 // same as the public key size
	sealPlain        = 2 + 1 + idBytes + frameBytes
	sealedBytes      = sealPlain + chacha20poly1305.Overhead
	handshakeTimeout = 30 * time.Second // Tor is slow
)

type conn interface {
	read(ctx context.Context) ([]byte, error)
	write(ctx context.Context, m []byte) error
}

var errProtocol = errors.New("protocol")

type plainConn struct{ ws *websocket.Conn }

func (p plainConn) read(ctx context.Context) ([]byte, error) {
	kind, m, err := p.ws.Read(ctx)
	if err == nil && kind != websocket.MessageBinary {
		err = errProtocol
	}
	return m, err
}

func (p plainConn) write(ctx context.Context, m []byte) error {
	return p.ws.Write(ctx, websocket.MessageBinary, m)
}

// kdf matches relayKdf in vibeinstantchat_core. The label is minute's, so that
// apps made from it can share a relay. Conversations use other labels.
func kdf(key []byte, label string, data ...[]byte) []byte {
	h, err := blake2b.New256(key)
	if err != nil {
		panic(err)
	}
	l := "minute/1/" + label
	h.Write([]byte{byte(len(l))})
	h.Write([]byte(l))
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

type sealedConn struct {
	plainConn
	in, out         cipher.AEAD
	inCount, outCnt uint64
}

func nonce(n uint64) []byte {
	b := make([]byte, chacha20poly1305.NonceSizeX)
	binary.BigEndian.PutUint64(b[16:], n)
	return b
}

// read is called from one goroutine only, and so is write.
func (s *sealedConn) read(ctx context.Context) ([]byte, error) {
	m, err := s.plainConn.read(ctx)
	if err != nil {
		return nil, err
	}
	if len(m) != sealedBytes {
		return nil, errProtocol
	}
	p, err := s.in.Open(m[:0], nonce(s.inCount), m, nil)
	if err != nil {
		return nil, errProtocol
	}
	s.inCount++
	n := int(binary.BigEndian.Uint16(p))
	if n > len(p)-2 {
		return nil, errProtocol
	}
	return p[2 : 2+n], nil
}

func (s *sealedConn) write(ctx context.Context, m []byte) error {
	p := make([]byte, sealPlain, sealedBytes)
	if len(m) > sealPlain-2 {
		return errProtocol
	}
	binary.BigEndian.PutUint16(p, uint16(len(m)))
	copy(p[2:], m)
	s.outCnt++
	return s.plainConn.write(ctx, s.out.Seal(p[:0], nonce(s.outCnt-1), p, nil))
}

type relayKey struct {
	dk  *mlkem.DecapsulationKey1024
	pub []byte
}

func newRelayKey(seed []byte) (*relayKey, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, err
	}
	return &relayKey{dk, dk.EncapsulationKey().Bytes()}, nil
}

// loadRelayKey reads the key file, creating it on first use.
func loadRelayKey(file string) (*relayKey, error) {
	seed, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, mlkem.SeedSize)
		rand.Read(seed)
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(seed); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return newRelayKey(seed)
}

// fingerprint is what goes after the # in a relay link.
func (k *relayKey) fingerprint() string {
	return base64.RawURLEncoding.EncodeToString(kdf(nil, "relay-key", k.pub))
}

func (k *relayKey) accept(ctx context.Context, p plainConn) (*sealedConn, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := p.write(ctx, k.pub); err != nil {
		return nil, err
	}
	m, err := p.read(ctx)
	if err != nil {
		return nil, err
	}
	if len(m) != 2*kemBytes {
		return nil, errProtocol
	}
	static, err := k.dk.Decapsulate(m[:kemBytes])
	if err != nil {
		return nil, errProtocol
	}
	fresh, err := mlkem.NewEncapsulationKey1024(m[kemBytes:])
	if err != nil {
		return nil, errProtocol
	}
	shared, ct := fresh.Encapsulate()
	root := kdf(static, "seal", shared, k.pub, m, ct)
	s, err := newSealed(p, root, "seal-phone", "seal-relay")
	if err != nil {
		return nil, err
	}
	return s, p.write(ctx, append(ct, kdf(root, "seal-proof")...))
}

func newSealed(p plainConn, root []byte, in, out string) (*sealedConn, error) {
	i, err := chacha20poly1305.NewX(kdf(root, in))
	if err != nil {
		return nil, err
	}
	o, err := chacha20poly1305.NewX(kdf(root, out))
	if err != nil {
		return nil, err
	}
	return &sealedConn{plainConn: p, in: i, out: o}, nil
}

// connect is the phone's side. The app has its own; tests use this one.
func connect(ctx context.Context, p plainConn, fingerprint string) (*sealedConn, error) {
	pub, err := p.read(ctx)
	if err != nil {
		return nil, err
	}
	got := (&relayKey{pub: pub}).fingerprint()
	if subtle.ConstantTimeCompare([]byte(got), []byte(fingerprint)) != 1 {
		return nil, errors.New("wrong relay key")
	}
	ek, err := mlkem.NewEncapsulationKey1024(pub)
	if err != nil {
		return nil, err
	}
	static, ct1 := ek.Encapsulate()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	hello := append(ct1, dk.EncapsulationKey().Bytes()...)
	if err := p.write(ctx, hello); err != nil {
		return nil, err
	}
	m, err := p.read(ctx)
	if err != nil {
		return nil, err
	}
	if len(m) != kemBytes+32 {
		return nil, errProtocol
	}
	shared, err := dk.Decapsulate(m[:kemBytes])
	if err != nil {
		return nil, err
	}
	root := kdf(static, "seal", shared, pub, hello, m[:kemBytes])
	if subtle.ConstantTimeCompare(kdf(root, "seal-proof"), m[kemBytes:]) != 1 {
		return nil, errors.New("the relay does not hold its key")
	}
	return newSealed(p, root, "seal-relay", "seal-phone")
}
