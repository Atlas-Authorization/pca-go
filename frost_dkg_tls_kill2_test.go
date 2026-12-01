package pca

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func n5wDER(t *testing.T, certPEM string) []byte {
	t.Helper()
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		t.Fatal("not a pem certificate")
	}
	return b.Bytes
}

func n5wTLSServer(t *testing.T, cert tls.Certificate) (int, chan net.Conn) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			got <- c
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestN5wStartRefusals(t *testing.T) {
	ps := l2cParties(t, 3)
	base := TlsDkgNodeOpts{Self: 1, SessionID: make([]byte, 32), KeyPEM: ps[1].key, CertPEM: ps[1].cert}
	// the same certificate pinned for two ids
	o := base
	o.PeerCerts = []TlsDkgPeerCert{{ID: 2, CertPEM: ps[2].cert}, {ID: 3, CertPEM: ps[2].cert}}
	n, err := StartTlsDkgNode(o)
	if err == nil || !strings.Contains(err.Error(), "distinct") {
		if n != nil {
			_ = n.Close()
		}
		t.Fatalf("duplicate certificates: %v", err)
	}
	// a distinct certificate pinned for this node's own id
	o = base
	o.PeerCerts = []TlsDkgPeerCert{{ID: 1, CertPEM: ps[2].cert}}
	n, err = StartTlsDkgNode(o)
	if err == nil || !strings.Contains(err.Error(), "none may be this node") {
		if n != nil {
			_ = n.Close()
		}
		t.Fatalf("self peer: %v", err)
	}
	// a key that is not this certificate's
	o = base
	o.KeyPEM = ps[2].key
	o.PeerCerts = []TlsDkgPeerCert{{ID: 2, CertPEM: ps[2].cert}}
	n, err = StartTlsDkgNode(o)
	if err == nil {
		_ = n.Close()
		t.Fatal("a mismatched key pair was accepted")
	}
	// a port that is already in use
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	o = base
	o.ListenHost = "127.0.0.1"
	o.ListenPort = busy.Addr().(*net.TCPAddr).Port
	o.PeerCerts = []TlsDkgPeerCert{{ID: 2, CertPEM: ps[2].cert}}
	n, err = StartTlsDkgNode(o)
	if err == nil {
		_ = n.Close()
		t.Fatal("a busy port was accepted")
	}
}

func TestN5wDefaultListenHostIsLoopback(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	ip := n.ln.Addr().(*net.TCPAddr).IP
	if !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("default listen address: %v", ip)
	}
}

type n5wListener struct{ ch chan net.Conn }

func (l *n5wListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, errors.New("closed")
	}
	return c, nil
}
func (l *n5wListener) Close() error   { return nil }
func (l *n5wListener) Addr() net.Addr { return &net.TCPAddr{} }

// A connection accepted by a node that is already closed is closed at once.
func TestN5wServeClosesConnectionOnClosedNode(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	l := &n5wListener{ch: make(chan net.Conn, 1)}
	l.ch <- tls.Server(a, &tls.Config{})
	close(l.ch)
	n := &TlsDkgNode{closed: true, ln: l}
	n.serve()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := b.Read(make([]byte, 1))
	if !errors.Is(err, io.EOF) {
		t.Fatalf("the connection was not closed: %v", err)
	}
}

// A server that presents a pinned certificate but cannot prove its key never gets linked.
func TestN5wDialRefusesFailedHandshake(t *testing.T) {
	ps := l2cParties(t, 2)
	other, err := tls.X509KeyPair([]byte(ps[2].cert), []byte(ps[2].key))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := n5wTLSServer(t, tls.Certificate{Certificate: [][]byte{n5wDER(t, ps[1].cert)}, PrivateKey: other.PrivateKey})
	n := l2cStart(t, 2, ps, 1)
	_, err = n.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: port}}, 1500)
	var ce *DkgChannelError
	if !errors.As(err, &ce) || ce.Code != "timeout" {
		t.Fatalf("a server with a bad handshake signature was linked: %v", err)
	}
}

// A server whose pinned certificate belongs to a different id is dropped by the dialler.
func TestN5wDialClosesWrongIdentity(t *testing.T) {
	ps := l2cParties(t, 3)
	kp, err := tls.X509KeyPair([]byte(ps[3].cert), []byte(ps[3].key))
	if err != nil {
		t.Fatal(err)
	}
	port, got := n5wTLSServer(t, kp)
	n := l2cStart(t, 2, ps, 1, 3)
	go func() {
		_, _ = n.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: port}}, 3000)
	}()
	c := <-got
	defer c.Close()
	if err := c.(*tls.Conn).Handshake(); err != nil {
		t.Fatal(err)
	}
	l2cExpectClosed(t, c, 5*time.Second)
}

// A dialler gives a silent server the full 10 s before it abandons the handshake.
func TestN5wDialHandshakeDeadline(t *testing.T) {
	ps := l2cParties(t, 2)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n := l2cStart(t, 2, ps, 1)
	go func() {
		_, _ = n.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}}, 20000)
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 4096)
	for {
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	if d := time.Since(start); d < 9800*time.Millisecond {
		t.Fatalf("the handshake was abandoned after %v", d)
	}
}

// connectTimeoutMs 0 is the 15 s default, not an instant timeout; a timed-out Connect closes the node.
func TestN5wConnectDefaultTimeoutAndCloseOnTimeout(t *testing.T) {
	ps := l2cParties(t, 2)
	n1 := l2cStart(t, 1, ps, 2)
	n2 := l2cStart(t, 2, ps, 1)
	done := make(chan error, 1)
	go func() {
		_, err := n1.Connect(nil, 0)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Connect with a zero timeout gave up at once: %v", err)
	default:
	}
	if _, err := n2.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: n1.Port()}}, 5000); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	m := l2cStart(t, 2, ps, 1)
	port := m.Port()
	if _, err := m.Connect(nil, 200); err == nil {
		t.Fatal("a connect with no links succeeded")
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the listener is still open after a timed-out Connect")
	}
}
