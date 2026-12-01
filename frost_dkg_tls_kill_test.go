package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func l2cCert(t *testing.T, cn string, nb, na time.Time) (keyPEM, certPEM string, der []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

type l2cParty struct{ key, cert string }

// l2cParties makes valid certificates for ids 1..n.
func l2cParties(t *testing.T, n int) map[int64]l2cParty {
	t.Helper()
	m := map[int64]l2cParty{}
	for i := 1; i <= n; i++ {
		k, c, _ := l2cCert(t, "p"+strconv.Itoa(i), time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		m[int64(i)] = l2cParty{k, c}
	}
	return m
}

func l2cStart(t *testing.T, self int64, ps map[int64]l2cParty, peers ...int64) *TlsDkgNode {
	t.Helper()
	var pc []TlsDkgPeerCert
	for _, p := range peers {
		pc = append(pc, TlsDkgPeerCert{ID: p, CertPEM: ps[p].cert})
	}
	n, err := StartTlsDkgNode(TlsDkgNodeOpts{Self: self, SessionID: make([]byte, 32), KeyPEM: ps[self].key, CertPEM: ps[self].cert, PeerCerts: pc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func l2cDial(t *testing.T, n *TlsDkgNode, p l2cParty) *tls.Conn {
	t.Helper()
	kp, err := tls.X509KeyPair([]byte(p.cert), []byte(p.key))
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.Port())), &tls.Config{Certificates: []tls.Certificate{kp}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func l2cHasLink(n *TlsDkgNode, id int64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.links[id]
	return ok
}

func l2cWaitLink(t *testing.T, n *TlsDkgNode, id int64, want bool) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		if l2cHasLink(n, id) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("link to %d never became present=%v", id, want)
}

// l2cExpectClosed fails if the peer keeps the connection open until the deadline.
func l2cExpectClosed(t *testing.T, c net.Conn, wait time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("unexpected data from the node")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the node kept the connection open")
	}
}

func TestL2cStartRefusesBadPeerCertificate(t *testing.T) {
	ps := l2cParties(t, 1)
	for _, bad := range []string{"not pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}))} {
		n, err := StartTlsDkgNode(TlsDkgNodeOpts{Self: 1, SessionID: make([]byte, 32), KeyPEM: ps[1].key, CertPEM: ps[1].cert, PeerCerts: []TlsDkgPeerCert{{ID: 2, CertPEM: bad}}})
		if err == nil {
			_ = n.Close()
			t.Fatalf("a bad peer certificate was accepted: %q", bad)
		}
	}
}

func TestL2cPinCheckValidity(t *testing.T) {
	ps := l2cParties(t, 1)
	now := time.Now()
	_, expiredPEM, expired := l2cCert(t, "old", now.Add(-2*time.Hour), now.Add(-time.Hour))
	_, futurePEM, future := l2cCert(t, "new", now.Add(time.Hour), now.Add(2*time.Hour))
	_, okPEM, ok := l2cCert(t, "ok", now.Add(-time.Hour), now.Add(time.Hour))
	n, err := StartTlsDkgNode(TlsDkgNodeOpts{Self: 1, SessionID: make([]byte, 32), KeyPEM: ps[1].key, CertPEM: ps[1].cert,
		PeerCerts: []TlsDkgPeerCert{{ID: 2, CertPEM: expiredPEM}, {ID: 3, CertPEM: futurePEM}, {ID: 4, CertPEM: okPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.pinCheck([][]byte{expired}, nil); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("expired certificate: %v", err)
	}
	if err := n.pinCheck([][]byte{future}, nil); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("not-yet-valid certificate: %v", err)
	}
	if err := n.pinCheck([][]byte{ok}, nil); err != nil {
		t.Fatalf("valid pinned certificate: %v", err)
	}
	if err := n.pinCheck(nil, nil); err == nil {
		t.Fatal("no certificate was accepted")
	}
	_, _, stranger := l2cCert(t, "x", now.Add(-time.Hour), now.Add(time.Hour))
	if err := n.pinCheck([][]byte{stranger}, nil); err == nil {
		t.Fatal("an unpinned certificate was accepted")
	}
}

func TestL2cCloseIsIdempotentAndStopsTheListener(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	port := n.Port()
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the listener is still open after Close")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if n.track(a) {
		t.Fatal("a connection was tracked after Close")
	}
}

func TestL2cConnectErrors(t *testing.T) {
	ps := l2cParties(t, 3)
	var ce *DkgChannelError
	n := l2cStart(t, 1, ps, 2)
	_, err := n.Connect([]TlsDkgAddress{{ID: 9, Host: "127.0.0.1", Port: 1}}, 300)
	if !errors.As(err, &ce) || ce.Code != "identity" || !ce.HasPeer || ce.Peer != 9 {
		t.Fatalf("unknown address: %v", err)
	}

	m := l2cStart(t, 3, ps, 1, 2)
	start := time.Now()
	_, err = m.Connect(nil, 300)
	if time.Since(start) > 5*time.Second {
		t.Fatal("a 300 ms connect timeout was not honoured")
	}
	if !errors.As(err, &ce) || ce.Code != "timeout" || !ce.HasPeer || ce.Peer != 1 || ce.Detail != "no authenticated link to 1,2" {
		t.Fatalf("timeout: %v", err)
	}

	q := l2cStart(t, 3, ps, 1, 2)
	start = time.Now()
	_, err = q.Connect(nil, 1)
	if time.Since(start) > 5*time.Second {
		t.Fatal("a 1 ms connect timeout was treated as the 15 s default")
	}
	if err == nil {
		t.Fatal("a connect with no links succeeded")
	}
}

// A dial that never completes is retried at a bounded rate and stops once the node is closed.
func TestL2cDialRetryRateAndStop(t *testing.T) {
	ps := l2cParties(t, 2)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var count int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&count, 1)
			_ = c.Close()
		}
	}()
	n := l2cStart(t, 2, ps, 1)
	done := make(chan error, 1)
	go func() {
		_, err := n.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}}, 3000)
		done <- err
	}()
	time.Sleep(400 * time.Millisecond)
	if c := atomic.LoadInt32(&count); c < 1 || c > 40 {
		t.Fatalf("dial attempts in 400 ms: %d", c)
	}
	_ = n.Close()
	time.Sleep(500 * time.Millisecond)
	c2 := atomic.LoadInt32(&count)
	time.Sleep(600 * time.Millisecond)
	if c3 := atomic.LoadInt32(&count); c3 != c2 {
		t.Fatalf("the dialler kept dialling after Close: %d -> %d", c2, c3)
	}
	<-done
}

func TestL2cServeRefusesLowerAndDuplicatePeers(t *testing.T) {
	ps := l2cParties(t, 3)
	// node 2 only accepts higher-numbered dialers: peer 1 dialling it is dropped
	n := l2cStart(t, 2, ps, 1, 3)
	l2cExpectClosed(t, l2cDial(t, n, ps[1]), 5*time.Second)
	if l2cHasLink(n, 1) {
		t.Fatal("a lower-numbered dialler was linked")
	}
	// the higher-numbered one is linked once; a second connection for the same identity is dropped
	a := l2cDial(t, n, ps[3])
	l2cWaitLink(t, n, 3, true)
	l2cExpectClosed(t, l2cDial(t, n, ps[3]), 5*time.Second)
	if !l2cHasLink(n, 3) {
		t.Fatal("the first link was lost")
	}
	// when the peer goes away the link is removed
	_ = a.Close()
	l2cWaitLink(t, n, 3, false)
}

// An oversize frame header arriving one byte per TLS record still closes the link.
func TestL2cOversizeHeaderByteByByte(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	c := l2cDial(t, n, ps[2])
	l2cWaitLink(t, n, 2, true)
	for i := 0; i < 4; i++ {
		if _, err := c.Write([]byte{0xFF}); err != nil {
			t.Fatal(err)
		}
	}
	l2cExpectClosed(t, c, 5*time.Second)
}

// A client that never speaks is dropped after the handshake deadline.
func TestL2cSilentClientIsDropped(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	raw, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	l2cExpectClosed(t, raw, 25*time.Second)
}

func TestL2cBroadcastReportsMissingLink(t *testing.T) {
	ps := l2cParties(t, 3)
	n := l2cStart(t, 1, ps, 2, 3)
	ch := &tlsDkgChannel{n: n}
	var ce *DkgChannelError
	if err := ch.Broadcast("k", nil); !errors.As(err, &ce) || ce.Code != "closed" {
		t.Fatalf("broadcast with no links: %v", err)
	}
}
