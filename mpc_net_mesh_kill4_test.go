package pca

import (
	"encoding/pem"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestP7xNewMeshReportsTheCertificateProblem(t *testing.T) {
	base, _, certs := n2wMeshBase(t)
	cfg := base
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: "junk"}}
	_, fpErr := MpcFingerprintOf("junk")
	if fpErr == nil {
		t.Fatal("precondition: junk has no fingerprint")
	}
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || err.Error() != "mesh: node 1 certificate: "+fpErr.Error() {
		t.Errorf("the fingerprint failure is the reported one: %v %v", m, err)
	}
	// a PEM certificate block that does not hold a certificate
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")}))}}
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || !strings.HasPrefix(err.Error(), "mesh: node 1 certificate: ") {
		t.Errorf("an unparsable certificate: %v %v", m, err)
	}
}

func TestP7xConnectReturnsTheListenFailure(t *testing.T) {
	keys, certs := l12bIdent(t, 1)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	port := busy.Addr().(*net.TCPAddr).Port
	m, err := NewMpcMesh(MpcMeshConfig{SelfID: 0, Nodes: []MpcNodeAddr{{ID: 0, Host: "127.0.0.1", Port: port, CertPEM: certs[0]}}, KeyPEM: keys[0], CertPEM: certs[0],
		SessionID: "s", ListenHost: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if err := m.Connect(); err == nil || m.listener != nil {
		t.Fatalf("a port in use cannot be listened on: %v %v", err, m.listener)
	}
}

func p7xReadsToTheEnd(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("the peer must close this connection, it is still open: %v", err)
		}
	}
}

func TestP7xFailedHandshakeClosesTheConnection(t *testing.T) {
	keys, certs := l12bIdent(t, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMpcMesh(MpcMeshConfig{SelfID: 0, Nodes: []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}}, KeyPEM: keys[0], CertPEM: certs[0], SessionID: "s",
		Listener: ln, ConnectTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if err := m.Connect(); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	l12bWaitEvent(t, m, "tlsClientError: ")
	p7xReadsToTheEnd(t, c)
}

func TestP7xRejectedIncomingConnectionIsClosed(t *testing.T) {
	g := mpcmSetup(t, 3)
	m0 := g.mesh(t, 0, nil, func(c *MpcMeshConfig) { c.LinkTo = []int{1} })
	go m0.acceptLoop(g.lns[0])
	c := mpcmRaw(t, g, 2, 0)
	l12bWaitEvent(t, m0, "rejected incoming connection (fp=")
	p7xReadsToTheEnd(t, c)
}

func TestP7xAcceptedLinkOutlivesTheConnectTimeout(t *testing.T) {
	g := mpcmSetup(t, 2)
	fast := func(c *MpcMeshConfig) { c.ConnectTimeout = 2 * time.Second }
	ms := []*MpcMesh{g.mesh(t, 0, nil, fast), g.mesh(t, 1, nil, fast)}
	mpcmConnectAll(t, ms)
	time.Sleep(3 * time.Second)
	if err := ms[1].Send(0, "r1", []any{"late"}); err != nil {
		t.Fatal(err)
	}
	got, err := ms[0].Collect("r1", []int{1}, 0)
	if err != nil {
		t.Fatalf("the handshake deadline must be cleared once the link is up: %v", err)
	}
	if s, _ := MpcStringify(got[1]); s != `["late"]` {
		t.Fatalf("%s", s)
	}
}

func TestP7xDialOnceToAClosedPortRetries(t *testing.T) {
	g := mpcmSetup(t, 2)
	m1 := g.mesh(t, 1, nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if m1.dialOnce(0, &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: port, CertPEM: g.certs[0]}) || m1.Failed() != nil {
		t.Fatalf("a refused connection is retried, not a failure: %v", m1.Failed())
	}
}
