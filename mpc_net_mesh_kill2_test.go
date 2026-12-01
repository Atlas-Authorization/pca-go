package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func n2wMeshBase(t *testing.T) (MpcMeshConfig, []string, []string) {
	t.Helper()
	keys, certs := l12bIdent(t, 3)
	nodes := []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: certs[1]}, {ID: 2, CertPEM: certs[2]}}
	return MpcMeshConfig{SelfID: 0, Nodes: nodes, KeyPEM: keys[0], CertPEM: certs[0], SessionID: "s"}, keys, certs
}

func TestN2wNewMeshRefusals(t *testing.T) {
	base, _, certs := n2wMeshBase(t)
	cfg := base
	cfg.KeyPEM = "not a key"
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || !strings.HasPrefix(err.Error(), "mesh: identity: ") {
		t.Errorf("unreadable identity: %v %v", m, err)
	}
	// a P-384 identity is not accepted
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "n"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cfg = base
	cfg.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	cfg.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || err.Error() != "mesh: the identity key must be ECDSA P-256" {
		t.Errorf("P-384 identity: %v %v", m, err)
	}
	// an unreadable peer certificate
	cfg = base
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: "junk"}}
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || !strings.HasPrefix(err.Error(), "mesh: node 1 certificate: ") {
		t.Errorf("unreadable node certificate: %v %v", m, err)
	}
	// two nodes sharing one certificate
	cfg = base
	cfg.Nodes = []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: certs[1]}, {ID: 2, CertPEM: certs[1]}}
	if m, err := NewMpcMesh(cfg); m != nil || err == nil || err.Error() != "mesh: node 2 reuses another node's certificate" {
		t.Errorf("duplicate certificate: %v %v", m, err)
	}
}

func TestN2wNewMeshKeepsASubNanosecondTimeout(t *testing.T) {
	base, _, _ := n2wMeshBase(t)
	cfg := base
	cfg.RecvTimeout, cfg.ConnectTimeout = 1, 1
	m, err := NewMpcMesh(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m.recvTO != 1 || m.connTO != 1 {
		t.Fatalf("a 1 ns timeout is a positive timeout: %v %v", m.recvTO, m.connTO)
	}
}

func TestN2wOnDataHelloThenDataInOneChunk(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	chunk := append(l12bRaw(t, 0, "hello", "hello", map[string]any{"id": 0}), l12bRaw(t, 1, "msg", "r", "x")...)
	m.onData(l, chunk)
	if m.Failed() != nil || !l.helloSeen || len(l.inbox) != 1 || l.framesIn != 2 {
		t.Fatalf("hello then data: failed %v hello %v inbox %d frames %d", m.Failed(), l.helloSeen, len(l.inbox), l.framesIn)
	}
}

func TestN2wOnDataHelloRefusals(t *testing.T) {
	m := l12bMesh(1, 0)
	m.onData(m.links[0], l12bRaw(t, 0, "hello", "hello", map[string]any{"id": 0}))
	m.onData(m.links[0], l12bRaw(t, 1, "hello", "hello", map[string]any{"id": 0}))
	if f := m.Failed(); f == nil || f.Kind != "identity" {
		t.Errorf("a second hello: %v", f)
	}
	m = l12bMesh(1, 0)
	m.onData(m.links[0], l12bRaw(t, 0, "hello", "hello", map[string]any{}))
	if f := m.Failed(); f == nil || f.Kind != "identity" {
		t.Errorf("a hello without an id: %v", f)
	}
	m = l12bMesh(1, 0)
	m.onData(m.links[0], l12bRaw(t, 0, "hello", "hello", map[string]any{"id": 5}))
	if f := m.Failed(); f == nil || f.Kind != "identity" {
		t.Errorf("a hello naming another id: %v", f)
	}
}

func TestN2wRecvNoLink(t *testing.T) {
	m := l12bMesh(1, 0)
	if v, err := m.Recv(9, "r", time.Second); v != nil || err == nil || err.Error() != "mesh: no link to 9" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestN2wRecvOfADeferredAbortFailsTheMesh(t *testing.T) {
	m := l12bMesh(1, 0)
	claim := m.abort("peer-abort", 0, "queued claim")
	m.links[0].inbox = []mpcInboxItem{{abort: claim}}
	if _, err := m.Recv(0, "r", 5*time.Second); err != error(claim) {
		t.Fatalf("recv: %v", err)
	}
	if m.Failed() != claim {
		t.Fatalf("reading the claim must fail the mesh: %v", m.Failed())
	}
}

func TestN2wRecvResumesAPausedLinkAtHalf(t *testing.T) {
	item := func(size int) mpcInboxItem { return mpcInboxItem{f: map[string]any{"rd": "r", "d": "v"}, size: size} }
	run := func(maxFrm, maxBytes, nItems, inboxByte int) bool {
		m := l12bMesh(1, 0)
		m.maxFrm, m.maxBytes = maxFrm, maxBytes
		l := m.links[0]
		l.paused, l.inboxByte = true, inboxByte
		for i := 0; i < nItems; i++ {
			l.inbox = append(l.inbox, item(1))
		}
		if v, err := m.Recv(0, "r", 5*time.Second); err != nil || v != "v" {
			t.Fatalf("recv: %v %v", v, err)
		}
		return l.paused
	}
	if run(4, 1<<30, 3, 3) {
		t.Error("two frames left of a cap of four: resumed")
	}
	if !run(4, 1<<30, 4, 4) {
		t.Error("three frames left of a cap of four: still paused")
	}
	if run(1<<20, 8, 2, 5) {
		t.Error("four bytes left of a cap of eight: resumed")
	}
	if !run(1<<20, 8, 2, 7) {
		t.Error("six bytes left of a cap of eight: still paused")
	}
}

type n2wDeadlineConn struct {
	net.Conn
	wd time.Time
	n  int
}

func (c *n2wDeadlineConn) SetWriteDeadline(t time.Time) error { c.wd = t; return nil }
func (c *n2wDeadlineConn) Write(b []byte) (int, error)        { c.n += len(b); return len(b), nil }

func TestN2wSendFrameWriteDeadlineIsThirtySeconds(t *testing.T) {
	m := l12bMesh(0, 1)
	l := m.links[1]
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	dc := &n2wDeadlineConn{Conn: a}
	l.conn = dc
	before := time.Now()
	m.sendFrame(l, "msg", "r", "x")
	after := time.Now()
	if dc.wd.Before(before.Add(30*time.Second)) || dc.wd.After(after.Add(30*time.Second)) {
		t.Fatalf("write deadline %v is not 30 s after the send [%v, %v]", dc.wd, before, after)
	}
	if l.bytesOut != dc.n || dc.n == 0 || l.framesOut != 1 {
		t.Fatalf("bytesOut %d written %d frames %d", l.bytesOut, dc.n, l.framesOut)
	}
}

func TestN2wParseAbortClaimBounds(t *testing.T) {
	m := l12bMesh(1, 0) // node ids 0 and 1: the largest id is 1
	l := m.links[0]
	c := m.parseAbortClaim(l, map[string]any{"kind": "timeout", "blamed": float64(1), "detail": "why"})
	if c.ClaimedKind == nil || *c.ClaimedKind != "timeout" || c.ClaimedBlame == nil || *c.ClaimedBlame != 1 || c.Blamed == nil || *c.Blamed != 0 {
		t.Fatalf("claim %+v", c)
	}
	if !strings.Contains(c.Error(), "peer 0 reported an abort (timeout, accuses 1, unverified) why") {
		t.Errorf("text %q", c.Error())
	}
	if c := m.parseAbortClaim(l, map[string]any{"blamed": float64(0)}); c.ClaimedBlame == nil || *c.ClaimedBlame != 0 || c.ClaimedKind != nil {
		t.Errorf("blamed 0 and no kind: %+v", c)
	}
	for name, d := range map[string]any{
		"unknown kind": map[string]any{"kind": "bogus", "blamed": float64(1)},
		"past max id":  map[string]any{"blamed": float64(2)},
		"negative":     map[string]any{"blamed": float64(-1)},
		"fractional":   map[string]any{"blamed": 0.5},
		"not a number": map[string]any{"blamed": "1"},
	} {
		c := m.parseAbortClaim(l, d)
		dm := d.(map[string]any)
		if _, hasBlame := dm["blamed"]; hasBlame && name != "unknown kind" && c.ClaimedBlame != nil {
			t.Errorf("%s: blame accepted %d", name, *c.ClaimedBlame)
		}
		if name == "unknown kind" && c.ClaimedKind != nil {
			t.Errorf("%s: kind accepted %q", name, *c.ClaimedKind)
		}
	}
	r := m.parseAbortClaim(l, map[string]any{"relayed": true, "kind": "timeout"})
	if r.Blamed != nil || !strings.Contains(r.Error(), "peer 0 relayed an abort") {
		t.Errorf("relayed: %+v", r)
	}
}

func TestN2wWriteLinkCountsSuccessfulWrites(t *testing.T) {
	m := l12bMesh(0, 1)
	l := m.links[1]
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	l.conn = a
	go func() {
		buf := make([]byte, 16)
		_, _ = b.Read(buf)
	}()
	m.writeLink(l, []byte("hello"), 10*time.Second)
	if l.bytesOut != 5 {
		t.Fatalf("bytesOut %d", l.bytesOut)
	}
}

func TestN2wSanitizeKeepsThePrintableRange(t *testing.T) {
	if got := mpcSanitize(" ~", 10); got != " ~" {
		t.Errorf("space and tilde are printable: %q", got)
	}
	if got := mpcSanitize("\x1f\x7f", 10); got != "??" {
		t.Errorf("control and DEL are replaced: %q", got)
	}
}

func TestN2wAbortFrameConsumesASequenceNumber(t *testing.T) {
	m := l12bMesh(9, 1)
	b := l12bPipe(t, m, 1)
	e := NewMpcNetAbort("timeout", nil, 9, "x", nil, nil, nil, nil, nil)
	m.Fail(e)
	l12bWantAbortFrame(t, b)
	l := m.links[1]
	l.wmu.Lock()
	seq := l.sendSeq
	l.wmu.Unlock()
	if seq != 1 {
		t.Fatalf("sendSeq %d after one abort frame", seq)
	}
}

func TestN2wFinishMarksTheMeshFinished(t *testing.T) {
	m := l12bMesh(1, 0)
	m.Finish()
	m.onClosed(m.links[0], "gone")
	if ev := m.Events(); len(ev) != 0 {
		t.Fatalf("a link closing after a normal finish is not an observation: %v", ev)
	}
}
