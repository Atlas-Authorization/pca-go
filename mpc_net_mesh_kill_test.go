package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A hand-built mesh (no TLS): links hold net.Pipe ends, so what the mesh sends is read from the other end.
func l12bMesh(self int, ids ...int) *MpcMesh {
	m := &MpcMesh{cfg: MpcMeshConfig{SessionID: "s"}, selfID: self, links: map[int]*mpcLink{}, wake: make(chan struct{}), clk: MpcWallClock{},
		recvTO: 3 * time.Second, connTO: time.Second, maxFrm: 1 << 20, maxBytes: 1 << 30}
	m.cfg.Nodes = []MpcNodeAddr{{ID: self}}
	for _, id := range ids {
		m.links[id] = &mpcLink{id: id}
		m.cfg.Nodes = append(m.cfg.Nodes, MpcNodeAddr{ID: id})
	}
	return m
}

func l12bPipe(t *testing.T, m *MpcMesh, id int) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	m.links[id].conn = a
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return b
}

func l12bRaw(t *testing.T, seq int, ty, rd string, d any) []byte {
	t.Helper()
	raw, err := MpcEncodeFrame(MpcWireVersion, ty, "s", seq, rd, d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func l12bReadFrame(t *testing.T, c net.Conn) map[string]any {
	t.Helper()
	var sp MpcFrameSplitter
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := c.Read(buf)
		if n > 0 {
			bodies, e := sp.Push(buf[:n])
			if e != nil {
				t.Fatal(e)
			}
			if len(bodies) > 0 {
				f := MpcParseFrame(bodies[0])
				if f == nil {
					t.Fatal("unparseable frame")
				}
				return f
			}
		}
		if err != nil {
			t.Fatalf("no frame: %v", err)
		}
	}
}

func l12bWantAbortFrame(t *testing.T, c net.Conn) map[string]any {
	t.Helper()
	f := l12bReadFrame(t, c)
	if f["ty"] != "abort" {
		t.Fatalf("want an abort frame, got %v", f)
	}
	d, _ := f["d"].(map[string]any)
	return d
}

func l12bWaitEvent(t *testing.T, m *MpcMesh, prefix string) {
	t.Helper()
	for i := 0; i < 500; i++ {
		for _, e := range m.Events() {
			if strings.HasPrefix(e, prefix) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event starting %q: %v", prefix, m.Events())
}

func l12bIdent(t *testing.T, n int) (keys, certs []string) {
	t.Helper()
	for i := 0; i < n; i++ {
		k, c, err := MpcGenerateIdentity("n"+strconv.Itoa(i), nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, certs = append(keys, k), append(certs, c)
	}
	return
}

func l12bCertDER(t *testing.T, nb, na time.Time) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestL12bEventCapCountsTheRest(t *testing.T) {
	m := &MpcMesh{}
	for i := 0; i < 70; i++ {
		m.mu.Lock()
		m.noteLocked("e")
		m.mu.Unlock()
	}
	if len(m.Events()) != MpcMaxMeshEvents || MpcMaxMeshEvents != 64 || m.evDropped != 6 {
		t.Fatalf("events %d dropped %d", len(m.Events()), m.evDropped)
	}
}

func TestL12bNewMeshConfig(t *testing.T) {
	keys, certs := l12bIdent(t, 3)
	nodes := []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}, {ID: 1, CertPEM: certs[1]}, {ID: 2, CertPEM: certs[2]}}
	base := MpcMeshConfig{SelfID: 0, Nodes: nodes, KeyPEM: keys[0], CertPEM: certs[0], SessionID: "s"}
	m, err := NewMpcMesh(base)
	if err != nil {
		t.Fatal(err)
	}
	if m.recvTO != 20*time.Second || m.connTO != 30*time.Second || m.maxFrm != 1024 || m.maxBytes != 33554432 {
		t.Fatalf("defaults: %v %v %d %d", m.recvTO, m.connTO, m.maxFrm, m.maxBytes)
	}
	cfg := base
	cfg.RecvTimeout, cfg.ConnectTimeout, cfg.MaxInboxFrames, cfg.MaxInboxBytes = 7*time.Second, 9*time.Second, 5, 1
	if m, err = NewMpcMesh(cfg); err != nil {
		t.Fatal(err)
	}
	if m.recvTO != 7*time.Second || m.connTO != 9*time.Second || m.maxFrm != 5 || m.maxBytes != 1 {
		t.Fatalf("explicit: %v %v %d %d", m.recvTO, m.connTO, m.maxFrm, m.maxBytes)
	}
	cfg = base
	cfg.LinkTo = []int{1}
	if m, err = NewMpcMesh(cfg); err != nil || len(m.Peers()) != 1 || m.Peers()[0] != 1 {
		t.Fatalf("an explicit LinkTo is kept: %v %v", m, err)
	}
	for _, bad := range [][]int{{99}, {0}} {
		cfg.LinkTo = bad
		if _, err = NewMpcMesh(cfg); err == nil || err.Error() != "mesh: unknown link target "+strconv.Itoa(bad[0]) {
			t.Fatalf("link target %v: %v", bad, err)
		}
	}
	cfg = base
	cfg.SelfID = 7
	if _, err = NewMpcMesh(cfg); err == nil || err.Error() != "mesh: self not in nodes" {
		t.Fatalf("self missing: %v", err)
	}
}

func TestL12bPinCheck(t *testing.T) {
	m := l12bMesh(0)
	now := time.Now()
	good := l12bCertDER(t, now.Add(-time.Hour), now.Add(time.Hour))
	early := l12bCertDER(t, now.Add(time.Hour), now.Add(2*time.Hour))
	late := l12bCertDER(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	cases := []struct {
		name string
		raw  [][]byte
		want func(string) bool
		ok   bool
	}{
		{"garbage", [][]byte{[]byte("not a certificate")}, yes, false},
		{"not yet valid", [][]byte{early}, yes, false},
		{"expired", [][]byte{late}, yes, false},
		{"unpinned", [][]byte{good}, no, false},
		{"pinned", [][]byte{good}, yes, true},
	}
	for _, c := range cases {
		var mismatch bool
		err := m.pinCheck(c.want, &mismatch)(c.raw, nil)
		if c.ok && (err != nil || mismatch) {
			t.Fatalf("%s: %v %v", c.name, err, mismatch)
		}
		if !c.ok && (err == nil || err.Error() != "peer certificate is not a pinned identity" || !mismatch) {
			t.Fatalf("%s: %v %v", c.name, err, mismatch)
		}
	}
}

func TestL12bConnectListensAndKeepsTheListener(t *testing.T) {
	keys, certs := l12bIdent(t, 1)
	cfg := MpcMeshConfig{SelfID: 0, Nodes: []MpcNodeAddr{{ID: 0, Host: "127.0.0.1", Port: 0, CertPEM: certs[0]}}, KeyPEM: keys[0], CertPEM: certs[0], SessionID: "s", ListenHost: "127.0.0.1"}
	m, err := NewMpcMesh(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if err := m.Connect(); err != nil {
		t.Fatal(err)
	}
	if m.listener == nil || !strings.HasPrefix(m.listener.Addr().String(), "127.0.0.1:") {
		t.Fatalf("listener: %v", m.listener)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listener = ln
	m2, err := NewMpcMesh(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m2.Close)
	if err := m2.Connect(); err != nil {
		t.Fatal(err)
	}
	if m2.listener != ln {
		t.Fatal("the supplied listener is the mesh listener")
	}
}

func TestL12bConnectTimeoutTellsEveryLink(t *testing.T) {
	m := l12bMesh(5, 0)
	m.connTO = -time.Second
	b := l12bPipe(t, m, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	m.cfg.Listener = ln
	mpcmWantAbort(t, m.Connect(), "timeout", 0)
	if d := l12bWantAbortFrame(t, b); d["kind"] != "timeout" {
		t.Fatalf("abort: %v", d)
	}
}

func TestL12bIncomingRejections(t *testing.T) {
	g := mpcmSetup(t, 3)
	// a pinned node that is not a link target
	m0 := g.mesh(t, 0, nil, func(c *MpcMeshConfig) { c.LinkTo = []int{1} })
	go m0.acceptLoop(g.lns[0])
	mpcmRaw(t, g, 2, 0)
	l12bWaitEvent(t, m0, "rejected incoming connection (fp=")
	// a pinned, linked node whose id is lower than ours (it must be dialled, never accepted)
	m1 := g.mesh(t, 1, nil, nil)
	go m1.acceptLoop(g.lns[1])
	mpcmRaw(t, g, 0, 1)
	l12bWaitEvent(t, m1, "rejected incoming connection (fp=")
}

func TestL12bIncomingHandshakeHasADeadline(t *testing.T) {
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
}

func TestL12bDialOnceRefusals(t *testing.T) {
	g := mpcmSetup(t, 2)
	m0 := g.mesh(t, 0, nil, nil)
	go m0.acceptLoop(g.lns[0])
	m1 := g.mesh(t, 1, nil, nil)
	// an unreadable pinned certificate: retry later, never fail the mesh
	if m1.dialOnce(0, &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: g.nodes[0].Port, CertPEM: "garbage"}) || m1.Failed() != nil {
		t.Fatalf("unreadable pin: %v", m1.Failed())
	}
	// a peer that closes without a handshake: retry later, never fail the mesh
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if m1.dialOnce(0, &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: port, CertPEM: g.certs[0]}) || m1.Failed() != nil {
		t.Fatalf("closed peer: %v", m1.Failed())
	}
}

func TestL12bDialOnceHandshakeIsBounded(t *testing.T) {
	g := mpcmSetup(t, 2)
	m1 := g.mesh(t, 1, nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		for _, c := range held {
			_ = c.Close()
		}
	})
	acc := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acc <- c
		}
	}()
	done := make(chan bool, 1)
	go func() {
		done <- m1.dialOnce(0, &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, CertPEM: g.certs[0]})
	}()
	select {
	case r := <-done:
		if r || m1.Failed() != nil {
			t.Fatalf("a silent peer is retried, not failed: %v %v", r, m1.Failed())
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the handshake has no deadline")
	}
	select {
	case c := <-acc:
		held = append(held, c)
	default:
	}
}

func TestL12bReadLoopHonoursPauseAndOneByteReads(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	l.conn = a
	l.paused = true
	go m.readLoop(l, a)
	hello := l12bRaw(t, 0, "hello", "hello", map[string]any{"id": 0})
	_ = b.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := b.Write(hello); err == nil {
		t.Fatal("a paused link must not be read")
	}
	m.mu.Lock()
	l.paused = false
	m.wakeLocked()
	m.mu.Unlock()
	_ = b.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := b.Write(hello); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		m.mu.Lock()
		seen := l.helloSeen
		m.mu.Unlock()
		if seen {
			break
		}
		if i > 500 {
			t.Fatal("hello never read after the pause lifted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// a frame delivered one byte per read is still reassembled
	for _, c := range l12bRaw(t, 1, "msg", "r", "x") {
		if _, err := b.Write([]byte{c}); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := m.Recv(0, "r", 3*time.Second); err != nil || v != "x" {
		t.Fatalf("%v %v", v, err)
	}
}

func TestL12bOnDataAfterFailureIsIgnored(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	l.helloSeen = true
	m.failure = m.abort("local", 0, "x")
	m.onData(l, l12bRaw(t, 0, "msg", "r", "x"))
	if l.bytesIn != 0 || len(l.inbox) != 0 || l.framesIn != 0 {
		t.Fatalf("link: %+v", l)
	}
}

func TestL12bOnDataCounts(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	l.helloSeen = true
	raw := l12bRaw(t, 0, "msg", "r", "x")
	m.onData(l, raw)
	if l.bytesIn != len(raw) || l.framesIn != 1 || l.inboxByte != len(raw)-4 || len(l.inbox) != 1 {
		t.Fatalf("link: %+v", l)
	}
}

func TestL12bFailureSkipIsNotARealLinkId(t *testing.T) {
	trigger := map[string][]byte{
		"oversize":      {0x00, 0x50, 0x00, 0x00},
		"wrong-session": nil,
	}
	trigger["wrong-session"], _ = MpcEncodeFrame(MpcWireVersion, "msg", "other", 1, "r", "x")
	for name, chunk := range trigger {
		m := l12bMesh(0, 5)
		m.links[-1] = &mpcLink{id: -1}
		b5, bm := l12bPipe(t, m, 5), l12bPipe(t, m, -1)
		m.onData(m.links[5], chunk)
		if f := m.Failed(); f == nil || f.Kind != name {
			t.Fatalf("%s: %v", name, f)
		}
		told := make(chan int, 1)
		go func() {
			_ = bm.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := bm.Read(make([]byte, 16))
			if err != nil {
				n = 0
			}
			told <- n
		}()
		l12bWantAbortFrame(t, b5)
		if n := <-told; n != 0 {
			t.Fatalf("%s: link -1 was told (%d bytes): -1 means nobody is skipped", name, n)
		}
	}
}

func TestL12bDeferredAbortKeepsReadingTheChunk(t *testing.T) {
	m := l12bMesh(1, 0)
	l := m.links[0]
	l.helloSeen = true
	m.deferAbort = true
	chunk := append(l12bRaw(t, 9, "abort", "abort", map[string]any{"kind": "timeout"}), l12bRaw(t, 0, "msg", "r", "x")...)
	m.onData(l, chunk)
	if m.Failed() != nil || len(l.inbox) != 2 || l.inbox[0].abort == nil || l.inbox[1].abort != nil {
		t.Fatalf("failure %v inbox %+v", m.Failed(), l.inbox)
	}
}

func TestL12bInboxPauseAndFloodByFrames(t *testing.T) {
	m := l12bMesh(1, 0)
	m.maxFrm, m.maxBytes = 4, 1<<30
	l := m.links[0]
	l.helloSeen = true
	for n := 1; n <= 5; n++ {
		m.onData(l, l12bRaw(t, n-1, "msg", "r", "x"))
		switch {
		case n <= 2 && (l.paused || m.Failed() != nil):
			t.Fatalf("frame %d: paused %v failed %v", n, l.paused, m.Failed())
		case n == 3 && (!l.paused || m.Failed() != nil):
			t.Fatalf("frame %d: paused %v failed %v", n, l.paused, m.Failed())
		case n == 4 && m.Failed() != nil:
			t.Fatalf("frame %d: four frames fit a cap of four: %v", n, m.Failed())
		case n == 5 && (m.Failed() == nil || m.Failed().Kind != "flood"):
			t.Fatalf("frame %d: %v", n, m.Failed())
		}
	}
}

func TestL12bInboxPauseAndFloodByBytes(t *testing.T) {
	m := l12bMesh(1, 0)
	s := len(l12bRaw(t, 0, "msg", "r", "x")) - 4
	m.maxFrm, m.maxBytes = 1<<20, 4*s
	l := m.links[0]
	l.helloSeen = true
	for n := 1; n <= 5; n++ {
		m.onData(l, l12bRaw(t, n-1, "msg", "r", "x"))
		if n <= 4 && l.inboxByte != n*s {
			t.Fatalf("frame %d: inboxByte %d", n, l.inboxByte)
		}
		switch {
		case n <= 2 && (l.paused || m.Failed() != nil):
			t.Fatalf("frame %d: paused %v failed %v", n, l.paused, m.Failed())
		case n == 3 && (!l.paused || m.Failed() != nil):
			t.Fatalf("frame %d: paused %v failed %v", n, l.paused, m.Failed())
		case n == 4 && m.Failed() != nil:
			t.Fatalf("frame %d: a queue exactly at the byte cap fits: %v", n, m.Failed())
		case n == 5 && (m.Failed() == nil || m.Failed().Kind != "flood"):
			t.Fatalf("frame %d: %v", n, m.Failed())
		}
	}
}

func TestL12bParseAbortClaim(t *testing.T) {
	m := l12bMesh(0, 1, 2)
	l := m.links[1]
	c := m.parseAbortClaim(l, map[string]any{"kind": "malformed", "blamed": json.Number("2"), "detail": "xyz"})
	if c.ClaimedKind == nil || *c.ClaimedKind != "malformed" || c.ClaimedBlame == nil || *c.ClaimedBlame != 2 ||
		c.Error() != "[peer-abort] blamed=1 reporter=0: peer 1 reported an abort (malformed, accuses 2, unverified) xyz" {
		t.Fatalf("claim: %v", c)
	}
	blame := func(v any) *int { return m.parseAbortClaim(l, map[string]any{"blamed": v}).ClaimedBlame }
	if b := blame(json.Number("0")); b == nil || *b != 0 {
		t.Fatalf("blamed 0 is a node: %v", b)
	}
	for _, bad := range []any{json.Number("3"), json.Number("-1"), json.Number("1.5"), json.Number("-0"), "2", nil} {
		if b := blame(bad); b != nil {
			t.Fatalf("blamed %v accepted as %d", bad, *b)
		}
	}
	for _, bad := range []any{"bogus", json.Number("5"), nil} {
		if k := m.parseAbortClaim(l, map[string]any{"kind": bad}).ClaimedKind; k != nil {
			t.Fatalf("kind %v accepted as %s", bad, *k)
		}
	}
	if c := m.parseAbortClaim(l, map[string]any{}); !strings.HasSuffix(c.Error(), "(unspecified, accuses no one, unverified) ") {
		t.Fatalf("claim: %v", c)
	}
	one := &MpcMesh{selfID: 0, cfg: MpcMeshConfig{Nodes: []MpcNodeAddr{{ID: 0}}}}
	if b := one.parseAbortClaim(&mpcLink{id: 0}, map[string]any{"blamed": json.Number("1")}).ClaimedBlame; b != nil {
		t.Fatalf("with only node 0 the highest id is 0: %d", *b)
	}
}

func TestL12bAbortKindMembership(t *testing.T) {
	if !mpcIsAbortKind("malformed") || !mpcIsAbortKind("timeout") || mpcIsAbortKind("bogus") || mpcIsAbortKind("") {
		t.Fatal("abort kind membership")
	}
}

func TestL12bOnClosedNotesOnlyAnUnhelloedLiveLink(t *testing.T) {
	cases := []struct {
		finished, failed, hello, note bool
	}{
		{false, false, false, true},
		{true, false, false, false},
		{false, true, false, false},
		{false, false, true, false},
	}
	for i, c := range cases {
		m := l12bMesh(0, 1)
		l := m.links[1]
		m.finished, l.helloSeen = c.finished, c.hello
		if c.failed {
			m.failure = m.abort("local", 1, "x")
		}
		m.onClosed(l, "why")
		ev := m.Events()
		if !l.closed || c.note != (len(ev) == 1) || (c.note && ev[0] != "link 1 closed before hello: why") {
			t.Fatalf("case %d: closed %v events %v", i, l.closed, ev)
		}
	}
}

func TestL12bWriteLink(t *testing.T) {
	m := l12bMesh(0, 1)
	l := m.links[1]
	m.writeLink(l, []byte("x"), time.Second) // no conn: nothing happens
	if l.bytesOut != 0 {
		t.Fatalf("bytesOut %d", l.bytesOut)
	}
	a, b := net.Pipe()
	_ = b.Close()
	l.conn = a
	m.writeLink(l, []byte("x"), time.Second)
	if l.bytesOut != 0 {
		t.Fatalf("a failed write is not counted: %d", l.bytesOut)
	}
}

func TestL12bSendEncodeFailureFailsTheMesh(t *testing.T) {
	m := l12bMesh(0, 1)
	err := m.Send(1, "r", make(chan int))
	a, ok := err.(*MpcNetAbort)
	if !ok || a.Kind != "local" || m.Failed() != a {
		t.Fatalf("send: %v failed %v", err, m.Failed())
	}
}

func TestL12bRecvFailuresTellTheOtherLinks(t *testing.T) {
	setups := map[string]func(m *MpcMesh){
		"wrong-round": func(m *MpcMesh) {
			m.links[1].inbox = []mpcInboxItem{{f: map[string]any{"rd": "x", "d": "v"}, size: 3}}
		},
		"disconnect": func(m *MpcMesh) { m.links[1].closed = true },
		"timeout":    func(m *MpcMesh) { m.recvTO = -time.Millisecond },
	}
	for kind, setup := range setups {
		m := l12bMesh(2, 0, 1)
		b0 := l12bPipe(t, m, 0)
		setup(m)
		_, err := m.Recv(1, "r", 0)
		mpcmWantAbort(t, err, kind, 1)
		if m.Failed() == nil {
			t.Fatalf("%s: the mesh is not failed", kind)
		}
		if d := l12bWantAbortFrame(t, b0); d["kind"] != kind {
			t.Fatalf("%s: abort %v", kind, d)
		}
	}
}

func TestL12bFailTellsOnlyOpenNonSkippedLinks(t *testing.T) {
	m := l12bMesh(9, 1, 2, 3, 4)
	b4 := l12bPipe(t, m, 4)
	l12bPipe(t, m, 1)
	l12bPipe(t, m, 2)
	m.links[2].closed = true
	blamed, ck, cb := 1, "malformed", 3
	e := NewMpcNetAbort("peer-abort", &blamed, 9, "boom", &ck, &cb, nil, nil, nil)
	m.mu.Lock()
	m.failLocked(e, 1)
	m.mu.Unlock()
	d := l12bWantAbortFrame(t, b4)
	bl, _ := jsNum(d["blamed"])
	if d["kind"] != "malformed" || bl != 3 || d["relayed"] != true {
		t.Fatalf("a relayed claim keeps the original kind and accusation: %v", d)
	}
	// the sockets are closed after the abort frames
	_ = b4.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := b4.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	for _, id := range []int{1, 2, 3} {
		l := m.links[id]
		l.wmu.Lock()
		seq := l.sendSeq
		l.wmu.Unlock()
		if seq != 0 {
			t.Fatalf("link %d was told (skipped, closed or unconnected)", id)
		}
	}
	m2 := l12bMesh(9, 1)
	b := l12bPipe(t, m2, 1)
	m2.Fail(NewMpcNetAbort("timeout", &blamed, 9, "x", nil, nil, nil, nil, nil))
	if d := l12bWantAbortFrame(t, b); d["kind"] != "timeout" || d["relayed"] != nil {
		t.Fatalf("a local failure is not relayed: %v", d)
	}
}

func TestL12bFailWakesAPendingRecv(t *testing.T) {
	m := l12bMesh(1, 0)
	clk := NewMpcManualClock()
	m.clk = clk
	done := make(chan error, 1)
	go func() {
		_, err := m.Recv(0, "r", time.Second)
		done <- err
	}()
	for i := 0; clk.Pending() == 0; i++ {
		if i > 1000 {
			t.Fatal("the receive never waited")
		}
		time.Sleep(5 * time.Millisecond)
	}
	e := m.abort("local", 0, "x")
	m.Fail(e)
	select {
	case err := <-done:
		if err != error(e) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a failure must wake the pending receive")
	}
}

func TestL12bCloseAllAndCloseReleaseEverything(t *testing.T) {
	m := l12bMesh(1, 0)
	b := l12bPipe(t, m, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.listener = ln
	m.closeAll()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("closeAll closes the links: %v", err)
	}
	closed := false
	for i := 0; i < 500 && !closed; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			closed = true
		} else {
			_ = c.Close()
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !closed {
		t.Fatal("closeAll closes the listener")
	}

	m2 := l12bMesh(1, 0, 2)
	b2 := l12bPipe(t, m2, 0)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m2.listener = ln2
	m2.Close()
	_ = b2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := b2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Close closes the links: %v", err)
	}
	if err := ln2.Close(); err == nil {
		t.Fatal("Close closes the listener")
	}
	l12bMesh(1, 0).Close() // no listener, no connection: nothing to close, no panic
}

func TestL12bSanitize(t *testing.T) {
	if got := mpcSanitize("abcdef", 3); got != "abc" {
		t.Fatalf("got %q", got)
	}
	if got := mpcSanitize("abc", 3); got != "abc" {
		t.Fatalf("got %q", got)
	}
	if got := mpcSanitize("a\x01éz", 10); got != "a??z" {
		t.Fatalf("got %q", got)
	}
}
