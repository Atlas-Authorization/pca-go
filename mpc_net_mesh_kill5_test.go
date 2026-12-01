package pca

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// p7xBounded fails the test when fn does not return: a lock left held by the code under test would otherwise hang the suite.
func p7xBounded(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return: the mesh lock was left held", what)
	}
}

func p7xWaitEventBounded(t *testing.T, m *MpcMesh, want string) {
	t.Helper()
	for i := 0; i < 500; i++ {
		var evs []string
		p7xBounded(t, "Events", func() { evs = m.Events() })
		for _, e := range evs {
			if strings.HasPrefix(e, want) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event starting %q", want)
}

func TestP7xRejectedIncomingConnectionReleasesTheLock(t *testing.T) {
	g := mpcmSetup(t, 3)
	m0 := g.mesh(t, 0, nil, func(c *MpcMeshConfig) { c.LinkTo = []int{1} })
	go m0.acceptLoop(g.lns[0])
	mpcmRaw(t, g, 2, 0)
	p7xWaitEventBounded(t, m0, "rejected incoming connection (fp=")
	p7xBounded(t, "Failed", func() { _ = m0.Failed() })
}

func TestP7xDuplicateIncomingConnectionIsNotedAndClosed(t *testing.T) {
	g := mpcmSetup(t, 2)
	m0 := g.mesh(t, 0, nil, nil)
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	m0.mu.Lock()
	m0.links[1].conn = a
	m0.mu.Unlock()
	go m0.acceptLoop(g.lns[0])
	c := mpcmRaw(t, g, 1, 0)
	p7xWaitEventBounded(t, m0, "duplicate connection from node 1")
	p7xBounded(t, "Failed", func() { _ = m0.Failed() })
	p7xReadsToTheEnd(t, c)
}

type p7xErrConn struct {
	net.Conn
	err error
}

func (c *p7xErrConn) Read(b []byte) (int, error) { return 0, c.err }

func TestP7xHandshakeErrorTextIsClippedToOneHundredTwenty(t *testing.T) {
	keys, certs := l12bIdent(t, 1)
	m, err := NewMpcMesh(MpcMeshConfig{SelfID: 0, Nodes: []MpcNodeAddr{{ID: 0, CertPEM: certs[0]}}, KeyPEM: keys[0], CertPEM: certs[0], SessionID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	m.onIncoming(&p7xErrConn{Conn: a, err: errors.New(strings.Repeat("e", 400))})
	ev := m.Events()
	if len(ev) != 1 || ev[0] != "tlsClientError: "+strings.Repeat("e", 120) {
		t.Fatalf("events: %q", ev)
	}
}

func TestP7xDialRetryIsSpacedOut(t *testing.T) {
	g := mpcmSetup(t, 2)
	var attempts int32
	go func() {
		for {
			c, err := g.lns[0].Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&attempts, 1)
			_ = c.Close()
		}
	}()
	m1 := g.mesh(t, 1, nil, nil)
	m1.dial(0, time.Now().Add(time.Second))
	// every retry waits at least 150ms, so one second holds at most seven attempts
	if n := atomic.LoadInt32(&attempts); n < 1 || n > 8 {
		t.Fatalf("attempts in one second: %d", n)
	}
}

func TestP7xDialOnceHandshakeWaitsFiveSeconds(t *testing.T) {
	g := mpcmSetup(t, 2)
	m1 := g.mesh(t, 1, nil, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	acc := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acc <- c
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case c := <-acc:
			held = append(held, c)
		default:
		}
		for _, c := range held {
			_ = c.Close()
		}
	})
	start := time.Now()
	if m1.dialOnce(0, &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, CertPEM: g.certs[0]}) {
		t.Fatal("a silent peer is retried")
	}
	if el := time.Since(start); el < 5*time.Second {
		t.Fatalf("the handshake gave up after %v", el)
	}
}

func TestP7xDialOnceFailsOnAnotherPinnedIdentity(t *testing.T) {
	g := mpcmSetup(t, 3)
	m0 := g.mesh(t, 0, nil, nil)
	go m0.acceptLoop(g.lns[0])
	m1 := g.mesh(t, 1, nil, nil)
	node := &MpcNodeAddr{ID: 0, Host: "127.0.0.1", Port: g.nodes[0].Port, CertPEM: g.certs[2]}
	if !m1.dialOnce(0, node) {
		t.Fatal("an identity mismatch is final, no retry")
	}
	f := m1.Failed()
	if f == nil || f.Error() != "[identity] blamed=0 reporter=1: dial: peer certificate is not the pinned identity of node 0" {
		t.Fatalf("failure: %v", f)
	}
}

type p7xZeroConn struct {
	net.Conn
	reads   int32
	entered chan struct{}
	release chan struct{}
}

func (c *p7xZeroConn) Read(b []byte) (int, error) {
	switch atomic.AddInt32(&c.reads, 1) {
	case 1:
		return 0, nil
	case 2:
		close(c.entered)
		<-c.release
	}
	return 0, io.EOF
}

func TestP7xAnEmptyReadDeliversNothing(t *testing.T) {
	m := l12bMesh(1, 0)
	zc := &p7xZeroConn{entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(zc.release) })
	m.mu.Lock()
	ch := m.wake
	m.mu.Unlock()
	go m.readLoop(m.links[0], zc)
	select {
	case <-zc.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the read loop never read again")
	}
	select {
	case <-ch:
		t.Fatal("a read of zero bytes was delivered as data")
	default:
	}
}

func p7xReadAbort(c net.Conn) chan map[string]any {
	ch := make(chan map[string]any, 1)
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var sp MpcFrameSplitter
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				bodies, e := sp.Push(buf[:n])
				if e == nil && len(bodies) > 0 {
					f := MpcParseFrame(bodies[0])
					if f != nil && f["ty"] == "abort" {
						d, _ := f["d"].(map[string]any)
						ch <- d
						return
					}
					ch <- nil
					return
				}
			}
			if err != nil {
				ch <- nil
				return
			}
		}
	}()
	return ch
}

// Every failure is told to every open link, including the link that caused it and links with unusual ids: the skip id is -1, "nobody".
func TestP7xEveryFailureTellsEveryOpenLink(t *testing.T) {
	msgFrame := func(t *testing.T, seq int, rd string) []byte { return l12bRaw(t, seq, "msg", rd, "x") }
	type tc struct {
		name, kind, want string
		arm              func(t *testing.T, m *MpcMesh) func()
	}
	data := func(chunk func(t *testing.T) []byte, prep func(m *MpcMesh)) func(t *testing.T, m *MpcMesh) func() {
		return func(t *testing.T, m *MpcMesh) func() {
			if prep != nil {
				prep(m)
			}
			c := chunk(t)
			return func() { m.onData(m.links[0], c) }
		}
	}
	cases := []tc{
		{"version", "version", "[version] blamed=0 reporter=5: peer 0 speaks wire version 3, this node speaks 2; upgrade both peers",
			data(func(t *testing.T) []byte {
				raw, err := MpcEncodeFrame(3, "msg", "s", 0, "r", "x")
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}, nil)},
		{"malformed", "malformed", "[malformed] blamed=0 reporter=5: undecodable or ill-shaped frame",
			data(func(t *testing.T) []byte { return []byte{0, 0, 0, 1, 'x'} }, nil)},
		{"out-of-order", "out-of-order", "[out-of-order] blamed=0 reporter=5: expected seq 0, got 5 (round r)",
			data(func(t *testing.T) []byte { return msgFrame(t, 5, "r") }, func(m *MpcMesh) { m.links[0].helloSeen = true })},
		{"duplicate", "duplicate", "[duplicate] blamed=0 reporter=5: expected seq 3, got 1 (round r)",
			data(func(t *testing.T) []byte { return msgFrame(t, 1, "r") }, func(m *MpcMesh) { m.links[0].helloSeen, m.links[0].recvSeq = true, 3 })},
		{"identity", "identity", "[identity] blamed=0 reporter=5: hello claims id 9 on the link pinned to 0",
			data(func(t *testing.T) []byte { return l12bRaw(t, 0, "hello", "hello", map[string]any{"id": 9}) }, nil)},
		{"data-before-hello", "malformed", "[malformed] blamed=0 reporter=5: data before hello",
			data(func(t *testing.T) []byte { return msgFrame(t, 0, "r") }, nil)},
		{"flood", "flood", "[flood] blamed=0 reporter=5: peer 0 queued more than the inbox cap allows",
			data(func(t *testing.T) []byte { return append(msgFrame(t, 0, "r"), msgFrame(t, 1, "r")...) },
				func(m *MpcMesh) { m.links[0].helloSeen, m.maxFrm = true, 1 })},
		{"wrong-round", "wrong-round", "[wrong-round] blamed=1 reporter=5: expected round 'r', got 'x'", func(t *testing.T, m *MpcMesh) func() {
			m.links[1].inbox = []mpcInboxItem{{f: map[string]any{"rd": "x", "d": "v"}, size: 3}}
			return func() { _, _ = m.Recv(1, "r", 0) }
		}},
		{"disconnect", "disconnect", "[disconnect] blamed=1 reporter=5: link to 1 closed while awaiting 'r'", func(t *testing.T, m *MpcMesh) func() {
			m.links[1].closed = true
			return func() { _, _ = m.Recv(1, "r", 0) }
		}},
		{"fail", "identity", "[identity] blamed=1 reporter=5: x", func(t *testing.T, m *MpcMesh) func() {
			return func() { m.Fail(m.abort("identity", 1, "x")) }
		}},
	}
	for _, c := range cases {
		m := l12bMesh(5, 0, 1)
		m.links[-2] = &mpcLink{id: -2}
		told := []int{0, -2}
		var reads []chan map[string]any
		for _, id := range told {
			reads = append(reads, p7xReadAbort(l12bPipe(t, m, id)))
		}
		trigger := c.arm(t, m)
		trigger()
		f := m.Failed()
		if f == nil || f.Kind != c.kind || f.Error() != c.want {
			t.Fatalf("%s: failure %v", c.name, f)
		}
		for i, r := range reads {
			if d := <-r; d == nil || d["kind"] != c.kind {
				t.Fatalf("%s: link %d was not told: %v", c.name, told[i], d)
			}
		}
	}
}

func TestP7xAbortDeferralFollowsTheSwitch(t *testing.T) {
	abort := l12bRaw(t, 0, "abort", "abort", map[string]any{"kind": "timeout"})
	m := l12bMesh(1, 0)
	l := m.links[0]
	l.helloSeen = true
	m.onData(l, abort)
	if f := m.Failed(); f == nil || f.Kind != "peer-abort" || len(l.inbox) != 0 {
		t.Fatalf("an abort takes effect on arrival: %v %d", f, len(l.inbox))
	}
	m = l12bMesh(1, 0)
	l = m.links[0]
	l.helloSeen = true
	m.SetDeferAborts(true)
	m.onData(l, abort)
	if m.Failed() != nil || len(l.inbox) != 1 || l.inbox[0].abort == nil {
		t.Fatalf("a deferred abort is queued: %v %+v", m.Failed(), l.inbox)
	}
}

func TestP7xFailureForwardsTheClaimAndClipsTheDetail(t *testing.T) {
	arm := func() (*MpcMesh, net.Conn) {
		m := l12bMesh(2, 0, 1)
		return m, l12bPipe(t, m, 1)
	}
	m, b := arm()
	claim := m.parseAbortClaim(m.links[0], map[string]any{"kind": "timeout", "blamed": float64(1), "detail": "why", "relayed": true})
	if claim.Error() != "[peer-abort] blamed=none reporter=2: peer 0 relayed an abort (timeout, accuses 1, unverified) why" || claim.Blamed != nil || claim.Reason == nil {
		t.Fatalf("relayed claim: %v", claim)
	}
	m.mu.Lock()
	m.failLocked(claim, 0)
	m.mu.Unlock()
	d := l12bWantAbortFrame(t, b)
	if d["kind"] != "timeout" || d["relayed"] != true || d["blamed"] == nil || d["detail"] != claim.Error() {
		t.Fatalf("forwarded relayed claim: %v", d)
	}
	// a claim naming no kind and no node is forwarded as such
	m, b = arm()
	claim = m.parseAbortClaim(m.links[0], map[string]any{})
	m.mu.Lock()
	m.failLocked(claim, 0)
	m.mu.Unlock()
	d = l12bWantAbortFrame(t, b)
	if d["kind"] != "peer-abort" || d["blamed"] != nil || d["relayed"] != true {
		t.Fatalf("forwarded bare claim: %v", d)
	}
	// an ordinary failure names its culprit, is not marked relayed and has its detail clipped to 200
	m, b = arm()
	m.mu.Lock()
	m.failLocked(m.abort("identity", 1, strings.Repeat("a", 400)), -1)
	m.mu.Unlock()
	d = l12bWantAbortFrame(t, b)
	det, _ := d["detail"].(string)
	if d["kind"] != "identity" || d["blamed"] == nil || d["relayed"] != nil || len(det) != 200 {
		t.Fatalf("forwarded failure: %v", d)
	}
}

func TestP7xAbortClaimDetailIsClippedToOneHundredTwenty(t *testing.T) {
	m := l12bMesh(1, 0)
	c := m.parseAbortClaim(m.links[0], map[string]any{"detail": strings.Repeat("a", 300)})
	if c.Error() != "[peer-abort] blamed=0 reporter=1: peer 0 reported an abort (unspecified, accuses no one, unverified) "+strings.Repeat("a", 120) {
		t.Fatalf("claim: %v", c)
	}
}

func TestP7xOnClosedNotesOnceAndClipsTheReason(t *testing.T) {
	m := l12bMesh(0, 1)
	l := m.links[1]
	m.onClosed(l, strings.Repeat("a", 300))
	m.onClosed(l, "again")
	ev := m.Events()
	if len(ev) != 1 || ev[0] != "link 1 closed before hello: "+strings.Repeat("a", 120) {
		t.Fatalf("events: %q", ev)
	}
}

type p7xSinkFrames chan map[string]any

func p7xSink(c net.Conn) p7xSinkFrames {
	ch := make(p7xSinkFrames, 64)
	go func() {
		defer close(ch)
		var sp MpcFrameSplitter
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				bodies, e := sp.Push(buf[:n])
				if e != nil {
					return
				}
				for _, b := range bodies {
					if f := MpcParseFrame(b); f != nil {
						ch <- f
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

// rounds reads frames until the one of round until (or the stream ends) and returns every round seen.
func (s p7xSinkFrames) rounds(t *testing.T, until string) []string {
	t.Helper()
	var out []string
	for {
		select {
		case f, ok := <-s:
			if !ok {
				return out
			}
			rd, _ := f["rd"].(string)
			out = append(out, rd)
			if rd == until {
				return out
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no frame of round %q: %q", until, out)
		}
	}
}

func p7xWantRounds(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("rounds %q, want %q", got, want)
	}
}

func TestP7xSendAndBroadcastTargets(t *testing.T) {
	m := l12bMesh(0, 1, 2)
	s1, s2 := p7xSink(l12bPipe(t, m, 1)), p7xSink(l12bPipe(t, m, 2))
	if err := m.Send(9, "r", "x"); err == nil || err.Error() != "mesh: no link to 9" {
		t.Fatalf("send to a node without a link: %v", err)
	}
	if err := m.Broadcast("r", "x", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Broadcast("r2", "y", []int{2}); err != nil {
		t.Fatal(err)
	}
	if err := m.Send(1, "end", "z"); err != nil {
		t.Fatal(err)
	}
	if err := m.Send(2, "end", "z"); err != nil {
		t.Fatal(err)
	}
	p7xWantRounds(t, s1.rounds(t, "end"), "r", "end")
	p7xWantRounds(t, s2.rounds(t, "end"), "r", "r2", "end")
}

func TestP7xSendIsRefusedAfterAFailureAndSendsNothing(t *testing.T) {
	m := l12bMesh(0, 1)
	s1 := p7xSink(l12bPipe(t, m, 1))
	m.Fail(m.abort("identity", 1, "x"))
	if err := m.Send(1, "late", "x"); err == nil {
		t.Fatal("send after a failure must be refused")
	}
	// the link closes after the failure is flushed: only the abort frame was ever written
	p7xWantRounds(t, s1.rounds(t, "never"), "abort")
}

func p7xEOFAt(c net.Conn) chan time.Time {
	ch := make(chan time.Time, 1)
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, c); err != nil {
			ch <- time.Time{}
			return
		}
		ch <- time.Now()
	}()
	return ch
}

func TestP7xFailureClosesTheLinksAfterTheGracePeriod(t *testing.T) {
	m := l12bMesh(5, 0)
	b0 := l12bPipe(t, m, 0)
	eof := p7xEOFAt(b0)
	start := time.Now()
	m.Fail(m.abort("identity", 0, "x"))
	end := <-eof
	if end.IsZero() {
		t.Fatal("the link was never closed")
	}
	// 50ms for the abort to flush, then the close is deferred by another 100ms
	if el := end.Sub(start); el < 150*time.Millisecond {
		t.Fatalf("the link closed after %v", el)
	}
}

func TestP7xFinishFlushesThenClosesEveryLinkWithAConnection(t *testing.T) {
	m := l12bMesh(1, 0, 2)
	b0 := l12bPipe(t, m, 0)
	eof := p7xEOFAt(b0)
	start := time.Now()
	m.Finish()
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Fatalf("Finish returned after %v", el)
	}
	end := <-eof
	if end.IsZero() {
		t.Fatal("Finish never closed the link")
	}
	if el := end.Sub(start); el < 200*time.Millisecond {
		t.Fatalf("the link closed after %v", el)
	}
}

func TestP7xFinishClosesTheListener(t *testing.T) {
	keys, certs := l12bIdent(t, 1)
	m, err := NewMpcMesh(MpcMeshConfig{SelfID: 0, Nodes: []MpcNodeAddr{{ID: 0, Host: "127.0.0.1", Port: 0, CertPEM: certs[0]}}, KeyPEM: keys[0], CertPEM: certs[0],
		SessionID: "s", ListenHost: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	if err := m.Connect(); err != nil {
		t.Fatal(err)
	}
	addr := m.listener.Addr().String()
	m.Finish()
	for i := 0; i < 300; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		_ = c.Close()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the listener is still accepting after Finish")
}
