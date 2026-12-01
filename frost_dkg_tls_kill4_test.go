package pca

import (
	"errors"
	"net"
	"testing"
	"time"
)

func p1xWaiters(n *TlsDkgNode) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.waiters)
}

func TestP1xTlsDkgListenHostIsHonoured(t *testing.T) {
	ps := l2cParties(t, 2)
	n, err := StartTlsDkgNode(TlsDkgNodeOpts{Self: 1, SessionID: make([]byte, 32), KeyPEM: ps[1].key, CertPEM: ps[1].cert, ListenHost: "0.0.0.0",
		PeerCerts: []TlsDkgPeerCert{{ID: 2, CertPEM: ps[2].cert}}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if ip := n.ln.Addr().(*net.TCPAddr).IP; !ip.IsUnspecified() {
		t.Fatalf("an explicit listen host is used, not loopback: %v", ip)
	}
}

func TestP1xTlsDkgTimeoutNamesOnlyTheMissingPeers(t *testing.T) {
	ps := l2cParties(t, 3)
	n := l2cStart(t, 1, ps, 2, 3)
	l2cDial(t, n, ps[3])
	l2cWaitLink(t, n, 3, true)
	var ce *DkgChannelError
	_, err := n.Connect(nil, 300)
	if !errors.As(err, &ce) || ce.Code != "timeout" || ce.Peer != 2 || ce.Detail != "no authenticated link to 2" {
		t.Fatalf("%v", err)
	}
}

func TestP1xTlsDkgTimeoutPeerIDsAreDecimal(t *testing.T) {
	ps := l2cParties(t, 10)
	n := l2cStart(t, 1, ps, 9, 10)
	var ce *DkgChannelError
	_, err := n.Connect(nil, 300)
	if !errors.As(err, &ce) || ce.Peer != 9 || ce.Detail != "no authenticated link to 9,10" {
		t.Fatalf("%v", err)
	}
}

func TestP1xTlsDkgConnectLeavesNoWaiter(t *testing.T) {
	ps := l2cParties(t, 3)
	// every link is up before Connect starts
	n := l2cStart(t, 1, ps, 2)
	l2cDial(t, n, ps[2])
	l2cWaitLink(t, n, 2, true)
	if _, err := n.Connect(nil, 5000); err != nil {
		t.Fatal(err)
	}
	if w := p1xWaiters(n); w != 0 {
		t.Fatalf("after an immediate connect: %d waiters", w)
	}
	// the link arrives while Connect waits
	m := l2cStart(t, 1, ps, 3)
	done := make(chan error, 1)
	go func() {
		_, err := m.Connect(nil, 20000)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	l2cDial(t, m, ps[3])
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Connect did not return once the link arrived")
	}
	if w := p1xWaiters(m); w != 0 {
		t.Fatalf("after a woken connect: %d waiters", w)
	}
	// the wait times out
	q := l2cStart(t, 1, ps, 2)
	if _, err := q.Connect(nil, 200); err == nil {
		t.Fatal("no link, no channel")
	}
	if w := p1xWaiters(q); w != 0 {
		t.Fatalf("after a timed-out connect: %d waiters", w)
	}
}

func TestP1xTlsDkgPeerGoneEndsAPendingCollect(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	c := l2cDial(t, n, ps[2])
	l2cWaitLink(t, n, 2, true)
	type res struct {
		err error
		d   time.Duration
	}
	out := make(chan res, 1)
	start := time.Now()
	go func() {
		_, err := n.inbox.Collect("k", []int64{2}, 30000)
		out <- res{err, time.Since(start)}
	}()
	time.Sleep(200 * time.Millisecond)
	_ = c.Close()
	select {
	case r := <-out:
		var ce *DkgChannelError
		if !errors.As(r.err, &ce) || ce.Code != "closed" || !ce.HasPeer || ce.Peer != 2 {
			t.Fatalf("a collect waiting on a peer whose link ended fails closed: %v", r.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the pending collect was not told the peer is gone")
	}
}

func TestP1xTlsDkgSendValidatesPeerAndBody(t *testing.T) {
	ps := l2cParties(t, 3)
	n := l2cStart(t, 1, ps, 2, 3)
	ch := &tlsDkgChannel{n: n}
	var ce *DkgChannelError
	if err := ch.Send(9, "k", nil); !errors.As(err, &ce) || ce.Code != "identity" || ce.Peer != 9 {
		t.Fatalf("an unknown peer: %v", err)
	}
	if err := ch.Send(2, "k", nil); !errors.As(err, &ce) || ce.Code != "closed" || ce.Peer != 2 {
		t.Fatalf("a known peer with no link: %v", err)
	}
	l2cDial(t, n, ps[2])
	l2cWaitLink(t, n, 2, true)
	if err := ch.Send(2, "k", nil); err != nil {
		t.Fatalf("a known linked peer: %v", err)
	}
	if err := ch.Send(2, "k", make(chan int)); err == nil {
		t.Fatal("a body with no encoding is refused, not sent")
	}
}

// The dialler abandons a silent server's handshake; without its deadline it would wait for the full read timeout.
func TestP1xTlsDkgDialHandshakeIsAbandoned(t *testing.T) {
	ps := l2cParties(t, 2)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n := l2cStart(t, 2, ps, 1)
	go func() {
		_, _ = n.Connect([]TlsDkgAddress{{ID: 1, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}}, 40000)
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
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("the handshake was never abandoned: %v", d)
	}
}
