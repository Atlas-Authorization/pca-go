package pca

import (
	"io"
	"net"
	"testing"
	"time"
)

func k8xExpectClosedPeer(t *testing.T, peer net.Conn) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the connection must have been closed, read gave %v", err)
	}
}

func k8xExpectUnlocked(t *testing.T, n *TlsDkgNode) {
	t.Helper()
	if !n.mu.TryLock() {
		t.Fatal("attach left the node's mutex locked")
	}
	n.mu.Unlock()
}

func TestTlsDkgK8xPinCheckRefusesAnEmptyChain(t *testing.T) {
	n := &TlsDkgNode{}
	if err := n.pinCheck(nil, nil); err == nil || err.Error() != "no certificate" {
		t.Fatalf("%v", err)
	}
}

func TestTlsDkgK8xAttachToAClosedNodeClosesAndUnlocks(t *testing.T) {
	n := &TlsDkgNode{closed: true, links: map[int64]*tlsDkgLink{}}
	a, b := net.Pipe()
	defer b.Close()
	n.attach(5, a)
	k8xExpectClosedPeer(t, b)
	k8xExpectUnlocked(t, n)
}

func TestTlsDkgK8xAttachDuplicateLinkClosesAndUnlocks(t *testing.T) {
	n := &TlsDkgNode{links: map[int64]*tlsDkgLink{5: {}}}
	a, b := net.Pipe()
	defer b.Close()
	n.attach(5, a)
	k8xExpectClosedPeer(t, b)
	k8xExpectUnlocked(t, n)
	if len(n.links) != 1 {
		t.Fatalf("the existing link is kept: %d", len(n.links))
	}
}

func TestTlsDkgK8xCloseEndsThePendingCollect(t *testing.T) {
	ps := l2cParties(t, 2)
	n := l2cStart(t, 1, ps, 2)
	done := make(chan error, 1)
	go func() {
		_, err := n.inbox.Collect("k", []int64{2}, 30000)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a collect missing its message must fail once the node is closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close must end the inbox so a pending Collect returns")
	}
}
