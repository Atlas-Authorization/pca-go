package pca

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A black-hole pipe that has already fired swallows every later chunk, even one that would fit before AfterBytes.
func TestP4xPipeFiredDropSwallowsLaterChunks(t *testing.T) {
	a := mpcfPipe(MpcWireFault{Kind: "drop", Dir: "c2s", AfterBytes: 10}, "c2s")
	a.p.fired = true
	a.send(bs(1))
	mpcfWrites(t, a.dst)
	b := mpcfPipe(MpcWireFault{Kind: "drop", Dir: "c2s", AfterBytes: 10}, "c2s")
	b.send(bs(1))
	mpcfWrites(t, b.dst, bs(1))
}

// Destroy releases the sink's lock.
func TestP4xConnSinkDestroyReleasesItsLock(t *testing.T) {
	a, _ := lane8TcpPair(t)
	s := &mpcConnSink{c: a}
	s.Destroy()
	if !s.mu.TryLock() {
		t.Fatal("Destroy left the sink locked")
	}
	s.mu.Unlock()
}

// Log releases the proxy's lock.
func TestP4xProxyLogReleasesItsLock(t *testing.T) {
	p, err := NewMpcFaultProxy(0, "127.0.0.1:1", MpcWireFault{Kind: "none"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.logf("x")
	if got := p.Log(); len(got) != 1 || got[0] != "x" {
		t.Fatalf("%v", got)
	}
	if !p.mu.TryLock() {
		t.Fatal("Log left the proxy locked")
	}
	p.mu.Unlock()
}

// A read that returns no bytes with EOF feeds the pipe nothing: a delayed pipe must not arm a second timer that holds the
// half-close back.
func TestP4xPumpEmptyEOFFeedsNoChunk(t *testing.T) {
	a := mpcfPipe(MpcWireFault{Kind: "delay", Dir: "c2s", Delay: 100 * time.Millisecond}, "c2s")
	a.send(bs(9))
	a.clk.Advance(50 * time.Millisecond)
	if err := mpcPump(strings.NewReader(""), a.p); err != nil {
		t.Fatal(err)
	}
	a.clk.Advance(50 * time.Millisecond)
	mpcfWrites(t, a.dst, bs(9))
	if a.dst.ended != 1 {
		t.Fatalf("half-close count %d, want 1", a.dst.ended)
	}
}

type p4xSink struct {
	mpcSink
	n *atomic.Int32
}

func (s p4xSink) Destroy() { s.n.Add(1); s.mpcSink.Destroy() }

// When both directions reach EOF the proxy destroys BOTH of its connection sinks.
func TestP4xProxyDestroysBothSinksAfterBothEnds(t *testing.T) {
	var mu sync.Mutex
	var ns []*atomic.Int32
	old := mpcNewConnSink
	mpcNewConnSink = func(c net.Conn) mpcSink {
		n := new(atomic.Int32)
		mu.Lock()
		ns = append(ns, n)
		mu.Unlock()
		return p4xSink{mpcSink: &mpcConnSink{c: c}, n: n}
	}
	t.Cleanup(func() { mpcNewConnSink = old })
	c, up := n7xProxyPair(t)
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := up.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := len(ns) == 2 && ns[0].Load() >= 1 && ns[1].Load() >= 1
		mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("sinks %d, destroyed counts not both >= 1", len(ns))
}
