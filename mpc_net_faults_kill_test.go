package pca

import (
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func lane8IsTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func lane8TcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { a.Close(); r.c.Close() })
	return a, r.c
}

func lane8ReadOutcome(c net.Conn) error {
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err
}

func TestLane8TamperIgnoresFramesTooShortToParse(t *testing.T) {
	raw := []byte{1, 2}
	out := MpcTamperFor(MpcFrameFault{Kind: "drop", Round: "mul0"})(1, raw)
	if len(out) != 1 || !reflect.DeepEqual(out[0], raw) {
		t.Fatalf("%v", out)
	}
}

func TestLane8PipeDelayOfOneNanosecondIsNotTheDefault(t *testing.T) {
	a := mpcfPipe(MpcWireFault{Kind: "delay", Dir: "c2s", Delay: 1}, "c2s")
	a.send(bs(9))
	a.clk.Advance(1)
	mpcfWrites(t, a.dst, bs(9))
}

func TestLane8PipeReorderReleasesTheHeldChunkOnce(t *testing.T) {
	ro := mpcfPipe(MpcWireFault{Kind: "reorder", Dir: "c2s", AfterBytes: 1}, "c2s")
	ro.send(bs(0), bs(1, 2), bs(3, 4))
	mpcfWrites(t, ro.dst, bs(0), bs(3, 4), bs(1, 2))
	ro.p.onEnd()
	mpcfWrites(t, ro.dst, bs(0), bs(3, 4), bs(1, 2))
}

func TestLane8ConnSinkEndHalfClosesAndDestroyCloses(t *testing.T) {
	a, b := lane8TcpPair(t)
	s := &mpcConnSink{c: a}
	s.End()
	if err := lane8ReadOutcome(b); lane8IsTimeout(err) || err == nil {
		t.Errorf("End half-closes the connection so the peer reads EOF: %v", err)
	}
	if s.Destroyed() {
		t.Error("End does not destroy")
	}
	c, d := lane8TcpPair(t)
	s2 := &mpcConnSink{c: c}
	s2.Destroy()
	if !s2.Destroyed() {
		t.Error("Destroy marks the sink destroyed")
	}
	if err := lane8ReadOutcome(d); lane8IsTimeout(err) || err == nil {
		t.Errorf("Destroy closes the connection: %v", err)
	}
}

func TestLane8FaultProxyClosesTheClientWhenTheTargetIsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := ln.Addr().String()
	ln.Close()
	p, err := NewMpcFaultProxy(0, target, MpcWireFault{Kind: "none"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := lane8ReadOutcome(c); err == nil || lane8IsTimeout(err) {
		t.Errorf("the client of an unreachable target is closed: %v", err)
	}
}

func TestLane8FaultProxyResetOfOneSideClosesTheOther(t *testing.T) {
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	p, err := NewMpcFaultProxy(0, srv.Addr().String(), MpcWireFault{Kind: "none"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	up, err := srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = up.(*net.TCPConn).SetLinger(0)
	up.Close() // a reset, not an orderly close
	if err := lane8ReadOutcome(c); err == nil || lane8IsTimeout(err) {
		t.Errorf("a reset upstream tears the client side down: %v", err)
	}
}
