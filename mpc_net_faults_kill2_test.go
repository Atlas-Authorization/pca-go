package pca

import (
	"net"
	"strconv"
	"testing"
)

func n7xProxyPair(t *testing.T) (client, upstream net.Conn) {
	t.Helper()
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	p, err := NewMpcFaultProxy(0, srv.Addr().String(), MpcWireFault{Kind: "none"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p.Port())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	up, err := srv.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	return c, up
}

// The end of one direction half-closes the other side: the upstream reads EOF.
func TestN7xFaultProxyClientEndReachesTheUpstream(t *testing.T) {
	c, up := n7xProxyPair(t)
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := lane8ReadOutcome(up); err == nil || lane8IsTimeout(err) {
		t.Errorf("the upstream sees the end of the client's stream: %v", err)
	}
}

// A reset of the client side tears the upstream side down at once.
func TestN7xFaultProxyClientResetClosesTheUpstream(t *testing.T) {
	c, up := n7xProxyPair(t)
	_ = c.(*net.TCPConn).SetLinger(0)
	c.Close()
	if err := lane8ReadOutcome(up); err == nil || lane8IsTimeout(err) {
		t.Errorf("a reset client tears the upstream down: %v", err)
	}
}
