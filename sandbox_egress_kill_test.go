package pca

import (
	"testing"
	"time"
)

func TestL4EgressProxyDefaults(t *testing.T) {
	pol := NewEgressPolicy(func() float64 { return 1 })
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	for _, size := range []int64{0, -1} {
		px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, MaxBodyBytes: size, UpstreamTimeout: time.Duration(size)})
		if err != nil {
			t.Fatal(err)
		}
		if px.o.RuntimeClass != "egress_default_deny" || px.o.MaxBodyBytes != 1<<20 || px.o.UpstreamTimeout != 10*time.Second {
			t.Fatalf("size %d: %+v", size, px.o)
		}
	}
	px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, RuntimeClass: "rc", MaxBodyBytes: 1, UpstreamTimeout: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	if px.o.RuntimeClass != "rc" || px.o.MaxBodyBytes != 1 || px.o.UpstreamTimeout != time.Nanosecond {
		t.Fatalf("explicit options are kept: %+v", px.o)
	}
	if px.transport.ResponseHeaderTimeout != time.Nanosecond || px.transport.TLSHandshakeTimeout != time.Nanosecond {
		t.Fatal("the upstream timeout reaches the transport")
	}
}
