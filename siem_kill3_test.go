package pca

import (
	"context"
	"testing"
	"time"
)

func TestK3xSiemCefAndEcsRefuseANonObject(t *testing.T) {
	if line, err := SiemToCef("x", SiemSerializeOptions{}); err == nil || line != "" {
		t.Fatalf("cef: %q %v", line, err)
	}
	if m, err := SiemToEcs("x", SiemSerializeOptions{}); err == nil || m != nil {
		t.Fatalf("ecs: %v %v", m, err)
	}
}

// A timeout beyond 1e12 ms is capped, so a huge one never turns into an instant timeout.
func TestK3xSiemHTTPHugeTimeoutIsCapped(t *testing.T) {
	slow := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		time.Sleep(50 * time.Millisecond)
		return SiemFetchResponse{OK: true, Status: 200}, nil
	}
	huge := 1e13
	if res := n2zHTTPSink(slow, &huge).Deliver(n2zEvents); !res.OK {
		t.Fatalf("%+v", res)
	}
}
