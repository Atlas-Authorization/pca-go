package pca

import (
	"strings"
	"testing"
	"time"
)

// A negative skew is zero: a clock one millisecond before notBefore is outside the window.
func TestP6xVerifyX5cChainNegativeSkewIsZero(t *testing.T) {
	nb := time.Now().Add(-time.Hour).Truncate(time.Second)
	b64, pemText := avkSelfSigned(t, nb, nb.Add(2*time.Hour))
	r := VerifyX5cChain([]any{b64}, []string{pemText}, nil, nb.UnixMilli()-1, -5)
	if r.Ok || !strings.Contains(r.Reason, "outside its validity window") {
		t.Fatalf("%+v", r)
	}
	if r = VerifyX5cChain([]any{b64}, []string{pemText}, nil, nb.UnixMilli(), -5); !r.Ok {
		t.Fatalf("control: %+v", r)
	}
}
