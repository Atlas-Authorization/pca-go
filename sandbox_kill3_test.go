package pca

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// sandbox.go VerifyReceiptChain: a null entry is an error, and a signature must be present, a string and accepted.
func TestK6xSandboxVerifyReceiptChain(t *testing.T) {
	if _, err := VerifyReceiptChain([]any{nil}, nil); err == nil || err.Error() != "receipt is null" {
		t.Fatalf("null receipt: %v", err)
	}
	log := NewSandboxReceiptLog(func() float64 { return 1 }, func(d string) string { return "sig-" + d })
	r, err := log.Append("none", map[string]any{"x": "ok"})
	if err != nil {
		t.Fatal(err)
	}
	accept := func(string, any) bool { return true }
	if got, err := VerifyReceiptChain([]any{r}, accept); err != nil || got["ok"] != true {
		t.Fatalf("signed entry: %v %v", got, err)
	}
	if got, _ := VerifyReceiptChain([]any{r}, func(string, any) bool { return false }); got["ok"] != false || got["reason"] != "bad_sig" {
		t.Fatalf("rejected signature: %v", got)
	}
	numeric := map[string]any{}
	for k, v := range r {
		numeric[k] = v
	}
	numeric["sig"] = jsNumber(5)
	if got, _ := VerifyReceiptChain([]any{numeric}, accept); got["ok"] != false || got["reason"] != "bad_sig" {
		t.Fatalf("a non-string signature: %v", got)
	}
	delete(numeric, "sig")
	if got, _ := VerifyReceiptChain([]any{numeric}, accept); got["ok"] != false || got["reason"] != "bad_sig" {
		t.Fatalf("a missing signature: %v", got)
	}
}

// sandbox.go PolicyFromNeeds: a null filesystem entry is refused by name.
func TestK6xSandboxPolicyNullFsEntry(t *testing.T) {
	_, err := PolicyFromNeeds([]any{map[string]any{"fs": []any{nil}}}, nil)
	if err == nil || err.Error() != "fs entry is null" {
		t.Fatalf("%v", err)
	}
}

// sandbox.go sbxIncludes: a value that is neither a list nor a string cannot include anything, and says so.
func TestK6xSandboxIncludesNotAFunction(t *testing.T) {
	in, err := sbxIncludes(5.0, "x")
	if in || err == nil || err.Error() != "includes is not a function" {
		t.Fatalf("%v %v", in, err)
	}
}

// sandbox.go sbxNat: a non-negative safe integer, negative zero excluded.
func TestK6xSandboxNatBounds(t *testing.T) {
	for _, c := range []struct {
		v  float64
		ok bool
	}{{0, true}, {1, true}, {9007199254740991, true}, {9007199254740992, false}, {-1, false}, {math.Copysign(0, -1), false}, {1.5, false}} {
		if _, ok := sbxNat(c.v); ok != c.ok {
			t.Errorf("%v: ok=%v want %v", c.v, ok, c.ok)
		}
	}
}

// sandbox.go NewHandleTable: a nil clock defaults to the wall clock.
func TestK6xSandboxHandleTableDefaultClock(t *testing.T) {
	tb := NewHandleTable("none", NewSandboxReceiptLog(nil, nil), nil, nil)
	if tb.now == nil || tb.now() <= 0 {
		t.Fatal("no default clock")
	}
}

// sandbox.go IsPrivateAddress: a NAT64 address follows its embedded IPv4 only when the 16-bit groups between the prefix and the
// embedded address are all zero; the addresses are assembled from their eight groups.
func TestK6xSandboxNat64Embedded(t *testing.T) {
	addr := func(g ...int) string {
		parts := make([]string, len(g))
		for i, x := range g {
			parts[i] = fmt.Sprintf("%x", x)
		}
		return strings.Join(parts, ":")
	}
	if IsPrivateAddress(addr(0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808)) {
		t.Fatal("NAT64 of a public IPv4 is public")
	}
	if !IsPrivateAddress(addr(0x64, 0xff9b, 0, 0, 0, 0, 0xa00, 1)) {
		t.Fatal("NAT64 of a private IPv4 is private")
	}
	for _, g := range [][]int{
		{0x64, 0xff9b, 1, 0, 0, 0, 0x808, 0x808}, {0x64, 0xff9b, 0, 1, 0, 0, 0x808, 0x808}, {0x64, 0xff9b, 0, 0, 1, 0, 0x808, 0x808},
		{0x64, 0xff9b, 0, 0, 0, 1, 0x808, 0x808}, {0x65, 0xff9b, 0, 0, 0, 0, 0x808, 0x808}, {0x64, 0xff9c, 0, 0, 0, 0, 0x808, 0x808},
	} {
		if !IsPrivateAddress(addr(g...)) {
			t.Errorf("%s is not NAT64 and sits below the global unicast range", addr(g...))
		}
	}
}

// sandbox.go EgressPolicy.Claim: a spent admission does not stop a later matching admission from being used.
func TestK6xSandboxClaimSkipsSpentAdmission(t *testing.T) {
	p := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	egressTestAdmit(t, p, sbxKillEgressTemplate(nil))
	for i := 0; i < 2; i++ {
		if got := p.Claim("GET", "https://example.com/x", nil); got["allow"] != true {
			t.Fatalf("claim %d: %v", i, got)
		}
	}
	if got := p.Claim("GET", "https://example.com/x", nil); got["allow"] != false || got["reason"] != "spent" {
		t.Fatalf("third claim: %v", got)
	}
}
