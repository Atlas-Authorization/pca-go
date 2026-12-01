package pca

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"testing"
)

func TestN1uEatTruthy(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"x", true},
		{float64(0), false}, {float64(1), true}, {float64(5), true}, {math.NaN(), false}, {map[string]any{}, true},
	} {
		if got := eatTruthy(c.v); got != c.want {
			t.Errorf("%v: %v", c.v, got)
		}
	}
}

func TestN1uEatCtEqNonString(t *testing.T) {
	if ok, err := eatCtEq(float64(5), "x"); ok || err == nil || err.Error() != "the first argument must be of type string" {
		t.Fatalf("got %v %v", ok, err)
	}
	if ok, err := eatCtEq("x", "x"); !ok || err != nil {
		t.Fatalf("equal: %v %v", ok, err)
	}
	if s, err := eatLC(float64(5)); s != "" || err == nil || err.Error() != "s.toLowerCase is not a function" {
		t.Fatalf("eatLC: %q %v", s, err)
	}
}

func TestN1uEatIncludesScalars(t *testing.T) {
	if eatIncludes([]any{"a"}, "a", false) {
		t.Error("an absent value never matches")
	}
	if !eatIncludes([]any{true}, true, true) || !eatIncludes([]any{false}, false, true) {
		t.Error("a bool matches the same bool")
	}
	if eatIncludes([]any{true}, false, true) || eatIncludes([]any{false}, true, true) {
		t.Error("a bool never matches the other bool")
	}
	if eatIncludes([]any{false}, "x", true) || eatIncludes([]any{true}, "x", true) {
		t.Error("a bool never matches a non-bool")
	}
}

func TestN1uEatBase36(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 1: "1", 35: "z", 36: "10", -36: "-10"} {
		if got := eatBase36(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

func n1uTolerantReport(n int) []byte {
	b := make([]byte, n)
	binary.LittleEndian.PutUint32(b[0:], 99) // not a known version
	binary.LittleEndian.PutUint32(b[4:], 7)
	b[10] = 0x08 // the debug bit (1<<19) of the policy at offset 8
	if n >= 0x188 {
		binary.LittleEndian.PutUint64(b[0x180:], 0x0102030405060708)
	}
	return b
}

func TestN1uEatParseReportTolerantFieldOffsets(t *testing.T) {
	r := EatParseReportTolerant(n1uTolerantReport(0x187))
	ev, _ := r["evidence"].(map[string]any)
	if r["ok"] != true || ev == nil {
		t.Fatalf("got %v", r)
	}
	if fmt.Sprint(ev["guest_svn"]) != "7" || ev["debug"] != true {
		t.Errorf("guest_svn / debug: %v", ev)
	}
	if _, has := ev["reported_tcb"]; has {
		t.Errorf("reported_tcb needs 8 bytes at 0x180: %v", ev)
	}
	r = EatParseReportTolerant(n1uTolerantReport(0x188))
	ev, _ = r["evidence"].(map[string]any)
	if ev["reported_tcb"] != strconv.FormatUint(0x0102030405060708, 10) {
		t.Errorf("reported_tcb: %v", ev["reported_tcb"])
	}
}

func TestN1uEatBuildArgumentRefusals(t *testing.T) {
	seed := lane1EatSeed(7)
	if tok, err := EatBuild(map[string]any{"issuer": "i"}, seed); tok != "" || err == nil ||
		err.Error() != "buildEAT: nonce (eat_nonce) is required for freshness" {
		t.Errorf("no nonce: %q %v", tok, err)
	}
	base := func(alg any) map[string]any {
		return map[string]any{"issuer": "i", "nonce": "n", "channelId": "c", "now": lane1EatNow, "alg": alg}
	}
	if _, err := EatBuild(base(nil), seed); err != nil {
		t.Errorf("a null alg is the default: %v", err)
	}
	if _, err := EatBuild(base("EdDSA"), seed); err != nil {
		t.Errorf("explicit EdDSA: %v", err)
	}
	if _, err := EatBuild(base("none"), seed); err == nil || err.Error() != "buildEAT: unsupported alg 'none'" {
		t.Errorf("alg none: %v", err)
	}
	if _, err := EatBuild(base(float64(5)), seed); err == nil || err.Error() != "buildEAT: unsupported alg '5'" {
		t.Errorf("numeric alg: %v", err)
	}
	if tok, err := EatBuild(base(nil), lane1EatSeed(7)[:16]); tok != "" || err == nil {
		t.Errorf("a 16-byte seed must be refused: %q %v", tok, err)
	}
}

func TestN1uEatVerifyRefusesAnUnsupportedHeaderAlg(t *testing.T) {
	tok := b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64.EncodeToString([]byte(`{}`)) + "." + b64.EncodeToString(make([]byte, 64))
	if _, err := EatVerify(tok, lane1EatKey(7), nil); err == nil || err.Error() != "EAT invalid: missing or unsupported `alg` header" {
		t.Fatalf("got %v", err)
	}
}
