package pca

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"math/big"
	"strings"
	"testing"
)

const lane1EatNow = float64(1700000000000)

func lane1EatSeed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func lane1EatKey(b byte) *JOSEKey {
	pub := ed25519.NewKeyFromSeed(lane1EatSeed(b)).Public().(ed25519.PublicKey)
	return &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: pub}
}

func lane1EatTok(t *testing.T, extra map[string]any) string {
	t.Helper()
	args := map[string]any{"issuer": "iss", "nonce": "n1", "channelId": "chan", "now": lane1EatNow}
	for k, v := range extra {
		args[k] = v
	}
	tok, err := EatBuild(args, lane1EatSeed(7))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestLane1EatIncludes(t *testing.T) {
	if !eatIncludes([]any{nil}, nil, true) {
		t.Error("a null element matches null")
	}
	if eatIncludes([]any{map[string]any{}}, float64(0), true) {
		t.Error("a non-scalar element never matches a number")
	}
	if eatIncludes([]any{float64(0)}, "x", true) {
		t.Error("a number never matches a non-number")
	}
	if eatIncludes([]any{float64(1)}, float64(2), true) || !eatIncludes([]any{float64(1)}, float64(1), true) {
		t.Error("numbers match by value")
	}
}

func TestLane1EatStringifyPropagatesErrors(t *testing.T) {
	bad := make(chan int)
	for name, v := range map[string]any{
		"ordered": eatOrdered{{"a", bad}},
		"map":     map[string]any{"a": bad},
		"list":    []any{bad},
	} {
		var sb strings.Builder
		if err := eatStringify(&sb, v); err == nil {
			t.Errorf("%s: an unserializable member is an error", name)
		}
	}
}

func TestLane1EatParseReportTolerantShortMeasurement(t *testing.T) {
	r := EatParseReportTolerant(make([]byte, 191))
	if r["ok"] != false {
		t.Fatalf("one byte short of the launch measurement is not ok: %v", r)
	}
	notes := r["notes"].([]any)
	if notes[len(notes)-1] != "buffer too short to read the launch measurement" {
		t.Errorf("notes: %v", notes)
	}
	if r := EatParseReportTolerant(make([]byte, 192)); r["ok"] != true {
		t.Errorf("a buffer that holds the measurement is ok: %v", r)
	}
}

func TestLane1EatBuildChannelRefusals(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"issuer": "i", "nonce": "n", "now": lane1EatNow}
	}
	a := base()
	a["channelId"] = nil
	a["channelBinding"] = map[string]any{"tls_exporter": "x"}
	if _, err := EatBuild(a, lane1EatSeed(7)); err != nil {
		t.Errorf("a null channelId is ignored: %v", err)
	}
	b := base()
	b["channelId"] = ""
	tok, err := EatBuild(b, lane1EatSeed(7))
	if err == nil || tok != "" {
		t.Errorf("an empty channelId is refused with no token: %q %v", tok, err)
	}
	c := base()
	c["channelId"] = "chan"
	c["ueid"] = make(chan int)
	if tok, err := EatBuild(c, lane1EatSeed(7)); err == nil || tok != "" {
		t.Errorf("an unserializable claim is refused: %q %v", tok, err)
	}
}

func TestLane1EatVerifyClaimParsing(t *testing.T) {
	key := lane1EatKey(7)
	tok := lane1EatTok(t, map[string]any{"sevsnp": map[string]any{"version": float64(3)}})
	cl, err := EatVerify(tok, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := cl["sevsnp"]; has {
		t.Error("a sevsnp claim without a measurement string is dropped")
	}
	tok = lane1EatTok(t, map[string]any{"sevsnp": map[string]any{"version": float64(3), "measurement": "ab", "reported_tcb": float64(5)}})
	cl, err = EatVerify(tok, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	sev, _ := cl["sevsnp"].(map[string]any)
	if f, ok := jsNum(sev["reported_tcb"]); !ok || f != 5 {
		t.Errorf("a numeric reported_tcb is kept: %v", sev)
	}
}

func TestLane1EatVerifyOptions(t *testing.T) {
	key := lane1EatKey(7)
	tok := lane1EatTok(t, nil)
	if _, err := EatVerify(tok, key, map[string]any{"algorithms": []any(nil)}); err == nil || err.Error() != "EAT invalid: alg EdDSA not in the allowed set" {
		t.Errorf("an empty allowed list admits nothing: %v", err)
	}
	if _, err := EatVerify(tok, key, map[string]any{"typ": nil}); err != nil {
		t.Errorf("a null typ option means the default: %v", err)
	}
	if _, err := EatVerify(tok, lane1EatKey(8), nil); err == nil || err.Error() != "EAT invalid: signature does not verify" {
		t.Errorf("a wrong key does not verify: %v", err)
	}
	if _, err := EatVerify(tok, nil, nil); err == nil || err.Error() != "EAT invalid: signature does not verify" {
		t.Errorf("no key does not verify: %v", err)
	}
}

func TestLane1EatChannelBindingNonStringClaims(t *testing.T) {
	_, err := EatVerifyChannelBinding(map[string]any{"cnf": map[string]any{"tls_exporter": float64(5)}}, map[string]any{"channelId": "c"})
	if err == nil {
		t.Error("a non-string tls_exporter claim is an error")
	}
	_, err = EatVerifyChannelBinding(map[string]any{"cnf": map[string]any{"jkt": float64(5)}}, map[string]any{"expectedCnf": map[string]any{"jkt": "x"}})
	if err == nil {
		t.Error("a non-string jkt claim is an error")
	}
}

func TestLane1EatPackTcb(t *testing.T) {
	if p := eatPackTcb("10"); p == nil || p.Cmp(big.NewInt(10)) != 0 {
		t.Errorf("a digit string is read in base 10: %v", p)
	}
	if p := eatPackTcb(float64(3.7)); p == nil || p.Cmp(big.NewInt(3)) != 0 {
		t.Errorf("a number is floored: %v", p)
	}
	for name, v := range map[string]any{
		"nan": math.NaN(), "negative": float64(-1), "inf": math.Inf(1), "neginf": math.Inf(-1),
		"bool": true, "list": []any{}, "null": nil,
		"component string": map[string]any{"tee": "a"}, "component nan": map[string]any{"tee": math.NaN()},
		"component inf": map[string]any{"tee": math.Inf(1)}, "component fraction": map[string]any{"tee": 1.5},
		"component negzero": map[string]any{"tee": math.Copysign(0, -1)}, "component negative": map[string]any{"tee": float64(-1)},
		"component 256": map[string]any{"tee": float64(256)},
	} {
		if p := eatPackTcb(v); p != nil {
			t.Errorf("%s is not a TCB version: %v", name, p)
		}
	}
	if p := eatPackTcb(map[string]any{"tee": float64(0)}); p == nil || p.Sign() != 0 {
		t.Errorf("a zero component is valid: %v", p)
	}
	if p := eatPackTcb(map[string]any{"tee": float64(255)}); p == nil || p.Cmp(big.NewInt(255<<8)) != 0 {
		t.Errorf("255 is the top of a component: %v", p)
	}
	want := new(big.Int).SetUint64(uint64(1) | uint64(2)<<8 | uint64(3)<<48 | uint64(4)<<56)
	got := eatPackTcb(map[string]any{"bootloader": float64(1), "tee": float64(2), "snp": float64(3), "microcode": float64(4)})
	if got == nil || got.Cmp(want) != 0 {
		t.Errorf("components pack into bytes 0, 1, 6 and 7: %v want %v", got, want)
	}
}

func TestLane1EatFindAndMeasurements(t *testing.T) {
	if v, present, err := eatFind("x", "launch"); err == nil || present || v != nil {
		t.Errorf("a non-list is an error: %v %v %v", v, present, err)
	}
	if v, present, err := eatFind([]any{}, "launch"); err != nil || present || v != nil {
		t.Errorf("no match is absent: %v %v %v", v, present, err)
	}
	ev := map[string]any{"measured": map[string]any{"runtime_measurement": "abc", "weights_digest": "wd"}}
	if v, present, err := eatLaunchMeasurement(ev); err != nil || !present || v != "abc" {
		t.Errorf("launch measurement from measured: %v %v %v", v, present, err)
	}
	if v, present, err := eatWeightsMeasurement(ev); err != nil || !present || v != "wd" {
		t.Errorf("weights digest from measured: %v %v %v", v, present, err)
	}
	if eatIsDebugDisabled(map[string]any{"dbgstat": "bogus"}) != nil || eatIsDebugDisabled(map[string]any{"dbgstat": float64(5)}) != nil {
		t.Error("an unknown dbgstat is unknown, never disabled")
	}
}

func TestLane1EatAppraiseTiers(t *testing.T) {
	en := map[string]any{"issuers": []any{"a"}}
	for name, c := range map[string]struct {
		ev     map[string]any
		extras any
		tier   string
	}{
		"affirming":           {map[string]any{"iss": "a"}, nil, "affirming"},
		"warning":             {map[string]any{"iss": "a", "sevsnp": map[string]any{"degraded": true}}, nil, "warning"},
		"affirming-hw-rooted": {map[string]any{"iss": "a"}, map[string]any{"hardwareVerified": true}, "affirming-hw-rooted"},
	} {
		r, err := EatAppraise(c.ev, map[string]any{}, en, c.extras)
		if err != nil || r["tier"] != c.tier || r["trustworthy"] != true {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
	r, _ := EatAppraise(map[string]any{}, map[string]any{}, en, nil)
	if r["trustworthy"] != false || r["reasons"].([]any)[0] != "issuer undefined is not an endorsed attester" {
		t.Errorf("an absent issuer is named undefined: %v", r)
	}
}

func TestLane1EatAppraiseErrors(t *testing.T) {
	meas := map[string]any{"measurements": []any{"aa"}}
	weights := map[string]any{"weightsMeasurements": []any{"aa"}}
	for name, c := range map[string]struct{ ev, rv map[string]any }{
		"launch lookup":   {map[string]any{"measurements": "x"}, meas},
		"launch value":    {map[string]any{"measurements": []any{map[string]any{"type": "launch", "value": float64(5)}}}, meas},
		"weights lookup":  {map[string]any{"measurements": "x"}, weights},
		"weights value":   {map[string]any{"measurements": []any{map[string]any{"type": "weights", "value": float64(5)}}}, weights},
		"weights ref":     {map[string]any{"measured": map[string]any{"weights_digest": "w"}}, map[string]any{"weightsMeasurements": []any{float64(5)}}},
	} {
		if r, err := EatAppraise(c.ev, c.rv, map[string]any{}, nil); err == nil {
			t.Errorf("%s: a hand-built value of the wrong type is an error, got %v", name, r)
		}
	}
}

func TestLane1EatFreshAttestedPolicy(t *testing.T) {
	key := lane1EatKey(7)
	opts := func(policy any) map[string]any {
		o := map[string]any{"nonce": "n1", "channelId": "chan", "now": lane1EatNow}
		if policy != nil {
			o["policy"] = policy
		}
		return o
	}
	tok := lane1EatTok(t, nil)
	if _, err := EatVerifyFreshAttested(tok, key, opts(nil)); err == nil || err.Error() != "Cannot read properties of undefined (reading 'referenceValues')" {
		t.Errorf("an absent policy: %v", err)
	}
	tok = lane1EatTok(t, map[string]any{"sevsnp": map[string]any{"version": float64(3), "measurement": "ab"}})
	pol := map[string]any{"referenceValues": map[string]any{"measurements": []any{float64(5)}}}
	if r, err := EatVerifyFreshAttested(tok, key, opts(pol)); err == nil {
		t.Errorf("an appraisal error is returned, got %v", r)
	}
}
