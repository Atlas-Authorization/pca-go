package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestP7xEatIssueNonceByteCounts(t *testing.T) {
	for _, c := range []struct{ in, chars int }{{0, 43}, {5, 22}, {15, 22}, {16, 22}, {17, 23}, {20, 27}, {32, 43}} {
		r, err := EatIssueNonce(36, c.in)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := r["value"].(string)
		i := strings.Index(v, ".")
		if i != c.chars {
			t.Errorf("nbytes %d: %d random characters, want %d (%q)", c.in, i, c.chars, v)
		}
	}
}

func TestP7xEatVerifySizeBound(t *testing.T) {
	key := lane1EatKey(7)
	if _, err := EatVerify(strings.Repeat("a", 1<<20), key, nil); err == nil || err.Error() != "EAT invalid: non-canonical compact JWS: bad-segment-count (1 != 3)" {
		t.Errorf("a token of exactly 1 MiB passes the size gate: %v", err)
	}
	if _, err := EatVerify(strings.Repeat("a", 1<<20+1), key, nil); err == nil || err.Error() != "EAT invalid: non-canonical compact JWS: too-long" {
		t.Errorf("a token over 1 MiB is too long: %v", err)
	}
}

func TestP7xEatBuildRefusalsReturnNoToken(t *testing.T) {
	seed := lane1EatSeed(7)
	tok, err := EatBuild(map[string]any{"nonce": "n", "channelId": "c"}, seed)
	if tok != "" || err == nil || err.Error() != "buildEAT: issuer is required" {
		t.Errorf("no issuer: %q %v", tok, err)
	}
	tok, err = EatBuild(map[string]any{"issuer": "i", "nonce": "n"}, seed)
	if tok != "" || err == nil || !strings.HasPrefix(err.Error(), "buildEAT: a channel binding") {
		t.Errorf("no channel binding: %q %v", tok, err)
	}
}

func TestP7xEatBuildDefaultClockIsWallClock(t *testing.T) {
	before := time.Now().Unix()
	tok, err := EatBuild(map[string]any{"issuer": "i", "nonce": "n", "channelId": "c"}, lane1EatSeed(7))
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().Unix()
	raw, err := b64.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	iat, _ := claims["iat"].(float64)
	if int64(iat) < before || int64(iat) > after {
		t.Errorf("iat %v is not the wall clock (%d..%d)", claims["iat"], before, after)
	}
}

func TestP7xEatBuildES256SignsAndVerifies(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := EatBuild(map[string]any{"issuer": "i", "nonce": "n", "channelId": "c", "alg": "ES256", "now": lane1EatNow}, priv)
	if err != nil {
		t.Fatalf("a P-256 key signs ES256: %v", err)
	}
	sig, err := b64.DecodeString(strings.Split(tok, ".")[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("the signature is r||s, 64 bytes: %d %v", len(sig), err)
	}
	if _, err := EatVerify(tok, &JOSEKey{Kty: "EC", Crv: "P-256", EC: &priv.PublicKey}, nil); err != nil {
		t.Errorf("the ES256 token verifies: %v", err)
	}
}

func TestP7xEatVerifyMissingTypNamesUndefined(t *testing.T) {
	tok := b64.EncodeToString([]byte(`{"alg":"EdDSA"}`)) + "." + b64.EncodeToString([]byte(`{}`)) + "." + b64.EncodeToString(make([]byte, 64))
	if _, err := EatVerify(tok, lane1EatKey(7), nil); err == nil || err.Error() != "EAT invalid: typ undefined is not eat+jwt" {
		t.Fatalf("got %v", err)
	}
}

func TestP7xEatFreshnessDefaultClockIsWallClock(t *testing.T) {
	eat := map[string]any{"eat_nonce": "n", "iat": jsNumber(float64(time.Now().Unix()))}
	r, err := EatVerifyFreshness(eat, map[string]any{"expectedNonce": "n", "maxAgeMs": jsNumber(60000)})
	if err != nil || r["ok"] != true {
		t.Fatalf("an iat of now is fresh against the wall clock: %v %v", r, err)
	}
}

func TestP7xEatChannelBindingNullExpectedCnfThrows(t *testing.T) {
	_, err := EatVerifyChannelBinding(map[string]any{}, map[string]any{"expectedCnf": nil})
	if err == nil || err.Error() != "Cannot read properties of null (reading 'tls_exporter')" {
		t.Fatalf("got %v", err)
	}
}

func TestP7xEatFreshAttestedPropagatesChannelAndPolicyErrors(t *testing.T) {
	key := lane1EatKey(7)
	tok := lane1EatTok(t, nil)
	o := map[string]any{"nonce": "n1", "now": lane1EatNow, "channelBinding": nil}
	if r, err := EatVerifyFreshAttested(tok, key, o); err == nil || err.Error() != "Cannot read properties of null (reading 'tls_exporter')" {
		t.Errorf("a null channelBinding is an error, not a result: %v %v", r, err)
	}
	o = map[string]any{"nonce": "n1", "channelId": "chan", "now": lane1EatNow, "policy": nil}
	if _, err := EatVerifyFreshAttested(tok, key, o); err == nil || err.Error() != "Cannot read properties of null (reading 'referenceValues')" {
		t.Errorf("a null policy: %v", err)
	}
}

func TestP7xEatLaunchMeasurementFromSevsnp(t *testing.T) {
	v, present, err := eatLaunchMeasurement(map[string]any{"sevsnp": map[string]any{"measurement": "m1"}})
	if err != nil || !present || v != "m1" {
		t.Fatalf("the sevsnp measurement: %v %v %v", v, present, err)
	}
}

func TestP7xEatAppraiseEmptyOperatorAndModelAreAbsent(t *testing.T) {
	last := func(r map[string]any) string {
		l, _ := r["reasons"].([]any)
		s, _ := l[len(l)-1].(string)
		return s
	}
	r, err := EatAppraise(map[string]any{"measured": map[string]any{"operator": ""}}, map[string]any{}, map[string]any{"operators": []any{""}}, nil)
	if err != nil || r["tier"] != "rejected" || last(r) != "hardware operator absent or not endorsed (fail closed)" {
		t.Errorf("an empty operator is never endorsed: %v %v", r, err)
	}
	r, err = EatAppraise(map[string]any{"measured": map[string]any{"operator": "x"}}, map[string]any{}, map[string]any{"operators": []any{"y"}}, nil)
	if err != nil || r["tier"] != "rejected" {
		t.Errorf("an operator not in the list: %v %v", r, err)
	}
	r, err = EatAppraise(map[string]any{"measured": map[string]any{"model_id": ""}}, map[string]any{"models": []any{""}}, map[string]any{}, nil)
	if err != nil || r["tier"] != "rejected" || last(r) != "no model id in evidence (fail closed)" {
		t.Errorf("an empty model id is absent: %v %v", r, err)
	}
}
