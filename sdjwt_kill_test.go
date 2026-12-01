package pca

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"testing"
)

var l7sdSeed = []byte("0123456789abcdef0123456789abcdef")
var l7sdHolderSeed = []byte("fedcba9876543210fedcba9876543210")

func l7sdPub(seed []byte) []byte {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func l7sdFP(f float64) *float64 { return &f }

func l7sdSP(s string) *string { return &s }

func l7sdIssuerKey(t *testing.T) *JOSEKey {
	t.Helper()
	k, err := ImportEd25519PublicKey(l7sdPub(l7sdSeed))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func l7sdPc() map[string]any {
	return map[string]any{"cap_chain": []any{map[string]any{"issuer": "iss1", "holder": "holder1"}}, "aud": "issuer-aud",
		"iat": float64(1000000000000), "exp": float64(4000000000000)}
}

// l7sdSigned signs an arbitrary payload as the issuer and appends the empty disclosure list.
func l7sdSigned(t *testing.T, payload string) string {
	t.Helper()
	jwt, err := SignCompactEdDSA(rawJSON(`{"alg":"EdDSA","typ":"pca+sd-jwt"}`), rawJSON(payload), l7sdSeed)
	if err != nil {
		t.Fatal(err)
	}
	return jwt + "~"
}

func l7sdDisclosure(t *testing.T, parts ...any) string {
	t.Helper()
	b, err := json.Marshal(parts)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func l7sdPresented(t *testing.T) string {
	t.Helper()
	sd, err := IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed, KeyBinding: &SdJwtKeyBindingEmbed{HolderPublicKey: l7sdPub(l7sdHolderSeed)}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := PresentSdJwt(sd, []string{"cap_chain"}, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed, Audience: l7sdSP("kb-aud"), Nonce: l7sdSP("n1")})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestL7sdIssueRefusesANegativeInfiniteTime(t *testing.T) {
	pc := l7sdPc()
	pc["iat"] = math.Inf(-1)
	_, err := IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err == nil || err.Error() != "pca-sdjwt: PCActn.iat must be a finite number (epoch ms)" {
		t.Fatalf("got %v", err)
	}
}

func TestL7sdIssueDisclosesInSortedClaimOrder(t *testing.T) {
	pc := l7sdPc()
	for _, k := range PcaCapabilityClaims {
		if k != "cap_chain" {
			pc[k] = "v"
		}
	}
	sd, err := IssuePcaSdJwt(pc, SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range strings.Split(sd, "~")[1:] {
		if d == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(d)
		if err != nil {
			t.Fatal(err)
		}
		var parts []any
		if err := json.Unmarshal(b, &parts); err != nil {
			t.Fatal(err)
		}
		names = append(names, parts[1].(string))
	}
	if len(names) != len(PcaCapabilityClaims) || !sort.StringsAreSorted(names) {
		t.Fatalf("%d disclosures in order %v", len(names), names)
	}
}

func TestL7sdIssueWithNothingDisclosableHasNoSdMember(t *testing.T) {
	sd, err := IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed, Disclosable: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	seg := strings.Split(strings.Split(sd, "~")[0], ".")
	b, err := base64.RawURLEncoding.DecodeString(seg[1])
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(b, &payload); err != nil {
		t.Fatal(err)
	}
	if _, has := payload["_sd"]; has {
		t.Fatalf("an empty digest list was emitted: %v", payload["_sd"])
	}
	if _, has := payload["cap_chain"]; !has {
		t.Fatal("the capability claim must be in the clear")
	}
}

func TestL7sdCnfJwkRefusals(t *testing.T) {
	_, err := sdjwtCnfJwk("", nil)
	if err == nil || !strings.Contains(err.Error(), "leaf holder is missing") {
		t.Fatalf("no holder: %v", err)
	}
	_, err = sdjwtCnfJwk("h", map[string]any{"x": "y"})
	if err == nil || !strings.Contains(err.Error(), "must be a JWK or a raw Ed25519 public key") {
		t.Fatalf("a map without kty: %v", err)
	}
	if jwk, err := sdjwtCnfJwk("h", map[string]any{"kty": "OKP"}); err != nil || jwk["kty"] != "OKP" {
		t.Fatalf("a JWK: %v %v", jwk, err)
	}
}

func TestL7sdCollectDigestsOnlyReadsSdAndEllipsis(t *testing.T) {
	var out []string
	sdjwtCollectDigests(map[string]any{"a": "x", "...": "d1", "_sd": []any{"d2", 5.0}, "n": map[string]any{"b": "y"}}, &out)
	if len(out) != 2 || out[0] != "d1" || out[1] != "d2" {
		t.Fatalf("got %v", out)
	}
}

func TestL7sdPresentAppendsAKeyBindingJwt(t *testing.T) {
	sd, err := IssuePcaSdJwt(l7sdPc(), SdJwtIssueOptions{IssuerSeed: l7sdSeed})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := PresentSdJwt(sd, nil, nil)
	if err != nil || !strings.HasSuffix(plain, "~") {
		t.Fatalf("plain: %q %v", plain, err)
	}
	kb, err := PresentSdJwt(sd, nil, &SdJwtPresentKeyBinding{HolderSeed: l7sdHolderSeed})
	if err != nil || strings.HasSuffix(kb, "~") || strings.Count(kb[strings.LastIndex(kb, "~")+1:], ".") != 2 {
		t.Fatalf("with key binding: %q %v", kb, err)
	}
}

func TestL7sdPresentPropagatesANestedBadDisclosure(t *testing.T) {
	bad := "e30" // base64url of {}: not a disclosure
	outer := l7sdDisclosure(t, "s1", "claim", map[string]any{"_sd": []any{sdjwtHash(bad)}})
	tok := l7sdSigned(t, `{"_sd":["`+sdjwtHash(outer)+`"],"_sd_alg":"sha-256"}`)
	tok = tok + outer + "~" + bad + "~"
	_, err := PresentSdJwt(tok, []string{"claim"}, nil)
	if err == nil || !strings.Contains(err.Error(), "disclosure") {
		t.Fatalf("got %v", err)
	}
}

func TestL7sdProcessSkipsAWithheldArrayElementAndPropagatesErrors(t *testing.T) {
	got, _, err := sdjwtProcess(map[string]any{"arr": []any{map[string]any{"...": "missing"}, "x"}}, map[string]*sdjwtDisclosure{})
	if err != nil {
		t.Fatal(err)
	}
	if arr, _ := got["arr"].([]any); len(arr) != 1 || arr[0] != "x" {
		t.Fatalf("got %v", got)
	}
	const want = "_sd must be an array of strings"
	_, _, err = sdjwtProcess(map[string]any{"arr": []any{map[string]any{"...": "d1"}}},
		map[string]*sdjwtDisclosure{"d1": {parts: []any{"salt", map[string]any{"_sd": "bad"}}}})
	if err == nil || err.Error() != want {
		t.Fatalf("array disclosure value: %v", err)
	}
	_, _, err = sdjwtProcess(map[string]any{"arr": []any{map[string]any{"_sd": 5.0}}}, map[string]*sdjwtDisclosure{})
	if err == nil || err.Error() != want {
		t.Fatalf("plain array element: %v", err)
	}
	_, _, err = sdjwtProcess(map[string]any{"_sd": []any{"d1"}},
		map[string]*sdjwtDisclosure{"d1": {parts: []any{"salt", "name", map[string]any{"_sd": 5.0}}}})
	if err == nil || err.Error() != want {
		t.Fatalf("property disclosure value: %v", err)
	}
}

func TestL7sdAnAudienceOfTheEmptyStringRequiresAnAudienceClaim(t *testing.T) {
	now := l7sdFP(5e6)
	o := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{""}, NowMs: now}
	withAud := l7sdSigned(t, `{"aud":"x","exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`)
	if r := VerifyPcaSdJwt(withAud, o); !r.OK {
		t.Fatalf("any audience passes: %q", r.Reason)
	}
	without := l7sdSigned(t, `{"exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`)
	if r := VerifyPcaSdJwt(without, o); r.OK {
		t.Fatal("a token with no aud passed an audience requirement")
	}
}

func TestL7sdNegativeClockToleranceIsRefused(t *testing.T) {
	tok := l7sdSigned(t, `{"aud":"x","exp":9999999999,"iat":1000,"iss":"i","sub":"s"}`)
	r := VerifyPcaSdJwt(tok, SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ClockToleranceSec: l7sdFP(-1), NowMs: l7sdFP(5e6)})
	if r.OK || r.Reason != "Invalid clockTolerance option type" {
		t.Fatalf("got %v %q", r.OK, r.Reason)
	}
}

func TestL7sdKeyBindingAudienceDefaultsToTheExpectedAudience(t *testing.T) {
	tok := l7sdPresented(t)
	base := SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{"issuer-aud"}}
	r := VerifyPcaSdJwt(tok, base)
	if r.OK || !strings.HasPrefix(r.Reason, "KB-JWT signature/claims invalid") {
		t.Fatalf("the KB-JWT aud differs from the expected audience: %v %q", r.OK, r.Reason)
	}
	base.ExpectedKbAudience = []string{"kb-aud"}
	if r := VerifyPcaSdJwt(tok, base); !r.OK {
		t.Fatalf("control: %q", r.Reason)
	}
}

func TestL7sdKeyBindingWindowUsesTheWallClockWithoutNow(t *testing.T) {
	tok := l7sdPresented(t)
	r := VerifyPcaSdJwt(tok, SdJwtVerifyOptions{IssuerKey: l7sdIssuerKey(t), ExpectedAudience: []string{"issuer-aud"}, ExpectedKbAudience: []string{"kb-aud"},
		KbMaxAgeSec: l7sdFP(1e6)})
	if !r.OK {
		t.Fatalf("got %q", r.Reason)
	}
}

func l7sdRecoveredRes() SdJwtVerifyResult {
	return SdJwtVerifyResult{
		Claims: map[string]any{"iat_ms": jsNumber(5000), "exp_ms": jsNumber(5000), "action": map[string]any{}, "plan": map[string]any{}, "sig": "x",
			"grant_ref": "g", "counter": jsNumber(1), "ver": jsNumber(2),
			"cap_chain": []any{map[string]any{"issuer": "A", "holder": "B"}, map[string]any{"issuer": "B", "holder": "C"}}},
		Processed: map[string]any{"iat": jsNumber(5), "exp": jsNumber(6), "aud": "aud", "iss": "A", "sub": "C"},
	}
}

func TestL7sdRecoveredExpiryOfAnInstantaneousToken(t *testing.T) {
	res := l7sdRecoveredRes()
	delete(res.Claims, "action")
	v := VerifySdJwtRecovered(res, map[string]any{}, 0, "aud", VerifyOptions{})
	if v.Allow || v.Reason != "pca-sdjwt: required claim 'action' was not disclosed" {
		t.Fatalf("got %q", v.Reason)
	}
}

func TestL7sdRecoveredUsesTheChainRootAndTheClearVersion(t *testing.T) {
	// the issuer JWT carries no ver, so a ver among the claims is dropped and the core verifier reports it missing
	v := VerifySdJwtRecovered(l7sdRecoveredRes(), map[string]any{}, 0, "aud", VerifyOptions{})
	if v.Allow || !strings.Contains(v.Reason, "missing field 'ver'") {
		t.Fatalf("got %q", v.Reason)
	}
}

func TestL7sdSame(t *testing.T) {
	m := func(k string, v any) map[string]any { return map[string]any{k: v} }
	for _, c := range []struct {
		name string
		a, b map[string]any
		want bool
	}{
		{"both absent", map[string]any{}, map[string]any{}, true},
		{"absent vs null", map[string]any{}, m("k", nil), false},
		{"null vs absent", m("k", nil), map[string]any{}, false},
		{"null vs null", m("k", nil), m("k", nil), true},
		{"true vs true", m("k", true), m("k", true), true},
		{"true vs false", m("k", true), m("k", false), false},
		{"false vs a string", m("k", false), m("k", "s"), false},
		{"string vs string", m("k", "s"), m("k", "s"), true},
		{"string vs other", m("k", "s"), m("k", "t"), false},
		{"number vs number", m("k", jsNumber(1)), m("k", jsNumber(1)), true},
		{"number vs other number", m("k", jsNumber(1)), m("k", jsNumber(2)), false},
		{"zero vs a string", m("k", jsNumber(0)), m("k", "x"), false},
		{"object vs zero", m("k", map[string]any{}), m("k", jsNumber(0)), false},
		{"object vs object", m("k", map[string]any{}), m("k", map[string]any{}), false},
	} {
		if got := sdjwtSame(c.a, "k", c.b, "k"); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if !sdjwtSame(map[string]any{}, "a", map[string]any{}, "b") {
		t.Error("two absent members under different names")
	}
}
