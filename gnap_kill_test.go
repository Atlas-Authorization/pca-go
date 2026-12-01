package pca

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestL7yGnapStrArrAndAsEd25519Refusals(t *testing.T) {
	if l, ok := gnapStrArr(5); l != nil || ok {
		t.Fatalf("got %v %v", l, ok)
	}
	if s, ok := gnapAsEd25519(5); s != "" || ok {
		t.Fatalf("got %q %v", s, ok)
	}
	if s, ok := gnapAsEd25519("abc"); s != "abc" || ok {
		t.Fatalf("got %q %v", s, ok)
	}
}

func TestL7yGnapReadGrantSkipsOtherCaveats(t *testing.T) {
	grant := func(extra map[string]any) map[string]any {
		cv := map[string]any{"type": GnapGrantCaveat, "client_id": "c", "request_digest": "d", "granted_access": []any{"files"}, "interacted": true}
		for k, v := range extra {
			cv[k] = v
		}
		return killFixGrant(t, killGrantCaveats(map[string]any{"type": "other"}, cv)).Grant
	}
	g := gnapReadGrant(grant(map[string]any{"ts": jsNumber(77)}))
	if g == nil || g["client_id"] != "c" || g["interacted"] != true || g["ts"] != any(jsNumber(77)) || g["request_digest"] != "d" {
		t.Fatalf("got %v", g)
	}
	g = gnapReadGrant(grant(nil))
	if g == nil || g["ts"] != any(jsNumber(0)) {
		t.Fatalf("got %v", g)
	}
}

func TestL7yGnapGrantedAccessOfReadsTheFirstCaveat(t *testing.T) {
	chain := []any{map[string]any{"caveats": []any{map[string]any{"type": GnapAccessCaveat, "access": []any{"files"}}}}}
	got, err := GnapGrantedAccessOf(chain)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestL7yGnapResolveHolderNamesAMissingProofMethod(t *testing.T) {
	_, err := GnapResolveHolder(map[string]any{"client": map[string]any{"key": map[string]any{"proof": jsNumber(5)}}})
	if err == nil || err.Error() != "unsupported client key proof method: none (only jwsd is supported)" {
		t.Fatalf("got %v", err)
	}
	_, err = GnapResolveHolder(map[string]any{"client": map[string]any{"key": map[string]any{"proof": "mtls"}}})
	if err == nil || err.Error() != "unsupported client key proof method: mtls (only jwsd is supported)" {
		t.Fatalf("got %v", err)
	}
}

func TestL7yGnapGrantRefusesAMismatchedIssuerPublic(t *testing.T) {
	req := map[string]any{"access_token": map[string]any{"access": []any{"files"}}}
	o := GnapGrantOptions{IssuerSecret: killFixKey("gi"), HasHolder: true, Holder: killFixKey("gh").Public, IssuerPublic: killFixKey("go").Public}
	if _, err := GnapGrantRequestToCapability(req, o); err == nil || err.Error() != "issuerPublic is not the public key of issuerSecret" {
		t.Fatalf("got %v", err)
	}
	o.IssuerPublic = o.IssuerSecret.Public
	if _, err := GnapGrantRequestToCapability(req, o); err != nil {
		t.Fatal(err)
	}
}

func TestL7yGnapEncodeRefusesAnUnserializableValue(t *testing.T) {
	chain := []any{map[string]any{"id": math.NaN()}}
	if _, err := GnapEncodeBoundToken(chain); err == nil || err.Error() != "encodeBoundToken: unserializable float64" {
		t.Fatalf("got %v", err)
	}
	if r, err := GnapCapabilityToGrantResponse(chain, GnapResponseOptions{}); err == nil || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestL7yGnapToPlainConvertsArrayElements(t *testing.T) {
	got := gnapToPlain([]any{jsNumber(math.Copysign(0, -1)), map[string]any{"a": jsNumber(math.Copysign(0, -1))}})
	want := []any{jsNumber(0), map[string]any{"a": jsNumber(0)}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestL7yGnapSignRequestRefusals(t *testing.T) {
	if r, err := GnapSignRequest(GnapSignArgs{Body: GnapNoContent}); err == nil || r != nil || err.Error() != "signGnapRequest: a client key is required" {
		t.Fatalf("got %v %v", r, err)
	}
	if r, err := GnapSignRequest(GnapSignArgs{Body: map[string]any{"x": "\xed\xa0\x80"}, Key: killFixKey("gs"), Htm: "post", URI: "u"}); err == nil || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}

func l7yGnapProof(t *testing.T, created *float64) (map[string]any, *KeyPair) {
	t.Helper()
	k := killFixKey("gnap-client")
	r, err := GnapSignRequest(GnapSignArgs{Body: GnapNoContent, Key: k, Htm: "post", URI: "https://rs.example/x", Created: created})
	if err != nil {
		t.Fatal(err)
	}
	return r, k
}

func l7yGnapVerify(t *testing.T, r map[string]any, k *KeyPair, now time.Time, seen func(string, float64) (bool, error)) map[string]any {
	t.Helper()
	a := GnapVerifyRequestArgs{DetachedJWS: r["detachedJws"], Body: GnapNoContent, Holder: k.Public, Htm: "POST", URI: "https://rs.example/x", Now: now,
		SeenProof: seen, ReplayUnchecked: seen == nil}
	out, err := GnapVerifyRequest(a)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestL7yGnapVerifyUsesTheWallClockWhenNowIsUnset(t *testing.T) {
	r, k := l7yGnapProof(t, nil)
	if out := l7yGnapVerify(t, r, k, time.Time{}, nil); out["ok"] != true {
		t.Fatalf("got %v", out)
	}
}

func TestL7yGnapVerifyCreatedFutureBoundary(t *testing.T) {
	now := time.Unix(1000, 0)
	at, over := 1060.0, 1061.0
	r, k := l7yGnapProof(t, &at)
	if out := l7yGnapVerify(t, r, k, now, nil); out["ok"] != true {
		t.Fatalf("at the limit: %v", out)
	}
	r, k = l7yGnapProof(t, &over)
	if out := l7yGnapVerify(t, r, k, now, nil); out["ok"] != false || out["reason"] != "created is in the future" {
		t.Fatalf("over the limit: %v", out)
	}
}

func TestL7yGnapVerifyTreatsAPanickingReplayStoreAsReplayed(t *testing.T) {
	c := 1000.0
	r, k := l7yGnapProof(t, &c)
	out := l7yGnapVerify(t, r, k, time.Unix(1000, 0), func(string, float64) (bool, error) { panic("store down") })
	if out["ok"] != false || out["reason"] != "jwsd proof replayed (or the replay store failed)" {
		t.Fatalf("got %v", out)
	}
}

func TestL7yGnapJwsSegmentsRefuseAnOversizeHeader(t *testing.T) {
	_, _, err := gnapJwsSegments(strings.Repeat("A", DefaultMaxJWSBytes+1), "A")
	if err == nil || err.Error() != "non-canonical compact JWS: too-long" {
		t.Fatalf("got %v", err)
	}
}

func TestL7yGnapJoseAcceptsOnlyTheB64Crit(t *testing.T) {
	if gnapJoseAccepts(map[string]any{"alg": "EdDSA", "crit": []any{"other"}, "b64": true}) {
		t.Fatal("an unrecognized crit entry must be refused")
	}
	if !gnapJoseAccepts(map[string]any{"alg": "EdDSA", "crit": []any{"b64"}, "b64": false}) {
		t.Fatal("b64 crit with a boolean must be accepted")
	}
}

func TestL7yGnapStepUpPropagatesAnIssuerChainError(t *testing.T) {
	if r, err := GnapRequestRequiresStepUp(map[string]any{}, []any{nil}, nil); err == nil || r != nil {
		t.Fatalf("got %v %v", r, err)
	}
}

func l7yGnapSet() (a, g *KeyPair, set []any) {
	a, g = killFixKey("gt-agent"), killFixKey("gt-guardian")
	set = []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": g.Public}}
	return
}

func TestL7yGnapSignerSetAndShareErrors(t *testing.T) {
	bad := []any{map[string]any{"role": "agent", "publicKey": "\xed\xa0\x80"}}
	if h, err := gnapSignerSetHash(bad); err == nil || h != nil {
		t.Fatalf("got %v %v", h, err)
	}
	if m, err := gnapShareMessage("agent", []byte("m"), bad, 1, nil); err == nil || m != nil {
		t.Fatalf("got %v %v", m, err)
	}
	if n, ok := gnapT(5); n != 0 || ok {
		t.Fatalf("got %d %v", n, ok)
	}
	a, _, set := l7yGnapSet()
	if s, err := gnapSignShare("agent", nil, []byte("m"), set, 1); err == nil || s != nil || err.Error() != "signShare: a share needs the role's Ed25519 key" {
		t.Fatalf("got %v %v", s, err)
	}
	if s, err := GnapStepUpShare(map[string]any{"x": "\xed\xa0\x80"}, "agent", a, set, 1); err == nil || s != nil {
		t.Fatalf("got %v %v", s, err)
	}
}

func TestL7yGnapShareMessageSuiteTag(t *testing.T) {
	_, _, set := l7yGnapSet()
	msg := []byte("m")
	base, err := gnapShareMessage("agent", msg, set, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []any{"ed25519", "not-a-suite", jsNumber(5)} {
		got, err := gnapShareMessage("agent", msg, set, 1, alg)
		if err != nil || !reflect.DeepEqual(got, base) {
			t.Fatalf("alg %v: tag added", alg)
		}
	}
	got, err := gnapShareMessage("agent", msg, set, 1, "ml-dsa-65")
	if err != nil || !reflect.DeepEqual(got, append(append([]byte{}, base...), []byte(shareSuiteTag+"ml-dsa-65")...)) {
		t.Fatalf("registered suite: %v %v", got, err)
	}
}

func TestL7yGnapShowAndSamePq(t *testing.T) {
	if gnapShow([]any{jsNumber(1)}) != "<array>" || gnapShow(map[string]any{"a": jsNumber(1)}) != "<object>" {
		t.Fatal("array and object are shown by kind")
	}
	x, y, z := "k1", "k1", "k2"
	for _, c := range []struct {
		a, b *string
		want bool
	}{{nil, nil, true}, {&x, nil, false}, {nil, &x, false}, {&x, &y, true}, {&x, &z, false}} {
		if gnapSamePq(c.a, c.b) != c.want {
			t.Fatalf("%v %v: want %v", c.a, c.b, c.want)
		}
	}
}

func l7yGnapThreshold(t *testing.T, shares []any, set any, tv any) map[string]any {
	t.Helper()
	return gnapVerifyThreshold(shares, []byte("m"), set, tv)
}

func TestL7yGnapThresholdVerdicts(t *testing.T) {
	a, g, set := l7yGnapSet()
	sa, err := gnapSignShare("agent", a, []byte("m"), set, 2)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := gnapSignShare("guardian", g, []byte("m"), set, 2)
	if err != nil {
		t.Fatal(err)
	}
	// a repeated share does not stop the later ones from counting
	if v := l7yGnapThreshold(t, []any{sa, sa, sg}, set, 2); v["ok"] != true || v["count"] != any(jsNumber(2)) {
		t.Fatalf("dup: %v", v)
	}
	// a malformed share is skipped, not fatal
	sa1, _ := gnapSignShare("agent", a, []byte("m"), set, 1)
	if v := l7yGnapThreshold(t, []any{map[string]any{}, sa1}, set, 1); v["ok"] != true {
		t.Fatalf("malformed then good: %v", v)
	}
	if v := l7yGnapThreshold(t, []any{map[string]any{}}, set, 1); v["ok"] != false || v["reason"] != "malformed share" {
		t.Fatalf("no members: %v", v)
	}
	if v := l7yGnapThreshold(t, []any{map[string]any{"role": "agent"}}, set, 1); v["ok"] != false || v["reason"] != "malformed share" {
		t.Fatalf("no key: %v", v)
	}
	// an unknown algorithm is named
	bogus := map[string]any{}
	for k, x := range sa1 {
		bogus[k] = x
	}
	bogus["alg"] = "bogus"
	if v := l7yGnapThreshold(t, []any{bogus}, set, 1); v["reason"] != "share for role agent declares an unknown signature alg" {
		t.Fatalf("alg: %v", v)
	}
	// an invalid threshold
	v := l7yGnapThreshold(t, nil, set, jsNumber(5))
	if v["ok"] != false || v["count"] != any(jsNumber(0)) || !reflect.DeepEqual(v["roles"], []any{}) || v["reason"] != "invalid threshold t=5 (must be 1, 2 or 3)" {
		t.Fatalf("t: %v", v)
	}
	// a public key that is not a string is a malformed set
	v = l7yGnapThreshold(t, nil, []any{map[string]any{"role": "agent", "publicKey": jsNumber(5)}}, 1)
	if v["ok"] != false || v["reason"] != "malformed signer set" {
		t.Fatalf("non-string key: %v", v)
	}
	// one key under two roles
	two := []any{map[string]any{"role": "agent", "publicKey": a.Public}, map[string]any{"role": "guardian", "publicKey": a.Public}}
	v = l7yGnapThreshold(t, nil, two, 1)
	if v["ok"] != false || v["count"] != any(jsNumber(0)) || v["reason"] != "signer set registers one key under two roles" {
		t.Fatalf("two roles: %v", v)
	}
}
