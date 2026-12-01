package pca

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

// l7zNorm round-trips a value through JSON and the strict parser, so the object looks like a parsed wire document.
func l7zNorm(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := StrictParse(string(b))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return out.(map[string]any)
}

// l7zSVBase is a stored grant, a signed PCActn (normalized) and the options that fit them.
func l7zSVBase(t *testing.T) (map[string]any, map[string]any, map[string]any) {
	t.Helper()
	g := killFixGrant(t)
	p := l7zNorm(t, killFixPCActn(t, g, killAction{}))
	grant := l7zNorm(t, g.Grant)
	dg, err := ParamsDigest(map[string]any{"amount_cents": 500})
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	nodes := []any{map[string]any{"id": "n1", "verb": "refund", "resource": "orders/1", "params_digest": dg}}
	o := map[string]any{"grant": grant, "now": killFixNow, "audience": killFixAud,
		"context": map[string]any{"plan": nodes, "planAuthorized": true}}
	return grant, p, o
}

func l7zSV(p any, o map[string]any) map[string]any {
	return ServerVerify(p, ServerVerifyInput{Opts: o})
}

func l7zChecks(t *testing.T, v map[string]any) map[string]string {
	t.Helper()
	c, ok := v["checks"].(map[string]string)
	if !ok {
		t.Fatalf("checks missing: %v", v)
	}
	return c
}

func l7zReasons(v map[string]any) string {
	r, _ := v["reasons"].([]string)
	return strings.Join(r, " | ")
}

func TestL7zSvPanicMessage(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{errors.New("boom"), "boom"},
		{errors.New(""), "unknown"},
		{"plain", "plain"},
		{"", "unknown"},
		{svThrow("thrown"), "thrown"},
		{42, "unknown"},
	}
	for _, c := range cases {
		if got := svPanicMessage(c.in); got != c.want {
			t.Errorf("svPanicMessage(%#v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestL7zSvStringsKeepsNonStrings(t *testing.T) {
	got := svStrings([]any{"a", jsNumber(5), true})
	if len(got) != 3 || got[0] != "a" || got[1] != "5" || got[2] != "true" {
		t.Fatalf("svStrings = %v", got)
	}
}

func TestL7zSvHookInt(t *testing.T) {
	if v, ok := svHookInt(nil); ok || v != 0 {
		t.Errorf("nil: %v %v", v, ok)
	}
	nan := math.NaN()
	if v, ok := svHookInt(&nan); ok || v != 0 {
		t.Errorf("NaN: %v %v", v, ok)
	}
	inf := math.Inf(1)
	if v, ok := svHookInt(&inf); !ok || v != 9007199254740991 {
		t.Errorf("+Inf: %v %v", v, ok)
	}
	ninf := math.Inf(-1)
	if v, ok := svHookInt(&ninf); !ok || v != -9007199254740991 {
		t.Errorf("-Inf: %v %v", v, ok)
	}
	big := 9007199254740992.0
	if v, ok := svHookInt(&big); !ok || v != 9007199254740991 {
		t.Errorf("2^53: %v %v", v, ok)
	}
	nbig := -9007199254740992.0
	if v, ok := svHookInt(&nbig); !ok || v != -9007199254740991 {
		t.Errorf("-2^53: %v %v", v, ok)
	}
	f := 2.75
	if v, ok := svHookInt(&f); !ok || v != 2 {
		t.Errorf("2.75: %v %v", v, ok)
	}
	n := -2.5
	if v, ok := svHookInt(&n); !ok || v != -3 {
		t.Errorf("-2.5: %v %v", v, ok)
	}
	z := 0.0
	if v, ok := svHookInt(&z); !ok || v != 0 {
		t.Errorf("0: %v %v", v, ok)
	}
}

func TestL7zSvOversizedArtifactReason(t *testing.T) {
	v := ServerVerify(strings.Repeat(" ", MaxArtifactBytes+1), ServerVerifyInput{})
	if v["allow"] != false || l7zReasons(v) != "undecodable PCActn: "+ArtifactSizeReason {
		t.Fatalf("verdict: %v", v)
	}
}

func TestL7zSvAudienceNotEnforcedWhenNoAud(t *testing.T) {
	_, p, o := l7zSVBase(t)
	delete(o, "audience")
	delete(p, "aud")
	if c := l7zChecks(t, l7zSV(p, o)); c["audience"] != "not-enforced" {
		t.Errorf("absent aud, no audience option: %q", c["audience"])
	}
	p["aud"] = ""
	if c := l7zChecks(t, l7zSV(p, o)); c["audience"] != "not-enforced" {
		t.Errorf("empty aud, no audience option: %q", c["audience"])
	}
	p["aud"] = killFixAud
	if c := l7zChecks(t, l7zSV(p, o)); c["audience"] != "fail" {
		t.Errorf("signed aud, no audience option: %q", c["audience"])
	}
}

func TestL7zSvValidityBoundaries(t *testing.T) {
	_, p, o := l7zSVBase(t)
	iat, _ := safeInt(p["iat"])
	exp, _ := safeInt(p["exp"])

	// the longest lifetime is allowed
	p["exp"] = jsNumber(float64(iat + MaxLifetimeMs))
	o["now"] = iat
	if c := l7zChecks(t, l7zSV(p, o)); c["validity"] != "pass" {
		t.Errorf("lifetime == max: %q", c["validity"])
	}
	p["exp"] = jsNumber(float64(iat + MaxLifetimeMs + 1))
	if c := l7zChecks(t, l7zSV(p, o)); c["validity"] != "fail" {
		t.Errorf("lifetime == max+1: %q", c["validity"])
	}

	// valid until the instant of exp, expired after it
	p["exp"] = jsNumber(float64(exp))
	o["now"] = exp
	if c := l7zChecks(t, l7zSV(p, o)); c["validity"] != "pass" {
		t.Errorf("now == exp: %q", c["validity"])
	}
	o["now"] = exp + 1
	if c := l7zChecks(t, l7zSV(p, o)); c["validity"] != "fail" {
		t.Errorf("now == exp+1: %q", c["validity"])
	}
}

func TestL7zSvGrantRefMustBeRootID(t *testing.T) {
	_, p, o := l7zSVBase(t)
	if c := l7zChecks(t, l7zSV(p, o)); c["grant_ref_bound"] != "pass" {
		t.Fatalf("base: %q", c["grant_ref_bound"])
	}
	p["grant_ref"] = "some-other-grant"
	c := l7zChecks(t, l7zSV(p, o))
	if c["grant_ref_bound"] != "fail" {
		t.Errorf("foreign grant_ref: %q", c["grant_ref_bound"])
	}
}

func TestL7zSvPlanInclusionWithDefaultConditionsDigest(t *testing.T) {
	_, p, o := l7zSVBase(t)
	plan := p["plan"].(map[string]any)
	delete(plan, "conditions_digest")
	if c := l7zChecks(t, l7zSV(p, o)); c["plan_inclusion"] != "pass" {
		t.Errorf("plan without conditions_digest: %q", c["plan_inclusion"])
	}
}

func TestL7zSvNoGateNoFreshnessNoZk(t *testing.T) {
	_, p, o := l7zSVBase(t)
	c := l7zChecks(t, l7zSV(p, o))
	if c["freshness"] != "not-enforced" {
		t.Errorf("freshness: %q", c["freshness"])
	}
	if _, has := c["zk_compliance"]; has {
		t.Errorf("zk_compliance reported for a PCActn with no zk proof: %q", c["zk_compliance"])
	}
	if _, has := c["malformed"]; has {
		t.Errorf("malformed: %v", c)
	}
}

func TestL7zSvClockDefaultsToNow(t *testing.T) {
	_, p, o := l7zSVBase(t)
	delete(o, "now")
	c := l7zChecks(t, l7zSV(p, o))
	if c["version"] != "pass" {
		t.Errorf("the checks did not run without an explicit clock: %v", c)
	}
}

func TestL7zSvPqPinSuite(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	issuer, _ := grant["issuer"].(string)

	// a grant with an explicit null alg is Ed25519
	grant["alg"] = nil
	o["pqPins"] = map[string]any{}
	if c := l7zChecks(t, l7zSV(p, o)); c["pq_pin"] != "pass" {
		t.Errorf("null alg, no pin: %q", c["pq_pin"])
	}
	delete(grant, "alg")
	if c := l7zChecks(t, l7zSV(p, o)); c["pq_pin"] != "pass" {
		t.Errorf("absent alg, no pin: %q", c["pq_pin"])
	}

	grant["alg"] = "ml-dsa-65"
	grant["pq_pk"] = "PK1"
	o["pqPins"] = map[string]any{issuer: "PK1"}
	if c := l7zChecks(t, l7zSV(p, o)); c["pq_pin"] != "pass" {
		t.Errorf("matching pin: %q", c["pq_pin"])
	}
	o["pqPins"] = map[string]any{issuer: "PK2"}
	v := l7zSV(p, o)
	if c := l7zChecks(t, v); c["pq_pin"] != "fail" || !strings.Contains(l7zReasons(v), "pq_pin: the grant pq_pk does not match the server-side pin") {
		t.Errorf("wrong pin: %q %s", c["pq_pin"], l7zReasons(v))
	}
	o["pqPins"] = map[string]any{"someone-else": "PK1"}
	v = l7zSV(p, o)
	if c := l7zChecks(t, v); c["pq_pin"] != "fail" || !strings.Contains(l7zReasons(v), "pq_pin: no server-side PQ pin for the grant issuer (suite ml-dsa-65)") {
		t.Errorf("no pin: %q %s", c["pq_pin"], l7zReasons(v))
	}
}

func TestL7zSvGrantThatIsNotAnObject(t *testing.T) {
	_, p, o := l7zSVBase(t)
	o["grant"] = "not a grant"
	v := l7zSV(p, o)
	if v["allow"] != false || !strings.Contains(l7zReasons(v), "reading 'length'") {
		t.Fatalf("verdict: %v", v)
	}
}
