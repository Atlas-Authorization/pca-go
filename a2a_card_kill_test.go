package pca

import (
	"math"
	"testing"
)

func TestL4A2AJcsRefusesNonFiniteNumbers(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if b, err := A2AJcsBytes(f); err == nil || b != nil || err.Error() != "jcs: non-finite number" {
			t.Fatalf("%v: got %q %v", f, b, err)
		}
	}
}

func TestL4A2ACardValidatesEachCapabilityFlag(t *testing.T) {
	for _, k := range []string{"streaming", "pushNotifications", "extendedAgentCard"} {
		card := map[string]any{"capabilities": map[string]any{k: "yes"}}
		want := "$.capabilities." + k + ": must be a boolean"
		found := false
		for _, p := range A2AValidateAgentCard1(card) {
			if p == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("no problem %q in %v", want, A2AValidateAgentCard1(card))
		}
	}
}

func TestL4A2AAssertSegmentsRefusesEmptySegments(t *testing.T) {
	for _, c := range [][2]string{{"", "AAAA"}, {"AAAA", ""}} {
		if err := a2acAssertSegments(c[0], c[1]); err == nil || err.Error() != "non-canonical compact JWS: empty-segment" {
			t.Fatalf("%q: got %v", c, err)
		}
	}
}

func TestL4A2AVerifyReportsTheKeyResolverFailure(t *testing.T) {
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "d": b64.EncodeToString(l4PopBytes(11, 32))}
	card, err := A2AIssueSignedAgentCard(map[string]any{"name": "agent"}, jwk, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := A2AVerifyAgentCard(card, map[string]any{"key": "not-a-jwk"})
	if r["ok"] != false || r["reason"] != "signature 0 did not verify: Invalid key for this operation" {
		t.Fatalf("got %v", r)
	}
}

func l4ExtCard(envs ...any) (map[string]any, error) {
	return A2AExtendedAgentCard(map[string]any{}, map[string]any{"authenticated": true, "envelopes": envs, "hiddenSkills": []any{}}, nil)
}

func TestL4A2AExtendedCardPolicyDigestIdentity(t *testing.T) {
	const differ = "extendedAgentCard: envelopes were computed against different policies"
	// null and undefined are different digests
	if _, err := l4ExtCard(map[string]any{"verb": "a", "policyDigest": nil}, map[string]any{"verb": "b"}); err == nil || err.Error() != differ {
		t.Fatalf("null vs missing: %v", err)
	}
	// two missing digests are the same one
	if _, err := l4ExtCard(map[string]any{"verb": "a"}, map[string]any{"verb": "b"}); err != nil {
		t.Fatalf("missing vs missing: %v", err)
	}
	// two different numbers are different digests
	if _, err := l4ExtCard(map[string]any{"verb": "a", "policyDigest": jsNumber(1)}, map[string]any{"verb": "b", "policyDigest": jsNumber(2)}); err == nil || err.Error() != differ {
		t.Fatalf("1 vs 2: %v", err)
	}
}
