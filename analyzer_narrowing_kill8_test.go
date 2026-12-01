package pca

import "testing"

// A predicate with no resource proposes none when the observed resources share no usable prefix.
func TestP5xNarrowingNoResourceStaysAbsent(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	obs := []any{
		map[string]any{"source": "ledger", "outcome": "allowed", "verb": "a", "resource": "x", "params": map[string]any{}},
		map[string]any{"source": "ledger", "outcome": "allowed", "verb": "a", "resource": "y", "params": map[string]any{}},
	}
	res := anlSuggestNarrowing(policy, obs, nil)
	prop, ok := res["proposal"].(map[string]any)
	if !ok {
		t.Fatalf("no proposal: %v", res)
	}
	p0 := prop["predicates"].([]any)[0].(map[string]any)
	if _, has := p0["resource"]; has {
		t.Fatalf("resource proposed: %v", p0)
	}
}

// A parameter missing from one hit is skipped; the parameters after it are still proposed.
func TestP5xNarrowingMissingParamDoesNotStopLaterParams(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	obs := []any{
		n1wLedger("a", map[string]any{"a": "x", "b": "p"}),
		n1wLedger("a", map[string]any{"b": "q"}),
	}
	res := anlSuggestNarrowing(policy, obs, map[string]any{"minSamples": 1.0})
	if got := k1xInConditions(t, res); got != 1 {
		t.Fatalf("%d in-conditions, want 1", got)
	}
}

// Equal denial counts order by verb, whatever the order they were seen in.
func TestP5xNarrowingAccessRequestTiesOrderByVerb(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
	obs := []any{kill3AnlLedger("m", "denied", map[string]any{}), kill3AnlLedger("z", "denied", map[string]any{})}
	res := anlSuggestNarrowing(policy, obs, nil)
	reqs := res["accessRequests"].([]any)
	if len(reqs) != 2 || reqs[0].(map[string]any)["verb"] != "m" || reqs[1].(map[string]any)["verb"] != "z" {
		t.Fatalf("access requests: %v", reqs)
	}
}

// A signed request whose signer or signature does not decode as the right-sized key or signature is refused.
func TestP5xAccessRequestUndecodableKeyOrSignatureRefused(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	good := anlSignAccessRequest(map[string]any{"v": 1, "kind": "pca-access-request"}, kp)
	if !anlVerifyAccessRequest(good, nil) {
		t.Fatal("a freshly signed request must verify")
	}
	for _, field := range []string{"signer", "sig"} {
		bad := map[string]any{}
		for k, v := range good {
			bad[k] = v
		}
		bad[field] = "AAAA"
		if anlVerifyAccessRequest(bad, nil) {
			t.Errorf("a short %s verified", field)
		}
	}
}
