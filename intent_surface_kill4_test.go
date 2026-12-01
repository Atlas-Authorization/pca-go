package pca

import (
	"testing"
)

func p1xAttest(t *testing.T) (*KeyPair, map[string]any) {
	t.Helper()
	key := n6uKey(t)
	good, err := SignIntentMapAttestation(intentKillMap(), key, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key, good
}

func p1xCopy(a map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	return out
}

func p1xReason(t *testing.T, name string, r map[string]any, want string) {
	t.Helper()
	if r["ok"] != false || r["reason"] != want {
		t.Errorf("%s: %v", name, r)
	}
}

func TestP1xIntentAttestationExpectedSigner(t *testing.T) {
	key, good := p1xAttest(t)
	if r := VerifyIntentMapAttestation(good, map[string]any{"expectedSigner": key.Public}); r["ok"] != true {
		t.Fatalf("the expected signer verifies: %v", r)
	}
	other := n6uKey(t).Public + "x"
	p1xReason(t, "other signer", VerifyIntentMapAttestation(good, map[string]any{"expectedSigner": other}), "signer mismatch")
}

func TestP1xIntentAttestationSuiteGates(t *testing.T) {
	_, good := p1xAttest(t)
	with := func(f func(a map[string]any)) map[string]any {
		a := p1xCopy(good)
		f(a)
		return a
	}
	p1xReason(t, "unknown suite", VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = "no-such-suite" }), nil), "unknown signature suite")
	p1xReason(t, "non-string suite", VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = 5.0 }), nil), "unknown signature suite")
	const pqMsg = "an ed25519 artifact must not carry pq_pk / pq_sig"
	p1xReason(t, "pq_pk only", VerifyIntentMapAttestation(with(func(a map[string]any) { a["pq_pk"] = "x" }), nil), pqMsg)
	p1xReason(t, "pq_sig only", VerifyIntentMapAttestation(with(func(a map[string]any) { a["pq_sig"] = "x" }), nil), pqMsg)
	p1xReason(t, "explicit ed25519 with pq_pk", VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = "ed25519"; a["pq_pk"] = "x" }), nil), pqMsg)
	if r := VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = "ed25519" }), nil); r["ok"] != true {
		t.Fatalf("an explicit ed25519 suite verifies: %v", r)
	}
	p1xReason(t, "pq suite without a pq key", VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = "ml-dsa-65" }), nil),
		"malformed intent map attestation: canonicalize: unsupported type undefined")
	p1xReason(t, "pq key with no encoding", VerifyIntentMapAttestation(with(func(a map[string]any) { a["alg"] = "ml-dsa-65"; a["pq_pk"] = make(chan int) }), nil),
		"malformed intent map attestation: the attestation is not canonicalizable")
	p1xReason(t, "tampered", VerifyIntentMapAttestation(with(func(a map[string]any) { a["signed_at"] = 6.0 }), nil), "bad signature")
}

func TestP1xIntentAttestationAgainstAMap(t *testing.T) {
	_, good := p1xAttest(t)
	m := intentKillMap()
	if r := VerifyIntentMapAttestation(good, nil, m); r["ok"] != true {
		t.Fatalf("the signed map: %v", r)
	}
	badShape := intentKillMap()
	badShape["kind"] = "other"
	p1xReason(t, "bad shape", VerifyIntentMapAttestation(good, nil, badShape), "not an intent map v1")
	changed := intentKillMap()
	changed["metrics"].(map[string]any)["residual_risk_ppm"] = jsNumber(8)
	p1xReason(t, "other map", VerifyIntentMapAttestation(good, nil, changed), "map digest mismatch")
	reref := p1xCopy(good)
	reref["intent_ref"] = B64u(make([]byte, 32))
	p1xReason(t, "other intent_ref", VerifyIntentMapAttestation(reref, nil, m), "intent_ref mismatch")
}

func TestP1xIntentSignObservationRefusals(t *testing.T) {
	if a, err := SignIntentObservation(map[string]any{}, nil, nil); err == nil || a != nil || err.Error() != "signIntentObservation: a key is required" {
		t.Fatalf("%v %v", a, err)
	}
	if a, err := SignIntentObservation(map[string]any{"x": make(chan int)}, n6uKey(t), nil); err == nil || a != nil {
		t.Fatalf("an observation that cannot be normalised is refused: %v %v", a, err)
	}
}

func TestP1xIntentAnchorReceiptGates(t *testing.T) {
	d := B64u(make([]byte, 32))
	for name, c := range map[string]struct {
		r    any
		want string
	}{
		"not an object":  {"x", "malformed anchor receipt: not an object"},
		"unknown kind":   {map[string]any{"kind": "bogus", "digest": d}, "unknown anchor kind"},
		"no kind":        {map[string]any{"digest": d}, "unknown anchor kind"},
		"bad digest":     {map[string]any{"kind": "statement", "digest": "abc"}, "digest is not canonical base64url (32 bytes)"},
		"no tree head":   {map[string]any{"kind": "statement", "digest": d}, "malformed anchor receipt: no signed tree head"},
		"wrong log head": {map[string]any{"kind": "map", "digest": d, "signed_tree_head": map[string]any{"principal": "p", "instance_id": "inst"}}, "not a head of this instance intent log"},
	} {
		p1xReason(t, name, VerifyIntentAnchor(c.r, "guardian", "inst"), c.want)
	}
}
