package pca

import (
	"encoding/json"
	"math"
	"testing"
)

func nyKillDeep() map[string]any {
	var v any = "x"
	for i := 0; i < 40; i++ {
		v = map[string]any{"a": v}
	}
	return map[string]any{"deep": v}
}

func nyKillInput(body any) map[string]any {
	return map[string]any{
		"request":  map[string]any{"method": "get", "url": "https://api.example.com/x"},
		"response": map[string]any{"status": json.Number("200"), "body": body},
	}
}

func nyKillNotarize(t *testing.T, body any, observedAt int64) (map[string]any, map[string]any, *KeyPair) {
	t.Helper()
	key := killFixKey("notary")
	res, err := NotarizeResponse(nyKillInput(body), NotarizeOptions{NotaryKey: key, ObservedAt: &observedAt, Salt: func() []byte { return make([]byte, 16) }})
	if err != nil {
		t.Fatal(err)
	}
	return res["attestation"].(map[string]any), res["witness"].(map[string]any), key
}

func nyKillCopy(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestNotaryKillHelpers(t *testing.T) {
	if nyCanonicalEqual(nyKillDeep(), "x") || nyCanonicalEqual("x", nyKillDeep()) {
		t.Fatal("a value that cannot be canonicalised is never equal")
	}
	if !nyCanonicalEqual(map[string]any{"b": "1", "a": "2"}, map[string]any{"a": "2", "b": "1"}) {
		t.Fatal("canonical equality ignores key order")
	}
	if s, ok := nyPub((*KeyPair)(nil)); s != "" || ok {
		t.Fatalf("nil key pair: %q %v", s, ok)
	}
	if s, ok := nyPub(42); s != "" || ok {
		t.Fatalf("unsupported key type: %q %v", s, ok)
	}
	if _, err := nyChunk("\xff", 1); err == nil {
		t.Fatal("invalid UTF-8 cannot be chunked")
	}
}

func TestNotaryKillNotarizeRefusals(t *testing.T) {
	key := killFixKey("notary")
	in := nyKillInput("body")
	delete(in, "response")
	if _, err := NotarizeResponse(in, NotarizeOptions{NotaryKey: key}); err == nil || err.Error() != "notarizeResponse: response is required" {
		t.Fatalf("missing response: %v", err)
	}
	in = nyKillInput(map[string]any{"a": "b"})
	in["request"].(map[string]any)["headers"] = "not-an-object"
	if _, err := NotarizeResponse(in, NotarizeOptions{NotaryKey: key}); err == nil || err.Error() != "notarizeResponse: request.headers must be an object" {
		t.Fatalf("bad headers: %v", err)
	}
}

func TestNotaryKillDiscloseField(t *testing.T) {
	att, wit, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	d, err := DiscloseField(att, wit, "a")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := d["proof"].(map[string]any)["path"].([]any); !ok || p == nil || len(p) != 0 {
		t.Fatalf("a single-leaf proof has an empty, non-nil path: %#v", d["proof"])
	}
	bad := map[string]any{"leaves": []any{nil, map[string]any{"path": []any{"a"}, "value": "b", "salt": "s"}}}
	if _, err := DiscloseField(att, bad, "a"); err == nil || err.Error() != "discloseField: a witness leaf is null" {
		t.Fatalf("null leaf: %v", err)
	}
}

func nyKillValidCommit() map[string]any {
	return map[string]any{"alg": NotaryBodyCommitAlg, "root": b64.EncodeToString(make([]byte, 32)), "size": json.Number("1")}
}

func TestNotaryKillValidCommit(t *testing.T) {
	if !nyValidCommit(nyKillValidCommit()) {
		t.Fatal("the fixture commit is valid")
	}
	c := nyKillValidCommit()
	c["alg"] = "other"
	if nyValidCommit(c) {
		t.Fatal("wrong alg")
	}
	c = nyKillValidCommit()
	delete(c, "root")
	if nyValidCommit(c) {
		t.Fatal("missing root")
	}
	c = nyKillValidCommit()
	c["root"] = "short"
	if nyValidCommit(c) {
		t.Fatal("root is not a b64u(32) value")
	}
}

func TestNotaryKillValidSession(t *testing.T) {
	att, _, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	base := att["session"].(map[string]any)
	if !nyValidSession(base) {
		t.Fatal("the notarized session is valid")
	}
	cases := map[string]any{
		"v":                    json.Number("2"),
		"method":               json.Number("5"),
		"url":                  json.Number("5"),
		"requestHeadersDigest": json.Number("5"),
		"responseStatus":       "200",
		"observedAt":           "1000",
		"responseBodyCommit":   "x",
	}
	for k, bad := range cases {
		s := nyKillCopy(base)
		s[k] = bad
		if nyValidSession(s) {
			t.Fatalf("a session with a bad %s must be invalid", k)
		}
	}
	s := nyKillCopy(base)
	delete(s, "v")
	if nyValidSession(s) {
		t.Fatal("a session without v must be invalid")
	}
}

func TestNotaryKillFreshnessNowMustBeFinite(t *testing.T) {
	att, wit, key := nyKillNotarize(t, map[string]any{"a": "b"}, 0)
	disc, err := DiscloseField(att, wit, "a")
	if err != nil {
		t.Fatal(err)
	}
	cv, err := RequireAttestedFact(RequireAttestedFactOpts{Notary: key.Public, Path: []any{"a"}, Equals: "b"})
	if err != nil {
		t.Fatal(err)
	}
	ev := map[string]any{"attestation": att, "disclosure": disc}
	pol := func(now any) map[string]any {
		return map[string]any{"maxAgeMs": json.Number("1000"), "now": now}
	}
	if r := EvaluateAttestedFactCaveat(cv, ev, pol(json.Number("0"))); r["ok"] != true {
		t.Fatalf("fixture evidence must pass with a finite now: %v", r)
	}
	for name, now := range map[string]any{"string": "x", "NaN": math.NaN(), "Infinity": json.Number("Infinity")} {
		r := EvaluateAttestedFactCaveat(cv, ev, pol(now))
		if r["ok"] != false || r["reason"] != "attestation is stale or from the future" {
			t.Fatalf("a %s now must fail closed: %v", name, r)
		}
	}
}
