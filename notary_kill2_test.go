package pca

import (
	"encoding/json"
	"testing"
	"time"
)

func nywNotarize(t *testing.T, input map[string]any, opts NotarizeOptions) (map[string]any, error) {
	t.Helper()
	return NotarizeResponse(input, opts)
}

func TestN2wNotarizeInputRefusals(t *testing.T) {
	key := killFixKey("notary")
	if _, err := nywNotarize(t, nil, NotarizeOptions{NotaryKey: key}); err == nil || err.Error() != "notarizeResponse: request is required" {
		t.Fatalf("nil map input: %v", err)
	}
	if _, err := NotarizeResponse("not an object", NotarizeOptions{NotaryKey: key}); err == nil || err.Error() != "notarizeResponse: input must be an object" {
		t.Fatalf("non-object input: %v", err)
	}
	if _, err := NotarizeResponse(nyKillInput("body"), NotarizeOptions{}); err == nil || err.Error() != "notarizeResponse: a notary key is required" {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := NotarizeResponse(nyKillInput("\xff"), NotarizeOptions{NotaryKey: key, TextChunkSize: 1}); err == nil || err.Error() != "canonicalize: lone surrogate in string" {
		t.Fatalf("unchunkable text: %v", err)
	}
}

func TestN2wNotarizeRandomSaltIs16Bytes(t *testing.T) {
	res, err := NotarizeResponse(nyKillInput("ab"), NotarizeOptions{NotaryKey: killFixKey("notary")})
	if err != nil {
		t.Fatal(err)
	}
	leaves := res["witness"].(map[string]any)["leaves"].([]any)
	if len(leaves) != 1 {
		t.Fatalf("leaves %d", len(leaves))
	}
	salt, _ := leaves[0].(map[string]any)["salt"].(string)
	if _, ok := DecodeB64uStrict(salt, 16); !ok {
		t.Fatalf("salt %q is not 16 bytes", salt)
	}
}

func TestN2wNotarizeDefaultObservedAtIsNow(t *testing.T) {
	before := time.Now().UnixMilli()
	res, err := NotarizeResponse(nyKillInput("ab"), NotarizeOptions{NotaryKey: killFixKey("notary")})
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().UnixMilli()
	obs, err := json.Number(res["attestation"].(map[string]any)["session"].(map[string]any)["observedAt"].(json.Number)).Int64()
	if err != nil || obs < before || obs > after {
		t.Fatalf("observedAt %d not in [%d, %d] (%v)", obs, before, after, err)
	}
}

// A chunk size far beyond the text length is clamped to the text length: one chunk, whatever the platform does with the huge float.
func TestN2wNotarizeHugeChunkSize(t *testing.T) {
	res, err := NotarizeResponse(nyKillInput("abc"), NotarizeOptions{NotaryKey: killFixKey("notary"), TextChunkSize: 1e30})
	if err != nil {
		t.Fatal(err)
	}
	leaves := res["witness"].(map[string]any)["leaves"].([]any)
	if len(leaves) != 1 || leaves[0].(map[string]any)["value"] != "abc" {
		t.Fatalf("%v", leaves)
	}
}

func nywLeaf(path any, value, salt any) map[string]any {
	m := map[string]any{"value": value, "salt": salt}
	if path != nil {
		m["path"] = path
	}
	return m
}

func TestN2wDiscloseFieldRefusals(t *testing.T) {
	att, wit, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	if _, err := DiscloseField(att, wit, 5); err == nil || err.Error() != "discloseField: path must be an array or a string" {
		t.Fatalf("bad path type: %v", err)
	}
	good := nywLeaf([]any{"a"}, "b", "s")
	// a non-object leaf before the match: the scan skips it, the digest pass then rejects it
	w := map[string]any{"leaves": []any{"x", good}}
	if _, err := DiscloseField(att, w, "a"); err == nil || err.Error() != "discloseField: a witness leaf is malformed" {
		t.Fatalf("non-object leaf: %v", err)
	}
	for _, drop := range []string{"path", "value", "salt"} {
		bad := nywLeaf([]any{"z"}, "b", "s")
		delete(bad, drop)
		w := map[string]any{"leaves": []any{good, bad}}
		if _, err := DiscloseField(att, w, "a"); err == nil || err.Error() != "discloseField: a witness leaf is malformed" {
			t.Fatalf("leaf without %s: %v", drop, err)
		}
	}
	unhashable := nywLeaf([]any{"a"}, nyKillDeep(), "s")
	if r, err := DiscloseField(att, map[string]any{"leaves": []any{unhashable}}, "a"); err == nil || r != nil {
		t.Fatalf("an unhashable leaf must error: %v %v", r, err)
	}
}

func TestN2wDiscloseFieldPicksTheFirstMatch(t *testing.T) {
	att, _, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	w := map[string]any{"leaves": []any{nywLeaf([]any{"a"}, "first", "s1"), nywLeaf([]any{"a"}, "second", "s2")}}
	d, err := DiscloseField(att, w, "a")
	if err != nil {
		t.Fatal(err)
	}
	if d["value"] != "first" || d["salt"] != "s1" || d["proof"].(map[string]any)["index"] != nyNum(0) {
		t.Fatalf("%v", d)
	}
}

func TestN2wValidCommitSizeMustBePositive(t *testing.T) {
	c := nyKillValidCommit()
	c["size"] = json.Number("0")
	if nyValidCommit(c) {
		t.Fatal("size 0 is not a committed body")
	}
}

// nywResigned replaces the session's body commit with a one-leaf tree over leaf and re-signs, so the disclosure can be built by hand.
func nywResigned(t *testing.T, key *KeyPair, leaf any) map[string]any {
	t.Helper()
	att, _, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	session := nyKillCopy(att["session"].(map[string]any))
	root, err := MerkleRoot([]any{leaf})
	if err != nil {
		t.Fatal(err)
	}
	session["responseBodyCommit"] = map[string]any{"alg": NotaryBodyCommitAlg, "root": root, "size": nyNum(1)}
	msg, err := NotaryMessage(session)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"session": session, "notary": key.Public, "sig": b64.EncodeToString(key.Sign(msg))}
}

func TestN2wVerifyDisclosedFieldPathMustBeAList(t *testing.T) {
	key := killFixKey("notary")
	proof := func() map[string]any {
		return map[string]any{"index": nyNum(0), "size": nyNum(1), "path": []any{}}
	}
	okAtt := nywResigned(t, key, nyLeafObject([]any{"a"}, "v", "s"))
	if !VerifyDisclosedField(okAtt, map[string]any{"path": []any{"a"}, "value": "v", "salt": "s", "proof": proof()}, key) {
		t.Fatal("the hand-built list-path disclosure must verify")
	}
	strAtt := nywResigned(t, key, nyLeafObject("a", "v", "s"))
	if VerifyDisclosedField(strAtt, map[string]any{"path": "a", "value": "v", "salt": "s", "proof": proof()}, key) {
		t.Fatal("a disclosure whose path is not a list must fail even if the leaf hashes under the root")
	}
}

func TestN2wBindFactRefusesANonObjectAttestation(t *testing.T) {
	if _, err := BindFactToPcActn("x", map[string]any{"a": "b"}); err == nil || err.Error() != "bindFactToPcActn: attestation must be an object" {
		t.Fatalf("%v", err)
	}
}

func TestN2wFactMatchesPcActnEveryGate(t *testing.T) {
	att, _, _ := nyKillNotarize(t, map[string]any{"a": "b"}, 1000)
	ref, err := FactRef(att)
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]any{"provenance": map[string]any{"trusted_refs": []any{ref}}}
	bound, err := BindFactToPcActn(att, good)
	if err != nil {
		t.Fatal(err)
	}
	if !FactMatchesPcActn(bound, good) {
		t.Fatal("the two-way bound fact must match")
	}
	cases := map[string]any{
		"not an object":      []any{"x"},
		"no provenance":      map[string]any{"a": "b"},
		"no trusted_refs":    map[string]any{"provenance": map[string]any{}},
		"ref not in the list": map[string]any{"provenance": map[string]any{"trusted_refs": []any{"other"}}},
	}
	for name, p := range cases {
		b, err := BindFactToPcActn(att, p)
		if err != nil {
			t.Fatal(err)
		}
		if FactMatchesPcActn(b, p) {
			t.Fatalf("%s must not match", name)
		}
	}
	// an attestation FactRef cannot digest never matches, even against an empty-string ref
	p := map[string]any{"provenance": map[string]any{"trusted_refs": []any{""}}}
	b, err := BindFactToPcActn(map[string]any{}, p)
	if err != nil {
		t.Fatal(err)
	}
	if FactMatchesPcActn(b, p) {
		t.Fatal("an attestation without session/notary/sig has no fact ref")
	}
}
