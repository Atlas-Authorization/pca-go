package pca

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestN2zPqtSafeIntegerBoundary(t *testing.T) {
	for in, want := range map[string]bool{"9007199254740991": true, "-9007199254740991": true, "9007199254740992": false, "-9007199254740992": false, "1.5": false, "0": true} {
		if got := pqtIsSafeInteger(json.Number(in)); got != want {
			t.Fatalf("%s: got %v", in, got)
		}
	}
}

func TestN2zPqtJsStrNullAndClone(t *testing.T) {
	if got := pqtJsStr(nil); got != "null" {
		t.Fatalf("null: %q", got)
	}
	src := map[string]any{"a": map[string]any{"b": "x"}, "l": []any{"y"}}
	c := pqtClone(src).(map[string]any)
	src["a"].(map[string]any)["b"] = "changed"
	src["l"].([]any)[0] = "changed"
	if c["a"].(map[string]any)["b"] != "x" || c["l"].([]any)[0] != "y" {
		t.Fatalf("the clone shares structure with its source: %v", c)
	}
	if c2 := pqtClone(src).(map[string]any); c2["a"].(map[string]any)["b"] != "changed" {
		t.Fatalf("a fresh clone sees the current value: %v", c2)
	}
}

func TestN2zPqtSignerSetCommitmentIdentifiers(t *testing.T) {
	pk := b64.EncodeToString(make([]byte, 32))
	for _, id := range []json.Number{"0", "-1", "1.5", "9007199254740992"} {
		s, err := SignerSetCommitment([]any{map[string]any{"identifier": id, "publicKey": pk}})
		if s != "" || err == nil || err.Error() != "signerSetCommitment: participant identifiers must be positive safe integers" {
			t.Fatalf("%s: %q %v", id, s, err)
		}
	}
	if s, err := SignerSetCommitment([]any{map[string]any{"identifier": json.Number("1"), "publicKey": pk}}); err != nil || s == "" {
		t.Fatalf("identifier 1: %q %v", s, err)
	}
}

func TestN2zPqtIssueGroupDescriptorNeedsAParticipantList(t *testing.T) {
	d, err := IssueGroupDescriptor(make([]byte, 32), b64.EncodeToString(make([]byte, 32)), json.Number("1"), "x")
	if err == nil || d != nil || err.Error() != "issueGroupDescriptor: participants must be a list" {
		t.Fatalf("got %v %v", d, err)
	}
}

// A descriptor whose signed body cannot be canonicalised is reported as malformed, not as a signature failure.
func TestN2zPqtVerifyGroupDescriptorUnhashableBody(t *testing.T) {
	auth := b64.EncodeToString(make([]byte, 32))
	d := map[string]any{"v": pqtIntNum(GroupDescriptorVersion), "suite": GroupSuite, "groupPublicKey": killLoneSurrogate, "t": pqtIntNum(1), "n": pqtIntNum(1), "signerSetCommitment": "x"}
	s := map[string]any{"descriptor": d, "authority": auth, "sig": b64.EncodeToString(make([]byte, 64))}
	r := VerifyGroupDescriptor(s, map[string]any{"trustedAuthorities": []any{auth}})
	if r == nil || r["ok"] != false || r["reason"] != "group descriptor could not be verified (malformed)" {
		t.Fatalf("got %v", r)
	}
}

func TestN2zPqtNormalizePoolAcceptsEveryListShape(t *testing.T) {
	raw := make([]byte, mlDsaPublicKeyBytes)
	raw[0] = 1
	s := b64.EncodeToString(raw)
	for label, in := range map[string]any{"strings": []string{s, "junk"}, "bytes": [][]byte{raw, {1, 2}}, "mixed": []any{s, raw, 5.0, "junk"}} {
		pool, err := NormalizePqQuorumPool(in)
		if err != nil || len(pool) != 1 || !pool[s] {
			t.Fatalf("%s: %v %v", label, pool, err)
		}
	}
	if pool, err := NormalizePqQuorumPool("x"); err == nil || pool != nil {
		t.Fatalf("a non-list pool: %v %v", pool, err)
	}
}

func TestN2zPqtMlDsaSignerSeedAndQuorumSignerErrors(t *testing.T) {
	if s, err := NewMlDsa65Signer(make([]byte, 31)); err == nil || s != nil || err.Error() != "ML-DSA-65 seed must be 32 bytes" {
		t.Fatalf("got %v %v", s, err)
	}
	boom := errors.New("sign failed")
	if q, err := SignPqQuorum([]byte("m"), []PqSigner{n2zFailSigner{boom}}, nil); err != boom || q != nil {
		t.Fatalf("got %v %v", q, err)
	}
}

type n2zFailSigner struct{ err error }

func (n2zFailSigner) Public() []byte                 { return make([]byte, mlDsaPublicKeyBytes) }
func (s n2zFailSigner) Sign([]byte) ([]byte, error) { return nil, s.err }

func TestN2zPqtHybridSignRefusals(t *testing.T) {
	signer, err := NewMlDsa65Signer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	signers := []PqSigner{signer}
	quorum := []FrostParticipantShare{{Identifier: 0}}
	good := b64.EncodeToString(make([]byte, 32))
	cases := []struct {
		label  string
		action map[string]any
		gk     any
		want   string
	}{
		{"unhashable action", pqtKillDeep(), good, ""},
		{"non-canonical key", map[string]any{}, "not-a-key", "hybridThresholdSign: FROST group public key is not canonical b64u(32)"},
		{"short raw key", map[string]any{}, make([]byte, 31), "hybridThresholdSign: FROST group public key must be 32 bytes"},
		{"key of another type", map[string]any{}, 5, "hybridThresholdSign: FROST group public key must be 32 bytes"},
		{"bad quorum member", map[string]any{}, make([]byte, 32), "frost: participant identifier must be a positive safe integer"},
	}
	for _, c := range cases {
		out, err := HybridThresholdSign(c.action, HybridFrost{GroupPublicKey: c.gk, Quorum: quorum, T: 1}, signers, nil)
		if err == nil || out != nil || (c.want != "" && err.Error() != c.want) {
			t.Fatalf("%s: %v %v", c.label, out, err)
		}
	}
}

func TestN2zPqtVerifierRefusals(t *testing.T) {
	if hook, err := CreateHybridThresholdVerifier(map[string]any{}); err == nil || hook != nil {
		t.Fatalf("a verifier without a pool: %v", err)
	}
	if r, err := VerifyHybridStepUp(map[string]any{}, map[string]any{"pqPublicKeys": []any{}}); err == nil || r != nil || err.Error() != "verifyHybridStepUp: step-up has no pcactn" {
		t.Fatalf("no pcactn: %v %v", r, err)
	}
	r := VerifyHybridThreshold("x", map[string]any{"v": json.Number("2")}, map[string]any{"pqPublicKeys": []any{}})
	if r["ok"] != false || r["reason"] != "malformed action or verifier options" {
		t.Fatalf("a non-object action: %v", r)
	}
	out, err := VerifyHybridStepUp(map[string]any{"pcactn": map[string]any{}}, map[string]any{"pqPublicKeys": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["reason"]; !has {
		t.Fatalf("a refused core carries its reason: %v", out)
	}
}
