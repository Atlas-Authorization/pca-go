package pca

import (
	"math"
	"strings"
	"testing"
	"time"
)

func p3xRotChain(t *testing.T) ([]any, *KeyPair, *KeyPair, *KeyPair, *KeyPair) {
	t.Helper()
	a, b, c := rotKillKeys(t)
	nk, err := KeyPairFromSeed(fill(32, 4))
	if err != nil {
		t.Fatal(err)
	}
	root, err := seal(a.Public, b.Public, []any{}, "", "", a, nil)
	if err != nil {
		t.Fatal(err)
	}
	child, err := rotDelegate(root, c.Public, []any{}, b)
	if err != nil {
		t.Fatal(err)
	}
	return []any{root, child}, a, b, c, nk
}

func TestP3xRotateOptionsAt(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		b := bad
		if v, err := (RotateOptions{Now: &b}).at("ctx"); err == nil || v != 0 || err.Error() != "ctx: now must be a finite number" {
			t.Fatalf("now %v: %v %v", bad, v, err)
		}
	}
	z := math.Copysign(0, -1)
	if v, err := (RotateOptions{Now: &z}).at("ctx"); err != nil || v != 0 || math.Signbit(v) {
		t.Fatalf("-0 is recorded as 0: %v %v", v, err)
	}
	before := float64(time.Now().UnixMilli())
	v, err := (RotateOptions{}).at("ctx")
	if err != nil || v < before || v > before+60000 {
		t.Fatalf("the wall clock: %v %v (before %v)", v, err, before)
	}
}

func TestP3xRotateAgentKeyDefaultsToTheWallClock(t *testing.T) {
	chain, _, b, _, nk := p3xRotChain(t)
	before := float64(time.Now().UnixMilli())
	res, err := RotateAgentKey(chain, b, nk, RotateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if at := jsF(res.Revocation["revokedAt"]); at < before || at > before+60000 {
		t.Fatalf("revokedAt %v (before %v)", at, before)
	}
}

func TestP3xRotationErrorsNameTheirCause(t *testing.T) {
	chain, a, b, _, nk := p3xRotChain(t)
	if r, err := RotateAgentKey(nil, b, nk, RotateOptions{}); err == nil || r != nil || err.Error() != "rotateAgentKey: empty chain" {
		t.Fatalf("empty chain: %v %v", r, err)
	}
	if r, err := RotateAgentKey(chain, nil, nk, RotateOptions{}); err == nil || r != nil || err.Error() != "rotateAgentKey: oldHolderSecret is required" {
		t.Fatalf("missing old holder: %v %v", r, err)
	}
	if r, err := RotatePrincipalKey(chain, a, nk, nil, RotateOptions{}); err == nil || r != nil ||
		err.Error() != "rotatePrincipalKey: expected 1 holderSecrets (one per non-root hop), got 0" {
		t.Fatalf("holder count: %v %v", r, err)
	}
	if r, err := RotatePrincipalKey(chain, a, nil, []*KeyPair{b}, RotateOptions{}); err == nil || r != nil ||
		err.Error() != "rotatePrincipalKey: newPrincipalKeyPair is required" {
		t.Fatalf("missing new principal: %v %v", r, err)
	}
}

func TestP3xCompromisedKeyFlowRefusals(t *testing.T) {
	chain, _, b, c, nk := p3xRotChain(t)
	if r, err := CompromisedKeyFlow(nil, c.Public, nk, b, RotateOptions{}); err == nil || r != nil || err.Error() != "compromisedKeyFlow: empty chain" {
		t.Fatalf("empty chain: %v %v", r, err)
	}
	if r, err := CompromisedKeyFlow(chain, nk.Public, nk, b, RotateOptions{}); err == nil || r != nil ||
		err.Error() != "compromisedKeyFlow: holder "+nk.Public+" is not in the chain" {
		t.Fatalf("absent holder: %v %v", r, err)
	}
	if r, err := CompromisedKeyFlow(chain, b.Public, nk, b, RotateOptions{}); err == nil || r != nil || !strings.Contains(err.Error(), "is the root holder") {
		t.Fatalf("root holder: %v %v", r, err)
	}
}

func TestP3xRotDelegateDropsHolderPqForAnotherHolder(t *testing.T) {
	a, b, c := rotKillKeys(t)
	parent := map[string]any{"id": "x", "issuer": a.Public, "holder": b.Public, "caveats": []any{}, "holder_pq": "pq-commit"}
	out, err := rotDelegate(parent, c.Public, []any{}, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out["holder_pq"]; has {
		t.Fatalf("a new holder does not inherit the commitment: %v", out)
	}
	if _, err := rotDelegate(parent, c.Public, []any{make(chan int)}, b); err == nil {
		t.Fatal("added caveats that cannot be serialised are refused")
	}
}

type p3xSink struct{ revoked []map[string]any }

func (s *p3xSink) Revoke(in map[string]any) (RevocationEntry, error) {
	s.revoked = append(s.revoked, in)
	return RevocationEntry{}, nil
}
func (s *p3xSink) Unrevoke(any) (bool, error)                    { return true, nil }
func (s *p3xSink) Lookup(string, string) (RevocationEntry, error) { return nil, nil }

func TestP3xApplyRotationPassesOnlyThePresentMembers(t *testing.T) {
	s := &p3xSink{}
	ids, err := ApplyRotation(s, map[string]any{"capIds": []any{"x"}}, nil)
	if err != nil || len(ids) != 1 || ids[0] != "x" || len(s.revoked) != 1 {
		t.Fatalf("%v %v %v", ids, err, s.revoked)
	}
	if in := s.revoked[0]; len(in) != 2 || in["kind"] != "cap" || in["value"] != "x" {
		t.Fatalf("a record without reason or revokedAt passes neither: %v", in)
	}
	s = &p3xSink{}
	if _, err := ApplyRotation(s, map[string]any{"capIds": []any{"y"}, "reason": "r"}, nil); err != nil {
		t.Fatal(err)
	}
	if in := s.revoked[0]; len(in) != 3 || in["reason"] != "r" {
		t.Fatalf("a present reason is passed: %v", in)
	}
}
