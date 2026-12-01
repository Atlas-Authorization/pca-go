package pca

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

type n6zRevEnv struct {
	set   *RevocationSet
	root  string
	calls []string
}

func n6zRevNew() *n6zRevEnv {
	s := NewRevocationSet("m")
	return &n6zRevEnv{set: s, root: s.Root()}
}

func (e *n6zRevEnv) proofFor(id string, _ RevocationCheckContext) any {
	e.calls = append(e.calls, id)
	p, err := e.set.NonMembershipProof(id)
	if err != nil {
		return nil
	}
	return p
}

func n6zChain(ids ...string) []any {
	out := []any{}
	for _, id := range ids {
		out = append(out, map[string]any{"id": id})
	}
	return out
}

func n6zCtx(p map[string]any) RevocationCheckContext {
	ms := int64(2000)
	return RevocationCheckContext{PCActn: p, NowEpoch: &ms}
}

func n6zBuild(t *testing.T, o RevocationCheckerOptions) RevocationChecker {
	t.Helper()
	chk, err := CreateRevocationChecker(o)
	if err != nil {
		t.Fatal(err)
	}
	return chk
}

func n6zWant(t *testing.T, label string, r RevocationCheckResult, ok bool, reason string) {
	t.Helper()
	if !r.Enforced || r.OK != ok || r.Reason != reason {
		t.Fatalf("%s: got %+v, want ok=%v %q", label, r, ok, reason)
	}
}

func TestN6zRevocationCheckerBareRootAndIds(t *testing.T) {
	e := n6zRevNew()
	o := RevocationCheckerOptions{Root: func(RevocationCheckContext) string { return e.root }, ProofFor: e.proofFor}
	chk := n6zBuild(t, o)
	n6zWant(t, "chain", chk(n6zCtx(map[string]any{"cap_chain": n6zChain("a", "b")})), true, "")
	if !reflect.DeepEqual(e.calls, []string{"a", "b"}) {
		t.Fatalf("every id of the cap_chain is checked, in order: %v", e.calls)
	}
	e.calls = nil
	n6zWant(t, "no chain", chk(n6zCtx(map[string]any{})), true, "")
	if len(e.calls) != 0 {
		t.Fatalf("no ids, no proofs: %v", e.calls)
	}
	// Ids overrides the chain
	e.calls = nil
	o.Ids = func(RevocationCheckContext) []string { return []string{"b"} }
	n6zWant(t, "ids", n6zBuild(t, o)(n6zCtx(map[string]any{"cap_chain": n6zChain("a", "b")})), true, "")
	if !reflect.DeepEqual(e.calls, []string{"b"}) {
		t.Fatalf("Ids replaces the chain: %v", e.calls)
	}
	// a revoked id has no proof
	n6zWant(t, "revoked", chk(n6zCtx(map[string]any{"cap_chain": n6zChain("a", "m")})), false, "no non-membership proof for m")
	// a proof that does not cover the id
	o2 := RevocationCheckerOptions{Root: o.Root, ProofFor: func(id string, c RevocationCheckContext) any { return e.proofFor("a", c) }}
	n6zWant(t, "bad proof", n6zBuild(t, o2)(n6zCtx(map[string]any{"cap_chain": n6zChain("z")})), false, "capability z is revoked or proof invalid")
	// no ProofFor: denied
	o3 := RevocationCheckerOptions{Root: o.Root}
	n6zWant(t, "no ProofFor", n6zBuild(t, o3)(n6zCtx(map[string]any{"cap_chain": n6zChain("a")})), false, "no non-membership proof for a")
	// no root: denied; a wrong root: the proof fails against it
	n6zWant(t, "no root", n6zBuild(t, RevocationCheckerOptions{ProofFor: e.proofFor})(n6zCtx(map[string]any{})), false, "no revocation root")
	o4 := RevocationCheckerOptions{Root: func(RevocationCheckContext) string { return "zz" }, ProofFor: e.proofFor}
	n6zWant(t, "wrong root", n6zBuild(t, o4)(n6zCtx(map[string]any{"cap_chain": n6zChain("a")})), false, "capability a is revoked or proof invalid")
}

func TestN6zRevocationCheckerServerClassIsStricter(t *testing.T) {
	issued := 1500.0
	maxAge := 100000.0
	base := RevocationCheckerOptions{
		Policy:       RevocationStalenessPolicy{MaxRevocationAgeMs: &maxAge},
		Root:         func(RevocationCheckContext) string { return n6zRevNew().root },
		RootIssuedAt: func(RevocationCheckContext) *float64 { return &issued },
	}
	p := map[string]any{"action": map[string]any{"reversibility_class": "reversible"}}
	n6zWant(t, "signed class only", n6zBuild(t, base)(n6zCtx(p)), true, "")
	base.ReversibilityClass = func(RevocationCheckContext) string { return "reversible" }
	n6zWant(t, "server reversible", n6zBuild(t, base)(n6zCtx(p)), true, "")
	base.ReversibilityClass = func(RevocationCheckContext) string { return "irreversible" }
	r := n6zBuild(t, base)(n6zCtx(p))
	if !r.Enforced || r.OK || !strings.HasPrefix(r.Reason, "unsigned revocation root refused for an irreversible action") {
		t.Fatalf("the server class makes the action irreversible: %+v", r)
	}
}

func TestN6zRevocationCheckerSignedEpoch(t *testing.T) {
	e := n6zRevNew()
	seed := bytes.Repeat([]byte{7}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := SignRevocationEpoch(seed, RevocationEpochBody{InstanceID: "i", GrantRef: "g", Epoch: 5, SetSize: 1, Root: e.root, IssuedAt: 1000, NotAfter: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	var accepted []map[string]any
	o := RevocationCheckerOptions{
		Epoch:           func(RevocationCheckContext) map[string]any { return ep },
		GuardianPublic:  kp.Public,
		ProofFor:        e.proofFor,
		OnEpochAccepted: func(m map[string]any, _ RevocationCheckContext) { accepted = append(accepted, m) },
	}
	pc := func(grant string, epoch any) map[string]any {
		p := map[string]any{"grant_ref": grant, "cap_chain": n6zChain("a")}
		if epoch != nil {
			p["freshness"] = map[string]any{"epoch": epoch}
		}
		return p
	}
	chk := n6zBuild(t, o)
	n6zWant(t, "ok", chk(n6zCtx(pc("g", jsNumber(5)))), true, "")
	if len(accepted) != 1 || !reflect.DeepEqual(accepted[0], ep) {
		t.Fatalf("the accepted epoch is reported once: %v", accepted)
	}
	n6zWant(t, "no freshness in the PCActn", chk(n6zCtx(pc("g", nil))), true, "")
	n6zWant(t, "PCActn older than the epoch", chk(n6zCtx(pc("g", jsNumber(4)))), false, "PCActn freshness.epoch 4 predates the revocation epoch 5")
	n6zWant(t, "other grant", chk(n6zCtx(pc("x", jsNumber(5)))), false, "revocation epoch is for a different grant")
	accepted = nil
	// the verifier's rollback pin
	last := 6.0
	o.LastAcceptedEpoch = func(RevocationCheckContext) *float64 { return &last }
	n6zWant(t, "rollback", n6zBuild(t, o)(n6zCtx(pc("g", jsNumber(5)))), false, "revocation epoch 5 is older than the last accepted 6 (rollback)")
	if len(accepted) != 0 {
		t.Fatalf("a refused epoch is not reported accepted: %v", accepted)
	}
	last = 5
	n6zWant(t, "pin equal", n6zBuild(t, o)(n6zCtx(pc("g", jsNumber(5)))), true, "")
	// no epoch presented
	o.Epoch = func(RevocationCheckContext) map[string]any { return nil }
	n6zWant(t, "no epoch", n6zBuild(t, o)(n6zCtx(pc("g", jsNumber(5)))), false, "no signed revocation epoch")
}
