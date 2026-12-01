package pca

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
)

// The sort of the check names must be total: the first two elements are compared too. A map ranges in a random order on every
// call, so many calls over many keys leave a wrongly ordered first pair no realistic chance of passing every time.
func TestN6sSvSortedKeysFirstPair(t *testing.T) {
	m := map[string]string{}
	for i := 0; i < 30; i++ {
		m[fmt.Sprintf("k%02d", i)] = "x"
	}
	for r := 0; r < 300; r++ {
		got := svSortedKeys(m)
		if len(got) != 30 {
			t.Fatalf("len %d", len(got))
		}
		for i, k := range got {
			if k != fmt.Sprintf("k%02d", i) {
				t.Fatalf("round %d: position %d is %q", r, i, k)
			}
		}
	}
}

func n6sV2Input(t *testing.T, f *v2fx) (map[string]any, map[string]any) {
	t.Helper()
	o := map[string]any{"grant": deepM(t, f.grant), "now": v2Now, "audience": v2Aud, "intentV2": deepM(t, f.ctx),
		"context": map[string]any{"params": deepM(t, f.params)}}
	return f.p2(), o
}

// a passing v2 session reports its checks as passes
func TestN6sSvV2SessionChecksPass(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	v := l7zSV(p, o)
	c := l7zChecks(t, v)
	if _, wire := c["wire"]; wire {
		t.Fatalf("the v2 fixture was refused on the wire: %s", l7zReasons(v))
	}
	for _, name := range []string{"schema", "intent_session", "accumulators"} {
		if c[name] != "pass" {
			t.Errorf("%s: %q (%s)", name, c[name], l7zReasons(v))
		}
	}
}

// every failed v2 check is reported when the PCActn carries a session; a PCActn with none reports only the core's first failure
func TestN6sSvV2FailuresAreFolded(t *testing.T) {
	f := newV2Fx(t)
	p, o := n6sV2Input(t, f)
	bad := deepM(t, f.ctx)
	bad["policy"] = "x"
	o["intentV2"] = bad
	r := l7zReasons(l7zSV(p, o))
	for _, name := range []string{"intent_session", "accumulators"} {
		if !strings.Contains(r, name+": malformed v2 context: policy must be an object") {
			t.Errorf("%s missing from %s", name, r)
		}
	}
	_, p2, o2 := l13Base(t, killFixGrant(t))
	o2["intentV2"] = map[string]any{"policy": "x"}
	r2 := l7zReasons(l7zSV(p2, o2))
	if !strings.Contains(r2, "schema: malformed v2 context: policy must be an object") {
		t.Fatalf("reasons: %s", r2)
	}
	if strings.Contains(r2, "intent_session: malformed") {
		t.Errorf("a PCActn without a session reported the session check: %s", r2)
	}
}

// a signed consistency token that matches the verifier's state passes; one behind it escalates
func TestN6sSvFreshAtPasses(t *testing.T) {
	k := newKey(t)
	tok := map[string]any{"v": jnum(1), "scope": "inst_1", "revocation_epoch": jnum(1), "ledger_tree_size": jnum(2),
		"budget_version": jnum(3), "policy_revision": jnum(4), "policy_digest": "pd", "issued_at": jnum(killFixNow - 1_000), "signer": k.id}
	c, err := canonBytes(tok)
	if err != nil {
		t.Fatal(err)
	}
	tok["sig"] = b64.EncodeToString(ed25519.Sign(k.priv, append([]byte(freshAtDomain), c...)))
	local := func(epoch int64) map[string]any {
		return map[string]any{"revocation_epoch": jnum(epoch), "ledger_tree_size": jnum(2), "budget_version": jnum(3),
			"policy_revision": jnum(4), "policy_digest": "pd"}
	}
	_, p, o := l13Base(t, killFixGrant(t), killActExtra("fresh_at", tok))
	o["freshAt"] = map[string]any{"signer": k.id, "scope": "inst_1", "local": local(1)}
	v := l7zSV(p, o)
	if got := l7zChecks(t, v)["fresh_at"]; got != "pass" {
		t.Fatalf("fresh_at %q (%s)", got, l7zReasons(v))
	}
	o["freshAt"] = map[string]any{"signer": k.id, "scope": "inst_1", "local": local(0)}
	v = l7zSV(p, o)
	if got := l7zChecks(t, v)["fresh_at"]; got != "fail" || !strings.Contains(l7zReasons(v), "escalate: stale_state (verifier state is behind the token on revocation_epoch)") {
		t.Errorf("a stale verifier: %q (%s)", got, l7zReasons(v))
	}
}

// the revocation epoch is bound to the grant id only when the grant has a string id
func TestN6sSvEpochGrantBinding(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	run := func(ref func(grant map[string]any) string, dropID bool) (string, string) {
		grant, p, o := l7zSVBase(t)
		r := ref(grant)
		if dropID {
			delete(grant, "id")
		}
		ep, err := SignRevocationEpoch(seed, RevocationEpochBody{InstanceID: "inst-1", GrantRef: r, Epoch: 1, SetSize: 0,
			Root: killFixDigest("root"), IssuedAt: killFixNow - 1_000, NotAfter: killFixNow + 60_000})
		if err != nil {
			t.Fatal(err)
		}
		o["context"].(map[string]any)["revocationEpoch"] = map[string]any{"guardianPublic": kp.Public, "epoch": l7zNorm(t, ep)}
		v := l7zSV(p, o)
		return l7zChecks(t, v)["freshness"], l7zReasons(v)
	}
	own := func(g map[string]any) string { id, _ := g["id"].(string); return id }
	other := func(map[string]any) string { return "another-grant" }
	if got, why := run(own, false); got != "pass" {
		t.Errorf("epoch for the grant: %q (%s)", got, why)
	}
	if got, why := run(other, false); got != "fail" || !strings.Contains(why, "revocation epoch is for a different grant") {
		t.Errorf("epoch for another grant: %q (%s)", got, why)
	}
	if got, why := run(other, true); got != "pass" {
		t.Errorf("a grant with no id binds no epoch: %q (%s)", got, why)
	}
}

// a leaf capability without a caveats list is a reference-style TypeError, denied as malformed
func TestN6sSvLeafWithoutCaveatsDenies(t *testing.T) {
	grant, p, o := l7zSVBase(t)
	p["cap_chain"] = []any{grant, map[string]any{}}
	v := l7zSV(p, o)
	if v["allow"] != false || !strings.Contains(l7zReasons(v), "reading 'slice'") {
		t.Fatalf("verdict: %v", v)
	}
}

// the reversibility class a delegated caveat sees is the action's own, else the signed plan node's
func TestN6sSvDelegatedCaveatReversibilityClass(t *testing.T) {
	run := func(limit string, clearAction bool, nodeClass string) string {
		g := killFixGrant(t)
		child, err := Delegate(g.Grant, g.Agent, "", []any{map[string]any{"type": "reversibility_max", "class": limit}}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, p, o := l13Base(t, g, killActChain([]map[string]any{g.Grant, child}, g.Agent))
		if clearAction {
			delete(p["action"].(map[string]any), "reversibility_class")
		}
		nodes := l13Ctx(o)["plan"].([]any)
		nodes[0].(map[string]any)["reversibility_class"] = nodeClass
		v := l7zSV(p, o)
		return l7zChecks(t, v)["delegated_caveats"] + " " + l7zReasons(v)
	}
	if got := run("irreversible", true, "irreversible"); !strings.HasPrefix(got, "pass ") {
		t.Errorf("no class on the action: the plan node's class is used: %s", got)
	}
	if got := run("reversible", false, "irreversible"); !strings.HasPrefix(got, "pass ") {
		t.Errorf("the action's own class wins over the plan node's: %s", got)
	}
	if got := run("reversible", true, "irreversible"); !strings.HasPrefix(got, "fail ") {
		t.Errorf("no class on the action, an irreversible plan node: %s", got)
	}
}

// the predicate context carries a class member and an env member only when there is one
func TestN6sSvPredicateContextOmitsAbsentMembers(t *testing.T) {
	for _, field := range []string{"action.reversibility_class", "env"} {
		pred := map[string]any{"verb": "refund", "resource": "orders/*",
			"where": []any{map[string]any{"field": field, "op": "exists", "value": false}}}
		_, p, o := l13Base(t, killFixGrant(t, killGrantPredicates(pred)))
		delete(p["action"].(map[string]any), "reversibility_class")
		v := l7zSV(p, o)
		if got := l7zChecks(t, v)["policy"]; got != "pass" {
			t.Errorf("%s absent: policy %q (%s)", field, got, l7zReasons(v))
		}
	}
}
