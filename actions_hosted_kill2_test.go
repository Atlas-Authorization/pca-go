package pca

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

// l2fTrait is a custom trait whose floor only adds context keys. The core registry's top already holds every risk, tier, caveat
// and param rule, so a context key outside the core set is the one way a custom registry changes an unconfirmed def's profile.
func l2fTrait(id string, ctx ...string) any {
	return TraitDef{ID: id, Floor: mkProfile(Profile{Context: ctx}), Card: "x"}.raw()
}

func l2fDef(effects ...string) map[string]any {
	d := l4Def()
	d["effects"] = anyStrs(effects)
	return d
}

// l2fPack is a pack of defs signed under the registry of traits (nil = core).
func l2fPack(t *testing.T, ns, ver string, defs []any, traits []any) (map[string]any, []any) {
	t.Helper()
	reg, err := ActionRegistryOfTraits(traits)
	if err != nil {
		t.Fatal(err)
	}
	digests := make([]string, len(defs))
	for i, d := range defs {
		dg, err := defDigest(d.(map[string]any))
		if err != nil {
			t.Fatal(err)
		}
		digests[i] = dg
	}
	root, err := packRoot(digests)
	if err != nil {
		t.Fatal(err)
	}
	td, err := traitsDigest(reg)
	if err != nil {
		t.Fatal(err)
	}
	pack := map[string]any{"v": jsNumber(1), "kind": actionPackKind, "defs": defs, "root": root, "traits_digest": td, "ns": ns, "version": ver}
	seed := bytes.Repeat([]byte{7}, 32)
	signed, err := ActionSignPack(pack, "pk", seed, reg)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ActionPackKeyOf("pk", seed)
	if err != nil {
		t.Fatal(err)
	}
	return signed, []any{key}
}

func l2fCur(defs []any, traits []any, rules any) map[string]any {
	if rules == nil {
		rules = map[string]any{}
	}
	return map[string]any{"ns": "n", "version": "1.0.0", "digest": "d0", "pack": map[string]any{"defs": defs}, "rules": rules,
		"traits": traits, "deprecated": []any{}}
}

// l2fGate publishes one new def over a stored one and returns the whole gate result.
func l2fGate(t *testing.T, cur map[string]any, newDefs []any, newTraits []any, extra map[string]any) map[string]any {
	t.Helper()
	pack, keys := l2fPack(t, "n", "1.0.1", newDefs, newTraits)
	in := map[string]any{"pack": pack, "publisherKeys": keys, "current": cur}
	if len(newTraits) > 0 {
		in["traits"] = newTraits
	}
	for k, v := range extra {
		in[k] = v
	}
	res, err := ActionPublishGate(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func l2fChanges(res map[string]any) []any {
	if ver, ok := res["version"].(map[string]any); ok {
		l, _ := ver["changes"].([]any)
		return l
	}
	l, _ := res["changes"].([]any)
	return l
}

// The class of a change under a registry change (rel, from the effective profile of the unconfirmed defs) and a def change (bc).
func TestL2FPublishGateAcrossRegistries(t *testing.T) {
	a := l2fTrait("acme.a", "approval_ref")
	b := l2fTrait("acme.b", "session_taint_max:b")
	rels := []struct {
		name     string
		old, new []any
	}{
		{"widen", []any{a}, nil},
		{"narrow", nil, []any{a}},
		{"incomparable", []any{a}, []any{b}},
	}
	bcs := []struct {
		name     string
		old, new []string
	}{
		{"equal", []string{"read"}, []string{"read"}},
		{"narrow", []string{"read"}, []string{"create", "read"}},
		{"widen", []string{"create", "read"}, []string{"read"}},
		{"incomparable", []string{"read"}, []string{"create"}},
	}
	want := map[string]string{
		"widen/equal": "widen", "widen/narrow": "incomparable", "widen/widen": "widen", "widen/incomparable": "incomparable",
		"narrow/equal": "narrow", "narrow/narrow": "narrow", "narrow/widen": "incomparable", "narrow/incomparable": "incomparable",
		"incomparable/equal": "incomparable", "incomparable/narrow": "incomparable", "incomparable/widen": "incomparable", "incomparable/incomparable": "incomparable",
	}
	for _, r := range rels {
		for _, bc := range bcs {
			name := r.name + "/" + bc.name
			res := l2fGate(t, l2fCur([]any{l2fDef(bc.old...)}, r.old, nil), []any{l2fDef(bc.new...)}, r.new, nil)
			cl := l2fChanges(res)
			if len(cl) != 1 {
				t.Fatalf("%s: changes %v", name, cl)
			}
			c := cl[0].(map[string]any)
			if c["class"] != want[name] {
				t.Errorf("%s: class %v, want %s (%v)", name, c["class"], want[name], c["reasons"])
			}
			if !strings.Contains(fmt.Sprint(c["reasons"]), "effective.profile: "+r.name) {
				t.Errorf("%s: reasons %v", name, c["reasons"])
			}
			// an unconfirmed def whose effective profile widens (or is incomparable) is refused: nothing confirms the new definition
			if r.name == "narrow" {
				if res["ok"] != true {
					t.Errorf("%s: a narrower profile is free: %v", name, res)
				}
				continue
			}
			if res["ok"] != false || res["code"] != "widen_unreviewed" || fmt.Sprint(res["verbs"]) != "[a.b]" {
				t.Errorf("%s: %v", name, res)
			}
			if res["reason"] != "a.b: its effective authority widens without a valid confirmation of the new definition" {
				t.Errorf("%s: reason %q", name, res["reason"])
			}
		}
	}
	// the same custom registry on both sides is no change at all
	res := l2fGate(t, l2fCur([]any{l2fDef("read")}, []any{a}, nil), []any{l2fDef("read")}, []any{a}, nil)
	if res["ok"] != true || len(l2fChanges(res)) != 0 {
		t.Errorf("an unchanged def under an unchanged registry: %v", res)
	}
}

// The stored def names a trait only its own registry has: the diff cannot be computed, which is an error, not a refusal.
func TestL2FPublishGateDiffErrorIsAnError(t *testing.T) {
	old := l2fDef("read")
	old["traits"] = []any{"acme.a"}
	cur := l2fCur([]any{old}, []any{l2fTrait("acme.a", "approval_ref")}, nil)
	pack, keys := l2fPack(t, "n", "1.0.1", []any{l2fDef("read")}, nil)
	res, err := ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "current": cur})
	if err == nil {
		t.Fatalf("an unresolvable stored trait is an error: %v", res)
	}
	if res != nil {
		t.Errorf("no result with an error: %v", res)
	}
}

func TestL2FPublishGateBadTraits(t *testing.T) {
	pack, keys := l2fPack(t, "n", "1.0.0", []any{l2fDef("read")}, nil)
	res, err := ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "traits": "x"})
	if err != nil || res["code"] != "bad_traits" || res["reason"] != "traits must be a list of trait definitions" {
		t.Errorf("not a list: %v %v", res, err)
	}
	res, err = ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "traits": []any{l2fTrait("pca.x")}})
	if err != nil || res["ok"] != false || res["code"] != "bad_traits" || res["reason"] != "custom trait 'pca.x' may not redefine a core trait" {
		t.Errorf("a core namespace: %v %v", res, err)
	}
}

// The stored version has a rules block the new definition cannot even be diffed against (no money parameter): that is an
// incomparable change and needs a rules review.
func TestL2FPublishGateRulesDiffErrorNeedsReview(t *testing.T) {
	oldRules := map[string]any{"v": jsNumber(1), "kind": ActionRulesDocKind, "ns": "n",
		"rules": map[string]any{"a.b": map[string]any{"amount": map[string]any{"max": map[string]any{"USD": jsNumber(5)}}}}}
	res := l2fGate(t, l2fCur([]any{l4Def()}, nil, oldRules), []any{l4Def()}, nil, nil)
	if res["ok"] != false || res["code"] != "widen_unreviewed" || fmt.Sprint(res["verbs"]) != "[a.b]" {
		t.Fatalf("a rules diff that fails is incomparable: %v", res)
	}
	reason, _ := res["reason"].(string)
	if !strings.HasPrefix(reason, "a.b: its business rules widen (rules: ") || !strings.Contains(reason, "money.amount") ||
		!strings.HasSuffix(reason, ") without a valid rules review: no reviewer keys are pinned") {
		t.Errorf("reason %q", reason)
	}
	ch := l2fChanges(res)
	if len(ch) != 1 {
		t.Fatalf("changes %v", ch)
	}
	rules, _ := ch[0].(map[string]any)["rules"].(map[string]any)
	if rules == nil || rules["class"] != "incomparable" {
		t.Errorf("the change carries the rules diff: %v", ch[0])
	}
}

// A value the canonical form cannot hold anywhere in the stored document is an error out of the gate, not a half-built version.
func TestL2FPublishGateDigestFailureIsAnError(t *testing.T) {
	pack, keys := l2fPack(t, "n", "1.0.0", []any{l2fDef("read")}, nil)
	rules := map[string]any{"v": jsNumber(1), "kind": ActionRulesDocKind, "ns": "n", "rules": map[string]any{},
		"reviews": map[string]any{"a.b": map[string]any{"pad": math.NaN()}}}
	res, err := ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "rules": rules})
	if err == nil {
		t.Fatalf("a document with no canonical form cannot be stored: %v", res)
	}
}

// deprecated is the removed verbs in code-unit order. The removed set comes out of a map, so one call could be sorted by chance:
// ten verbs make that 1 in 3,628,800 per call, and thirty calls must all be sorted for a missing sort to go unnoticed.
func TestL2FPublishGateDeprecatedIsSorted(t *testing.T) {
	var stored []any
	var want []string
	for i := 0; i < 10; i++ {
		v := fmt.Sprintf("x.v%02d", i)
		stored = append(stored, map[string]any{"verb": v})
		want = append(want, v)
	}
	pack, keys := l2fPack(t, "n", "1.0.1", []any{l2fDef("read")}, nil)
	in := map[string]any{"pack": pack, "publisherKeys": keys, "current": l2fCur(stored, nil, nil)}
	for i := 0; i < 30; i++ {
		res, err := ActionPublishGate(in)
		if err != nil || res["ok"] != true {
			t.Fatalf("%v %v", res, err)
		}
		got := fmt.Sprint(res["version"].(map[string]any)["deprecated"])
		if got != "["+strings.Join(want, " ")+"]" {
			t.Fatalf("deprecated %s", got)
		}
	}
}

func l2fVersion(ns string, traits []any, defs ...any) any {
	return map[string]any{"ns": ns, "version": "1.0.0", "pack": map[string]any{"defs": defs}, "rules": map[string]any{}, "traits": traits,
		"deprecated": []any{}}
}

func l2fSplit(d *killDefs) (draft, del any) {
	for _, x := range d.Defs {
		if x.(map[string]any)["verb"] == "gmail.draft" {
			draft = x
		} else {
			del = x
		}
	}
	return
}

var l2fDraftOp = map[string]any{"to": "a@example.com", "subject": "s", "body": "b"}

// Versions without custom traits share the core registry, so an action's compensator may live in another such version.
func TestL2FHostedViewCoreVersionsShareUndoDefs(t *testing.T) {
	d := killFixAttestedDefs(t)
	draft, del := l2fSplit(d)
	v := NewActionHostedView([]any{l2fVersion("a", []any{}, del), l2fVersion("b", []any{}, draft)}, d.Pins)
	if v.UndoPlan(d.Op("gmail.draft", l2fDraftOp)) == nil {
		t.Error("the compensator of a core-registry action in another core-registry version is found")
	}
}

// A version with custom traits is its own registry: its defs are not candidates for another registry's undo plans.
func TestL2FHostedViewCustomVersionIsSeparate(t *testing.T) {
	d := killFixAttestedDefs(t)
	draft, del := l2fSplit(d)
	a := l2fTrait("acme.a", "approval_ref")
	v := NewActionHostedView([]any{l2fVersion("a", []any{a}, del), l2fVersion("b", []any{}, draft)}, d.Pins)
	if v.UndoPlan(d.Op("gmail.draft", l2fDraftOp)) != nil {
		t.Error("a def of a custom-registry version is not the compensator of a core-registry action")
	}
}

// Two registries with incomparable tops: the view's top is their join, and every trait of either is in the top set.
func TestL2FHostedViewTopJoinsIncomparableRegistries(t *testing.T) {
	v := NewActionHostedView([]any{l2fVersion("a", []any{l2fTrait("acme.a", "approval_ref")}), l2fVersion("b", []any{l2fTrait("acme.b", "session_taint_max:b")})}, nil)
	l := v.Lookup("no.such")
	prof, _ := l["profile"].(map[string]any)
	ctx := fmt.Sprint(prof["context"])
	if !strings.Contains(ctx, "approval_ref") || !strings.Contains(ctx, "session_taint_max:b") {
		t.Errorf("top context %s", ctx)
	}
	tr := fmt.Sprint(l["traits"])
	if !strings.Contains(tr, "acme.a") || !strings.Contains(tr, "acme.b") || !strings.Contains(tr, "pca.unreviewed") {
		t.Errorf("top traits %s", tr)
	}
}

func l2fBrokenRulesID(t *testing.T, l map[string]any) {
	t.Helper()
	rules, _ := l["rules"].(map[string]any)
	tg, _ := rules["tighten"].([]any)
	if l["known"] != true || l["confirmed"] != false || l["serverClass"] != "irreversible" || len(tg) != 1 || tg[0].(map[string]any)["id"] != "rules_broken" {
		t.Fatalf("an action whose rules or def cannot be used is unknown-strict with its rules broken: %v", l)
	}
}

func TestL2FHostedViewRulesThatDoNotCompileAreBroken(t *testing.T) {
	ver := map[string]any{"ns": "n", "version": "1.0.0", "pack": map[string]any{"defs": []any{l4Def()}}, "traits": []any{}, "deprecated": []any{},
		"rules": map[string]any{"rules": map[string]any{"a.b": map[string]any{"amount": map[string]any{"max": map[string]any{"USD": jsNumber(5)}}}}}}
	l2fBrokenRulesID(t, NewActionHostedView([]any{ver}, nil).Lookup("a.b"))
}

func TestL2FHostedViewDefWithoutDigestIsBroken(t *testing.T) {
	d := l4Def()
	d["description"] = math.NaN() // a member the normal form keeps, with no canonical encoding
	l2fBrokenRulesID(t, NewActionHostedView([]any{l2fVersion("n", []any{}, d)}, nil).Lookup("a.b"))
}

func TestL2FHostedFloorOnAFailureDenies(t *testing.T) {
	var v *ActionHostedView
	if got := v.Floor("a.b", GrantFacts{MaxEsc: 3, PreauthEsc: 3}, nil); got != "deny" {
		t.Errorf("a floor check that fails is a deny: %q", got)
	}
}

func TestL2FHostedCallContextNeedsANamedParam(t *testing.T) {
	got := ActionHostedCallContext(map[string]any{}, map[string]any{"": "x"})
	if fmt.Sprint(got) != "[fresh_revocation]" {
		t.Errorf("an action naming no idempotency param establishes none: %v", got)
	}
	got = ActionHostedCallContext(map[string]any{"idempotency_param": "k"}, map[string]any{"k": "x"})
	if fmt.Sprint(got) != "[fresh_revocation idempotency]" {
		t.Errorf("%v", got)
	}
}
