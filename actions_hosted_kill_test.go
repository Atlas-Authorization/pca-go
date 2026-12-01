package pca

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func l2ePack(t *testing.T, ns, ver string, defs []any) (map[string]any, []any) {
	t.Helper()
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
	td, err := traitsDigest(coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	pack := map[string]any{"v": jsNumber(1), "kind": actionPackKind, "defs": defs, "root": root, "traits_digest": td, "ns": ns, "version": ver}
	seed := bytes.Repeat([]byte{7}, 32)
	signed, err := ActionSignPack(pack, "pk", seed, coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ActionPackKeyOf("pk", seed)
	if err != nil {
		t.Fatal(err)
	}
	return signed, []any{key}
}

func TestL2EHostedVersionDigestSortsDeprecated(t *testing.T) {
	v := func(dep ...any) map[string]any {
		return map[string]any{"pack": map[string]any{}, "rules": map[string]any{}, "traits": []any{}, "deprecated": dep}
	}
	a, err1 := ActionHostedVersionDigest(v("b", "a"))
	b, err2 := ActionHostedVersionDigest(v("a", "b"))
	if err1 != nil || err2 != nil || a != b {
		t.Errorf("deprecated is digested in sorted order: %v %v %v %v", a, b, err1, err2)
	}
}

func TestL2EHostedSafeConfirmedRecovers(t *testing.T) {
	if hostedSafeConfirmed(map[string]any{}, func(map[string]any) bool { panic("x") }) {
		t.Error("a panicking review is not a confirmation")
	}
	if hostedSafeConfirmed(map[string]any{}, nil) {
		t.Error("no review is no confirmation")
	}
}

func TestL2EPublishGateCurrentHandling(t *testing.T) {
	pack, keys := l2ePack(t, "n", "1.0.0", []any{l4Def()})
	res, err := ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "current": map[string]any{}})
	if err != nil || res["ok"] != true {
		t.Fatalf("an empty current is no current: %v %v", res, err)
	}
	if ver := res["version"].(map[string]any); ver["prev"] != nil {
		t.Errorf("prev %v", ver["prev"])
	}
	_, err = ActionPublishGate(map[string]any{"pack": pack, "publisherKeys": keys, "current": map[string]any{"ns": "n", "version": "x"}})
	if err == nil {
		t.Error("a malformed stored version is an error, not a refusal")
	}
}

func TestL2EPublishGateUnconfirmedEditNarrows(t *testing.T) {
	d := killFixAttestedDefs(t)
	pack1, keys := l2ePack(t, "n", "1.0.0", d.Defs)
	first, err := ActionPublishGate(map[string]any{"pack": pack1, "publisherKeys": keys, "pins": d.Pins})
	if err != nil || first["ok"] != true {
		t.Fatalf("first publish: %v %v", first, err)
	}
	defs2 := make([]any, len(d.Defs))
	for i, x := range d.Defs {
		m := copyMap(x.(map[string]any))
		if m["verb"] == "gmail.draft" {
			m["title"] = "a changed title"
		}
		defs2[i] = m
	}
	pack2, keys2 := l2ePack(t, "n", "1.0.1", defs2)
	res, err := ActionPublishGate(map[string]any{"pack": pack2, "publisherKeys": keys2, "pins": d.Pins, "current": first["version"]})
	if err != nil {
		t.Fatal(err)
	}
	// an edit that drops the confirmation is the strictest profile, so it narrows: it is accepted and never blocked as a widening
	ch := l2fChanges(res)
	if res["ok"] != true || len(ch) != 1 {
		t.Fatalf("an unconfirmed edit narrows and is accepted: %v", res)
	}
	c := ch[0].(map[string]any)
	if c["verb"] != "gmail.draft" || c["class"] != "narrow" || c["reviewed"] != nil {
		t.Errorf("change %v", c)
	}
	for _, r := range []string{"confirmation: narrow", "effective.traits: narrow", "effective.profile: narrow"} {
		if !strings.Contains(fmt.Sprint(c["reasons"]), r) {
			t.Errorf("reasons %v lack %q", c["reasons"], r)
		}
	}
}

func TestL2EGrantFactsTierBounds(t *testing.T) {
	grant := func(max any) map[string]any {
		return map[string]any{"caveats": []any{map[string]any{"type": envelopeCaveat, "goal_commit": "g", "predicates": []any{}, "caveats": []any{},
			"agent_binding": map[string]any{}, "risk_policy": DefaultRiskPolicy(), "actions": map[string]any{"max_esc": max, "preauth_esc": jsNumber(2)}}}}
	}
	if f := ActionGrantFactsOf(grant(jsNumber(0))); f.MaxEsc != 0 || f.PreauthEsc != 2 {
		t.Errorf("tier 0 is a valid tier: %+v", f)
	}
	if f := ActionGrantFactsOf(grant(jsNumber(4))); f.MaxEsc != 3 {
		t.Errorf("tier 4 is out of range: %+v", f)
	}
	if f := ActionGrantFactsOf(grant(jsNumber(3))); f.MaxEsc != 3 {
		t.Errorf("tier 3: %+v", f)
	}
}

func TestL2EHostedViewUnknownTraitIsBroken(t *testing.T) {
	d := l4Def()
	d["traits"] = []any{"no.such.trait"}
	v := NewActionHostedView([]any{map[string]any{"ns": "n", "version": "1.0.0", "pack": map[string]any{"defs": []any{d}},
		"rules": map[string]any{}, "traits": []any{}, "deprecated": []any{}}}, nil)
	l := v.Lookup("a.b")
	rules, _ := l["rules"].(map[string]any)
	if l["known"] != true || l["confirmed"] != false || l["serverClass"] != "irreversible" || rules == nil {
		t.Fatalf("a def that no longer resolves is unknown-strict with broken rules: %v", l)
	}
	if tg, _ := rules["tighten"].([]any); len(tg) != 1 || tg[0].(map[string]any)["id"] != "rules_broken" {
		t.Errorf("rules %v", rules)
	}
}

func TestL2EHostedViewUndoPlan(t *testing.T) {
	d := killFixAttestedDefs(t)
	v := NewActionHostedView([]any{map[string]any{"ns": "n", "version": "1.0.0", "pack": map[string]any{"defs": d.Defs},
		"rules": map[string]any{}, "traits": []any{}, "deprecated": []any{}}}, d.Pins)
	plan := v.UndoPlan(d.Op("gmail.draft", map[string]any{"to": "a@example.com", "subject": "s", "body": "b"}))
	if plan == nil {
		t.Fatal("a confirmed reversible action has an undo plan")
	}
	if v.UndoPlan(d.Op("no.such", nil)) != nil {
		t.Error("an unknown verb has no undo plan")
	}
}
