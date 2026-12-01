package pca

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestP7xHostedVersionDigestNeedsEveryMember(t *testing.T) {
	full := func() map[string]any {
		return map[string]any{"pack": map[string]any{}, "rules": map[string]any{}, "traits": []any{}, "deprecated": []any{}}
	}
	if _, err := ActionHostedVersionDigest(full()); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"pack", "rules", "traits", "deprecated"} {
		v := full()
		delete(v, k)
		dg, err := ActionHostedVersionDigest(v)
		if err == nil || err.Error() != "the hosted version has no "+k || dg != "" {
			t.Errorf("%s: %q %v", k, dg, err)
		}
	}
}

func TestP7xRegistryOfNoTraitsIsTheCoreRegistry(t *testing.T) {
	reg, err := ActionRegistryOfTraits(nil)
	if err != nil || reflect.ValueOf(reg).Pointer() != reflect.ValueOf(coreRegistry).Pointer() {
		t.Fatalf("no custom traits share the core registry object: %v", err)
	}
}

func TestP7xRulesDocErrorWarningsAreNotErrors(t *testing.T) {
	rules := map[string]any{"rate": []any{
		map[string]any{"max": 5.0, "per": "hour", "by": "org"},
		map[string]any{"max": 3.0, "per": "hour", "by": "org"},
	}}
	doc := map[string]any{"v": 1.0, "kind": ActionRulesDocKind, "ns": "n", "rules": map[string]any{"pay.send": rules}}
	// the rules are compiled against a whole def (resource included), not just its parameters
	def := l7yDef("pay.send", l7zRbDef()["params"].(map[string]any), nil)
	if e := ActionRulesDocError(doc, "n", []any{def}); e != "" {
		t.Fatalf("a lint warning does not refuse the document: %q", e)
	}
}

func TestP7xRulesDocErrorSkipsDefsThatAreNotObjects(t *testing.T) {
	doc := map[string]any{"v": 1.0, "kind": ActionRulesDocKind, "ns": "n", "rules": map[string]any{},
		"reviews": map[string]any{"undefined": map[string]any{}, "null": map[string]any{}}}
	defs := []any{map[string]any{"verb": "undefined"}, map[string]any{"verb": "null"}, "junk"}
	if e := ActionRulesDocError(doc, "n", defs); e != "" {
		t.Fatalf("a def that is not an object names no verb: %q", e)
	}
}

func p7xGateVerbs(res map[string]any) []string {
	var out []string
	for _, c := range l2fChanges(res) {
		out = append(out, c.(map[string]any)["verb"].(string))
	}
	return out
}

func p7xDefNamed(verb string) map[string]any {
	d := l2fDef("read")
	d["verb"] = verb
	return d
}

func TestP7xPublishGateChangesAreSortedByVerb(t *testing.T) {
	cur := l2fCur([]any{map[string]any{"verb": "a.old"}}, nil, nil)
	res := l2fGate(t, cur, []any{p7xDefNamed("z.n")}, nil, nil)
	if got := p7xGateVerbs(res); !reflect.DeepEqual(got, []string{"a.old", "z.n"}) {
		t.Fatalf("changes %v", got)
	}
}

func TestP7xPublishGateBlockedVerbsAreSorted(t *testing.T) {
	a := l2fTrait("acme.a", "approval_ref")
	cur := l2fCur([]any{p7xDefNamed("z.n"), p7xDefNamed("a.n")}, []any{a}, nil)
	res := l2fGate(t, cur, []any{p7xDefNamed("z.n"), p7xDefNamed("a.n")}, nil, nil)
	if res["ok"] != false || res["code"] != "widen_unreviewed" || fmt.Sprint(res["verbs"]) != "[a.n z.n]" {
		t.Fatalf("%v", res)
	}
}

func TestP7xPublishGateNamesAVerbBlockedTwiceOnce(t *testing.T) {
	a := l2fTrait("acme.a", "approval_ref")
	oldRules := map[string]any{"v": jsNumber(1), "kind": ActionRulesDocKind, "ns": "n",
		"rules": map[string]any{"a.b": map[string]any{"amount": map[string]any{"max": map[string]any{"USD": jsNumber(5)}}}}}
	res := l2fGate(t, l2fCur([]any{l2fDef("read")}, []any{a}, oldRules), []any{l2fDef("read")}, nil, nil)
	if res["ok"] != false || res["code"] != "widen_unreviewed" || fmt.Sprint(res["verbs"]) != "[a.b]" {
		t.Fatalf("%v", res)
	}
	reason, _ := res["reason"].(string)
	if strings.Count(reason, "\n") != 1 || !strings.Contains(reason, "its effective authority widens") || !strings.Contains(reason, "its business rules widen") {
		t.Errorf("both refusals are reported: %q", reason)
	}
}

func TestP7xPublishGateCarriesDeprecatedVerbsForward(t *testing.T) {
	cur := l2fCur(nil, nil, nil)
	cur["deprecated"] = []any{"x.gone"}
	res := l2fGate(t, cur, []any{l2fDef("read")}, nil, nil)
	if res["ok"] != true {
		t.Fatalf("%v", res)
	}
	if got := fmt.Sprint(res["version"].(map[string]any)["deprecated"]); got != "[x.gone]" {
		t.Errorf("deprecated %s", got)
	}
}

func TestP7xPublishGateIgnoresStoredDefsThatAreNotObjects(t *testing.T) {
	res := l2fGate(t, l2fCur([]any{"junk"}, nil, nil), []any{l2fDef("read")}, nil, nil)
	if res["ok"] != true {
		t.Fatalf("%v", res)
	}
	if got := fmt.Sprint(res["version"].(map[string]any)["deprecated"]); got != "[]" {
		t.Errorf("a stored def that is not an object deprecates nothing: %s", got)
	}
	if got := p7xGateVerbs(res); !reflect.DeepEqual(got, []string{"a.b"}) {
		t.Errorf("changes %v", got)
	}
}

func TestP7xHostedViewBrokenVersionNeedsAStringVerb(t *testing.T) {
	bad := l2fVersion("n", []any{l2fTrait("pca.x")}, map[string]any{"verb": 5.0}, map[string]any{"verb": "b.c"})
	v := NewActionHostedView([]any{bad}, nil)
	if v.Lookup("b.c")["known"] != true {
		t.Error("a def of a version whose registry fails is known and broken")
	}
	if v.Lookup("")["known"] != false {
		t.Error("a def with no string verb breaks nothing")
	}
}

func TestP7xHostedViewKeepsReadingAfterABrokenVersion(t *testing.T) {
	bad := l2fVersion("n", []any{l2fTrait("pca.x")}, p7xDefNamed("b.c"))
	good := l2fVersion("m", []any{}, l4Def())
	v := NewActionHostedView([]any{bad, good}, nil)
	if l := v.Lookup("a.b"); l["known"] != true || l["rules"] != nil {
		t.Errorf("the version after a broken one is still read: %v", l)
	}
}

func TestP7xHostedViewKeepsReadingAfterARepeatedVerb(t *testing.T) {
	other := l4Def()
	other["verb"] = "c.d"
	v := NewActionHostedView([]any{l2fVersion("a", []any{}, l4Def()), l2fVersion("b", []any{}, l4Def(), other)}, nil)
	if l := v.Lookup("c.d"); l["known"] != true || l["rules"] != nil {
		t.Errorf("a repeated verb skips only itself: %v", l)
	}
}

func TestP7xHostedViewCustomVersionAfterACoreOneIsSeparate(t *testing.T) {
	d := killFixAttestedDefs(t)
	draft, del := l2fSplit(d)
	a := l2fTrait("acme.a", "approval_ref")
	v := NewActionHostedView([]any{l2fVersion("b", []any{}, draft), l2fVersion("a", []any{a}, del)}, d.Pins)
	if v.UndoPlan(d.Op("gmail.draft", l2fDraftOp)) != nil {
		t.Error("a def of a custom-registry version is not the compensator of a core-registry action")
	}
}

func TestP7xHostedViewTopKeepsTheWiderFirstRegistry(t *testing.T) {
	v := NewActionHostedView([]any{l2fVersion("a", []any{l2fTrait("acme.a", "approval_ref")}), l2fVersion("b", []any{})}, nil)
	prof, _ := v.Lookup("no.such")["profile"].(map[string]any)
	if ctx := fmt.Sprint(prof["context"]); !strings.Contains(ctx, "approval_ref") {
		t.Errorf("a later narrower registry does not lower the top: %s", ctx)
	}
}

func TestP7xRateKeysForAOneMillisecondWindow(t *testing.T) {
	c := map[string]any{"verb": "v.x", "accumulators": []any{
		map[string]any{"id": "acc1", "scope": "principal", "win": map[string]any{"kind": "sliding", "ms": 1.0}},
	}}
	out := ActionRateKeysOf(c, map[string]any{"principal": "p"})
	if len(out) != 1 || out[0].(map[string]any)["key"] != "v.x|1|principal:p" {
		t.Fatalf("%v", out)
	}
}
