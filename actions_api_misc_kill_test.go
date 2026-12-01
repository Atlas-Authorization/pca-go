package pca

import (
	"reflect"
	"testing"
)

func killAmBuiltin(t *testing.T, verb string) map[string]any {
	t.Helper()
	for _, d := range ActionBuiltinDefs() {
		if d["verb"] == verb {
			return d
		}
	}
	t.Fatalf("no built-in %s", verb)
	return nil
}

// killAmReadDef is a read-only def with no traits at all, so it resolves under any registry.
func killAmReadDef(t *testing.T) map[string]any {
	d := killAmBuiltin(t, "gmail.delete")
	d["effects"] = []any{"read"}
	d["reversibility"] = "reversible"
	d["params"] = map[string]any{}
	return d
}

var killAmBadReg = Registry{"t.bad": TraitDef{ID: "t.bad", Implies: []string{"t.gone"}}}

func TestKillAmUndoEngineRegistry(t *testing.T) {
	core := reflect.ValueOf(coreRegistry).Pointer()
	if got := reflect.ValueOf(NewActionUndoEngine(nil, nil, nil).reg).Pointer(); got != core {
		t.Fatal("a nil registry means the core one")
	}
	e := NewActionUndoEngine(nil, nil, killAmBadReg)
	if got := reflect.ValueOf(e.reg).Pointer(); got != reflect.ValueOf(killAmBadReg).Pointer() || got == core {
		t.Fatal("a given registry is kept")
	}
}

func TestKillAmFacadeNilRegistryIsCore(t *testing.T) {
	d := killAmBuiltin(t, "gmail.delete")
	for _, reviewed := range []bool{true, false} {
		o := ActionFacadeOptions{Reviewed: reviewed}
		got, err := ActionFacadeSpec(d, nil, o)
		if err != nil {
			t.Fatalf("reviewed=%v: %v", reviewed, err)
		}
		want, err := ActionFacadeSpec(d, coreRegistry, o)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("reviewed=%v: nil registry must equal the core one: %v %v", reviewed, got, err)
		}
	}
}

func TestKillAmFacadeCustomRegistryKept(t *testing.T) {
	d := killAmReadDef(t)
	if s, err := ActionFacadeSpec(d, killAmBadReg, ActionFacadeOptions{Reviewed: true}); err != nil || s == nil {
		t.Fatalf("the hint view resolves under the given registry: %v", err)
	}
	// unconfirmed prices the registry's top, which this registry cannot resolve
	if s, err := ActionFacadeSpec(d, killAmBadReg, ActionFacadeOptions{}); err == nil || s != nil {
		t.Fatalf("an unresolvable top must fail closed, got %v %v", s, err)
	}
}

func TestKillAmFacadeUnknownTraitErrors(t *testing.T) {
	d := killAmBuiltin(t, "gmail.delete")
	d["traits"] = []any{"zzz.unknown"}
	for _, reviewed := range []bool{true, false} {
		if s, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: reviewed}); err == nil || s != nil {
			t.Fatalf("reviewed=%v: unknown trait must error, got %v %v", reviewed, s, err)
		}
	}
}

func TestKillAmFacadeReviewedVersusUnconfirmed(t *testing.T) {
	d := killAmBuiltin(t, "gmail.delete")
	_, hintCl, hintEff, err := trHint(d, coreRegistry)
	if err != nil {
		t.Fatal(err)
	}
	eff, err := effective(d, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(hintCl, eff.Closure) {
		t.Fatal("fixture: the reviewed and unconfirmed closures must differ")
	}
	rev, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rev["traits"], anyStrs(hintCl)) || rev["reversibility"] != hintEff.Rev ||
		rev["blastRadius"] != jsNumber(float64(hintEff.Blast)/1_000_000) {
		t.Fatalf("reviewed: %v", rev)
	}
	unc, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(unc["traits"], anyStrs(eff.Closure)) || unc["reversibility"] != eff.Eff.Rev ||
		unc["blastRadius"] != jsNumber(float64(eff.Eff.Blast)/1_000_000) {
		t.Fatalf("unconfirmed: %v", unc)
	}
}

func TestKillAmFacadeVerbSplit(t *testing.T) {
	for _, c := range []struct{ verb, connector, action string }{
		{"gmail.delete", "gmail", "delete"}, {"a.b.c", "a", "b.c"}, {".x", "", "x"}, {"nodot", "nodot", ""},
	} {
		d := killAmBuiltin(t, "gmail.delete")
		d["verb"] = c.verb
		s, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
		if err != nil || s["connector"] != c.connector || s["action"] != c.action || s["verb"] != c.verb {
			t.Fatalf("%q: %v %v", c.verb, s, err)
		}
	}
}

func TestKillAmFacadeDescriptionFallsBackToTitle(t *testing.T) {
	d := killAmBuiltin(t, "gmail.delete")
	s, err := ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || s["description"] != "Permanently deletes a message." {
		t.Fatalf("description: %v %v", s["description"], err)
	}
	delete(d, "description")
	s, err = ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || s["description"] != "Permanently delete a message" {
		t.Fatalf("title fallback: %v %v", s["description"], err)
	}
}

func TestKillAmFacadeAmountFieldAndAliases(t *testing.T) {
	ch := killAmBuiltin(t, "stripe.charge")
	want, err := ActionParamByRole(ch, "money.amount")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ActionFacadeSpec(ch, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || s["amountField"] != want {
		t.Fatalf("amountField: %v %v", s["amountField"], err)
	}
	d := killAmBuiltin(t, "gmail.delete")
	s, err = ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := s["amountField"]; has {
		t.Fatal("no money.amount parameter means no amountField")
	}
	if _, has := s["aliases"]; has {
		t.Fatal("no aliases means no aliases member")
	}
	d["aliases"] = []any{"zeta", "alpha", "zeta"}
	s, err = ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if err != nil || !reflect.DeepEqual(s["aliases"], []any{"alpha", "zeta"}) {
		t.Fatalf("aliases: %v %v", s["aliases"], err)
	}
	d["aliases"] = []any{}
	s, _ = ActionFacadeSpec(d, coreRegistry, ActionFacadeOptions{Reviewed: true})
	if _, has := s["aliases"]; has {
		t.Fatal("an empty alias list is omitted")
	}
}
