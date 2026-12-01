package pca

import (
	"reflect"
	"testing"
)

func TestK1xActionDomainDefOf(t *testing.T) {
	defs := []map[string]any{{"verb": "a", "n": 1}, {"verb": "b", "n": 2}}
	d, err := actionDomainDefOf(defs, "b")
	if err != nil || d["n"] != 2 {
		t.Fatalf("got %v %v", d, err)
	}
	d, err = actionDomainDefOf(defs, "c")
	if d != nil || err == nil || err.Error() != "domain binding names unknown def 'c'" {
		t.Fatalf("got %v %v", d, err)
	}
}

func TestK1xActionDomainVerbsOfRegistryDefault(t *testing.T) {
	def, err := ActionDomainVerbsOf("payments", nil)
	if err != nil {
		t.Fatal(err)
	}
	core, err := ActionDomainVerbsOf("payments", coreRegistry)
	if err != nil || !reflect.DeepEqual(def, core) {
		t.Fatalf("a nil registry is the core registry: %v", err)
	}
	// a supplied (empty) registry is used, so its missing traits are reported
	if _, err := ActionDomainVerbsOf("payments", Registry{}); err == nil {
		t.Fatal("an empty registry must not be replaced by the core registry")
	}
}
