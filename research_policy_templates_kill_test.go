package pca

import (
	"reflect"
	"testing"
)

func TestPolicyTemplatesKillUnknownName(t *testing.T) {
	if _, ok := policyTemplateByName("no-such-template"); ok {
		t.Fatal("an unknown template must not resolve")
	}
	if _, err := FromTemplate("no-such-template", FromTemplateOptions{}); err == nil {
		t.Fatal("FromTemplate must refuse an unknown template")
	}
	if b, err := PolicyBuilderFrom("no-such-template"); err == nil || b != nil {
		t.Fatalf("PolicyBuilderFrom must refuse an unknown template: %v %v", b, err)
	}
}

func TestPolicyBuilderKillOrderAndDuplicates(t *testing.T) {
	b := NewPolicyBuilder().Allow("b", []string{"x", "x", "y"}).Allow("a", []string{"z"}).Allow("b", []string{"y", "w"})
	p, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := jsKeys(p.Permissions); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("connector order (first seen): %v", got)
	}
	if got := p.Permissions["b"]; !reflect.DeepEqual(got, []any{"x", "y", "w"}) {
		t.Fatalf("b actions: %v", got)
	}
}
