package pca

import "testing"

func TestN7xPolicyVMDecideAndAdmits(t *testing.T) {
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "read", "resource": "*"}}}
	read := map[string]any{"verb": "read", "resource": "x"}
	write := map[string]any{"verb": "write", "resource": "x"}
	if d, err := PolicyVMDecide(policy, read); err != nil || d != "allow" {
		t.Fatalf("permitted: %q %v", d, err)
	}
	if d, err := PolicyVMDecide(policy, write); err != nil || d != "deny" {
		t.Fatalf("not permitted: %q %v", d, err)
	}
	if ok, err := PolicyVMAdmitsConcrete(policy, read); err != nil || !ok {
		t.Fatalf("admits: %v %v", ok, err)
	}
	if ok, err := PolicyVMAdmitsConcrete(policy, write); err != nil || ok {
		t.Fatalf("does not admit: %v %v", ok, err)
	}
}

func TestN7xPolicyVMMalformedPolicyIsAnErrorAndARefusal(t *testing.T) {
	bad := map[string]any{"vetoes": []any{nil}}
	act := map[string]any{"verb": "read", "resource": "x"}
	if d, err := PolicyVMDecide(bad, act); err == nil || d != "deny" {
		t.Fatalf("decide: %q %v", d, err)
	}
	if ok, err := PolicyVMAdmitsConcrete(bad, act); err == nil || ok {
		t.Fatalf("admits: %v %v", ok, err)
	}
}
