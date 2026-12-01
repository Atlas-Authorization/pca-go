package blstkit

import "testing"

func TestKillL9AbeAttrNames(t *testing.T) {
	if got := AbeAttrHolder("k"); got != "holder:k" {
		t.Fatalf("holder: %q", got)
	}
	if got := AbeAttrVerb("v"); got != "verb:v" {
		t.Fatalf("verb: %q", got)
	}
	if got := AbeAttrResource("r"); got != "resource:r" {
		t.Fatalf("resource: %q", got)
	}
	if got := AbeAttrScope("s"); got != "scope:s" {
		t.Fatalf("scope: %q", got)
	}
}

func TestKillL9AbeAttrAct(t *testing.T) {
	got, err := AbeAttrAct("read", "doc/1")
	if err != nil || got != `act:["read","doc/1"]` {
		t.Fatalf("act: %q %v", got, err)
	}
	// a lone surrogate has no canonical form: the error surfaces with an empty attribute
	got, err = AbeAttrAct("read", "\xed\xa0\x80")
	if err == nil || got != "" {
		t.Fatalf("act with a lone surrogate: %q %v", got, err)
	}
}
