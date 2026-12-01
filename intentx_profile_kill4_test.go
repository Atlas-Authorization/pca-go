package pca

import "testing"

func TestP2xProfileSuccessionBindsThePreviousDigest(t *testing.T) {
	prev := ixPfKillSigned(t, ixPfKillBody())
	good := ixPfKillSigned(t, ixPfKillWith(ixPfKillBody(), "version", 2.0, "prev", ixIntentProfileDigest(prev)))
	if r := ixVerifyProfileSuccession(prev, good); r["ok"] != true {
		t.Fatalf("an honest successor: %v", r)
	}
	wrong := ixPfKillSigned(t, ixPfKillWith(ixPfKillBody(), "version", 2.0, "prev", b64.EncodeToString(fill(32, 1))))
	r := ixVerifyProfileSuccession(prev, wrong)
	if r["ok"] != false || r["reason"] != "next.prev is not the digest of the previous version" {
		t.Fatalf("%v", r)
	}
}

func TestP2xProfileAppliesTreatsANullScopeMemberAsAbsent(t *testing.T) {
	p := map[string]any{"expires_at": 100.0, "scope": map[string]any{"sites": nil}}
	got, err := ixTry(func() any { return ixProfileApplies(p, map[string]any{"now": 1.0}) })
	if err != nil {
		t.Fatalf("a null scope member must not be iterated: %v", err)
	}
	if got != true {
		t.Fatalf("%v", got)
	}
}
