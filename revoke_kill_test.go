package pca

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func revKillEntry(mod func(e map[string]any)) map[string]any {
	e := map[string]any{"kind": "cap", "value": "c1", "reason": "r", "revokedAt": jsNumber(5)}
	if mod != nil {
		mod(e)
	}
	return e
}

func TestRevokeKillValidEntry(t *testing.T) {
	prefix := func(e map[string]any) { e["kind"], e["value"], e["prefix"] = "prefix", "a,b", []any{"a", "b"} }
	good := []any{revKillEntry(nil), revKillEntry(func(e map[string]any) { e["notBefore"] = jsNumber(3) }), revKillEntry(prefix),
		revKillEntry(func(e map[string]any) { e["kind"] = "holder" }), revKillEntry(func(e map[string]any) { e["kind"] = "issuer" }),
		revKillEntry(func(e map[string]any) { e["reason"] = "" })}
	for i, e := range good {
		if !validRevocationEntry(e) {
			t.Fatalf("good %d rejected: %v", i, e)
		}
	}
	bad := []any{nil, "x", []any{},
		revKillEntry(func(e map[string]any) { e["kind"] = "other" }), revKillEntry(func(e map[string]any) { delete(e, "kind") }),
		revKillEntry(func(e map[string]any) { e["value"] = "" }), revKillEntry(func(e map[string]any) { e["value"] = 5.0 }),
		revKillEntry(func(e map[string]any) { delete(e, "reason") }), revKillEntry(func(e map[string]any) { e["reason"] = 5.0 }),
		revKillEntry(func(e map[string]any) { delete(e, "revokedAt") }), revKillEntry(func(e map[string]any) { e["revokedAt"] = "5" }),
		revKillEntry(func(e map[string]any) { e["revokedAt"] = revKillNaN() }),
		revKillEntry(func(e map[string]any) { e["notBefore"] = "3" }), revKillEntry(func(e map[string]any) { e["notBefore"] = nil }),
		revKillEntry(func(e map[string]any) { e["notBefore"] = revKillNaN() }),
		revKillEntry(func(e map[string]any) { prefix(e); delete(e, "prefix") }), revKillEntry(func(e map[string]any) { prefix(e); e["prefix"] = []any{} }),
		revKillEntry(func(e map[string]any) { prefix(e); e["prefix"] = []any{"a", ""} }),
		revKillEntry(func(e map[string]any) { prefix(e); e["prefix"] = []any{"a", 5.0} }),
		revKillEntry(func(e map[string]any) { prefix(e); e["prefix"] = []any{"a", "c"} }),
		revKillEntry(func(e map[string]any) { prefix(e); e["value"] = "a" })}
	for i, e := range bad {
		if validRevocationEntry(e) {
			t.Fatalf("bad %d accepted: %v", i, e)
		}
	}
}

func revKillNaN() float64 { z := 0.0; return z / z }

func TestRevokeKillFileStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rev.json")
	s, err := OpenFileRevocationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRevocationRegistry(s)
	if _, err := reg.Revoke(map[string]any{"kind": "cap", "value": "c1", "reason": "r", "revokedAt": jsNumber(5)}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"v":1`) {
		t.Fatalf("the file carries its version: %s", b)
	}
	s2, err := OpenFileRevocationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if all, _ := s2.All(); len(all) != 1 || all[0]["value"] != "c1" {
		t.Fatalf("%v", all)
	}
	// a store that cannot write keeps its previous state
	bad, _ := OpenFileRevocationStore(filepath.Join(dir, "missing-dir", "rev.json"))
	if err := bad.Add(revKillEntry(nil)); err == nil {
		t.Fatal("the write must fail")
	}
	if all, _ := bad.All(); len(all) != 0 {
		t.Fatalf("a failed write must be rolled back: %v", all)
	}
	for name, content := range map[string]string{"not json": "{", "no entries": `{"v":1}`, "entries not a list": `{"entries":5}`,
		"an invalid entry": `{"entries":[{"kind":"cap"}]}`} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		_ = os.WriteFile(p, []byte(content), 0o600)
		if _, err := OpenFileRevocationStore(p); err == nil || !strings.Contains(err.Error(), "refusing to start empty") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if ok, err := s.Remove("cap", "c1"); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.Remove("cap", "c1"); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeKillUnrevoke(t *testing.T) {
	reg := NewRevocationRegistry(nil)
	if ok, err := reg.Unrevoke("x"); ok || err == nil || err.Error() != "unrevoke: key must be an object" {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := reg.Unrevoke(nil); ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := reg.Unrevoke([]any{}); err != nil || ok {
		t.Fatalf("an array is an object without members: %v %v", ok, err)
	}
	_, _ = reg.Revoke(map[string]any{"kind": "cap", "value": "c1"})
	if ok, err := reg.Unrevoke(map[string]any{"kind": "cap", "value": "c1"}); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, _ := reg.Unrevoke(map[string]any{"kind": "prefix", "prefix": []any{}}); ok {
		t.Fatal("empty prefix")
	}
	if ok, _ := reg.Unrevoke(map[string]any{"kind": "prefix", "prefix": "a"}); ok {
		t.Fatal("string prefix")
	}
	_, _ = reg.Revoke(map[string]any{"kind": "prefix", "prefix": []any{"a", "b"}})
	if ok, err := reg.Unrevoke(map[string]any{"kind": "prefix", "prefix": []any{"a", "b"}}); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
}
