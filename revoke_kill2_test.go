package pca

import (
	"path/filepath"
	"strings"
	"testing"
)

// A read error that is not "no such file" is reported as such, never mistaken for an unreadable document.
func TestN4xFileStoreReadErrorIsReported(t *testing.T) {
	_, err := OpenFileRevocationStore(t.TempDir())
	if err == nil || !strings.HasPrefix(err.Error(), "FileRevocationStore: ") || strings.Contains(err.Error(), "refusing to start empty") {
		t.Fatalf("got %v", err)
	}
}

// An unrevoke of an empty or malformed prefix never reaches the store, even when the store holds an entry with an empty value.
func TestN4xUnrevokeEmptyPrefixDoesNotTouchTheStore(t *testing.T) {
	s := NewMemoryRevocationStore()
	if err := s.Add(map[string]any{"kind": "prefix", "value": ""}); err != nil {
		t.Fatal(err)
	}
	reg := NewRevocationRegistry(s)
	for _, p := range []any{[]any{}, "a", nil} {
		if ok, err := reg.Unrevoke(map[string]any{"kind": "prefix", "prefix": p}); ok || err != nil {
			t.Fatalf("prefix %v: %v %v", p, ok, err)
		}
	}
	if all, _ := s.All(); len(all) != 1 {
		t.Fatalf("the entry must remain: %v", all)
	}
}

// A kill-switch whose agent revocation cannot be stored fails the ingest.
func TestN4xCaepKillSwitchStoreErrorIsReturned(t *testing.T) {
	bad, err := OpenFileRevocationStore(filepath.Join(t.TempDir(), "missing-dir", "rev.json"))
	if err != nil {
		t.Fatal(err)
	}
	ev := map[string]any{"type": CaepKillSwitch, "payload": map[string]any{"agent": "a1"}}
	got, err := IngestCaepEvent(ev, NewRevocationRegistry(bad))
	if err == nil || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}
