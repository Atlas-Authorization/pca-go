package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func p4xBudgetCode(t *testing.T, err error) string {
	t.Helper()
	var be *BudgetLedgerError
	if !errors.As(err, &be) {
		t.Fatalf("not a ledger error: %v", err)
	}
	return be.Code
}

// Every structurally wrong stored document is store_corrupt, one defect at a time.
func TestP4xBudgetDecodeRefusesEachDefect(t *testing.T) {
	for name, doc := range map[string]string{
		"not json":         `{`,
		"not an object":    `[]`,
		"wrong version":    `{"v":2,"ver":0,"events":[]}`,
		"string version":   `{"v":"1","ver":0,"events":[]}`,
		"fractional v":     `{"v":1.5,"ver":0,"events":[]}`,
		"non integer ver":  `{"v":1,"ver":"x","events":[]}`,
		"missing events":   `{"v":1,"ver":0}`,
		"events not list":  `{"v":1,"ver":0,"events":{}}`,
		"event not object": `{"v":1,"ver":0,"events":[5]}`,
		"event without id": `{"v":1,"ver":0,"events":[{"id":5}]}`,
	} {
		d, err := budgetDecode([]byte(doc))
		if err == nil || d != nil || p4xBudgetCode(t, err) != "store_corrupt" {
			t.Errorf("%s: %v %v", name, d, err)
		}
	}
	d, err := budgetDecode([]byte(`{"v":1,"ver":3,"events":[{"id":"a"}]}`))
	if err != nil || d.ver != 3 || len(d.events) != 1 {
		t.Fatalf("a well formed document decodes: %v %v", d, err)
	}
}

type p4xPanicKV struct{}

func (p4xPanicKV) Get(string) ([]byte, bool, error)         { return nil, false, nil }
func (p4xPanicKV) Update(string, func([]byte) []byte) error { panic("boom") }

func TestP4xBudgetTxnTurnsAPanicIntoAnError(t *testing.T) {
	l, err := NewKvBudgetLedger(p4xPanicKV{}, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Start("k", "id")
	if err == nil || r != nil || err.Error() != "budget ledger: boom" {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestP4xBudgetCorruptStoredDocumentFailsClosed(t *testing.T) {
	kv := NewMemoryAtomicKV()
	if err := kv.Update(budgetLedgerPrefix+"k", func([]byte) []byte { return []byte(`{"v":2}`) }); err != nil {
		t.Fatal(err)
	}
	l, err := NewKvBudgetLedger(kv, true)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Start("k", "id")
	if err == nil || r != nil || p4xBudgetCode(t, err) != "store_corrupt" {
		t.Fatalf("a transaction over a corrupt document: %v %v", r, err)
	}
	if s, err := l.Snapshot("k"); err == nil || s != nil || p4xBudgetCode(t, err) != "store_corrupt" {
		t.Fatalf("a snapshot of a corrupt document: %v %v", s, err)
	}
}

func TestP4xBudgetSnapshotRefusesABadKey(t *testing.T) {
	l, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := l.Snapshot(""); err == nil || s != nil || !strings.Contains(err.Error(), "ledger key") {
		t.Fatalf("got %v %v", s, err)
	}
}

// An event with no params is not the same event as one whose params are null.
func TestP4xBudgetSameEventDistinguishesAbsentFromNull(t *testing.T) {
	a := map[string]any{"id": "x", "verb": "v", "resource": "r", "t": jsNumber(1)}
	b := map[string]any{"id": "x", "verb": "v", "resource": "r", "t": jsNumber(1), "params": nil}
	if budgetSameEvent(a, b) || budgetSameEvent(b, a) {
		t.Fatal("an absent member and a null member hash differently")
	}
	if !budgetSameEvent(a, map[string]any{"id": "x", "verb": "v", "resource": "r", "t": jsNumber(1), "extra": "ignored"}) {
		t.Fatal("members outside the core do not matter")
	}
}

func TestP4xBudgetScopeKeyRefusesABadId(t *testing.T) {
	k, err := BudgetScopeKey("principal", "")
	if err == nil || k != "" || p4xBudgetCode(t, err) != "invalid" {
		t.Fatalf("got %q %v", k, err)
	}
	if k, err := BudgetScopeKey("org", "a b"); err != nil || k != "org/a%20b" {
		t.Fatalf("got %q %v", k, err)
	}
}

// Every field of a release is checked on its own.
func TestP4xBudgetSignReleaseRefusesEachBadInput(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	type c struct {
		name             string
		key, id, reason  string
		at               int64
		secret           *KeyPair
	}
	for _, x := range []c{
		{"no secret", "k", "id", "rollback", 1, nil},
		{"bad reason", "k", "id", "bogus", 1, kp},
		{"at below range", "k", "id", "rollback", -maxSafeInt - 1, kp},
		{"at above range", "k", "id", "rollback", maxSafeInt + 1, kp},
		{"empty key", "", "id", "rollback", 1, kp},
		{"empty id", "k", "", "rollback", 1, kp},
	} {
		if r, err := SignBudgetRelease(x.key, x.id, x.reason, x.at, x.secret); err == nil || r != nil {
			t.Errorf("%s: accepted %v", x.name, r)
		}
	}
	if r, err := SignBudgetRelease("k", "id", "rollback", 1, kp); err != nil || r == nil {
		t.Fatalf("the control release signs: %v", err)
	}
}

func TestP4xBudgetReleaseCommitReportsAnUnhashableRelease(t *testing.T) {
	c, err := BudgetReleaseCommit(map[string]any{"at": math.NaN()})
	if err == nil || c != "" {
		t.Fatalf("got %q %v", c, err)
	}
	if c, err := BudgetReleaseCommit(map[string]any{"at": jsNumber(1)}); err != nil || c == "" {
		t.Fatalf("a hashable release has a commit: %q %v", c, err)
	}
}

func TestP4xBudgetUndoSeamPassesOutcomeAndError(t *testing.T) {
	l, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	u := UndoBudgetFromLedger(l)
	m, err := l.Commit("k", "missing")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := m["outcome"].(string)
	if want == "" {
		t.Fatal("precondition: the ledger names an outcome")
	}
	if got, err := u.Commit("k", "missing"); err != nil || got != want {
		t.Fatalf("commit: %q %v want %q", got, err, want)
	}
	if got, err := u.Release("k", "missing", nil); err != nil || got == "" {
		t.Fatalf("release: %q %v", got, err)
	}
	if got, err := u.Commit("", "x"); err == nil || got != "" {
		t.Fatalf("a bad key is an error: %q %v", got, err)
	}
	if got, err := u.Release("", "x", nil); err == nil || got != "" {
		t.Fatalf("a bad key is an error: %q %v", got, err)
	}
}
