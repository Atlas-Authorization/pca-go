package pca

import (
	"errors"
	"strings"
	"testing"
)

type m6xNotFoundKV struct{}

func (m6xNotFoundKV) Get(string) ([]byte, bool, error)       { return []byte("not json"), false, nil }
func (m6xNotFoundKV) Update(string, func([]byte) []byte) error { return errors.New("unused") }

func TestM6xNewKvBudgetLedgerNeedsAStore(t *testing.T) {
	l, err := NewKvBudgetLedger(nil, true)
	var be *BudgetLedgerError
	if l != nil || !errors.As(err, &be) || be.Code != "store_missing" {
		t.Fatalf("got %v %v", l, err)
	}
}

func TestM6xTxnRefusesABadKeyBeforeTouchingTheStore(t *testing.T) {
	l, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := l.Start("", "id"); err == nil || r != nil || !strings.Contains(err.Error(), "ledger key") {
		t.Fatalf("an empty key: %v %v", r, err)
	}
}

// A store that says "no value" holds an empty document, whatever bytes it hands back alongside.
func TestM6xSnapshotIgnoresBytesFromAMissingKey(t *testing.T) {
	l, err := NewKvBudgetLedger(m6xNotFoundKV{}, false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Snapshot("k")
	if err != nil || s["version"] != jsNumber(0) || len(s["events"].([]any)) != 0 {
		t.Fatalf("got %v %v", s, err)
	}
}

func TestM6xSignBudgetReleaseNeedsACanonicalMessage(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := SignBudgetRelease("k\xed\xa0\x80", "id", "rollback", 1, kp); err == nil || r != nil {
		t.Fatalf("a key with a lone surrogate has no canonical message: %v %v", r, err)
	}
}

// m6xSignedRelease is a release whose signature is valid over its own (possibly invalid) fields.
func m6xSignedRelease(t *testing.T, signer *KeyPair, over map[string]any) map[string]any {
	t.Helper()
	r := map[string]any{"v": jsNumber(1), "key": "k", "id": "id", "reason": "rollback", "at": jsNumber(5), "signer": signer.Public}
	for k, v := range over {
		r[k] = v
	}
	msg, ok := budgetReleaseMessage(r)
	if !ok {
		t.Fatalf("no canonical message for %v", over)
	}
	r["sig"] = b64.EncodeToString(signer.Sign(msg))
	return r
}

func TestM6xVerifyBudgetReleaseRefusesEachBadFieldEvenWhenSigned(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := KeyPairFromSeed([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyBudgetRelease(m6xSignedRelease(t, kp, nil), kp.Public) {
		t.Fatal("the control release must verify")
	}
	for name, r := range map[string]map[string]any{
		"version":  m6xSignedRelease(t, kp, map[string]any{"v": jsNumber(2)}),
		"reason":   m6xSignedRelease(t, kp, map[string]any{"reason": "bogus"}),
		"empty id": m6xSignedRelease(t, kp, map[string]any{"id": ""}),
		"empty key": m6xSignedRelease(t, kp, map[string]any{"key": ""}),
		"signer":   m6xSignedRelease(t, other, nil),
	} {
		if VerifyBudgetRelease(r, kp.Public) {
			t.Errorf("%s: a validly signed but malformed release was accepted", name)
		}
	}
	bad := m6xSignedRelease(t, kp, nil)
	bad["sig"] = 5.0
	if VerifyBudgetRelease(bad, kp.Public) {
		t.Error("a non-string signature was accepted")
	}
}
