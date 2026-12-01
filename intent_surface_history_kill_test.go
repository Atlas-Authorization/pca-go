package pca

import (
	"errors"
	"strings"
	"testing"
)

type ishKillTx struct{ eventsErr error }

func (x ishKillTx) Events() ([]any, error)               { return nil, x.eventsErr }
func (x ishKillTx) Append(e map[string]any) error        { return nil }
func (x ishKillTx) SetStatus(id, s string) (bool, error) { return false, nil }

type ishKillStore struct{ eventsErr error }

func (s ishKillStore) WithSession(session string, fn func(tx SessionTx) error) error {
	return fn(ishKillTx{s.eventsErr})
}
func (s ishKillStore) Durable() bool { return true }

func TestIntentSurfaceHistoryKillEventsErrorAborts(t *testing.T) {
	boom := errors.New("boom")
	called := false
	_, err := AdmitIntentAction(ishKillStore{boom}, IntentAdmission{
		Session: "s", Root: map[string]any{}, Event: map[string]any{"id": "e"},
		Verify: func(acc map[string]any) (bool, any, error) { called = true; return true, nil, nil },
	})
	if err != boom || called {
		t.Fatalf("a failing history read must abort before verification: err=%v called=%v", err, called)
	}
}

func TestIntentSurfaceHistoryKillSettleStatus(t *testing.T) {
	found, err := SettleIntentEvent(ishKillStore{}, "s", "id", "pending")
	if found || err == nil || err.Error() != "settleIntentEvent: the status must be committed, released or reverted" {
		t.Fatalf("a bad status must be refused: %v %v", found, err)
	}
	if found, err := SettleIntentEvent(ishKillStore{}, "s", "id", "committed"); err != nil || found {
		t.Fatalf("an unknown id settles nothing: %v %v", found, err)
	}
}

func TestIntentSurfaceHistoryKillMalformedDeclarationIsAnError(t *testing.T) {
	root := map[string]any{"accumulators": []any{map[string]any{"holder": map[string]any{"kind": "site_local"}, "key": "x"}}}
	res, err := AccContextFor(root, nil, map[string]any{}, nil, nil, false)
	if err == nil || res != nil || !strings.HasPrefix(err.Error(), "accContextFor: malformed declaration:") {
		t.Fatalf("a too-short grouping key must be reported, not panic: %v %v", res, err)
	}
}

func TestIntentSurfaceHistoryKillPublicKeyOfNil(t *testing.T) {
	if got := PublicKeyB64u(nil); got != "" {
		t.Fatalf("nil key: %q", got)
	}
	if got := PublicKeyB64u(&KeyPair{Public: "abc"}); got != "abc" {
		t.Fatalf("key: %q", got)
	}
}
