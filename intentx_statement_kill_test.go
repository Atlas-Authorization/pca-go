package pca

import (
	"math"
	"strings"
	"testing"
)

func n6xUncanonStatement() map[string]any {
	return map[string]any{
		"v":          1.0,
		"principal":  strings.Repeat("A", 43),
		"text":       "pay the invoice",
		"slots":      map[string]any{"amount": math.NaN()},
		"sources":    []any{},
		"created_at": 1000.0,
		"nonce":      "n1",
	}
}

// A statement whose body cannot be canonicalized is refused as such, never reaching the signature check.
func TestN6xVerifyIntentRefusesUncanonicalBody(t *testing.T) {
	r := ixVerifyIntent(n6xUncanonStatement(), map[string]any{})
	if r["ok"] != false || r["reason"] != "malformed intent statement: the statement is not canonicalizable" {
		t.Fatalf("got %v", r)
	}
}

// Signing an uncanonicalizable statement fails with its own message.
func TestN6xSignIntentRefusesUncanonicalBody(t *testing.T) {
	defer func() {
		r := recover()
		e, ok := r.(error)
		if !ok || e.Error() != "statement is not canonicalizable" {
			t.Fatalf("recovered %v", r)
		}
	}()
	s := n6xUncanonStatement()
	delete(s, "principal")
	ixSignIntent(s, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	t.Fatal("signing must fail")
}
