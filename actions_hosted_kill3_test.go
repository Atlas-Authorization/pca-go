package pca

import (
	"fmt"
	"strings"
	"testing"
)

// A def the registry cannot even normalise (no resource) makes the effective-profile read panic; the lookup must recover into the
// unknown-strict entry with broken rules, not hand back a nil entry as if it were fine.
func TestL2GHostedViewPanickingDefIsBroken(t *testing.T) {
	v := NewActionHostedView([]any{l2fVersion("n", []any{}, map[string]any{"verb": "x.y"})}, nil)
	l2fBrokenRulesID(t, v.Lookup("x.y"))
}

// An unconfirmed action takes the view's top (the join over every registry), not its own registry's top.
func TestL2GHostedViewUnconfirmedTakesViewTop(t *testing.T) {
	v := NewActionHostedView([]any{
		l2fVersion("a", []any{l2fTrait("acme.a", "approval_ref")}, l4Def()),
		l2fVersion("b", []any{l2fTrait("acme.b", "session_taint_max:b")}),
	}, nil)
	l := v.Lookup("a.b")
	prof, _ := l["profile"].(map[string]any)
	if l["known"] != true || l["confirmed"] != false || l["rules"] != nil {
		t.Fatalf("an unconfirmed known action: %v", l)
	}
	if ctx := fmt.Sprint(prof["context"]); !strings.Contains(ctx, "approval_ref") || !strings.Contains(ctx, "session_taint_max:b") {
		t.Errorf("profile context %s", ctx)
	}
	if tr := fmt.Sprint(l["traits"]); !strings.Contains(tr, "acme.a") || !strings.Contains(tr, "acme.b") {
		t.Errorf("traits %s", tr)
	}
}
