package pca

import (
	"strings"
	"testing"
)

func TestP3xAisSuggestRecoversAPanicIntoAnError(t *testing.T) {
	old := aisFactsOfFn
	aisFactsOfFn = func(map[string]any) aisFacts { panic("boom") }
	defer func() { aisFactsOfFn = old }()
	res, err := ActionSuggestWithRules(map[string]any{"verb": "svc.pay"}, map[string]any{"rules": []any{}}, nil)
	if err == nil || err.Error() != "suggest: boom" {
		t.Fatalf("err = %v", err)
	}
	if res != nil {
		t.Fatalf("res = %v, want nil", res)
	}
}

func TestP3xAisApplyRecoversAPanicIntoAnError(t *testing.T) {
	old := aisShallowFn
	aisShallowFn = func(map[string]any) map[string]any { panic("boom") }
	defer func() { aisShallowFn = old }()
	d := map[string]any{"verb": "svc.pay", "title": "Pay", "traits": []any{}, "params": map[string]any{"p": map[string]any{"type": "string"}}}
	res, err := ActionApplySuggestion(d, map[string]any{"roles": map[string]any{"p": "contact.email"}}, map[string]any{})
	if err == nil || !strings.HasPrefix(err.Error(), "apply suggestion: boom") {
		t.Fatalf("err = %v", err)
	}
	if res != nil {
		t.Fatalf("res = %v, want nil", res)
	}
}
