package pca

import (
	"fmt"
	"strings"
	"testing"
)

func TestAisK8xDuplicateRuleIDIsRefused(t *testing.T) {
	doc := l4bAisRules(nil)
	r := doc["rules"].([]any)[0]
	doc["rules"] = []any{r, r}
	if got := ActionSuggestRulesError(doc, nil); !strings.Contains(got, "rule ids must be unique SR-nnn") {
		t.Fatalf("%q", got)
	}
}

func TestAisK8xLocationIsCutAt512Units(t *testing.T) {
	f := l4cFacts(map[string]any{"mcp": map[string]any{"tool": strings.Repeat("a", 600)}})
	if got := fmt.Sprint(f["locs"]); got != "["+strings.Repeat("a", 512)+"]" {
		t.Fatalf("%d units kept", len(got)-2)
	}
}
