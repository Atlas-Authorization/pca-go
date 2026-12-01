package pca

import (
	"fmt"
	"testing"
)

func aev2Corpus(n int) []any {
	es := make([]any, n)
	for i := range es {
		es[i] = aevkEntry(fmt.Sprintf("e%d", i), "mcp", fmt.Sprintf("t%d", i))
	}
	return es
}

// The corpus importer allows exactly 50,000 operations per source (the hard ceiling): 50,000 import, 50,001 fail.
// A limit of 50,000+1 is clamped back to the same ceiling, so only the lower boundary is observable.
func TestKillAevImportCorpusOpsLimitBoundary(t *testing.T) {
	res, err := ActionEvalImportCorpus(aev2Corpus(50_000))
	if err != nil {
		t.Fatalf("50000 operations must import: %v", err)
	}
	if got := len(res["defs"].(map[string]any)); got != 50_000 {
		t.Fatalf("defs: %d", got)
	}
	_, err = ActionEvalImportCorpus(aev2Corpus(50_001))
	ce, ok := err.(*CodedError)
	if !ok || ce.Code != "import_limit" || ce.Msg != "more than 50000 operations" {
		t.Fatalf("got %v", err)
	}
}
