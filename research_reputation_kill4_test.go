package pca

import (
	"math"
	"testing"
)

func TestP2xReputationDisputesAtTheCapAreRead(t *testing.T) {
	at := make([]any, MaxReputationRecords)
	over := make([]any, MaxReputationRecords+1)
	if got := ValidateReputationInput(map[string]any{"subject": "s", "disputes": at}); got != "dispute without an id" {
		t.Errorf("exactly the cap: %q", got)
	}
	if got := ValidateReputationInput(map[string]any{"subject": "s", "events": at, "disputes": over}); got != "too many records" {
		t.Errorf("disputes over, events at cap: %q", got)
	}
}

func TestP2xIssueCoverageQuoteRefusesNegativeInfiniteClock(t *testing.T) {
	uw, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	q, err := IssueCoverageQuote(map[string]any{"subject": "s", "score": 0.9}, 1, uw, math.Inf(-1), 1, nil)
	if err == nil || q != nil || err.Error() != "issueCoverageQuote: now and ttlMs must be finite, ttlMs > 0" {
		t.Fatalf("%v %v", q, err)
	}
}
