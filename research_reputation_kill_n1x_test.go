package pca

import "testing"

// research_reputation.go ValidateReputationInput: more than MaxReputationRecords events or disputes is refused before any record is read.
func TestN1xReputationTooManyRecords(t *testing.T) {
	over := make([]any, MaxReputationRecords+1)
	at := make([]any, MaxReputationRecords)
	if got := ValidateReputationInput(map[string]any{"subject": "s", "events": over}); got != "too many records" {
		t.Errorf("events: %q", got)
	}
	if got := ValidateReputationInput(map[string]any{"subject": "s", "disputes": over}); got != "too many records" {
		t.Errorf("disputes: %q", got)
	}
	if got := ValidateReputationInput(map[string]any{"subject": "s", "events": at}); got != "event with an unknown outcome" {
		t.Errorf("exactly the cap: %q", got)
	}
}
