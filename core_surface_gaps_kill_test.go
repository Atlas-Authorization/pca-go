package pca

import (
	"strings"
	"testing"
)

func TestWorkflowReceiptErrorRecoversAMalformedWorkflow(t *testing.T) {
	at, bad, err := WorkflowReceiptError(map[string]any{}, "s", nil, 0)
	if err == nil || !strings.HasPrefix(err.Error(), "workflowReceiptError: ") || at != 0 || bad {
		t.Fatalf("a workflow body without edges is an error, not a panic: %d %v %v", at, bad, err)
	}
}

func TestVerifyChainCheapBounds(t *testing.T) {
	if n, r := VerifyChainCheap(nil, "", false, nil); n != 0 || r != "empty chain" {
		t.Fatalf("empty: %d %q", n, r)
	}
	atLimit := make([]any, MaxChainHops)
	if n, r := VerifyChainCheap(atLimit, "", false, nil); n != 0 || r == "" || strings.HasPrefix(r, "chain too long") {
		t.Fatalf("exactly %d hops is within the bound: %d %q", MaxChainHops, n, r)
	}
	over := make([]any, MaxChainHops+1)
	if n, r := VerifyChainCheap(over, "", false, nil); n != 0 || r != "chain too long (max 16 hops)" {
		t.Fatalf("over: %d %q", n, r)
	}
}

func TestFetchDiscoveryStatusBounds(t *testing.T) {
	at := func(status int) error {
		_, err := FetchDiscovery("https://rs.example/", func(url string, h map[string]string) (int, any, error) {
			if url != "https://rs.example"+WellKnownPcaPath || h["accept"] != "application/json" {
				t.Fatalf("request %q %v", url, h)
			}
			return status, nil, nil
		})
		return err
	}
	for _, s := range []int{199, 300, 404} {
		if err := at(s); err == nil || !strings.Contains(err.Error(), "returned") {
			t.Fatalf("status %d: %v", s, err)
		}
	}
	for _, s := range []int{200, 299} {
		if err := at(s); err != nil && strings.Contains(err.Error(), "returned") {
			t.Fatalf("status %d is a success status: %v", s, err)
		}
	}
}
