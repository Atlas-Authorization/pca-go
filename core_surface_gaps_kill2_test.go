package pca

import (
	"errors"
	"testing"
)

// A pure post-quantum hop has no Ed25519 half to check: it only counts toward the hops that still need PQ verification.
func TestN4xVerifyChainCheapPurePqHop(t *testing.T) {
	hop := map[string]any{"issuer": "i", "holder": "h", "caveats": []any{}, "alg": "ml-dsa-65", "pq_pk": "k", "sig": "s"}
	body, ok := signableHopBody(hop)
	if !ok {
		t.Fatal("suite must resolve")
	}
	d, err := HashCanonical(body)
	if err != nil {
		t.Fatal(err)
	}
	hop["body_digest"], hop["id"] = d, d
	n, r := VerifyChainCheap([]any{hop}, "", false, nil)
	if n != 1 || r != "" {
		t.Fatalf("got %d %q", n, r)
	}
}

// A transport error is returned as is.
func TestN4xFetchDiscoveryTransportError(t *testing.T) {
	boom := errors.New("boom")
	got, err := FetchDiscovery("https://rs.example", func(string, map[string]string) (int, any, error) { return 0, nil, boom })
	if err != boom || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}
