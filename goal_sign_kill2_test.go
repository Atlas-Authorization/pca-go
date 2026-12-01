package pca

import "testing"

func TestN2xGoalSuiteOfPairCarriesTheKey(t *testing.T) {
	pq := &PqKeyPair{}
	s := goalSuiteOf([]any{"ml-dsa-65", pq})
	if s == nil || s.Alg != "ml-dsa-65" || s.Pq != pq {
		t.Fatalf("alg and key: %+v", s)
	}
	s = goalSuiteOf([]any{nil, pq})
	if s == nil || s.Alg != "" || s.Pq != pq {
		t.Fatalf("key only: %+v", s)
	}
}
