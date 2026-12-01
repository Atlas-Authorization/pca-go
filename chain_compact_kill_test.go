package pca

import (
	"strings"
	"testing"
)

func ckChain(t *testing.T) (chain []any, issuer string) {
	t.Helper()
	root, err := CreateAgent(AgentOptions{Principal: mustKey(t), Goal: "g", Permissions: map[string]any{"stripe": []string{"refund"}}, Now: 1000})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := root.SubAgent(SubAgentOptions{})
	if err != nil {
		t.Fatal(err)
	}
	chain = make([]any, len(sub.Chain))
	for i, h := range sub.Chain {
		chain[i] = h
	}
	return chain, sub.PrincipalPublic
}

func TestHopsRootRefusesANonObjectHop(t *testing.T) {
	if r, err := HopsRoot([]any{"x"}); err == nil || r != "" || err.Error() != "hopsRoot: a hop is not an object" {
		t.Fatalf("got %q %v", r, err)
	}
}

func TestRememberVerifiedClockAndPolicy(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{})
	for _, now := range []int64{int64(maxSafeInt) + 1, -int64(maxSafeInt) - 1} {
		if c, err := memo.RememberVerified(chain, issuer, now, nil); err == nil || c != nil || !strings.Contains(err.Error(), "the clock is not a safe integer") {
			t.Errorf("now %d: %v %v", now, c, err)
		}
	}
	if memo.Size() != 0 {
		t.Fatal("a refused chain is not remembered")
	}
	// a present, empty suite list enforces: the chain's suite is not on it
	if c, err := memo.RememberVerified(chain, issuer, 1000, &ChainPolicy{Allowed: []string{}}); err == nil || c != nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("the policy must be applied: %v %v", c, err)
	}
	if _, err := memo.RememberVerified(chain, issuer, 1000, &ChainPolicy{}); err != nil {
		t.Fatalf("a policy that lists nothing enforces nothing: %v", err)
	}
}

func TestChainMemoResolveRefusesADifferingCaveatCount(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{})
	compact, err := memo.RememberVerified(chain, issuer, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := memo.Resolve(compact, 1500); !v.OK {
		t.Fatalf("the untouched memo resolves: %+v", v)
	}
	root := compact["hops_root"].(string)
	e := memo.entries[root]
	e.Counts[len(e.Counts)-1] += 99
	memo.entries[root] = e
	if v := memo.Resolve(compact, 1500); v.OK || !strings.Contains(v.Reason, "the leaf caveats differ") {
		t.Fatalf("a caveat count that differs from the memo is refused: %+v", v)
	}
}
