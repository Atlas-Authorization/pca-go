package pca

import (
	"strings"
	"testing"
)

func TestN2zChainHopLeafRefusesAnUnhashableHop(t *testing.T) {
	hop := map[string]any{"x": killLoneSurrogate}
	if l, err := ChainHopLeaf(hop); err == nil || l != nil {
		t.Fatalf("ChainHopLeaf: %v %v", l, err)
	}
	if r, err := HopsRoot([]any{hop}); err == nil || r != "" {
		t.Fatalf("HopsRoot: %q %v", r, err)
	}
}

func TestN2zCompactChainRefusesABadHop(t *testing.T) {
	if c, err := CompactChain([]any{"x"}); err == nil || c != nil || err.Error() != "hopsRoot: a hop is not an object" {
		t.Fatalf("got %v %v", c, err)
	}
}

// An unsigned extra member on the leaf hop does not break the chain verification but cannot be hashed.
func TestN2zRememberVerifiedRefusesALeafThatCannotBeCompacted(t *testing.T) {
	chain, issuer := ckChain(t)
	last, ok := chain[len(chain)-1].(map[string]any)
	if !ok {
		t.Fatal("the leaf hop is not an object")
	}
	leaf := map[string]any{}
	for k, v := range last {
		leaf[k] = v
	}
	leaf["zz"] = killLoneSurrogate
	bad := append(append([]any{}, chain[:len(chain)-1]...), leaf)
	memo := NewChainMemo(ChainMemoOptions{})
	c, err := memo.RememberVerified(bad, issuer, 1000, nil)
	if err == nil || c != nil || memo.Size() != 0 {
		t.Fatalf("got %v %v size %d", c, err, memo.Size())
	}
}

func TestN2zResolveRefusesAnUnsafeClock(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{})
	compact, err := memo.RememberVerified(chain, issuer, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{int64(maxSafeInt) + 1, -int64(maxSafeInt) - 1} {
		v := memo.Resolve(compact, now)
		if v.OK || !strings.Contains(v.Reason, "the verifier clock is not a safe integer (fail closed)") {
			t.Fatalf("now %d: %+v", now, v)
		}
	}
	if memo.Size() != 1 {
		t.Fatal("a refused clock must not evict the entry")
	}
}
