package pca

import (
	"strings"
	"testing"
)

func TestM4xChainMemoResolveFailsClosedOnACorruptEntry(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{})
	compact, err := memo.RememberVerified(chain, issuer, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	root := compact["hops_root"].(string)
	e := memo.entries[root]
	e.Hashes = nil // the entry no longer holds a hash for its last hop
	memo.entries[root] = e
	v := memo.Resolve(compact, 1500)
	if v.OK || !strings.HasPrefix(v.Reason, "compact chain error (fail closed): ") {
		t.Fatalf("a fault during resolution is a refusal with its reason: %+v", v)
	}
}
