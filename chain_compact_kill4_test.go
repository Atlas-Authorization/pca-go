package pca

import (
	"strings"
	"testing"
)

func TestP1xRememberVerifiedReportsWhyTheChainFailed(t *testing.T) {
	chain, issuer := ckChain(t)
	why, ok := VerifyChainPolicy(chain, issuer, true, []string{}, nil, nil)
	if ok || why == "" {
		t.Fatalf("precondition: an empty suite list must refuse with a reason: %q %v", why, ok)
	}
	memo := NewChainMemo(ChainMemoOptions{})
	_, err := memo.RememberVerified(chain, issuer, 1000, &ChainPolicy{Allowed: []string{}})
	if err == nil || err.Error() != "rememberVerified: the chain does not verify: "+why {
		t.Fatalf("got %v, want the verifier's reason %q", err, why)
	}
}

func TestP1xRememberVerifiedKeepsAOneMillisecondTTL(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{TTLMs: 1})
	compact, err := memo.RememberVerified(chain, issuer, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := memo.Resolve(compact, 1002)
	if v.OK || !strings.Contains(v.Reason, "the memoized chain has expired") {
		t.Fatalf("a 1 ms ttl must have lapsed 2 ms later: %+v", v)
	}
}

func TestP1xResolveAcceptsTheLowestSafeClock(t *testing.T) {
	chain, issuer := ckChain(t)
	memo := NewChainMemo(ChainMemoOptions{})
	compact, err := memo.RememberVerified(chain, issuer, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := memo.Resolve(compact, -int64(maxSafeInt))
	if strings.Contains(v.Reason, "not a safe integer") {
		t.Fatalf("exactly -maxSafeInt is a safe clock: %+v", v)
	}
}
