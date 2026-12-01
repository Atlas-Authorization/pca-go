package pca

import (
	"fmt"
	"testing"
)

func TestRegexCachePerSourceEvictionFollowsRecency(t *testing.T) {
	name := func(i int) string { return fmt.Sprintf("p%d", i) }
	for _, touch := range []bool{false, true} {
		c := newRegexCache(RegexCacheMaxEntries)
		src := func() (string, bool) { return "s", true }
		c.provider.Store(&src)
		for i := 0; i < RegexCacheMaxPerSource; i++ {
			rcGet(c, name(i), i, 1)
		}
		if touch {
			rcGet(c, name(0), "again", 1) // a hit makes p0 the most recently used
		}
		rcGet(c, name(RegexCacheMaxPerSource), "new", 1)
		st := c.stats()
		if st.BySource["s"] != RegexCacheMaxPerSource || st.Entries != RegexCacheMaxPerSource {
			t.Fatalf("touch=%v: %+v", touch, st)
		}
		evicted := 0
		if touch {
			evicted = 1 // p1 is now the least recently used
		}
		for i := 0; i <= RegexCacheMaxPerSource; i++ {
			if want := i != evicted; c.has(rcU(name(i))) != want {
				t.Fatalf("touch=%v: has(%s) = %v", touch, name(i), !want)
			}
		}
	}
}

func TestRegexCacheSourceLookupWalksTheBudgetChain(t *testing.T) {
	c := newRegexCache(4)
	parent := &regexBudget{hasSource: true, source: "parent"}
	child := &regexBudget{parent: parent}
	if got := c.sourceFor(child); got != "parent" {
		t.Fatalf("a budget without its own source takes its parent's: %q", got)
	}
	own := &regexBudget{parent: parent, hasSource: true, source: "own"}
	if got := c.sourceFor(own); got != "own" {
		t.Fatalf("%q", got)
	}
	if got := c.sourceFor(&regexBudget{}); got != "" {
		t.Fatalf("%q", got)
	}
	// a panicking provider means the anonymous source; a provider that reports no source does too
	bad := func() (string, bool) { panic("x") }
	c.provider.Store(&bad)
	if got := c.sourceFor(child); got != "" {
		t.Fatalf("%q", got)
	}
	none := func() (string, bool) { return "ignored", false }
	c.provider.Store(&none)
	if got := c.sourceFor(child); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestRegexProgramWeightOfNil(t *testing.T) {
	if got := regexProgramWeight(nil); got != 1 {
		t.Fatalf("%v", got)
	}
}
