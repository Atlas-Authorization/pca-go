package pca

import "testing"

// The process-wide provider is installed by SetRegexCacheSourceProvider and removed again by nil.
func TestP4xSetRegexCacheSourceProviderInstallsAndUninstalls(t *testing.T) {
	prev := regexCache.provider.Load()
	defer regexCache.provider.Store(prev)
	regexCache.provider.Store(nil)
	SetRegexCacheSourceProvider(func() (string, bool) { return "s", true })
	p := regexCache.provider.Load()
	if p == nil {
		t.Fatal("the provider was not installed")
	}
	if s, ok := (*p)(); s != "s" || !ok {
		t.Fatalf("installed provider returned %q %v", s, ok)
	}
	SetRegexCacheSourceProvider(nil)
	if regexCache.provider.Load() != nil {
		t.Fatal("nil must uninstall the provider")
	}
}

// A cache that holds no entries still admits a lookup: the eviction loop stops on an empty list.
func TestP4xRegexCacheAdmitsIntoAnEmptyZeroCapacityCache(t *testing.T) {
	c := newRegexCache(0)
	if got := rcGet(c, "a", 7, 1); got != 7 {
		t.Fatalf("got %v", got)
	}
	if !c.has(rcU("a")) {
		t.Fatal("the entry must be admitted")
	}
	if got := rcGet(c, "b", 8, 1); got != 8 {
		t.Fatalf("got %v", got)
	}
	if st := c.stats(); st.Entries != 1 || !c.has(rcU("b")) || c.has(rcU("a")) {
		t.Fatalf("one entry at a time: %+v", st)
	}
}
