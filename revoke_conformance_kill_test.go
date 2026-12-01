package pca

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

var rsBoom = errors.New("boom")

// rsHook is a memory store whose methods can be replaced one by one.
type rsHook struct {
	in     *MemoryRevocationStore
	add    func(RevocationEntry) error
	remove func(kind, value string) (bool, error)
	get    func(kind, value string) (RevocationEntry, error)
	clear  func() error
}

func (h *rsHook) Add(e RevocationEntry) error {
	if h.add != nil {
		return h.add(e)
	}
	return h.in.Add(e)
}

func (h *rsHook) Remove(kind, value string) (bool, error) {
	if h.remove != nil {
		return h.remove(kind, value)
	}
	return h.in.Remove(kind, value)
}

func (h *rsHook) Get(kind, value string) (RevocationEntry, error) {
	if h.get != nil {
		return h.get(kind, value)
	}
	return h.in.Get(kind, value)
}

func (h *rsHook) All() ([]RevocationEntry, error) { return h.in.All() }

func (h *rsHook) Clear() error {
	if h.clear != nil {
		return h.clear()
	}
	return h.in.Clear()
}

func rsNewHook() *rsHook { return &rsHook{in: NewMemoryRevocationStore()} }

// rsLive hands out its own slice from All, so a caller can rewrite the store.
type rsLive struct{ es []RevocationEntry }

func (l *rsLive) Add(e RevocationEntry) error {
	for i, x := range l.es {
		if x["kind"] == e["kind"] && x["value"] == e["value"] {
			l.es[i] = e
			return nil
		}
	}
	l.es = append(l.es, e)
	return nil
}

func (l *rsLive) Remove(kind, value string) (bool, error) {
	for i, x := range l.es {
		if x["kind"] == kind && x["value"] == value {
			l.es = append(l.es[:i:i], l.es[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (l *rsLive) Get(kind, value string) (RevocationEntry, error) {
	for _, x := range l.es {
		if x["kind"] == kind && x["value"] == value {
			return x, nil
		}
	}
	return nil, nil
}

func (l *rsLive) All() ([]RevocationEntry, error) { return l.es, nil }
func (l *rsLive) Clear() error                    { l.es = nil; return nil }

const (
	rsStartsEmpty = "starts empty"
	rsAddGet      = "add then get returns the whole entry, including notBefore"
	rsKinds       = "the same value under different kinds is kept apart"
	rsReplace     = "add at an existing key replaces, it does not duplicate"
	rsRemoveOnce  = "remove reports whether something was removed, and only once"
	rsPrefixes    = "prefix paths that differ stay distinct"
	rsSnapshot    = "All() is a snapshot: changing it does not change the store"
	rsClear       = "clear drops everything"
	rsConcurrent  = "interleaved adds and removes from many goroutines lose nothing"
	rsReopen      = "entries survive reopening the store"
)

func rsRun(t *testing.T, name string, newStore func() (RevocationStore, error), reopen func(RevocationStore) (RevocationStore, error)) error {
	t.Helper()
	for _, c := range RevocationStoreCases(newStore, reopen) {
		if c.Name == name {
			return c.Run()
		}
	}
	t.Fatalf("no case %q", name)
	return nil
}

func rsWant(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("%s: got %v, want an error containing %q", name, err, sub)
	}
}

func rsStore(h *rsHook) func() (RevocationStore, error) {
	return func() (RevocationStore, error) { return h, nil }
}

func TestRevocationConformanceHelpers(t *testing.T) {
	if _, has := rsEntry("cap", "a,b", nil)["prefix"]; has {
		t.Error("only a prefix entry carries a prefix path")
	}
	if got := rsEntry("prefix", "a,b", nil)["prefix"]; !reflect.DeepEqual(got, []any{"a", "b"}) {
		t.Errorf("prefix path: %v", got)
	}
	sj := rsSortedJSON([]RevocationEntry{rsEntry("cap", "b", nil), rsEntry("cap", "a", nil)})
	if len(sj) != 2 || !strings.Contains(sj[0], `"value":"a"`) {
		t.Errorf("not sorted: %v", sj)
	}
	if got := rsValues([]RevocationEntry{rsEntry("cap", "b", nil), rsEntry("cap", "a", nil)}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("values not sorted: %v", got)
	}
	if err := rsCheck(true, "x"); err != nil {
		t.Error("a true condition is no error")
	}
	if err := rsCheck(false, "x %d", 1); err == nil || err.Error() != "x 1" {
		t.Errorf("a false condition is the formatted error: %v", err)
	}
}

func TestRevocationConformanceStoreOpenErrors(t *testing.T) {
	failing := func() (RevocationStore, error) { return nil, rsBoom }
	again := func(RevocationStore) (RevocationStore, error) { return NewMemoryRevocationStore(), nil }
	for _, name := range []string{rsStartsEmpty, rsAddGet, rsKinds, rsReplace, rsRemoveOnce, rsPrefixes, rsSnapshot, rsClear, rsConcurrent, rsReopen} {
		if err := rsRun(t, name, failing, again); err != rsBoom {
			t.Errorf("%s: a store that will not open must return its error, got %v", name, err)
		}
	}
}

func TestRevocationConformanceStartsEmpty(t *testing.T) {
	pre := rsNewHook()
	_ = pre.in.Add(rsEntry("cap", "y", nil))
	rsWant(t, rsStartsEmpty, rsRun(t, rsStartsEmpty, rsStore(pre), nil), "holds 1 entries")
	ghost := rsNewHook()
	ghost.get = func(kind, value string) (RevocationEntry, error) { return rsEntry(kind, value, nil), nil }
	rsWant(t, rsStartsEmpty, rsRun(t, rsStartsEmpty, rsStore(ghost), nil), "returned an entry")
}

func TestRevocationConformanceAddGet(t *testing.T) {
	lossy := rsNewHook()
	lossy.add = func(e RevocationEntry) error {
		c := RevocationEntry{}
		for k, v := range e {
			c[k] = v
		}
		if nb, ok := c["notBefore"].(float64); ok && nb > 0 {
			delete(c, "notBefore")
		}
		return lossy.in.Add(c)
	}
	rsWant(t, rsAddGet, rsRun(t, rsAddGet, rsStore(lossy), nil), "got ")
	failing := rsNewHook()
	failing.add = func(RevocationEntry) error { return rsBoom }
	if err := rsRun(t, rsAddGet, rsStore(failing), nil); err != rsBoom {
		t.Errorf("an add error is returned as it is: %v", err)
	}
}

func TestRevocationConformanceKinds(t *testing.T) {
	failing := rsNewHook()
	failing.add = func(RevocationEntry) error { return rsBoom }
	if err := rsRun(t, rsKinds, rsStore(failing), nil); err != rsBoom {
		t.Errorf("an add error is returned as it is: %v", err)
	}
	byValue := rsNewHook()
	byValue.add = func(e RevocationEntry) error {
		for _, k := range []string{"cap", "holder", "issuer"} {
			_, _ = byValue.in.Remove(k, e["value"].(string))
		}
		return byValue.in.Add(e)
	}
	rsWant(t, rsKinds, rsRun(t, rsKinds, rsStore(byValue), nil), "1 entries for 3 kinds")

	noop := rsNewHook()
	noop.remove = func(string, string) (bool, error) { return true, nil }
	rsWant(t, rsKinds, rsRun(t, rsKinds, rsStore(noop), nil), "a removal crossed kinds")

	denied := rsNewHook()
	denied.remove = func(string, string) (bool, error) { return false, nil }
	rsWant(t, rsKinds, rsRun(t, rsKinds, rsStore(denied), nil), "remove holder/k: false")

	erring := rsNewHook()
	erring.remove = func(kind, value string) (bool, error) {
		_, _ = erring.in.Remove(kind, value)
		return true, rsBoom
	}
	rsWant(t, rsKinds, rsRun(t, rsKinds, rsStore(erring), nil), "remove holder/k: true")
}

func TestRevocationConformanceReplace(t *testing.T) {
	keepsOld := rsNewHook()
	keepsOld.add = func(e RevocationEntry) error {
		if old, _ := keepsOld.in.Get(e["kind"].(string), e["value"].(string)); old != nil {
			return nil
		}
		return keepsOld.in.Add(e)
	}
	rsWant(t, rsReplace, rsRun(t, rsReplace, rsStore(keepsOld), nil), "1 entries, reason first")
}

func TestRevocationConformanceRemoveOnce(t *testing.T) {
	h := rsNewHook()
	h.remove = func(kind, value string) (bool, error) {
		if value == "never-added" {
			return true, nil
		}
		return h.in.Remove(kind, value)
	}
	rsWant(t, rsRemoveOnce, rsRun(t, rsRemoveOnce, rsStore(h), nil), "remove results true false true")
}

func TestRevocationConformancePrefixes(t *testing.T) {
	collapse := rsNewHook()
	collapse.add = func(e RevocationEntry) error {
		all, _ := collapse.in.All()
		for _, x := range all {
			if x["kind"] == e["kind"] {
				_, _ = collapse.in.Remove(x["kind"].(string), x["value"].(string))
			}
		}
		return collapse.in.Add(e)
	}
	rsWant(t, rsPrefixes, rsRun(t, rsPrefixes, rsStore(collapse), nil), "1 entries for 3 distinct paths")
	denied := rsNewHook()
	denied.remove = func(string, string) (bool, error) { return false, nil }
	rsWant(t, rsPrefixes, rsRun(t, rsPrefixes, rsStore(denied), nil), "remove prefix a failed")
}

func TestRevocationConformanceSnapshot(t *testing.T) {
	rsWant(t, rsSnapshot, rsRun(t, rsSnapshot, func() (RevocationStore, error) { return &rsLive{}, nil }, nil), "snapshot is the live list")
}

func TestRevocationConformanceClear(t *testing.T) {
	failing := rsNewHook()
	failing.clear = func() error { return rsBoom }
	if err := rsRun(t, rsClear, rsStore(failing), nil); err != rsBoom {
		t.Errorf("a clear error is returned as it is: %v", err)
	}
	ghost := rsNewHook()
	ghost.get = func(kind, value string) (RevocationEntry, error) {
		if kind == "cap" && value == "c" {
			return rsEntry(kind, value, nil), nil
		}
		return ghost.in.Get(kind, value)
	}
	rsWant(t, rsClear, rsRun(t, rsClear, rsStore(ghost), nil), "clear left entries behind")
}

func rsValueNumber(e RevocationEntry) int {
	n := 0
	for _, ch := range e["value"].(string)[1:] {
		n = n*10 + int(ch-'0')
	}
	return n
}

func TestRevocationConformanceConcurrent(t *testing.T) {
	allFail := rsNewHook()
	allFail.add = func(RevocationEntry) error { return rsBoom }
	if err := rsRun(t, rsConcurrent, rsStore(allFail), nil); err != rsBoom {
		t.Errorf("every add failing: %v", err)
	}
	evenFail := rsNewHook()
	evenFail.add = func(e RevocationEntry) error {
		if rsValueNumber(e)%2 == 0 {
			return rsBoom
		}
		return evenFail.in.Add(e)
	}
	if err := rsRun(t, rsConcurrent, rsStore(evenFail), nil); err != rsBoom {
		t.Errorf("even adds failing: %v", err)
	}
	removeFail := rsNewHook()
	removeFail.remove = func(string, string) (bool, error) { return false, rsBoom }
	if err := rsRun(t, rsConcurrent, rsStore(removeFail), nil); err != rsBoom {
		t.Errorf("every remove failing: %v", err)
	}
	neverRemoves := rsNewHook()
	neverRemoves.remove = func(string, string) (bool, error) { return true, nil }
	rsWant(t, rsConcurrent, rsRun(t, rsConcurrent, rsStore(neverRemoves), nil), "200 entries left, want 100")

	// c3 is lost and c4 survives: the count is right, the membership is not, and c3 is the first to differ
	wrong := rsNewHook()
	wrong.add = func(e RevocationEntry) error {
		if e["value"] == "c3" {
			return nil
		}
		return wrong.in.Add(e)
	}
	wrong.remove = func(kind, value string) (bool, error) {
		if value == "c4" {
			return true, nil
		}
		return wrong.in.Remove(kind, value)
	}
	if err := rsRun(t, rsConcurrent, rsStore(wrong), nil); err == nil || err.Error() != "c3: present=false, want true" {
		t.Errorf("membership message: %v", err)
	}
}

func TestRevocationConformanceReopen(t *testing.T) {
	same := func(prev RevocationStore) (RevocationStore, error) { return prev, nil }
	if err := rsRun(t, rsReopen, func() (RevocationStore, error) { return NewMemoryRevocationStore(), nil }, same); err != nil {
		t.Fatalf("a store that keeps everything passes: %v", err)
	}
	newMem := func() (RevocationStore, error) { return NewMemoryRevocationStore(), nil }
	failing := func(RevocationStore) (RevocationStore, error) { return nil, rsBoom }
	if err := rsRun(t, rsReopen, newMem, failing); err != rsBoom {
		t.Errorf("a reopen error is returned as it is: %v", err)
	}
	empty := func(RevocationStore) (RevocationStore, error) { return NewMemoryRevocationStore(), nil }
	rsWant(t, rsReopen, rsRun(t, rsReopen, newMem, empty), "after reopen")
	lossy := func(prev RevocationStore) (RevocationStore, error) {
		out := NewMemoryRevocationStore()
		all, _ := prev.All()
		for _, e := range all {
			c := RevocationEntry{}
			for k, v := range e {
				c[k] = v
			}
			if nb, ok := c["notBefore"].(float64); ok && nb <= 9000 {
				delete(c, "notBefore")
			}
			_ = out.Add(c)
		}
		return out, nil
	}
	rsWant(t, rsReopen, rsRun(t, rsReopen, newMem, lossy), "after reopen")
}
