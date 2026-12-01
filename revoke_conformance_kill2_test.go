package pca

import "testing"

// The membership check covers the first cell too: a store that never removes c0 (and loses one add elsewhere, so the count still
// matches) is reported at c0.
func TestP3xRevocationConformanceMembershipChecksTheFirstEntry(t *testing.T) {
	h := rsNewHook()
	h.add = func(e RevocationEntry) error {
		if e["value"] == "c199" {
			return nil
		}
		return h.in.Add(e)
	}
	h.remove = func(kind, value string) (bool, error) {
		if value == "c0" {
			return true, nil
		}
		return h.in.Remove(kind, value)
	}
	if err := rsRun(t, rsConcurrent, rsStore(h), nil); err == nil || err.Error() != "c0: present=true, want false" {
		t.Fatalf("got %v", err)
	}
}

// The suite hands the store entries stamped revokedAt 1000 and notBefore 5000 / 9000.
func TestP3xRevocationConformanceFixtureTimes(t *testing.T) {
	var added []RevocationEntry
	h := rsNewHook()
	h.add = func(e RevocationEntry) error {
		added = append(added, e)
		return h.in.Add(e)
	}
	if err := rsRun(t, rsAddGet, rsStore(h), nil); err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0]["revokedAt"] != float64(1000) || added[0]["notBefore"] != float64(5000) {
		t.Fatalf("added %v", added)
	}
	var seen any
	reopen := func(prev RevocationStore) (RevocationStore, error) {
		all, _ := prev.All()
		for _, e := range all {
			if e["value"] == "durable" {
				seen = e["notBefore"]
			}
		}
		return prev, nil
	}
	newMem := func() (RevocationStore, error) { return NewMemoryRevocationStore(), nil }
	if err := rsRun(t, rsReopen, newMem, reopen); err != nil {
		t.Fatal(err)
	}
	if seen != float64(9000) {
		t.Fatalf("durable entry notBefore %v", seen)
	}
}
