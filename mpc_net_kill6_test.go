package pca

import (
	"math/big"
	"testing"
)

// The audit sorts the party ids itself, so PairBad is in ascending order even when the ids arrive unsorted.
func TestP3xMpcAuditPairBadIsSortedWhateverTheCollectionOrder(t *testing.T) {
	old := mpcAuditParties
	defer func() { mpcAuditParties = old }()
	mpcAuditParties = func(map[int][]MpcSlotDisclosure) []int { return []int{2, 1, 0} }
	gadget := []*big.Int{big.NewInt(1)}
	zero := func(ps ...int) map[int]int64 {
		m := map[int]int64{}
		for _, p := range ps {
			m[p] = 0
		}
		return m
	}
	all := map[int][]MpcSlotDisclosure{
		0: {mpcKillSlot(map[int]int64{1: 0, 2: 5}, zero(1, 2), 5)},
		1: {mpcKillSlot(map[int]int64{0: 0, 2: 5}, zero(0, 2), 5)},
		2: {mpcKillSlot(zero(0, 1), zero(0, 1), 0)},
	}
	res, err := MpcAuditDisclosures(all, gadget)
	if err != nil || len(res.SelfBad) != 0 || len(res.PairBad) != 2 || res.PairBad[0] != [2]int{0, 2} || res.PairBad[1] != [2]int{1, 2} {
		t.Fatalf("got %+v %v", res, err)
	}
}
