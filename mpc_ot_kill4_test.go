package pca

import (
	"math/big"
	"strings"
	"testing"
)

func TestP7xOtRespondColumnAndXTBounds(t *testing.T) {
	run := func(mutate func(m *MpcExtRoundMsg)) error {
		t.Helper()
		cc := lane1OtChannel(t, 12)
		mm, _, err := cc.recv.Begin([]int{0})
		if err != nil {
			t.Fatal(err)
		}
		mutate(mm)
		_, _, err = cc.send.Respond(mm, []uint64{1}, []uint64{2})
		return err
	}
	for name, mut := range map[string]func(m *MpcExtRoundMsg){
		"nil column":      func(m *MpcExtRoundMsg) { m.U[3] = nil },
		"negative column": func(m *MpcExtRoundMsg) { m.U[3] = big.NewInt(-1) },
	} {
		if err := run(mut); err == nil || !strings.Contains(err.Error(), "malformed u column 3") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// zero is in range for a column and for x and t: the KOS check (not the range check) decides
	for name, mut := range map[string]func(m *MpcExtRoundMsg){
		"zero column": func(m *MpcExtRoundMsg) { m.U[3] = new(big.Int) },
		"zero x":      func(m *MpcExtRoundMsg) { m.X = new(big.Int) },
		"zero t":      func(m *MpcExtRoundMsg) { m.TComb = new(big.Int) },
	} {
		if err := run(mut); err != nil && (strings.Contains(err.Error(), "malformed u column") || strings.Contains(err.Error(), "malformed (x, t)")) {
			t.Errorf("%s must not fail the range check: %v", name, err)
		}
	}
}
