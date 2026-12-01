package pca

import (
	"strings"
	"testing"
)

func TestBudgetKillExpireRefusesANonIntegerClock(t *testing.T) {
	l, err := NewKvBudgetLedger(NewMemoryAtomicKV(), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []float64{1.5, 1e300} {
		if _, err := l.Expire("k", now); err == nil || !strings.Contains(err.Error(), "expire: now must be a safe integer") {
			t.Errorf("now %v: %v", now, err)
		}
	}
	if _, err := l.Expire("k", 1000); err != nil {
		t.Errorf("an integer clock was refused: %v", err)
	}
}

func TestBudgetKillSignReleaseTimeBounds(t *testing.T) {
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{-maxSafeInt, maxSafeInt, 0} {
		r, err := SignBudgetRelease("k", "id", "rollback", at, kp)
		if err != nil || !VerifyBudgetRelease(r, kp.Public) {
			t.Errorf("at %d: %v", at, err)
		}
	}
	for _, at := range []int64{-maxSafeInt - 1, maxSafeInt + 1} {
		if _, err := SignBudgetRelease("k", "id", "rollback", at, kp); err == nil {
			t.Errorf("at %d accepted", at)
		}
	}
}
