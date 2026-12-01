package pca

import (
	"math"
	"testing"
	"time"
)

// Years at or below -400 reach the second negative era, which the days-from-civil floor division must place exactly.
func TestK1xAp2CivilDaysNegativeEras(t *testing.T) {
	for z := int64(-1300000); z < -799000; z++ {
		tm := time.Unix(z*86400, 0).UTC()
		y, m, d := tm.Date()
		if got := ap2DaysFromCivil(int64(y), int64(m), int64(d)); got != z {
			t.Fatalf("daysFromCivil(%d-%d-%d) = %d, want %d", y, int(m), d, got, z)
		}
		gy, gm, gd := ap2CivilFromDays(z)
		if gy != int64(y) || gm != int64(m) || gd != int64(d) {
			t.Fatalf("civilFromDays(%d) = %d-%d-%d, want %d-%d-%d", z, gy, gm, gd, y, int(m), d)
		}
	}
}

// A time outside the Date range, or not a number, has no period.
func TestK1xAp2PeriodStartRangeGuard(t *testing.T) {
	for _, ms := range []float64{math.NaN(), 9e15, -9e15} {
		if got := ap2PeriodStart(ms, "DAILY"); !math.IsNaN(got) {
			t.Errorf("%v: %v", ms, got)
		}
	}
	if got := ap2PeriodStart(8.64e15, "DAILY"); math.IsNaN(got) {
		t.Error("the Date range limit itself is in range")
	}
	if got := ap2PeriodStart(86400000*3+5, "DAILY"); got != 86400000*3 {
		t.Errorf("daily: %v", got)
	}
}

// A total of -0 is not an integer amount, a total of 1 is.
func TestK1xAp2ProjectCheckoutTotalsAmount(t *testing.T) {
	mk := func(amount float64) map[string]any {
		return map[string]any{"id": "c1", "currency": "USD", "line_items": []any{map[string]any{"id": "l1", "item": map[string]any{"id": "i1", "title": "t", "price": 0.0}, "quantity": 1.0}}, "totals": []any{map[string]any{"type": "total", "amount": amount}}}
	}
	for _, a := range []float64{1, 0} {
		if _, err := Ap2ProjectCheckout(mk(a)); err != nil {
			t.Errorf("amount %v: %v", a, err)
		}
	}
	if _, err := Ap2ProjectCheckout(mk(math.Copysign(0, -1))); err == nil {
		t.Error("a negative-zero total must be refused")
	}
}
