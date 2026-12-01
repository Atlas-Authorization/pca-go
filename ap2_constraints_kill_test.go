package pca

import (
	"testing"
	"time"
)

func TestAp2ConstraintsKillCivilDaysMatchTimePackage(t *testing.T) {
	for z := int64(-800000); z <= 1500000; z++ {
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

func TestAp2ConstraintsKillDaysInMonth(t *testing.T) {
	for y := int64(0); y <= 3000; y++ {
		for m := int64(1); m <= 12; m++ {
			want := int64(time.Date(int(y), time.Month(m)+1, 0, 0, 0, 0, 0, time.UTC).Day())
			if got := ap2DaysInMonth(y, m); got != want {
				t.Fatalf("daysInMonth(%d, %d) = %d, want %d", y, m, got, want)
			}
		}
	}
}

func TestAp2ConstraintsKillParseInstant(t *testing.T) {
	if v, ok := ap2ParseInstant(5.0); ok || v != 0 {
		t.Fatalf("non-string: %v %v", v, ok)
	}
	if v, ok := ap2ParseInstant("1970-01-02"); !ok || v != 86400000 {
		t.Fatalf("date only: %v %v", v, ok)
	}
	utc := func(y int, mo time.Month, d, h, mi, s, ms int) float64 {
		return float64(time.Date(y, mo, d, h, mi, s, ms*1e6, time.UTC).UnixMilli())
	}
	valid := []struct {
		in   string
		want float64
	}{
		{"2024-03-05T13:24:35.678+05:30", utc(2024, 3, 5, 13, 24, 35, 678) - float64((5*60+30)*60000)},
		{"2024-03-05T13:24:35.678-08:00", utc(2024, 3, 5, 13, 24, 35, 678) + float64(8*3600000)},
		{"2024-03-05T13:24:35.5Z", utc(2024, 3, 5, 13, 24, 35, 500)},
		{"2024-03-05T13:24:35.123456789Z", utc(2024, 3, 5, 13, 24, 35, 123)},
		{"2024-03-05T13:24:35Z", utc(2024, 3, 5, 13, 24, 35, 0)},
		{"2024-03-05T23:59:59+23:59", utc(2024, 3, 5, 23, 59, 59, 0) - float64((23*60+59)*60000)},
		{"2000-02-29", utc(2000, 2, 29, 0, 0, 0, 0)},
		{"2024-02-29", utc(2024, 2, 29, 0, 0, 0, 0)},
		{"2023-12-31", utc(2023, 12, 31, 0, 0, 0, 0)},
	}
	for _, c := range valid {
		if v, ok := ap2ParseInstant(c.in); !ok || v != c.want {
			t.Fatalf("%s: %v %v, want %v", c.in, v, ok, c.want)
		}
	}
	for _, in := range []string{
		"2024-02-30", "2023-02-29", "1900-02-29", "2100-02-29", "2024-13-01", "2024-00-10", "2024-04-31", "2024-01-00",
		"2024-03-05T24:00:00Z", "2024-03-05T13:60:00Z", "2024-03-05T13:24:60Z",
		"2024-03-05T13:24:35+24:00", "2024-03-05T13:24:35+00:60", "2024-03-05 13:24:35Z",
	} {
		if v, ok := ap2ParseInstant(in); ok || v != 0 {
			t.Fatalf("%s must be refused: %v %v", in, v, ok)
		}
	}
}

func TestAp2ConstraintsKillPeriodStartTwoDigitYears(t *testing.T) {
	ms := func(y, m, d int64) float64 { return float64(ap2DaysFromCivil(y, m, d)) * 86400000 }
	for _, c := range []struct{ y, shifted int64 }{{0, 1900}, {50, 1950}, {99, 1999}, {100, 100}} {
		if got, want := ap2PeriodStart(ms(c.y, 6, 15), "MONTHLY"), ms(c.shifted, 6, 1); got != want {
			t.Fatalf("monthly year %d: %v want %v", c.y, got, want)
		}
		if got, want := ap2PeriodStart(ms(c.y, 6, 15), "ANNUALLY"), ms(c.shifted, 1, 1); got != want {
			t.Fatalf("annually year %d: %v want %v", c.y, got, want)
		}
	}
}

func TestAp2ConstraintsKillProjectCheckoutItemNotObject(t *testing.T) {
	_, err := Ap2ProjectCheckout(map[string]any{
		"id": "c1", "currency": "USD", "totals": []any{},
		"line_items": []any{map[string]any{"id": "l1", "item": "not-an-object", "quantity": 1.0}},
	})
	if err == nil || err.Error() != "checkout_jwt payload: line_items[0] is malformed" {
		t.Fatalf("an item that is not an object is malformed: %v", err)
	}
}
