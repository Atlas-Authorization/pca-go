package pca

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// ap2_constraints.go ap2PeriodStart: an instant before the epoch that is not on a day boundary belongs to the previous day, and
// the week starts on Monday for every weekday on both sides of the epoch.
func TestN1yAp2PeriodStartBeforeEpochAndWeekdays(t *testing.T) {
	if got := ap2PeriodStart(-1, "DAILY"); got != -86400000 {
		t.Fatalf("daily at -1ms: %v", got)
	}
	if got := ap2PeriodStart(-86400000-5, "DAILY"); got != -2*86400000 {
		t.Fatalf("daily at -1d-5ms: %v", got)
	}
	for _, from := range []time.Time{time.Date(1969, 12, 20, 12, 0, 0, 0, time.UTC), time.Date(2024, 3, 3, 12, 0, 0, 0, time.UTC)} {
		for d := 0; d < 14; d++ {
			tm := from.AddDate(0, 0, d)
			back := (int(tm.Weekday()) + 6) % 7
			monday := time.Date(tm.Year(), tm.Month(), tm.Day()-back, 0, 0, 0, 0, time.UTC)
			if got, want := ap2PeriodStart(float64(tm.UnixMilli()), "WEEKLY"), float64(monday.UnixMilli()); got != want {
				t.Fatalf("weekly %s: %v want %v", tm.Format(time.RFC3339), got, want)
			}
		}
	}
	if got := ap2PeriodStart(float64(time.Date(1970, 1, 12, 5, 0, 0, 0, time.UTC).UnixMilli()), "BIWEEKLY"); got != 11*86400000 {
		t.Fatalf("biweekly on a fortnight Monday: %v", got)
	}
	if got := ap2PeriodStart(float64(time.Date(1970, 1, 11, 5, 0, 0, 0, time.UTC).UnixMilli()), "BIWEEKLY"); got != -3*86400000 {
		t.Fatalf("biweekly on the Sunday before: %v", got)
	}
}

// ap2_constraints.go Ap2CheckPaymentConstraints: constraints that are not an array are reported, not skipped.
func TestN1yAp2PaymentConstraintsNotAnArray(t *testing.T) {
	got := Ap2CheckPaymentConstraints(map[string]any{}, map[string]any{}, Ap2PaymentCheckOptions{})
	if !reflect.DeepEqual(got, []string{"constraints: must be an array"}) {
		t.Fatalf("%v", got)
	}
}

// ap2_constraints.go Ap2ProjectCheckout: a zero price is a valid price.
func TestN1yAp2ProjectCheckoutZeroPrice(t *testing.T) {
	_, err := Ap2ProjectCheckout(map[string]any{
		"id": "c1", "currency": "USD", "totals": []any{},
		"line_items": []any{map[string]any{"id": "l1", "item": map[string]any{"id": "i1", "title": "t", "price": 0.0}, "quantity": 1.0}},
	})
	if err != nil {
		t.Fatalf("zero price: %v", err)
	}
}

// ap2_constraints.go ap2LineItemViolations: the unbounded edge between a sku and a requirement carries exactly 2^53-1 units, so a
// requirement of 2^53 units from one sku is not satisfied.
func TestN1yAp2LineItemFlowEdgeCapacity(t *testing.T) {
	line := func(q float64) any {
		return map[string]any{"item": map[string]any{"id": "a"}, "quantity": q}
	}
	cart := []any{line(9007199254740991), line(1)}
	reqs := []any{map[string]any{"quantity": 9007199254740992.0, "acceptable_items": []any{map[string]any{"id": "a"}}}}
	got := ap2LineItemViolations(cart, reqs)
	if len(got) != 1 || !strings.HasPrefix(got[0], "line items do not satisfy the constraint: assigned 9007199254740991 of 9007199254740992 required") {
		t.Fatalf("%v", got)
	}
}
