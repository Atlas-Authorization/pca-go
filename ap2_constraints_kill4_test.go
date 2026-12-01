package pca

import (
	"math"
	"strings"
	"testing"
)

// ON_DEMAND has the fixed period start 0, for any instant.
func TestP8xAp2PeriodStartOnDemandIsZero(t *testing.T) {
	for _, ms := range []float64{0, 5e9, -5e9} {
		if got := ap2PeriodStart(ms, "ON_DEMAND"); got != 0 || math.IsNaN(got) {
			t.Fatalf("%v: %v", ms, got)
		}
	}
}

// A fraction longer than three digits is cut to milliseconds, whatever its length.
func TestP8xAp2ParseInstantTruncatesLongFractions(t *testing.T) {
	want, ok := ap2ParseInstant("2024-03-05T13:24:35.123Z")
	if !ok {
		t.Fatal("base instant")
	}
	for _, in := range []string{"2024-03-05T13:24:35.1234Z", "2024-03-05T13:24:35.12399Z", "2024-03-05T13:24:35.1239+00:00"} {
		if got, ok := ap2ParseInstant(in); !ok || got != want {
			t.Fatalf("%s: %v %v, want %v", in, got, ok, want)
		}
	}
}

// A negative zero price is not an integer minor-unit price.
func TestP8xAp2ProjectCheckoutNegativeZeroPrice(t *testing.T) {
	_, err := Ap2ProjectCheckout(map[string]any{
		"id": "c1", "currency": "USD", "totals": []any{},
		"line_items": []any{map[string]any{"id": "l1", "item": map[string]any{"id": "i1", "title": "t", "price": math.Copysign(0, -1)}, "quantity": 1.0}},
	})
	if err == nil || err.Error() != "checkout_jwt payload: line_items[0].item needs id, title and integer minor-unit price" {
		t.Fatalf("%v", err)
	}
}

// The flow network has no residual capacity before any flow is pushed: an sku cannot feed a slot through a phantom back edge.
func TestP8xAp2LineItemFlowHasNoPhantomBackEdges(t *testing.T) {
	line := func(id string, q float64) any {
		return map[string]any{"item": map[string]any{"id": id}, "quantity": q}
	}
	req := func(q float64, ids ...string) any {
		var items []any
		for _, id := range ids {
			items = append(items, map[string]any{"id": id})
		}
		return map[string]any{"quantity": q, "acceptable_items": items}
	}
	got := ap2LineItemViolations([]any{line("a1", 2), line("a2", 0)}, []any{req(1, "a1", "a2"), req(1, "a2")})
	if len(got) != 1 || !strings.HasPrefix(got[0], "line items do not satisfy the constraint: assigned 1 of 2 required") {
		t.Fatalf("%v", got)
	}
}

// An acceptable item whose id is not a string matches no sku, not even an sku whose own id is not a string.
func TestP8xAp2LineItemNonStringIdsNeverMatch(t *testing.T) {
	cart := []any{map[string]any{"item": map[string]any{"id": 1.0}, "quantity": 1.0}}
	reqs := []any{map[string]any{"quantity": 1.0, "acceptable_items": []any{map[string]any{"id": 2.0}}}}
	got := ap2LineItemViolations(cart, reqs)
	if len(got) != 1 || !strings.HasPrefix(got[0], "line items do not satisfy the constraint: assigned 0 of 1 required") {
		t.Fatalf("%v", got)
	}
}

// With no execution_date in the closed mandate the verification time itself (seconds * 1000) is the instant.
func TestP8xAp2ExecutionDateDefaultsToNowInMilliseconds(t *testing.T) {
	open := map[string]any{"constraints": []any{map[string]any{"type": "payment.execution_date", "not_before": "1970-01-01T00:16:40Z"}}}
	if got := Ap2CheckPaymentConstraints(open, map[string]any{}, Ap2PaymentCheckOptions{Now: 1000}); len(got) != 0 {
		t.Fatalf("exactly at the bound is allowed: %v", got)
	}
	if got := Ap2CheckPaymentConstraints(open, map[string]any{}, Ap2PaymentCheckOptions{Now: 999}); len(got) != 1 || !strings.HasPrefix(got[0], "execution date is before the allowed window") {
		t.Fatalf("one second early: %v", got)
	}
}
