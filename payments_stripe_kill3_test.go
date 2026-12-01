package pca

import (
	"math"
	"testing"
	"time"
)

func TestK2xStripeCardParamsNeedsCategoryList(t *testing.T) {
	p, err := StripeCardParams(map[string]any{"currency": "USD"}, map[string]any{}, "ch", nil)
	if err == nil || p != nil || err.Error() != "limits.categories.forEach is not a function" {
		t.Fatalf("got %v %v", p, err)
	}
}

// A header part without '=' is skipped; the parts after it still count.
func TestK2xStripeSignatureSkipsAPartWithoutEquals(t *testing.T) {
	sig := SignStripePayload("{}", "whsec", jsNumber(1000))
	if !VerifyStripeSignature("{}", "junk,"+sig, "whsec", 1000, 300) {
		t.Fatal("a junk part ahead of the real ones must not end the scan")
	}
}

// With no clock given the webhook reads the wall clock, so a signature stamped now verifies.
func TestK2xStripeWebhookDefaultClock(t *testing.T) {
	h := NewStripeIssuingWebhook(StripeWebhookOptions{Secret: "whsec"})
	body := "{}"
	now := math.Floor(float64(time.Now().UnixMilli()) / 1000)
	if r := h(body, SignStripePayload(body, "whsec", jsNumber(now))); r.Status != 200 || r.Body != `{}` {
		t.Fatalf("%+v", r)
	}
}
