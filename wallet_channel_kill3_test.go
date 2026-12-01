package pca

import (
	"fmt"
	"testing"
)

// n4wDeviceItem is a shown device-tier question on a channel that has one registered key.
func n4wDeviceItem(t *testing.T) *WalletChannel {
	t.Helper()
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Device = &WalletDevice{RPID: "shop.example", Origins: []string{"https://shop.example"},
			Credentials: map[string]any{"cred1": map[string]any{"kty": "EC"}}, SignCounts: map[string]float64{}}
	})
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "device"
	return c
}

// A missing assertion member is a malformed assertion, never an empty one that is then verified.
func TestN4wWalletDeviceMissingMember(t *testing.T) {
	for _, missing := range []string{"authenticator_data", "client_data_json", "signature"} {
		c := n4wDeviceItem(t)
		wa := map[string]any{"credential_id": "cred1", "authenticator_data": "AAAA", "client_data_json": "AAAA", "signature": "AAAA"}
		delete(wa, missing)
		r, err := c.Answer("q1", map[string]any{"answer": "yes", "webauthn": wa})
		kwcCode(t, r, err, "tier_evidence")
		if r["reason"] != "unknown credential or malformed assertion" {
			t.Fatalf("%s missing: reason %v", missing, r["reason"])
		}
		// a member that is not a string is malformed too
		wa[missing] = 7.0
		r, err = c.Answer("q1", map[string]any{"answer": "yes", "webauthn": wa})
		kwcCode(t, r, err, "tier_evidence")
		if r["reason"] != "unknown credential or malformed assertion" {
			t.Fatalf("%s not a string: reason %v", missing, r["reason"])
		}
	}
}

// A "no" answer never supplies tier evidence, whatever else the response carries.
func TestN4wWalletTierEvidenceIgnoresNo(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	r, err := c.tierEvidence(it, map[string]any{"answer": "no", "typed": "1234"}, "q1")
	kwcCode(t, r, err, "tier_evidence")
	r, err = c.tierEvidence(it, kwcYesTyped(), "q1")
	if err != nil || r["ok"] != true {
		t.Fatalf("the same typed value as a yes: %v %v", r, err)
	}
}

// A typed question with no action to type from is refused as missing evidence.
func TestN4wWalletTypedNoAction(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.action = nil
	r, err := c.Answer("q1", kwcYesTyped())
	kwcCode(t, r, err, "tier_evidence")
}

// The scheduled second confirmation, once answered too early, schedules nothing further.
func TestN4wWalletConfirmationSchedulesNoThird(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.irreversible = true
	if r, err := c.Answer("q1", kwcYesTyped()); err != nil || r["kind"] != "pending_confirmation" {
		t.Fatalf("first: %v %v", r, err)
	}
	if len(c.pending) != 1 {
		t.Fatalf("one scheduled confirmation, got %d", len(c.pending))
	}
	var second *walletItem
	for _, p := range c.pending {
		second = p
	}
	if second.kind != "confirmation" {
		t.Fatalf("kind %q", second.kind)
	}
	second.shownOn = 2
	r, err := c.Answer(second.id, kwcYesTyped())
	if err != nil || r["kind"] != "pending_confirmation" {
		t.Fatalf("too early: %v %v", r, err)
	}
	if len(c.pending) != 0 {
		t.Fatalf("an early confirmation schedules no further question, %d pending", len(c.pending))
	}
}

// A box with an empty side has no cell, so its flat index stays -1.
func TestN4wWalletEnqueueEmptyBox(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := &walletItem{id: "e", vs: c.o.Omega.Verb("pay"), box: [][]int{{}}}
	c.enqueue(it)
	if it.flat != -1 {
		t.Fatalf("flat %d", it.flat)
	}
}

// A failing time source in the hourly window is reported as the window's own error.
func TestN4wWalletCountTimeBackwards(t *testing.T) {
	c, _ := kwcChannel(t, nil) // the clock reads 1000
	if _, err := c.o.Hourly.TryAdd(2000, 9007199254740991); err != nil {
		t.Fatal(err)
	}
	err := c.count()
	if err == nil || err.Error() != "SlidingWindowCounter: time went backwards" {
		t.Fatalf("count: %v", err)
	}
}

// Friction on an irreversible cell: a failing admission policy is an error, and an estimated-noise policy asks for a typed value.
func TestN4wWalletFrictionIrreversible(t *testing.T) {
	bad := WalletDefaultFatigue
	bad.Delta = 0 // the admission policy refuses a delta outside (0, 1); the noise state does not use it
	cb, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = &bad })
	vs := cb.o.Omega.Verb("pay")
	if f, err := cb.frictionOf(vs, [][]int{{0}}, 1, nil, true); err == nil {
		t.Fatalf("an admission error surfaces: %q", f)
	}
	if f, err := cb.frictionOf(vs, [][]int{{0}}, 1, nil, false); err != nil || f != "tap" {
		t.Fatalf("a reversible cell needs no admission: %q %v", f, err)
	}
	c, _ := kwcChannel(t, nil)
	vs = c.o.Omega.Verb("pay")
	if f, err := c.frictionOf(vs, [][]int{{0}}, 1, nil, true); err != nil || f != "typed" {
		t.Fatalf("double confirmation raises an irreversible cell to typed: %q %v", f, err)
	}
	if f, err := c.frictionOf(vs, [][]int{{0}}, 1, nil, false); err != nil || f != "tap" {
		t.Fatalf("reversible: %q %v", f, err)
	}
}

// A receive whose lifted action cannot be placed in the map is an error, not a refusal.
func TestN4wWalletReceiveLiftNothing(t *testing.T) {
	c, site := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Lift = func(any) (any, error) { return nil, nil }
	})
	r, err := c.Receive(kwcIR(t, c, site, kwcAction("fast"), 0), kwcAction("fast"))
	if err == nil {
		t.Fatalf("a nil lifted action errors: %v", r)
	}
}

// A clarified cell larger than the box cap is an error.
func TestN4wWalletClarifyBoxCap(t *testing.T) {
	zero := 0.0
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.MaxBoxCells = &zero })
	r, err := c.Clarify(kwcClarifyBody("slow"))
	if err == nil || err.Error() != "clarify: the cell is larger than the box cap" {
		t.Fatalf("clarify: %v %v", r, err)
	}
	if len(c.pending) != 0 || c.QuestionsAsked() != 0 {
		t.Fatal("nothing is asked")
	}
}

// Items that tie on friction, weight and cell index are ordered by id. Sixteen ids make an accidental match with an
// unordered listing vanishingly unlikely (1 in 16!).
func TestN4wWalletOrderedIDTiebreak(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	var want []string
	for i := 0; i < 16; i++ {
		id := fmt.Sprintf("q%02d", i)
		want = append(want, id)
		c.pending[id] = kwcItem(id, "tap", 1, 3)
	}
	got := c.ordered()
	for i, it := range got {
		if it.id != want[i] {
			t.Fatalf("position %d: %s want %s", i, it.id, want[i])
		}
	}
}
