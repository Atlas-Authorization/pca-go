package pca

import "testing"

func p7xUndoOp(d *killDefs) map[string]any {
	return d.Op("gmail.draft", map[string]any{"to": "a@example.com", "subject": "s", "body": "b"})
}

func TestP7xUndoPlanFirstDefOfAVerbWins(t *testing.T) {
	d := killFixAttestedDefs(t)
	dup := map[string]any{}
	for k, v := range d.Defs[0].(map[string]any) {
		dup[k] = v
	}
	delete(dup, "review")
	defs := append(append([]any{}, d.Defs...), dup)
	if defs[0].(map[string]any)["verb"] != "gmail.draft" {
		t.Fatalf("fixture order changed: %v", defs[0].(map[string]any)["verb"])
	}
	if ActionUndoPlan(defs, d.Pins, p7xUndoOp(d)) == nil {
		t.Fatal("a later unconfirmed duplicate must not replace the first confirmed def of that verb")
	}
}

func TestP7xUndoPlanPanicInReviewOfCompensationIsNoPlan(t *testing.T) {
	d := killFixAttestedDefs(t)
	if ActionUndoPlan(d.Defs, d.Pins, p7xUndoOp(d)) == nil {
		t.Fatal("control: the confirmed draft plans")
	}
	old := undoDefConfirmed
	defer func() { undoDefConfirmed = old }()
	undoDefConfirmed = func(x map[string]any, reg Registry, pins any) bool {
		if x["verb"] == "gmail.delete" {
			panic("review failed")
		}
		return old(x, reg, pins)
	}
	if plan := ActionUndoPlan(d.Defs, d.Pins, p7xUndoOp(d)); plan != nil {
		t.Fatalf("a review that panics is not a confirmation: %v", plan)
	}
}

func TestP7xUndoPlanPanicAfterReviewIsNoPlan(t *testing.T) {
	d := killFixAttestedDefs(t)
	old := undoDefDigest
	defer func() { undoDefDigest = old }()
	undoDefDigest = func(map[string]any) (string, error) { panic("digest failed") }
	if plan := ActionUndoPlan(d.Defs, d.Pins, p7xUndoOp(d)); plan != nil {
		t.Fatalf("a panic is recovered into no plan: %v", plan)
	}
}

func TestP7xUndoPlanReadOnlyConfirmedDefHasNoPlan(t *testing.T) {
	d := killFixAttestedDefs(t)
	var pair []map[string]any
	for _, x := range ActionBuiltinDefs() {
		if x["verb"] == "gmail.draft" {
			y := map[string]any{}
			for k, v := range x {
				y[k] = v
			}
			y["effects"] = []any{"read"}
			pair = append(pair, y)
		}
	}
	for _, x := range ActionBuiltinDefs() {
		if x["verb"] == "gmail.delete" {
			pair = append(pair, x)
		}
	}
	if len(pair) != 2 {
		t.Fatalf("fixture pair: %d", len(pair))
	}
	signed, err := ActionSignBuiltins(d.KID, d.Reviewer.Seed(), jsNumber(float64(killFixNow)), nil, pair)
	if err != nil {
		t.Fatal(err)
	}
	defs := []any{signed[0], signed[1]}
	if !defConfirmed(signed[0], coreRegistry, d.Pins) {
		t.Fatal("the read-only draft is confirmed")
	}
	if plan := ActionUndoPlan(defs, d.Pins, p7xUndoOp(d)); plan != nil {
		t.Fatalf("a confirmed read-only def has nothing to undo: %v", plan)
	}
}
