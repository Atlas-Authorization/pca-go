package pca

import (
	"strings"
	"testing"
)

func TestP6xGpLookupRefusesALogWhoseCeilingsAreNotAnObject(t *testing.T) {
	fx := killGpAppended(t)
	fx.log.Entries[0]["ceilings"] = "x"
	_, err := anlTry(func() any { return fx.log.Lookup(fx.pol, fx.space, killGpCase(0, false), goalNum(2000)) })
	if err == nil || !strings.Contains(err.Error(), "ceilings is not an object") {
		t.Fatalf("got %v", err)
	}
}

func TestP6xGpPinsHasOneSignerPerStringPrincipal(t *testing.T) {
	pins := NewGoalPrecedentLog([]any{"pk-one"}).pins()
	if len(pins) != 1 || pins[0].PK != "pk-one" || pins[0].PQPK != "" {
		t.Fatalf("%+v", pins)
	}
}

func TestP6xGpHeadRefusesAnUnsafeLastCounter(t *testing.T) {
	for _, bad := range []any{"x", 1.5} {
		_, err := anlTry(func() any { return goalPrecedentHead(bad) })
		if err == nil || !strings.Contains(err.Error(), "last counter is not a safe integer") {
			t.Fatalf("%v: %v", bad, err)
		}
	}
}

func TestP6xGpLookupSkipsALaterAnswerOfAnotherCell(t *testing.T) {
	fx := killGpAppended(t)
	fx.log.push(map[string]any{"kind": "answer", "answer": fx.answer, "answered": fx.answered, "cell": "another-cell", "ceilings": map[string]any{}})
	if hit := fx.log.Lookup(fx.pol, fx.space, killGpCase(5, true), goalNum(2000)); hit == nil || hit["decision"] != "allow" {
		t.Fatalf("the earlier answer of this cell is still live: %v", hit)
	}
}
