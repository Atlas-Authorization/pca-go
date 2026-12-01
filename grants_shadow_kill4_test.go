package pca

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestP6xShadowGateListsUnexplainedWideningsSorted(t *testing.T) {
	k := grantsKP("p6x-shadow")
	log := NewShadowLog(k)
	for _, ad := range []string{"b-action", "a-action"} {
		d, err := log.Observe("ed", ad, "deny", map[string]any{"digest": "sd", "decision": "allow", "diverged": true, "widening": true}, json.Number("5"))
		if err != nil || d == nil {
			t.Fatalf("observe %s: %v %v", ad, d, err)
		}
	}
	res := PromotionGate(log, n2zGateOpts("sd"))
	if res["ok"] != false || res["code"] != "unexplained_widening" {
		t.Fatalf("%v", res)
	}
	if got := res["unexplained"]; !reflect.DeepEqual(got, []any{"a-action", "b-action"}) {
		t.Fatalf("the unexplained list is sorted, not in observation order: %v", got)
	}
}
