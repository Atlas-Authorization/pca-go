package pca

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestP6xTrAddUniqKeepsFirstOccurrences(t *testing.T) {
	got := trAddUniq([]string{"a"}, "a", "b", "b")
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("%v", got)
	}
}

func TestP6xTrGrantOfNumericBoundIsInclusive(t *testing.T) {
	d := killTrPay(t)
	sel := trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"amount": map[string]any{"max": json.Number("5")}}}
	at := map[string]any{"customer": "cus_12345678", "amount": json.Number("5")}
	if cav, ok := trGrantOf(sel, d, at, nil); !ok || !reflect.DeepEqual(cav, []string{"amount_cap"}) {
		t.Fatalf("an amount equal to the max matches: %v %v", cav, ok)
	}
	over := map[string]any{"customer": "cus_12345678", "amount": json.Number("6")}
	if cav, ok := trGrantOf(sel, d, over, nil); ok || cav != nil {
		t.Fatalf("an amount over the max matches nothing: %v %v", cav, ok)
	}
}

func TestP6xTrMutationsIgnoreNullBoundsAndOpaqueValues(t *testing.T) {
	di := map[string]any{"params": map[string]any{"n": map[string]any{"type": "integer", "min": nil}}}
	if got := strings.Join(killTrNames(trMutations(di, map[string]any{"n": jsNumber(5)})), ","); got != "extra param,missing n,type swap n" {
		t.Fatalf("a null min adds no below-min mutation: %s", got)
	}
	dv := map[string]any{"params": map[string]any{"s": map[string]any{"type": "string", "values": nil}}}
	if got := strings.Join(killTrNames(trMutations(dv, map[string]any{"s": "a"})), ","); got != "extra param,missing s,type swap s" {
		t.Fatalf("null values add no outside-values mutation: %s", got)
	}
	dl := map[string]any{"params": map[string]any{"s": map[string]any{"type": "string", "max_len": nil}}}
	if got := strings.Join(killTrNames(trMutations(dl, map[string]any{"s": "a"})), ","); got != "extra param,missing s,type swap s" {
		t.Fatalf("a null max_len adds no too-long mutation: %s", got)
	}
	do := map[string]any{"params": map[string]any{"o": map[string]any{"type": "object"}}}
	ms := trMutations(do, map[string]any{"o": map[string]any{"a": jsNumber(1)}})
	if got := strings.Join(killTrNames(ms), ","); got != "extra param,missing o,type swap o" {
		t.Fatalf("%s", got)
	}
	if sw, ok := ms[2].params["o"].(map[string]any); !ok || len(sw) != 0 {
		t.Fatalf("a value that is neither string, boolean nor number is swapped for an empty object: %v", ms[2].params["o"])
	}
}

func TestP6xDecideExampleExplainsAnEscalationTierWhenNothingIsMissing(t *testing.T) {
	d := killTrPay(t)
	delete(d, "examples")
	d["effects"] = []any{"read"}
	d["traits"] = []any{"pca.regulated_data"}
	d["params"] = map[string]any{"customer": d["params"].(map[string]any)["customer"]}
	d["idempotency"] = map[string]any{"mode": "none"}
	delete(d, "reversibility")
	delete(d, "blast")
	r := killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678"}}`, "")
	why, _ := r["why"].(string)
	if r["got"] != "escalate" || !strings.HasPrefix(why, "escalation tier ") {
		t.Fatalf("no caveat or context is missing, only the tier: %v", r)
	}
}

func TestP6xDecideExampleDeniesWhenTheHintOrTheSchemaCannotBeBuilt(t *testing.T) {
	d := killTrPay(t)
	ex := map[string]any{"params": killTrParse(t, `{"p":{"customer":"cus_12345678","amount":100,"idempotency_key":"k_1"}}`)["p"]}
	bad := killTrPay(t)
	bad["traits"] = []any{"x.unknown"}
	for name, r := range map[string]map[string]any{
		"empty registry": ActionDecideExample(d, ex, Registry{}, []any{d}),
		"unknown trait":  ActionDecideExample(bad, ex, coreRegistry, []any{bad}),
	} {
		why, _ := r["why"].(string)
		if r["got"] != "deny" || why == "" || strings.HasPrefix(why, "schema_violation") || strings.HasPrefix(why, "bad example policy") {
			t.Fatalf("%s: %v", name, r)
		}
	}
}

func TestP6xRunDefTestsReportsAFailedYamlEmit(t *testing.T) {
	d := killTrPay(t)
	delete(d, "examples")
	d["zz_unwritable"] = make(chan int)
	_, yerr := ActionsDefsToYaml("acme", []any{d}, nil)
	if yerr == nil {
		t.Fatal("a channel member must not be writable as YAML")
	}
	rep := ActionRunDefTests([]any{d}, coreRegistry, 0)
	dig := rep["props"].([]any)[2].(map[string]any)
	detail, _ := dig["detail"].(string)
	if dig["ok"] != false || !strings.HasSuffix(detail, "; yaml "+yerr.Error()) {
		t.Fatalf("the emit error is the yaml side of the detail: %v", dig)
	}
}

func TestP6xRunDefTestsCountsEverySubsetWhenTheTopFloorIsUnknown(t *testing.T) {
	reg := Registry{}
	for k, v := range coreRegistry {
		reg[k] = v
	}
	reg["zz.weird"] = TraitDef{ID: "zz.weird", Floor: Profile{Rev: "weird"}}
	d := killTrPay(t)
	delete(d, "examples")
	d["traits"] = []any{"zz.weird"}
	rep := ActionRunDefTests([]any{d}, reg, 0)
	p1 := rep["props"].([]any)[1].(map[string]any)
	var subsets, bad int
	if _, err := fmt.Sscanf(p1["detail"].(string), "%d subsets, %d violations", &subsets, &bad); err != nil {
		t.Fatalf("%v %v", p1["detail"], err)
	}
	if subsets < 2 || bad != subsets || p1["ok"] != false {
		t.Fatalf("a top floor with an unranked reversibility is above no subset, empty one included: %v", p1)
	}
}

func TestP6xActionTestTextMarksFailures(t *testing.T) {
	r := map[string]any{
		"examples": []any{
			map[string]any{"verb": "a.b", "index": jsNumber(0), "expect": "allow", "got": "deny", "ok": false, "why": "w"},
			map[string]any{"verb": "a.b", "index": jsNumber(1), "expect": "allow", "got": "allow", "ok": true, "why": "w"},
		},
		"props": []any{
			map[string]any{"verb": "a.b", "name": "p", "ok": false, "detail": "d"},
			map[string]any{"verb": "a.b", "name": "q", "ok": true, "detail": ""},
		},
	}
	want := "FAIL  a.b example 1: expected allow, got deny (w)\nPASS  a.b example 2: expected allow, got allow (w)\nFAIL  a.b p: d\nPASS  a.b q\n2 passed, 2 failed"
	if got := ActionTestText(r); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}
