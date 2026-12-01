package pca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const killTrPayJSON = `{"v":1,"kind":"pca-action-def","verb":"acme.pay.send","aliases":["charge_customer","bill"],"title":"Charge a customer","description":"Charge a customer. Refundable in practice, but a charge is treated as final.","effects":["pay"],"resource":{"type":"stripe.customer","id":{"prefix":"cus_","class":"any_safe","len":[8,64]},"scope":"one"},"params":{"amount":{"type":"integer","role":"money.amount","min":1,"max":10000000000,"unit":{"kind":"money","ccy":"USD","exp":2},"provenance_min":"first_party"},"customer":{"type":"string","max_len":128,"role":"id.stripe.customer"},"idempotency_key":{"type":"string","max_len":128}},"reversibility":"irreversible","blast":{"radius":"tenant","ppm":900000},"idempotency":{"mode":"key_param","param":"idempotency_key"},"examples":[{"params":{"customer":"cus_12345678","amount":2500,"idempotency_key":"k_1"},"expect":"escalate"},{"params":{"customer":"cus_12345678","amount":2500,"idempotency_key":"k_1"},"under":{"allow":{"verb":"acme.pay.send","where":{"amount":{"max":5000}}}},"expect":"escalate"},{"params":{"customer":"cus_12345678","amount":9000,"idempotency_key":"k_1"},"under":{"allow":[{"trait":"money_moving","where":{"amount":{"max":5000}}}]},"expect":"escalate"},{"params":{"customer":"cus_12345678","amount":100},"expect":"deny"},{"params":{"customer":"cus_12345678","amount":0,"idempotency_key":"k_1"},"expect":"deny"},{"params":{"customer":"cus_12345678","amount":100,"idempotency_key":"k_1"},"under":{"allow":{"verb":"acme.pay.send","caveats":["amount_cap","count_cap","window"],"context":["idempotency","fresh_revocation"]}},"expect":"allow"}],"review":{"state":"authored"},"since":"0.5.0"}`

const killTrPayReportJSON = `{"examples":[{"expect":"escalate","got":"escalate","index":0,"ok":true,"verb":"acme.pay.send","why":"floor needs amount_cap, count_cap, window, fresh_revocation"},{"expect":"escalate","got":"escalate","index":1,"ok":true,"verb":"acme.pay.send","why":"floor needs count_cap, window, fresh_revocation"},{"expect":"escalate","got":"escalate","index":2,"ok":true,"verb":"acme.pay.send","why":"floor needs amount_cap, count_cap, window, fresh_revocation"},{"expect":"deny","got":"deny","index":3,"ok":true,"verb":"acme.pay.send","why":"schema_violation missing_param (action.params.idempotency_key)"},{"expect":"deny","got":"deny","index":4,"ok":true,"verb":"acme.pay.send","why":"schema_violation out_of_domain (action.params.amount)"},{"expect":"allow","got":"allow","index":5,"ok":true,"verb":"acme.pay.send","why":"floor satisfied"}],"ok":true,"props":[{"detail":"","name":"adding a trait never lowers the profile","ok":true,"verb":"acme.pay.send"},{"detail":"4 subsets, 0 violations","name":"floors are monotone over trait subsets","ok":true,"verb":"acme.pay.send"},{"detail":"","name":"one digest across JSON and YAML forms","ok":true,"verb":"acme.pay.send"},{"detail":"44 mutations refused","name":"schema round trip","ok":true,"verb":"acme.pay.send"}]}`

func killTrParse(t *testing.T, s string) map[string]any {
	t.Helper()
	v, err := ParseJSONLenient([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func killTrPay(t *testing.T) map[string]any { return killTrParse(t, killTrPayJSON) }

func killTrExampleOf(t *testing.T, d map[string]any, params string, under string) map[string]any {
	t.Helper()
	ex := map[string]any{"params": killTrParse(t, params)["p"]}
	if under != "" {
		ex["under"] = killTrParse(t, under)["u"]
	}
	return ActionDecideExample(d, ex, coreRegistry, []any{d})
}

func killTrNames(ms []trMutation) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.name
	}
	return out
}

func TestKillTrHintClosure(t *testing.T) {
	d := killTrPay(t)
	traits, closure, _, err := trHint(d, coreRegistry)
	if err != nil || len(traits) == 0 || !contains(closure, "pca.money_moving") {
		t.Fatalf("hint: %v %v %v", traits, closure, err)
	}
	if _, _, _, err := trHint(d, Registry{}); err == nil {
		t.Fatal("an unknown trait is an error")
	}
}

func TestKillTrGrantOfSelectors(t *testing.T) {
	d := killTrPay(t)
	flat := map[string]any{"customer": "cus_12345678", "amount": json.Number("2500"), "idempotency_key": "k@EX.com"}
	closure := []string{"pca.money_moving"}
	cases := []struct {
		name string
		sel  trSel
		ok   bool
		cav  string
	}{
		{"short trait id", trSel{hasTrait: true, trait: "money_moving"}, true, ""},
		{"full trait id", trSel{hasTrait: true, trait: "pca.money_moving"}, true, ""},
		{"other short trait", trSel{hasTrait: true, trait: "destructive"}, false, ""},
		{"other full trait", trSel{hasTrait: true, trait: "pca.destructive"}, false, ""},
		{"verb", trSel{hasVerb: true, verb: "acme.pay.send"}, true, ""},
		{"other verb", trSel{hasVerb: true, verb: "x.y"}, false, ""},
		{"undeclared param", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"nope": []any{"x"}}}, false, ""},
		{"listed id", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"customer": []any{"cus_12345678"}}}, true, "resource_scope"},
		{"unlisted id", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"customer": []any{"other"}}}, false, ""},
		{"list on a number", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"amount": []any{""}}}, false, ""},
		{"domain match", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"idempotency_key.domain": []any{"ex.com"}}}, true, ""},
		{"domain is not the value", trSel{hasVerb: true, verb: "acme.pay.send", where: map[string]any{"idempotency_key.domain": []any{"k@EX.com"}}}, false, ""},
	}
	for _, c := range cases {
		cav, ok := trGrantOf(c.sel, d, flat, closure)
		if ok != c.ok || strings.Join(cav, ",") != c.cav {
			t.Fatalf("%s: got %v %v", c.name, cav, ok)
		}
	}
}

func TestKillTrDecideExample(t *testing.T) {
	d := killTrPay(t)
	full := `{"u":{"allow":{"trait":"TRAIT","caveats":["amount_cap","count_cap","window"],"context":["idempotency","fresh_revocation"]}}}`
	params := `{"p":{"customer":"cus_12345678","amount":100,"idempotency_key":"k_1"}}`
	for _, id := range []string{"money_moving", "pca.money_moving"} {
		r := killTrExampleOf(t, d, params, strings.Replace(full, "TRAIT", id, 1))
		if r["got"] != "allow" || r["why"] != "floor satisfied" {
			t.Fatalf("%s: %v", id, r)
		}
	}
	r := killTrExampleOf(t, d, params, strings.Replace(full, "TRAIT", "destructive", 1))
	if r["got"] != "escalate" || r["why"] != "floor needs amount_cap, count_cap, window, fresh_revocation" {
		t.Fatalf("a trait outside the closure grants nothing: %v", r)
	}
	r = killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678","amount":100}}`, "")
	if r["got"] != "deny" || r["why"] != "schema_violation missing_param (action.params.idempotency_key)" {
		t.Fatalf("path in the reason: %v", r)
	}
	other := `{"u":{"allow":{"verb":"x.y","context":["fresh_revocation"]}}}`
	r = killTrExampleOf(t, d, params, other)
	if r["why"] != "floor needs amount_cap, count_cap, window, fresh_revocation" {
		t.Fatalf("another verb's selector adds no context: %v", r)
	}
	r = killTrExampleOf(t, d, params, `{"u":{"allow":{"verb":"acme.pay.send","where":{"nope":["x"]},"context":["fresh_revocation"]}}}`)
	if r["why"] != "floor needs amount_cap, count_cap, window, fresh_revocation" {
		t.Fatalf("an undeclared where param matches nothing: %v", r)
	}
}

func TestKillTrIdempotencyContextComesFromTheCall(t *testing.T) {
	d := killTrPay(t)
	d["params"].(map[string]any)["idempotency_key"].(map[string]any)["required"] = false
	r := killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678","amount":100}}`, "")
	why, _ := r["why"].(string)
	if r["got"] != "escalate" || !strings.Contains(why, "idempotency") {
		t.Fatalf("a key_param without the key in the call gives no idempotency context: %v", r)
	}
	r = killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678","amount":100,"idempotency_key":"k"}}`, "")
	if why, _ := r["why"].(string); strings.Contains(why, "idempotency") {
		t.Fatalf("a key_param with the key in the call gives it: %v", r)
	}
	d["idempotency"] = map[string]any{"mode": "none", "param": "idempotency_key"}
	r = killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678","amount":100,"idempotency_key":"k"}}`, "")
	if why, _ := r["why"].(string); !strings.Contains(why, "idempotency") {
		t.Fatalf("only key_param and natural give idempotency context: %v", r)
	}
	d["idempotency"] = map[string]any{"mode": "natural"}
	r = killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678","amount":100}}`, "")
	if why, _ := r["why"].(string); strings.Contains(why, "idempotency") {
		t.Fatalf("a natural key gives it: %v", r)
	}
}

func TestKillTrNoGrantPreauthorizesNothing(t *testing.T) {
	d := killTrPay(t)
	delete(d, "examples")
	d["effects"] = []any{"read"}
	d["traits"] = []any{"pca.regulated_data"}
	d["params"] = map[string]any{"customer": d["params"].(map[string]any)["customer"]}
	d["idempotency"] = map[string]any{"mode": "none"}
	delete(d, "reversibility")
	delete(d, "blast")
	r := killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678"}}`, "")
	if r["got"] != "escalate" {
		t.Fatalf("with no grant a tier-1 floor escalates: %v", r)
	}
	r = killTrExampleOf(t, d, `{"p":{"customer":"cus_12345678"}}`, `{"u":{"allow":{"verb":"acme.pay.send"}}}`)
	if r["got"] != "allow" {
		t.Fatalf("a matching selector pre-authorizes: %v", r)
	}
}

func TestKillTrMutations(t *testing.T) {
	d := map[string]any{"params": map[string]any{"b": map[string]any{"type": "string"}}}
	ms := trMutations(d, map[string]any{"a_undeclared": jsNumber(1), "b": "x"})
	if got := strings.Join(killTrNames(ms), ","); got != "extra param,missing b,type swap b" {
		t.Fatalf("undeclared members are skipped: %s", got)
	}
	if ms[2].params["b"] != jsNumber(12345) {
		t.Fatalf("a string is swapped for a number: %v", ms[2].params["b"])
	}
	if got := trMutations(d, map[string]any{}); len(got) != 1 || got[0].name != "extra param" {
		t.Fatalf("empty example: %v", got)
	}
	for _, v := range []any{jsNumber(5), true} {
		dn := map[string]any{"params": map[string]any{"n": map[string]any{"type": "integer", "max": jsNumber(10)}}}
		m := trMutations(dn, map[string]any{"n": v})
		if got := strings.Join(killTrNames(m), ","); (v == true && got != "extra param,missing n,type swap n") || (v != true && got != "extra param,missing n,type swap n,above max n") {
			t.Fatalf("%v: %s", v, got)
		}
		if m[2].params["n"] != "x" {
			t.Fatalf("a number or boolean is swapped for a string: %v", m[2].params["n"])
		}
	}
	dm := map[string]any{"params": map[string]any{"n": map[string]any{"type": "integer", "min": jsNumber(1)}}}
	if got := strings.Join(killTrNames(trMutations(dm, map[string]any{"n": jsNumber(5)})), ","); got != "extra param,missing n,type swap n,below min n" {
		t.Fatalf("min: %s", got)
	}
	di := map[string]any{"params": map[string]any{"n": map[string]any{"type": "integer", "values": []any{"a"}}}}
	if got := strings.Join(killTrNames(trMutations(di, map[string]any{"n": jsNumber(5)})), ","); got != "extra param,missing n,type swap n" {
		t.Fatalf("values only apply to strings: %s", got)
	}
	ds := map[string]any{"params": map[string]any{"s": map[string]any{"type": "string", "values": []any{"a", "b"}}}}
	m := trMutations(ds, map[string]any{"s": "a"})
	if got := strings.Join(killTrNames(m), ","); got != "extra param,missing s,type swap s,outside values s" {
		t.Fatalf("values: %s", got)
	}
	if m[3].params["s"] != "not_a_listed_value_zz" {
		t.Fatalf("outside value: %v", m[3].params["s"])
	}
}

func TestKillTrLoadedDigest(t *testing.T) {
	dg, first, ok := trLoadedDigest(map[string]any{"errors": []any{map[string]any{"message": "bad"}}})
	if dg != "" || first != "bad" || ok {
		t.Fatalf("one error: %q %q %v", dg, first, ok)
	}
	dg, first, ok = trLoadedDigest(map[string]any{"errors": []any{}, "defs": []any{}})
	if dg != "" || first != "" || ok {
		t.Fatalf("no defs: %q %q %v", dg, first, ok)
	}
	pay := killTrPay(t)
	want, _ := defDigest(pay)
	dg, first, ok = trLoadedDigest(map[string]any{"errors": []any{}, "defs": []any{pay}})
	if dg != want || first != "" || !ok {
		t.Fatalf("one def: %q %q %v", dg, first, ok)
	}
}

func killTrCanonical(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var back any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(back)
	return string(b)
}

func TestKillTrRunDefTestsReferenceReport(t *testing.T) {
	rep := ActionRunDefTests([]any{killTrPay(t)}, coreRegistry, 0)
	want := killTrCanonical(t, killTrParse(t, killTrPayReportJSON))
	if got := killTrCanonical(t, rep); got != want {
		t.Fatalf("report differs:\n got %s\nwant %s", got, want)
	}
}

func TestKillTrRunDefTestsSubsetLimit(t *testing.T) {
	for limit, want := range map[int]string{1: "1 subsets, 0 violations", 3: "3 subsets, 0 violations"} {
		rep := ActionRunDefTests([]any{killTrPay(t)}, coreRegistry, limit)
		props := rep["props"].([]any)
		if got := props[1].(map[string]any)["detail"]; got != want {
			t.Fatalf("limit %d: %v", limit, got)
		}
	}
}

func TestKillTrRunDefTestsUnknownTraitFailsTheProperties(t *testing.T) {
	d := killTrParse(t, `{"v":1,"kind":"pca-action-def","verb":"a.b","title":"t","effects":["read"],"resource":{"type":"rt","id":"*","scope":"one"},"params":{},"traits":["x.unknown"]}`)
	rep := ActionRunDefTests([]any{d}, coreRegistry, 0)
	props := rep["props"].([]any)
	p0, p1 := props[0].(map[string]any), props[1].(map[string]any)
	if rep["ok"] != false || p0["ok"] != false || p0["detail"] == "" || p1["ok"] != false {
		t.Fatalf("report: %v", rep)
	}
	var subsets, bad int
	if _, err := fmt.Sscanf(p1["detail"].(string), "%d subsets, %d violations", &subsets, &bad); err != nil || subsets == 0 || subsets != bad {
		t.Fatalf("every subset fails: %v %v", p1["detail"], err)
	}
}

func TestKillTrRunDefTestsInvalidDefReportsTheLoadError(t *testing.T) {
	d := killTrParse(t, `{"v":1,"kind":"pca-action-def","verb":"NOT A VERB","title":"t","effects":["read"],"resource":{"type":"rt","id":"*","scope":"one"},"params":{},"examples":[{"params":{},"expect":"deny"}]}`)
	rep := ActionRunDefTests([]any{d}, coreRegistry, 0)
	props := rep["props"].([]any)
	dig, rt := props[2].(map[string]any), props[3].(map[string]any)
	detail := dig["detail"].(string)
	if dig["ok"] != false || !strings.HasPrefix(detail, "json ") || strings.HasPrefix(detail, "json digest differs") || strings.HasPrefix(detail, "json ok") {
		t.Fatalf("digest property: %v", dig)
	}
	if rt["ok"] != false || rt["detail"] == "" {
		t.Fatalf("a def the schema cannot be built from fails the round trip: %v", rt)
	}
}
