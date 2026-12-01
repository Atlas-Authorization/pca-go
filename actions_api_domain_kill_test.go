package pca

import (
	"reflect"
	"testing"
)

func TestActionDomainVerbsParamsAndCurrencies(t *testing.T) {
	var refund, read *ActionDomainVerb
	for i, b := range ActionDomainVerbs["payments"] {
		switch b.ID {
		case "refund":
			refund = &ActionDomainVerbs["payments"][i]
		case "read_charge":
			read = &ActionDomainVerbs["payments"][i]
		}
	}
	if refund == nil || read == nil {
		t.Fatal("payments bindings missing")
	}
	if !reflect.DeepEqual(refund.Params, map[string]string{"amount": "amount"}) {
		t.Fatalf("refund params: %v", refund.Params)
	}
	if !reflect.DeepEqual(refund.Ccys, []string{"USD", "EUR", "GBP", "JPY"}) {
		t.Fatalf("refund ccys: %v", refund.Ccys)
	}
	if len(read.Params) != 0 || read.Ccys != nil {
		t.Fatalf("read_charge has neither params nor currencies: %v %v", read.Params, read.Ccys)
	}
}
