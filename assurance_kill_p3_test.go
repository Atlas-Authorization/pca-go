package pca

import (
	"encoding/json"
	"testing"
)

func TestP3xAssuranceNonObjectIsInvalid(t *testing.T) {
	var r AssuranceRequirement
	if err := json.Unmarshal([]byte(`[1]`), &r); err != nil {
		t.Fatal(err)
	}
	if r.invalid != "assurance: unknown assurance requirement(s): invalid (fail closed)" {
		t.Fatalf("invalid = %q", r.invalid)
	}
}

func TestP3xAssuranceAllowAwaitingAuditKeys(t *testing.T) {
	for _, k := range []string{"allowAwaitingAudit", "allowPreview"} {
		var r AssuranceRequirement
		if err := json.Unmarshal([]byte(`{"`+k+`":true}`), &r); err != nil {
			t.Fatal(err)
		}
		if !r.AllowAwaitingAudit || r.invalid != "" {
			t.Errorf("%s: %+v", k, r)
		}
		var f AssuranceRequirement
		if err := json.Unmarshal([]byte(`{"`+k+`":false}`), &f); err != nil || f.AllowAwaitingAudit {
			t.Errorf("%s false: %+v %v", k, f, err)
		}
	}
}
