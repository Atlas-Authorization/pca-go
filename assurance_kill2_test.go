package pca

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestN2xMultiRootLevelFillsWithWeakestOptional(t *testing.T) {
	hw := WithAssuranceLabel("h", AssuranceLabel{Level: "hardware"})
	sw := WithAssuranceLabel("s", AssuranceLabel{Level: "software"})
	roots := []AttestationRoot{{Verifier: hw}, {Verifier: hw}, {Verifier: sw}}
	if got := MultiRootLevel(roots, 1); got != "software" {
		t.Fatalf("the weakest optional root fills the quorum: %q", got)
	}
	if got := MultiRootLevel(roots, 3); got != "multi_root" {
		t.Fatalf("all roots: %q", got)
	}
}

func TestN2xRequirementKeepsFirstInvalidReason(t *testing.T) {
	var r AssuranceRequirement
	if err := json.Unmarshal([]byte(`{"aaa":1,"bbb":2}`), &r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.invalid, "unknown requirement aaa") {
		t.Fatalf("the first unknown key is reported: %q", r.invalid)
	}
	var r2 AssuranceRequirement
	if err := json.Unmarshal([]byte(`{"aaa":1,"threshold":["nope"]}`), &r2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r2.invalid, "unknown requirement aaa") {
		t.Fatalf("an earlier reason is kept over the threshold one: %q", r2.invalid)
	}
	var r3 AssuranceRequirement
	if err := json.Unmarshal([]byte(`{"threshold":["nope"]}`), &r3); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r3.invalid, "unknown threshold requirement") {
		t.Fatalf("threshold reason: %q", r3.invalid)
	}
}

func TestN2xUnknownZkRequirementIsUnmet(t *testing.T) {
	rep := g07asRep([]string{"zk_compliance"}, []CheckAssurance{{Outcome: "pass", Level: "groth16"}})
	got := UnmetAssurance(rep, AssuranceRequirement{Zk: "bogus"})
	if want := "assurance: zk compliance (bogus) required but the evidence is groth16"; got != want {
		t.Fatalf("got %q", got)
	}
}
