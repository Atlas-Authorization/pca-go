package pca

import (
	"reflect"
	"strings"
	"testing"
)

func TestP2xVerifyAttestationNullDefIsMalformed(t *testing.T) {
	res := ActionVerifyAttestation(nil, coreRegistry, l7irPins(t, "rev-1", "reviewer"))
	if res["ok"] != false || res["reason"] != "malformed" || res["detail"] != "Cannot read properties of null (reading 'review')" {
		t.Fatalf("got %v", res)
	}
}

// A key valid from exactly the attestation time is valid at that time.
func TestP2xVerifyAttestationKeyValidFromTheAttestationTime(t *testing.T) {
	pins := l7irPins(t, "rev-1", "reviewer")
	d := l7irConfirmed(t, l7irDef(), l7irOpts(pins))
	key := pins["keys"].([]any)[0].(map[string]any)
	key["not_before"] = jsNumber(100)
	if res := ActionVerifyAttestation(d, coreRegistry, pins); res["ok"] != true {
		t.Fatalf("not_before == ts: %v", res)
	}
	key["not_before"] = jsNumber(101)
	if res := ActionVerifyAttestation(d, coreRegistry, pins); res["reason"] != "outside_validity" {
		t.Fatalf("not_before > ts: %v", res)
	}
}

func TestP2xPrepareReviewNeedsAReviewObject(t *testing.T) {
	out, err := ActionPrepareReview(l7irDef(), coreRegistry, nil)
	if err == nil || out != nil || err.Error() != "Cannot read properties of undefined (reading 'state')" {
		t.Fatalf("%v %v", out, err)
	}
}

func TestP2xPrepareReviewDefaultSuggestionIsEmpty(t *testing.T) {
	d := l7irDef()
	d["review"] = map[string]any{"state": "unreviewed"}
	out, err := ActionPrepareReview(d, coreRegistry, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"traits": []any{}, "roles": map[string]any{}, "tags": map[string]any{}}
	if !reflect.DeepEqual(out["suggested"], want) {
		t.Fatalf("%v", out["suggested"])
	}
}

func TestP2xConfirmDismissalReasonLengthBounds(t *testing.T) {
	o := l7irOpts(nil)
	o.Dismissed = []any{map[string]any{"trait": "pca.destructive", "reason": strings.Repeat("r", 256)}}
	if _, err := ActionConfirmDef(l7irSuggested(), o); err != nil {
		t.Fatalf("256 characters are allowed: %v", err)
	}
	o.Dismissed = []any{map[string]any{"trait": "pca.destructive", "reason": strings.Repeat("r", 257)}}
	_, err := ActionConfirmDef(l7irSuggested(), o)
	if err == nil || err.Error() != "dismissed trait 'pca.destructive' needs a reason (1..256 characters)" {
		t.Fatalf("257 characters are refused: %v", err)
	}
}

// A shown trait that a final trait implies needs no dismissal.
func TestP2xConfirmImpliedShownTraitNeedsNoDismissal(t *testing.T) {
	d := l7irDef()
	d["traits"] = []any{"pca.impersonation", "pca.external_communication"}
	o := l7irOpts(nil)
	o.FinalTraits = []string{"pca.impersonation"}
	if _, err := ActionConfirmDef(d, o); err != nil {
		t.Fatalf("%v", err)
	}
}

func TestP2xConfirmRefusesAnInvalidConfirmedDef(t *testing.T) {
	d := l7irDef()
	d["title"] = strings.Repeat("t", 200)
	_, err := ActionConfirmDef(d, l7irOpts(nil))
	if err == nil || err.Error() != "the confirmed def is invalid: title must be a non-empty string up to 120 bytes" || l7irCode(err) != "bad_confirm" {
		t.Fatalf("%v", err)
	}
}
