package pca

import (
	"reflect"
	"strings"
	"testing"
)

func p1xTRPolicy() map[string]any {
	return map[string]any{"predicates": []any{map[string]any{"verb": "a"}}}
}

func TestP1xRunPolicyTestsOptions(t *testing.T) {
	doc := anlGenerateBoundaryTests(p1xTRPolicy(), nil)
	for name, opts := range map[string]any{"nil": nil, "undefined": anlUndef, "empty": map[string]any{}} {
		if got := anlRunPolicyTests(p1xTRPolicy(), doc, opts); got["ok"] != true || got["digestMatch"] != true {
			t.Errorf("%s: %v", name, got)
		}
	}
	changed := map[string]any{}
	for k, v := range doc {
		changed[k] = v
	}
	changed["policy_digest"] = "other"
	if got := anlRunPolicyTests(p1xTRPolicy(), changed, map[string]any{}); got["ok"] != true || got["digestMatch"] != false {
		t.Errorf("a changed digest alone does not fail the run: %v", got)
	}
	if got := anlRunPolicyTests(p1xTRPolicy(), changed, map[string]any{"requireDigest": true}); got["ok"] != false {
		t.Errorf("requireDigest fails a changed policy: %v", got)
	}
}

func TestP1xPolicyTestsMessageRefusesAnUnhashableDocument(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a document that cannot be hashed must not be signed")
		}
	}()
	anlPolicyTestsMessage(map[string]any{"a": sbxKillLoneSurrogate})
}

func TestP1xVerifyPolicyTestsRefusesWhatItCannotRead(t *testing.T) {
	if anlVerifyPolicyTests(nil, "x") {
		t.Fatal("a missing signed document is refused, not a crash")
	}
	doc := anlGenerateBoundaryTests(p1xTRPolicy(), nil)
	s := map[string]any{"doc": doc, "signer": "not-a-key", "sig": "x"}
	if anlVerifyPolicyTests(s, "not-a-key") {
		t.Fatal("a signer that is not a 32-byte key is refused")
	}
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	good := anlSignPolicyTests(doc, kp)
	if !anlVerifyPolicyTests(good, kp.Public) {
		t.Fatal("control: the signed document is refused")
	}
	badSig := map[string]any{"doc": doc, "signer": kp.Public, "sig": "x"}
	if anlVerifyPolicyTests(badSig, kp.Public) {
		t.Fatal("a signature that is not 64 bytes is refused")
	}
}

func TestP1xParamPathsPrefixIsTheWholeFourteenCharacters(t *testing.T) {
	p := map[string]any{"where": []any{map[string]any{"field": "action.params."}, map[string]any{"field": "action.params"}}}
	if got := anlParamPaths(p); !reflect.DeepEqual(got, []string{"action.params."}) {
		t.Fatalf("got %v", got)
	}
}

func TestP1xBoundaryTestsFallBackToTheWitnessWithoutProhibitions(t *testing.T) {
	policy := map[string]any{
		"predicates": []any{map[string]any{"verb": "a"}},
		"vetoes":     []any{map[string]any{"id": "vv", "when": map[string]any{"verb": "a"}}},
	}
	doc := anlGenerateBoundaryTests(policy, nil)
	n := 0
	for _, c := range doc["cases"].([]any) {
		if strings.HasSuffix(c.(map[string]any)["name"].(string), ": minimal admitted action") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("a permit that a prohibition always stops still gets its minimal action: %v", doc["cases"])
	}
}
