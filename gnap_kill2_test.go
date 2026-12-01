package pca

import (
	"math"
	"testing"
	"time"
)

func TestN3zGnapGetNullIsAnError(t *testing.T) {
	v, ok, err := gnapGet(nil, "k")
	if v != nil || ok || err == nil || err.Error() != "cannot read properties of null (reading 'k')" {
		t.Fatalf("got %v %v %v", v, ok, err)
	}
}

func TestN3zGnapRequestDigestOnlyBindsAnInteractThatIsPresent(t *testing.T) {
	granted := []any{}
	interact := map[string]any{"start": []any{"redirect"}}
	absent, err := gnapRequestDigest("h", granted, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ignored, err := gnapRequestDigest("h", granted, interact, false)
	if err != nil {
		t.Fatal(err)
	}
	if absent != ignored {
		t.Fatal("an interact that is not present in the request is not bound")
	}
	bound, err := gnapRequestDigest("h", granted, interact, true)
	if err != nil {
		t.Fatal(err)
	}
	if bound == absent {
		t.Fatal("a present interact is bound")
	}
}

func TestN3zGnapGrantStampsTheWallClockWhenNowIsUnset(t *testing.T) {
	req := map[string]any{"access_token": map[string]any{"access": []any{"files"}}}
	o := GnapGrantOptions{IssuerSecret: killFixKey("n3z-gi"), HasHolder: true, Holder: killFixKey("n3z-gh").Public}
	before := time.Now().UnixMilli()
	res, err := GnapGrantRequestToCapability(req, o)
	if err != nil {
		t.Fatal(err)
	}
	ts, ok := jsNum(res.Provenance["ts"])
	if !ok || int64(ts) < before || int64(ts) > time.Now().UnixMilli() {
		t.Fatalf("ts %v is not the wall clock (%d)", ts, before)
	}
	o.NowMs = 1234
	res, err = GnapGrantRequestToCapability(req, o)
	if err != nil {
		t.Fatal(err)
	}
	if ts, _ := jsNum(res.Provenance["ts"]); ts != 1234 {
		t.Fatalf("an explicit clock is used: %v", ts)
	}
}

func TestN3zGnapEncodeRefusesAnUnserializableListMember(t *testing.T) {
	chain := []any{map[string]any{"id": []any{"a", math.NaN()}}}
	if _, err := GnapEncodeBoundToken(chain); err == nil || err.Error() != "encodeBoundToken: unserializable float64" {
		t.Fatalf("got %v", err)
	}
	if _, err := GnapEncodeBoundToken([]any{[]any{math.NaN()}}); err == nil {
		t.Fatal("a nested list member is checked too")
	}
}
