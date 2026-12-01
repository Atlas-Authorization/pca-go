package pca

import (
	"strings"
	"testing"
)

// m2xOkFalseKv hands the update function the stored value but reports it as absent.
type m2xOkFalseKv struct{ DurableStateKv }

func (k m2xOkFalseKv) Update(key string, fn func(prev any, ok bool) (any, bool)) (any, bool, error) {
	return k.DurableStateKv.Update(key, func(prev any, _ bool) (any, bool) { return fn(prev, false) })
}

func TestM2xAllowlistDurableNeedsAStore(t *testing.T) {
	r := VerifyAllowlistDurable(map[string]any{"issuer": "op"}, VerifyAllowlistOptions{}, nil)
	if r.OK || r.Code != "malformed" || r.Reason != "durable verification needs a store" {
		t.Fatalf("%+v", r)
	}
}

func TestM2xDurableMaaStoreOverwritesWhenTheKvReportsAbsent(t *testing.T) {
	s := DurableMaaKeyStateStore(m2xOkFalseKv{CreateMemoryDurableKv()})
	iss := "https://x.attest.azure.net"
	rec := MaaAnchorRecord{Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: 1, NotAfterMs: 9, FirstSeenMs: 2}
	if err := s.Set(iss, MaaKeyState{V: 1, Issuer: iss, FetchedAtMs: 20, Anchors: []MaaAnchorRecord{rec}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(iss, MaaKeyState{V: 1, Issuer: iss, FetchedAtMs: 10, Anchors: []MaaAnchorRecord{rec}}); err != nil {
		t.Fatal(err)
	}
	v, _, err := s.Get(iss)
	st := parseMaaKeyState(v, iss)
	if err != nil || st == nil || st.FetchedAtMs != 10 {
		t.Fatalf("an absent record must be overwritten: %v %+v", err, st)
	}
}
