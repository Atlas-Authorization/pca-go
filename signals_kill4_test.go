package pca

import (
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"
)

func p6xExpSET(t *testing.T, exp int64) string {
	t.Helper()
	pl := fmt.Sprintf(`{"events":{"%s":{"grant_ref":"g"}},"iss":"i","iat":1,"jti":"jx","aud":"a","exp":%d}`, SetEventTypes["grantRevoked"], exp)
	s, err := SignCompactEdDSA(rawJSON(`{"alg":"EdDSA","typ":"secevent+jwt"}`), rawJSON(pl), l12Seed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestP6xVerifySETWallClockExpiry(t *testing.T) {
	now := time.Now().Unix()
	if _, err := VerifySET(p6xExpSET(t, now-86400), l12Pub, nil); err == nil {
		t.Fatal("a SET that expired a day ago must be refused on the wall clock")
	}
	if _, err := VerifySET(p6xExpSET(t, now+3600), l12Pub, nil); err != nil {
		t.Fatalf("a SET that expires in an hour must be accepted: %v", err)
	}
}

func TestP6xIsIntentRevokedReleasesTheReadLock(t *testing.T) {
	st := NewRevocationState()
	if IsIntentRevoked(st, "pca-intent:x") {
		t.Fatal("nothing revoked")
	}
	if !st.mu.TryLock() {
		t.Fatal("the read lock must be released")
	}
	st.mu.Unlock()
}

func TestP6xSetTimestamp(t *testing.T) {
	if _, err := setTimestamp(&ParsedSET{}); err == nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Fatalf("no events: %v", err)
	}
	p := &ParsedSET{Events: map[string]any{"a": map[string]any{"event_timestamp": 5.0}, "b": map[string]any{}}}
	if got, err := setTimestamp(p); err != nil || got != 5 {
		t.Fatalf("a member without a timestamp must be skipped: %v %v", got, err)
	}
}

func TestP6xReplayStoreMaxEntriesValidation(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1.5, 0.5, 0, -1} {
		v := v
		if s, err := NewInMemorySetReplayStore(&v); s != nil || err == nil || err.Error() != "maxEntries must be a positive integer" {
			t.Errorf("%v: %v %v", v, s != nil, err)
		}
	}
	for _, v := range []float64{1, 2} {
		v := v
		if s, err := NewInMemorySetReplayStore(&v); s == nil || err != nil {
			t.Errorf("%v: %v", v, err)
		}
	}
}

func TestP6xReplayConformanceStopsAfterTheExpiryBlockError(t *testing.T) {
	l := &l12Log{errNth: 6}
	if fails, err := RunSetReplayStoreConformance(l.newStore); err == nil || fails != nil {
		t.Fatalf("%v %v", fails, err)
	}
	if l.stores != 2 {
		t.Fatalf("stopped after the expiry block: %d stores", l.stores)
	}
}

func TestP6xReceiveSETMaxBytesIsInclusive(t *testing.T) {
	set := l12Set(t, 1e9)
	n := len(set)
	o := l12RecvOpts(1e9)
	o.MaxBytes = &n
	if r := ReceiveSET(set, l12Pub, o); !r.OK {
		t.Fatalf("exactly maxBytes: %v", r)
	}
	m := n - 1
	o = l12RecvOpts(1e9)
	o.MaxBytes = &m
	if r := ReceiveSET(set, l12Pub, o); r.Code != "oversize" {
		t.Fatalf("one over: %v", r)
	}
}

func TestP6xReceiveSETReplayEntryLivesUntilIatPlusAgePlusSkew(t *testing.T) {
	l := &l12Log{}
	o := l12RecvOpts(1e9)
	o.ReplayStore = l.newStore()
	if r := ReceiveSET(l12Set(t, 1e9), l12Pub, o); !r.OK {
		t.Fatalf("%v", r)
	}
	if want := []l12Call{{"j1", 1e9 + 300 + 60, 1e9}}; !reflect.DeepEqual(l.calls, want) {
		t.Fatalf("%v want %v", l.calls, want)
	}
}

func TestP6xPlanStandardRevocationsSkipsNonStandardEvents(t *testing.T) {
	p := &ParsedSET{
		Payload: map[string]any{"sub_id": map[string]any{"format": "opaque", "id": "ag1"}},
		Events: map[string]any{
			"a-other":                       map[string]any{},
			SetEventTypes["sessionRevoked"]: map[string]any{"event_timestamp": 7.0},
		},
	}
	plan, err := PlanStandardRevocations(p, nil)
	if err != nil || !reflect.DeepEqual(plan.Agents, []AgentRevocation{{"ag1", 7}}) || len(plan.Unmapped) != 0 {
		t.Fatalf("%v %v", plan, err)
	}
}

func TestP6xPlanStandardRevocationsMapperPanicIsUnmapped(t *testing.T) {
	p := &ParsedSET{
		Payload: map[string]any{"sub_id": map[string]any{"format": "opaque", "id": "ag1"}},
		Events:  map[string]any{SetEventTypes["sessionRevoked"]: map[string]any{}},
	}
	o := &StandardRevocationOptions{SubjectToAgent: func(map[string]any) (string, error) { panic("boom") }}
	plan, err := PlanStandardRevocations(p, o)
	if err != nil || len(plan.Agents) != 0 || !reflect.DeepEqual(plan.Unmapped, []string{SetEventTypes["sessionRevoked"]}) {
		t.Fatalf("%v %v", plan, err)
	}
}

func TestP6xApplyStandardRevocationsRefusesANilState(t *testing.T) {
	p := &ParsedSET{Payload: map[string]any{}, Events: map[string]any{}}
	plan, err := ApplyStandardRevocations(nil, p, nil)
	if plan != nil || err == nil || err.Error() != "state must come from createRevocationState()" {
		t.Fatalf("%v %v", plan, err)
	}
}

func TestP6xLeafHolderAgent(t *testing.T) {
	if h, err := leafHolderAgent(map[string]any{}, nil); h != "" || err == nil ||
		err.Error() != "Cannot read properties of undefined (reading 'length')" {
		t.Fatalf("no chain: %q %v", h, err)
	}
	one := map[string]any{"cap_chain": []any{map[string]any{"holder": "h1"}}}
	if h, err := leafHolderAgent(one, nil); h != "h1" || err != nil {
		t.Fatalf("one hop: %q %v", h, err)
	}
	two := map[string]any{"cap_chain": []any{map[string]any{"holder": "h1"}, map[string]any{"holder": "h2"}}}
	if h, err := leafHolderAgent(two, nil); h != "h2" || err != nil {
		t.Fatalf("two hops: %q %v", h, err)
	}
	if h, err := leafHolderAgent(map[string]any{"cap_chain": []any{}}, nil); h != "" || err != nil {
		t.Fatalf("empty chain: %q %v", h, err)
	}
}

func TestP6xRevocationReasonNilMapFailsClosed(t *testing.T) {
	got := revocationReason(NewRevocationState(), map[string]any(nil), nil, leafHolderAgent)
	if got != "revocation check error (fail closed)" {
		t.Fatalf("%q", got)
	}
}
