package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP1xScimSliceBoundsClampLikeArraySlice(t *testing.T) {
	for _, c := range []struct {
		n          int
		start, end float64
		ws, we     int
	}{
		{5, -2, 5, 3, 5},   // a negative start counts from the end
		{5, -10, 5, 0, 5},  // and clamps at 0
		{5, 1, -1, 1, 4},   // a negative end counts from the end
		{5, 4, 2, 4, 4},    // an end before the start is the start
		{5, 2, 99, 2, 5},   // an end past the length is the length
		{5, 0, -10, 0, 0},  // a negative end below zero is zero
		{5, 3, 3, 3, 3},
	} {
		if s, e := jsSliceBounds(c.n, c.start, c.end); s != c.ws || e != c.we {
			t.Errorf("jsSliceBounds(%d, %v, %v) = %d, %d want %d, %d", c.n, c.start, c.end, s, e, c.ws, c.we)
		}
	}
}

func TestP1xScimPassportToScimSurfacesAClockFailure(t *testing.T) {
	p := map[string]any{"id": "p1", "model_id": "m", "operator": "o"}
	r, err := PassportToScim(p, map[string]any{"owner": "o"}, ScimMetaInput{Now: func() float64 { return math.NaN() }})
	if err == nil || r != nil {
		t.Fatalf("an invalid clock must fail the projection: %v %v", r, err)
	}
}

func TestP1xScimReplacePersistsTheNewResource(t *testing.T) {
	store := NewMemoryAgentStore(StoredAgent{
		Resource: map[string]any{"id": "p1", "owner": "o", "meta": map[string]any{"created": "2020-01-01T00:00:00.000Z"}},
		Passport: map[string]any{"id": "p1", "model_id": "m", "operator": "o"},
	})
	h, err := ScimHandler(store, ScimHandlerOptions{AllowUnauthenticated: true, Now: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	id := "p1"
	res := h(ScimRequest{Method: "PUT", ID: &id, Body: map[string]any{"owner": "o2"}})
	if res.Status != 200 {
		t.Fatalf("status %d body %v", res.Status, res.Body)
	}
	got, ok := store.Get("p1")
	if !ok || got.Resource["owner"] != "o2" {
		t.Fatalf("the stored agent must carry the new owner: %v %v", got.Resource, ok)
	}
}

func TestP1xScimOrderedJSONKeepsListElementOrderAndErrors(t *testing.T) {
	got, err := orderedJSON([]any{map[string]any{"b": jsNumber(1), "a": jsNumber(2)}}, []string{"b", "a"})
	if err != nil || got != `[{"b":1,"a":2}]` {
		t.Fatalf("%q %v", got, err)
	}
	if got, err := orderedJSON([]any{"x", math.NaN()}, nil); err == nil {
		t.Fatalf("an unserialisable element fails the list: %q", got)
	}
}

func TestP1xScimPushProvisionRefusesWhatItCannotBuild(t *testing.T) {
	cl := &n7yClient{status: 200, body: "{}"}
	if _, err := PushProvision(map[string]any{"x": math.NaN()}, PushTarget{Endpoint: "http://x.test/Agents", Client: cl}); err == nil || cl.got != nil {
		t.Fatalf("an unserialisable payload is never sent: %v", err)
	}
	cl = &n7yClient{status: 200, body: "{}"}
	if _, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: "://bad", Client: cl}); err == nil || cl.got != nil {
		t.Fatalf("an invalid endpoint is never called: %v", err)
	}
}

func TestP1xScimPushProvisionReadsAtMostOneMebibyte(t *testing.T) {
	big := `{"a":"` + strings.Repeat("x", 3<<19) + `"}` // about 1.5 MiB: valid JSON that the 1 MiB cap truncates
	cl := &n7yClient{status: 200, body: big}
	res, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: "http://x.test/Agents", Client: cl})
	if err != nil || res.Body != nil {
		t.Fatalf("a body past the cap is cut and so not JSON: %v %v", res.Body != nil, err)
	}
}
