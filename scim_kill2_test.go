package pca

import (
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// A passport without an id yields a resource with neither an id nor a passportRef member.
func TestN7yScimPassportWithoutIdHasNoIdMembers(t *testing.T) {
	p := map[string]any{"model_id": "m", "operator": "o"}
	r, err := PassportToScim(p, map[string]any{"owner": "o"}, ScimMetaInput{Now: func() float64 { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "passportRef"} {
		if _, has := r[k]; has {
			t.Errorf("member %s must be absent, got %v", k, r[k])
		}
	}
	p["id"] = "p1"
	r, err = PassportToScim(p, map[string]any{"owner": "o"}, ScimMetaInput{Now: func() float64 { return 0 }})
	if err != nil || r["id"] != "p1" || r["passportRef"] != "p1" {
		t.Fatalf("with an id: %v %v", r, err)
	}
}

// Array-index keys come first in ascending numeric order, written in base 10.
func TestN7yScimJsKeyOrderIndexKeysAreDecimal(t *testing.T) {
	m := map[string]any{"b": 1, "10": 1, "9": 1, "a": 1, "2": 1, "4294967295": 1, "01": 1}
	got := jsKeyOrder(m)
	want := []string{"2", "9", "10", "01", "4294967295", "a", "b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// A startIndex below 1 is clamped to 1.
func TestN7yScimListClampsStartIndex(t *testing.T) {
	store := NewMemoryAgentStore(StoredAgent{Resource: map[string]any{"id": "a"}}, StoredAgent{Resource: map[string]any{"id": "b"}})
	h, err := ScimHandler(store, ScimHandlerOptions{AllowUnauthenticated: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, si := range []any{"0", "-3"} {
		res := h(ScimRequest{Method: "GET", Query: map[string]any{"startIndex": si}})
		body, ok := res.Body.(map[string]any)
		if res.Status != 200 || !ok || body["startIndex"] != jsNumber(1) || body["itemsPerPage"] != jsNumber(2) {
			t.Fatalf("startIndex %v: %d %v", si, res.Status, res.Body)
		}
	}
}

// A failed rematerialisation on PUT is an error response and leaves the stored agent untouched.
func TestN7yScimReplaceSurfacesRematerialisationFailure(t *testing.T) {
	orig := map[string]any{"id": "p1", "owner": "o", "meta": map[string]any{"created": "2020-01-01T00:00:00.000Z"}}
	store := NewMemoryAgentStore(StoredAgent{Resource: orig, Passport: map[string]any{"id": "p1", "model_id": "m", "operator": "o"}})
	h, err := ScimHandler(store, ScimHandlerOptions{AllowUnauthenticated: true, Now: func() float64 { return math.NaN() }})
	if err != nil {
		t.Fatal(err)
	}
	id := "p1"
	res := h(ScimRequest{Method: "PUT", ID: &id, Body: map[string]any{"owner": "o2"}})
	if res.Status != 500 {
		t.Fatalf("status %d body %v", res.Status, res.Body)
	}
	got, _ := store.Get("p1")
	if !reflect.DeepEqual(got.Resource, orig) {
		t.Fatalf("the stored agent changed: %v", got.Resource)
	}
}

type n7yBody struct {
	io.Reader
	closed *bool
}

func (b n7yBody) Close() error { *b.closed = true; return nil }

type n7yClient struct {
	status int
	body   string
	closed bool
	got    *http.Request
}

func (c *n7yClient) Do(r *http.Request) (*http.Response, error) {
	c.got = r
	return &http.Response{StatusCode: c.status, Body: n7yBody{strings.NewReader(c.body), &c.closed}}, nil
}

// PushProvision reports success for exactly the 2xx statuses, parses a JSON answer and closes the response body.
func TestN7yScimPushProvisionStatusBodyAndClose(t *testing.T) {
	for _, c := range []struct {
		status int
		ok     bool
	}{{199, false}, {200, true}, {299, true}, {300, false}} {
		cl := &n7yClient{status: c.status, body: `{"a":1}`}
		res, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: "http://x.test/Agents", Token: "tok", Client: cl})
		if err != nil || res.OK != c.ok || res.Status != c.status {
			t.Fatalf("status %d: %+v %v", c.status, res, err)
		}
		if !cl.closed {
			t.Errorf("status %d: the response body was not closed", c.status)
		}
		if cl.got.Header.Get("authorization") != "Bearer tok" {
			t.Errorf("authorization %q", cl.got.Header.Get("authorization"))
		}
		if m, ok := res.Body.(map[string]any); !ok || len(m) != 1 {
			t.Errorf("body %v", res.Body)
		}
	}
	cl := &n7yClient{status: 200, body: "not json"}
	if res, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: "http://x.test/Agents", Client: cl}); err != nil || res.Body != nil {
		t.Fatalf("a non-JSON answer has no body: %+v %v", res, err)
	}
}

// Without a client the default one is used.
func TestN7yScimPushProvisionDefaultsToTheDefaultClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	defer srv.Close()
	res, err := PushProvision(map[string]any{"schemas": []any{}}, PushTarget{Endpoint: srv.URL, Token: "t"})
	if err != nil || !res.OK || res.Status != 201 {
		t.Fatalf("%+v %v", res, err)
	}
}
