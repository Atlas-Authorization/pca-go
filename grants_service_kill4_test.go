package pca

import (
	"errors"
	"reflect"
	"testing"
)

func p4xGrantErr(t *testing.T, err error, code, msg string) {
	t.Helper()
	var ge *GrantError
	if !errors.As(err, &ge) || ge.Code != code || ge.Message != msg {
		t.Fatalf("got %v want %s/%s", err, code, msg)
	}
}

func TestP4xGrantMemoryStoreKeepsOneOrderEntryPerNeed(t *testing.T) {
	s := NewMemoryGrantStore()
	for i := 0; i < 2; i++ {
		if err := s.PutNeed(map[string]any{"id": "n1", "grant_id": "g1", "status": "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.ListNeeds("g1"); len(got) != 1 {
		t.Fatalf("a need stored twice is listed once: %v", got)
	}
}

func TestP4xGrantRegisterNeedsAStringID(t *testing.T) {
	e := l7yGrants(t, nil)
	_, err := e.svc.Register(map[string]any{"id": jsNumber(5), "principal": e.p.Public, "agent": e.a.Public, "authority": l7yAuth("read")})
	p4xGrantErr(t, err, "bad_request", "malformed request")
}

func TestP4xGrantRequestNeedsRefusesAnInactiveGrant(t *testing.T) {
	e := l7yGrants(t, nil)
	if _, err := e.svc.Revoke("g1", "grant", l7yAdmin); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.RequestNeeds("g1", []any{map[string]any{"verb": "read", "resource": "a/*"}})
	p4xGrantErr(t, err, "not_active", "grant is revoked")
}

func TestP4xGrantWideningDropsAStaleSupersededBy(t *testing.T) {
	e := l7yGrants(t, nil)
	rec := map[string]any{"id": "g2", "principal": e.p.Public, "agent": e.a.Public, "authority": l7yAuth("read", "write"), "superseded_by": "old"}
	if _, err := e.svc.Register(rec); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Amend("g2", e.amendReq(t, "g2", "merge", l7yAuth("delete"), "principal"))
	if err != nil || !res.Created {
		t.Fatalf("widen: %v %v", res, err)
	}
	if v, has := res.Grant["superseded_by"]; has {
		t.Errorf("the replacement grant carries superseded_by %v", v)
	}
	if res.Grant["supersedes"] != "g2" {
		t.Errorf("supersedes %v", res.Grant["supersedes"])
	}
}

func TestP4xGrantWideningReturnsTheViewError(t *testing.T) {
	e := l7yGrants(t, nil)
	w := e.widen(t)
	e.st.arm("ListNeeds", 1)
	_, err := e.svc.Amend("g1", w)
	l7yDown(t, "supersede view", err)
}

func TestP4xGrantErrResponseForAForeignError(t *testing.T) {
	r := grantsErrResponse(errors.New("plain"))
	if r.Status != 500 || !reflect.DeepEqual(r.Body, map[string]any{"error": "server_error"}) {
		t.Errorf("got %v", r)
	}
	r = grantsErrResponse(&GrantError{"conflict", "m"})
	if r.Status != 409 || !reflect.DeepEqual(r.Body, map[string]any{"error": "conflict", "message": "m"}) {
		t.Errorf("got %v", r)
	}
}

func TestP4xGrantHTTPUnroutedRequestsAreNotFound(t *testing.T) {
	e := l7yGrants(t, nil)
	nid, _, _ := e.approval(t)
	for _, c := range []struct{ method, path string }{
		{"POST", "/pca/needs/" + nid + "/bogus"},
		{"POST", "/pca/grants/g1/deny"},
		{"POST", "/pca/grants/g1"},
		{"POST", "/pca/grants/g1/zzz"},
		{"POST", "/pca/grants/g1/needs/extra"},
	} {
		r := e.h(l7yReq(c.method, c.path, nil, nil))
		if r.Status != 404 || !reflect.DeepEqual(r.Body, grantsNotFound.Body) {
			t.Errorf("%s %s: %v", c.method, c.path, r)
		}
	}
	if nr, _ := e.st.GetNeed(nid); nr["status"] != "pending" {
		t.Errorf("the need was touched: %v", nr["status"])
	}
}

func TestP4xGrantHTTPDenyAndApproveInputChecks(t *testing.T) {
	e := l7yGrants(t, nil)
	r := e.h(l7yReq("POST", "/pca/needs/nope/deny", nil, nil))
	if r.Status != 404 || !reflect.DeepEqual(r.Body, map[string]any{"error": "not_found", "message": "no such need request"}) {
		t.Errorf("deny unknown: %v", r)
	}
	nid, approved, sig := e.approval(t)
	for label, body := range map[string]map[string]any{"no sig": {"approved": approved}, "no approved": {"sig": sig}} {
		r := e.h(l7yReq("POST", "/pca/needs/"+nid+"/approve", nil, body))
		if r.Status != 400 || !reflect.DeepEqual(r.Body, map[string]any{"error": "bad_request", "message": "sig and approved are required"}) {
			t.Errorf("%s: %v", label, r)
		}
	}
	if r := e.h(l7yReq("POST", "/pca/needs/"+nid+"/deny", nil, nil)); r.Status != 200 {
		t.Errorf("deny: %v", r)
	}
}
