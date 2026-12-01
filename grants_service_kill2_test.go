package pca

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestN2zMemoryStoreListNeedsIsPerGrant(t *testing.T) {
	s := NewMemoryGrantStore()
	for _, n := range []map[string]any{{"id": "n1", "grant_id": "g1"}, {"id": "n2", "grant_id": "g2"}, {"id": "n3", "grant_id": "g1"}} {
		if err := s.PutNeed(n); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListNeeds("g1")
	if err != nil || len(got) != 2 || got[0]["id"] != "n1" || got[1]["id"] != "n3" {
		t.Fatalf("got %v %v", got, err)
	}
	if got, _ := s.ListNeeds("g9"); len(got) != 0 {
		t.Fatalf("an unknown grant has no needs: %v", got)
	}
}

func TestN2zRegisterReturnsAStoreReadError(t *testing.T) {
	e := l7yGrants(t, nil)
	e.st.arm("Get", 1)
	_, err := e.svc.Register(map[string]any{"id": "g2", "principal": e.p.Public, "agent": e.a.Public, "authority": l7yAuth("read")})
	l7yDown(t, "register get", err)
	if g, _ := e.st.GrantStore.Get("g2"); g != nil {
		t.Fatalf("a failed read must not register the grant: %v", g)
	}
}

func TestN2zRequestNeedsBounds(t *testing.T) {
	mk := func(n int) []any {
		l := make([]any, n)
		for i := range l {
			l[i] = map[string]any{"verb": fmt.Sprintf("v%d", i), "resource": "a/*"}
		}
		return l
	}
	e := l7yGrants(t, nil)
	if _, err := e.svc.RequestNeeds("g1", mk(32)); err != nil {
		t.Fatalf("32 needs: %v", err)
	}
	for _, n := range []int{0, 33} {
		_, err := e.svc.RequestNeeds("g1", mk(n))
		var ge *GrantError
		if !errors.As(err, &ge) || ge.Code != "bad_request" || ge.Message != "1..32 needs" {
			t.Fatalf("%d needs: %v", n, err)
		}
	}
}

func TestN2zApproveNeedsUnknownNeed(t *testing.T) {
	e := l7yGrants(t, nil)
	_, err := e.svc.ApproveNeeds("nope", []any{}, "sig", "ok")
	var ge *GrantError
	if !errors.As(err, &ge) || ge.Code != "not_found" || ge.Message != "no such need request" {
		t.Fatalf("got %v", err)
	}
}

func TestN2zGrantHTTPInspectStoreError(t *testing.T) {
	e := l7yGrants(t, nil)
	e.st.arm("ListNeeds", 2) // the ownership check reads the view first, the handler then reads it again
	r := e.h(l7yReq("GET", "/pca/grants/g1", nil, nil))
	if r.Status != 500 || !reflect.DeepEqual(r.Body, map[string]any{"error": "server_error"}) {
		t.Fatalf("got %v", r)
	}
}

func TestN2zGrantHTTPListLimitMustBeFinite(t *testing.T) {
	e := l7yGrants(t, nil)
	for _, id := range []string{"g2", "g3"} {
		e.register(t, id)
	}
	for _, lim := range []string{"-Infinity", "Infinity", "abc"} {
		if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"limit": lim}, nil))); !reflect.DeepEqual(got, []string{"g1", "g2", "g3"}) {
			t.Fatalf("limit %q is ignored: %v", lim, got)
		}
	}
	if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"limit": "2"}, nil))); !reflect.DeepEqual(got, []string{"g1", "g2"}) {
		t.Fatalf("limit 2: %v", got)
	}
}
