package pca

import (
	"reflect"
	"testing"
)

// The ownership check's own read failure must surface (the handler's later read would succeed).
func TestK1xGrantHTTPOwnershipReadFailureIsReturned(t *testing.T) {
	e := l7yGrants(t, nil)
	e.st.arm("ListNeeds", 1)
	r := e.h(l7yReq("GET", "/pca/grants/g1", nil, nil))
	if r.Status != 500 || !reflect.DeepEqual(r.Body, map[string]any{"error": "server_error"}) {
		t.Fatalf("got %v", r)
	}
}

// A principal-scoped caller lists only its own grants, whatever principal the query names.
func TestK1xGrantHTTPPrincipalCallerIgnoresQueryPrincipal(t *testing.T) {
	e := l7yGrants(t, nil)
	other := grantsKP("$X")
	if _, err := e.svc.Register(map[string]any{"id": "g2", "principal": other.Public, "agent": e.a.Public, "authority": l7yAuth("read")}); err != nil {
		t.Fatal(err)
	}
	asP := GrantResourceHandler(e.svc, GrantsHTTPOptions{Authenticate: func(*GrantsHTTPRequest) map[string]any {
		return map[string]any{"principal": e.p.Public}
	}})
	for _, q := range []map[string]string{nil, {"principal": other.Public}} {
		if got := l7yHTTPIDs(t, asP(l7yReq("GET", "/pca/grants", q, nil))); !reflect.DeepEqual(got, []string{"g1"}) {
			t.Fatalf("query %v: %v", q, got)
		}
	}
	// an admin may filter by principal
	if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"principal": other.Public}, nil))); !reflect.DeepEqual(got, []string{"g2"}) {
		t.Fatalf("admin filter: %v", got)
	}
}
