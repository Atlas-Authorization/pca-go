package pca

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

var errL7yDown = errors.New("l7y store down")

// l7yFailStore wraps a memory store and fails the n-th call of one method, counted from arm.
type l7yFailStore struct {
	GrantStore
	fail  map[string]int
	calls map[string]int
}

func newL7yFailStore() *l7yFailStore {
	return &l7yFailStore{GrantStore: NewMemoryGrantStore(), fail: map[string]int{}, calls: map[string]int{}}
}

func (s *l7yFailStore) arm(method string, n int) { s.fail[method], s.calls[method] = n, 0 }

func (s *l7yFailStore) hit(method string) error {
	s.calls[method]++
	if s.fail[method] != 0 && s.calls[method] == s.fail[method] {
		return errL7yDown
	}
	return nil
}

func (s *l7yFailStore) Get(id string) (map[string]any, error) {
	if err := s.hit("Get"); err != nil {
		return nil, err
	}
	return s.GrantStore.Get(id)
}

func (s *l7yFailStore) Put(g map[string]any) error {
	if err := s.hit("Put"); err != nil {
		return err
	}
	return s.GrantStore.Put(g)
}

func (s *l7yFailStore) List() ([]map[string]any, error) {
	if err := s.hit("List"); err != nil {
		return nil, err
	}
	return s.GrantStore.List()
}

func (s *l7yFailStore) GetNeed(id string) (map[string]any, error) {
	if err := s.hit("GetNeed"); err != nil {
		return nil, err
	}
	return s.GrantStore.GetNeed(id)
}

func (s *l7yFailStore) PutNeed(n map[string]any) error {
	if err := s.hit("PutNeed"); err != nil {
		return err
	}
	return s.GrantStore.PutNeed(n)
}

func (s *l7yFailStore) ListNeeds(grantID string) ([]map[string]any, error) {
	if err := s.hit("ListNeeds"); err != nil {
		return nil, err
	}
	return s.GrantStore.ListNeeds(grantID)
}

type l7yGrantEnv struct {
	svc  *GrantService
	st   *l7yFailStore
	p, a *KeyPair
	h    func(*GrantsHTTPRequest) GrantsHTTPResponse
}

func l7yGrants(t *testing.T, prov *GrantProviders) *l7yGrantEnv {
	t.Helper()
	st := newL7yFailStore()
	gc, nc := 0, 0
	svc := NewGrantService(GrantServiceOptions{Store: st, Now: func() int64 { return 1_800_000_000_000 }, Providers: prov,
		NewID: func(kind string) string {
			if kind == "grant" {
				gc++
				return fmt.Sprintf("gn_%d", gc)
			}
			nc++
			return fmt.Sprintf("n_%d", nc)
		},
		VerifyStepUp: func(any, map[string]any) bool { return true }})
	h := GrantResourceHandler(svc, GrantsHTTPOptions{Authenticate: func(*GrantsHTTPRequest) map[string]any { return map[string]any{"admin": true} }})
	e := &l7yGrantEnv{svc: svc, st: st, p: grantsKP("$P"), a: grantsKP("$A"), h: h}
	e.register(t, "g1")
	return e
}

func l7yAuth(verbs ...string) map[string]any {
	v := make([]any, len(verbs))
	for i, s := range verbs {
		v[i] = s
	}
	return map[string]any{"verbs": v, "resources": []any{"a/*"}}
}

func (e *l7yGrantEnv) register(t *testing.T, id string) {
	t.Helper()
	if _, err := e.svc.Register(map[string]any{"id": id, "principal": e.p.Public, "agent": e.a.Public, "authority": l7yAuth("read", "write")}); err != nil {
		t.Fatal(err)
	}
}

func (e *l7yGrantEnv) amendReq(t *testing.T, id, action string, auth map[string]any, by string) map[string]any {
	t.Helper()
	g, err := e.svc.Inspect(id)
	if err != nil {
		t.Fatal(err)
	}
	key := e.p
	if by == "holder" {
		key = e.a
	}
	msg, err := GrantAmendMessage(g["id"], g["rev"], action, auth)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := GrantsSignBody(grantAmendDomain, msg, key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"action": action, "authority": auth, "signed_by": by, "sig": sig, "step_up_ref": "ok"}
}

func (e *l7yGrantEnv) narrow(t *testing.T) map[string]any {
	return e.amendReq(t, "g1", "narrow", l7yAuth("read"), "holder")
}

func (e *l7yGrantEnv) widen(t *testing.T) map[string]any {
	return e.amendReq(t, "g1", "merge", l7yAuth("delete"), "principal")
}

func (e *l7yGrantEnv) approval(t *testing.T) (string, []any, string) {
	t.Helper()
	nr, err := e.svc.RequestNeeds("g1", []any{map[string]any{"verb": "delete", "resource": "a/*"}})
	if err != nil {
		t.Fatal(err)
	}
	nid := nr["id"].(string)
	g, err := e.svc.Inspect("g1")
	if err != nil {
		t.Fatal(err)
	}
	approved := []any{map[string]any{"verb": "delete", "resource": "a/*"}}
	sig, err := GrantsSignBody(needApproveDomain, NeedApproveMessage(nid, "g1", g["rev"], approved), e.p)
	if err != nil {
		t.Fatal(err)
	}
	return nid, approved, sig
}

func l7yDown(t *testing.T, label string, err error) {
	t.Helper()
	if !errors.Is(err, errL7yDown) {
		t.Fatalf("%s: got %v want the store error", label, err)
	}
}

var l7yAdmin = map[string]any{"admin": true}

func TestL7yGrantStatusTable(t *testing.T) {
	want := map[string]int{"not_found": 404, "conflict": 409, "bad_request": 400, "not_narrower": 422, "signature_required": 401, "bad_signature": 401,
		"step_up_required": 403, "not_active": 409, "need_not_lowered_only": 422, "need_not_adjustable": 422, "forbidden": 403}
	if !reflect.DeepEqual(grantStatus, want) {
		t.Fatalf("got %v", grantStatus)
	}
}

func TestL7yMemoryStoreRefusesAnIdlessRecord(t *testing.T) {
	s := NewMemoryGrantStore()
	if err := s.Put(map[string]any{"id": jsNumber(5)}); err == nil || err.Error() != "grant store: a grant needs a string id" {
		t.Fatalf("got %v", err)
	}
	if l, _ := s.List(); len(l) != 0 {
		t.Fatalf("stored %v", l)
	}
}

func TestL7yGrantServiceStoreErrorsAreReturned(t *testing.T) {
	e := l7yGrants(t, nil)
	e.st.arm("Put", 1)
	_, err := e.svc.Register(map[string]any{"id": "g2", "principal": e.p.Public, "agent": e.a.Public, "authority": l7yAuth("read")})
	l7yDown(t, "register put", err)

	e.st.arm("List", 1)
	_, err = e.svc.List(GrantListFilter{})
	l7yDown(t, "list", err)

	e.st.arm("ListNeeds", 1)
	_, err = e.svc.List(GrantListFilter{})
	l7yDown(t, "list view", err)

	e.st.arm("ListNeeds", 1)
	_, err = e.svc.Inspect("g1")
	l7yDown(t, "inspect view", err)

	e.st.arm("Get", 1)
	_, err = e.svc.Inspect("g1")
	l7yDown(t, "inspect get", err)

	e.st.arm("Get", 1)
	_, err = e.svc.Amend("g1", map[string]any{})
	l7yDown(t, "amend get", err)

	e.st.arm("Get", 1)
	_, err = e.svc.Revoke("g1", "grant", l7yAdmin)
	l7yDown(t, "revoke get", err)

	e.st.arm("List", 1)
	_, err = e.svc.Revoke("g1", "grant", l7yAdmin)
	l7yDown(t, "revoke list", err)

	e.st.arm("Put", 1)
	_, err = e.svc.Revoke("g1", "grant", l7yAdmin)
	l7yDown(t, "revoke put", err)

	e.st.arm("Get", 1)
	_, err = e.svc.RequestNeeds("g1", []any{})
	l7yDown(t, "needs get", err)
}

func TestL7yGrantServiceRefusesAMalformedStoredAuthority(t *testing.T) {
	e := l7yGrants(t, nil)
	bad := map[string]any{"id": "bad", "principal": e.p.Public, "agent": e.a.Public, "status": "active", "rev": json.Number("1"), "authority": jsNumber(5)}
	if err := e.st.GrantStore.Put(bad); err != nil {
		t.Fatal(err)
	}
	const msg = "authorityDigest: malformed authority"
	if _, err := e.svc.List(GrantListFilter{}); err == nil || err.Error() != msg {
		t.Fatalf("list: %v", err)
	}
	if _, err := e.svc.Inspect("bad"); err == nil || err.Error() != msg {
		t.Fatalf("inspect: %v", err)
	}
	if _, err := e.svc.Revoke("bad", "grant", l7yAdmin); err == nil || err.Error() != msg {
		t.Fatalf("revoke: %v", err)
	}
	if d, err := grantsDigestOf(jsNumber(5)); d != "" || err == nil || err.Error() != msg {
		t.Fatalf("digest: %q %v", d, err)
	}
}

func TestL7yGrantListIsSortedAndClamped(t *testing.T) {
	e := l7yGrants(t, nil)
	for _, id := range []string{"gc", "gb", "ga"} {
		e.register(t, id)
	}
	out, err := e.svc.List(GrantListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range out["grants"].([]any) {
		ids = append(ids, v.(map[string]any)["id"].(string))
	}
	if !reflect.DeepEqual(ids, []string{"g1", "ga", "gb", "gc"}) {
		t.Fatalf("got %v", ids)
	}
	big := l7yGrants(t, nil)
	for i := 0; i < 201; i++ {
		big.register(t, fmt.Sprintf("h%03d", i))
	}
	lim := 1000.0
	out, err = big.svc.List(GrantListFilter{Limit: &lim})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out["grants"].([]any)); n != 200 || out["next_cursor"] != "h198" {
		t.Fatalf("got %d %v", n, out["next_cursor"])
	}
}

func TestL7yGrantAmendStoreErrors(t *testing.T) {
	e := l7yGrants(t, nil)
	req := e.narrow(t)
	e.st.arm("Put", 1)
	_, err := e.svc.Amend("g1", req)
	l7yDown(t, "narrow put", err)

	w := e.widen(t)
	e.st.arm("Put", 1)
	_, err = e.svc.Amend("g1", w)
	l7yDown(t, "supersede put fresh", err)
	e.st.arm("Put", 2)
	_, err = e.svc.Amend("g1", w)
	l7yDown(t, "supersede put cur", err)
}

func TestL7yGrantApproveNeedsStoreErrorsAndConflict(t *testing.T) {
	for _, c := range []struct {
		label, method string
		n             int
	}{{"get need", "GetNeed", 1}, {"get grant", "Get", 1}, {"put fresh", "Put", 1}, {"put grant", "Put", 2}, {"put need", "PutNeed", 1}} {
		e := l7yGrants(t, nil)
		nid, approved, sig := e.approval(t)
		e.st.arm(c.method, c.n)
		_, err := e.svc.ApproveNeeds(nid, approved, sig, "ok")
		l7yDown(t, c.label, err)
	}
	e := l7yGrants(t, nil)
	nid, approved, sig := e.approval(t)
	if _, err := e.svc.ApproveNeeds(nid, approved, sig, "ok"); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.ApproveNeeds(nid, approved, sig, "ok")
	var ge *GrantError
	if !errors.As(err, &ge) || ge.Code != "conflict" || ge.Message != "need request is approved" {
		t.Fatalf("got %v", err)
	}
}

func TestL7yGrantNeedLookupStoreErrors(t *testing.T) {
	e := l7yGrants(t, nil)
	nid, _, _ := e.approval(t)
	e.st.arm("GetNeed", 1)
	id, err := e.svc.NeedGrantID(nid)
	l7yDown(t, "need grant id", err)
	if id != "" {
		t.Fatalf("got %q", id)
	}
	e.st.arm("GetNeed", 1)
	l7yDown(t, "deny", e.svc.DenyNeeds(nid))
}

func TestL7yGrantsNeedsOKBounds(t *testing.T) {
	s := func(n int) string { return strings.Repeat("a", n) }
	cases := []struct {
		label string
		n     any
		want  bool
	}{
		{"max lengths", map[string]any{"verb": s(128), "resource": s(512)}, true},
		{"verb too long", map[string]any{"verb": s(129), "resource": "r"}, false},
		{"resource too long", map[string]any{"verb": "v", "resource": s(513)}, false},
		{"zero limit", map[string]any{"verb": "v", "resource": "r", "limits": map[string]any{"a": jsNumber(0)}}, true},
		{"negative limit", map[string]any{"verb": "v", "resource": "r", "limits": map[string]any{"a": jsNumber(-1)}}, false},
		{"infinite limit", map[string]any{"verb": "v", "resource": "r", "limits": map[string]any{"a": jsNumber(math.Inf(1))}}, false},
		{"nan limit", map[string]any{"verb": "v", "resource": "r", "limits": map[string]any{"a": jsNumber(math.NaN())}}, false},
		{"string limit", map[string]any{"verb": "v", "resource": "r", "limits": map[string]any{"a": "x"}}, false},
		{"limits not an object", map[string]any{"verb": "v", "resource": "r", "limits": "x"}, false},
	}
	for _, c := range cases {
		if got := grantsNeedsOK(c.n); got != c.want {
			t.Fatalf("%s: got %v", c.label, got)
		}
	}
}

func l7yReq(method, path string, q map[string]string, body any) *GrantsHTTPRequest {
	return &GrantsHTTPRequest{Method: method, Path: path, Query: q, Body: body}
}

func l7yHTTPIDs(t *testing.T, r GrantsHTTPResponse) []string {
	t.Helper()
	body, _ := r.Body.(map[string]any)
	l, _ := body["grants"].([]any)
	var ids []string
	for _, v := range l {
		ids = append(ids, v.(map[string]any)["id"].(string))
	}
	return ids
}

func TestL7yGrantHTTPServerErrorsAndRecovery(t *testing.T) {
	e := l7yGrants(t, nil)
	e.st.arm("List", 1)
	r := e.h(l7yReq("GET", "/pca/grants", nil, nil))
	if r.Status != 500 || !reflect.DeepEqual(r.Body, map[string]any{"error": "server_error"}) {
		t.Fatalf("store error: %v", r)
	}
	p := l7yGrants(t, &GrantProviders{Usage: func(map[string]any) any { panic("provider down") }})
	r = p.h(l7yReq("GET", "/pca/grants/g1", nil, nil))
	if r.Status != 500 || !reflect.DeepEqual(r.Body, map[string]any{"error": "server_error"}) {
		t.Fatalf("panic: %v", r)
	}
}

func TestL7yGrantHTTPRoutingAndFilters(t *testing.T) {
	e := l7yGrants(t, nil)
	if r := e.h(l7yReq("GET", "/other/grants", nil, nil)); r.Status != 404 {
		t.Fatalf("wrong mount: %v", r)
	}
	other := grantsKP("$X")
	if _, err := e.svc.Register(map[string]any{"id": "g2", "principal": e.p.Public, "agent": other.Public, "authority": l7yAuth("read")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Revoke("g2", "grant", l7yAdmin); err != nil {
		t.Fatal(err)
	}
	if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"agent": e.a.Public}, nil))); !reflect.DeepEqual(got, []string{"g1"}) {
		t.Fatalf("agent filter: %v", got)
	}
	if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"status": "revoked"}, nil))); !reflect.DeepEqual(got, []string{"g2"}) {
		t.Fatalf("status filter: %v", got)
	}
	if got := l7yHTTPIDs(t, e.h(l7yReq("GET", "/pca/grants", map[string]string{"status": "active"}, nil))); !reflect.DeepEqual(got, []string{"g1"}) {
		t.Fatalf("status filter: %v", got)
	}
}

func TestL7yGrantHTTPAmendAndApproveStatuses(t *testing.T) {
	e := l7yGrants(t, nil)
	if r := e.h(l7yReq("POST", "/pca/grants/g1/amend", nil, e.narrow(t))); r.Status != 200 {
		t.Fatalf("narrow: %v", r)
	}
	e = l7yGrants(t, nil)
	if r := e.h(l7yReq("POST", "/pca/grants/g1/amend", nil, e.widen(t))); r.Status != 201 {
		t.Fatalf("widen: %v", r)
	}
	e = l7yGrants(t, nil)
	nid, approved, sig := e.approval(t)
	r := e.h(l7yReq("POST", "/pca/needs/"+nid+"/approve", nil, map[string]any{"sig": sig, "approved": approved, "step_up_ref": "ok"}))
	if r.Status != 201 {
		t.Fatalf("approve: %v", r)
	}
}
