package pca

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func l7xStepUp() map[string]any {
	return map[string]any{"id": "s1", "verb": "pay", "resource": "acct", "goal": "x"}
}

// l7xStore wraps an ApprovalStore to count calls and inject failures.
type l7xStore struct {
	inner    ApprovalStore
	getErr   error
	casErr   error
	casFalse bool
	gets     int
	cas      int
}

func (s *l7xStore) Get(k string) (*ApprovalVersioned, error) {
	s.gets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.inner.Get(k)
}

func (s *l7xStore) Cas(k string, exp int, v any) (bool, error) {
	s.cas++
	if s.casErr != nil {
		return false, s.casErr
	}
	if s.casFalse {
		return false, nil
	}
	return s.inner.Cas(k, exp, v)
}

func l7xRecMap(id string) map[string]any {
	return map[string]any{"request": map[string]any{"auth_req_id": id}, "createdAt": float64(0), "expiresAt": float64(1e18), "interval": float64(5)}
}

func l7xBroker(t *testing.T, st ApprovalStore) CibaBroker {
	t.Helper()
	b, err := NewDurableCibaBroker(st, func() float64 { return 1000 }, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCibaKillTextHelpers(t *testing.T) {
	if cibaClip("abc", 3) != "abc" {
		t.Fatal("a string of exactly max runes is not clipped")
	}
	if cibaClip("abc", 0) != "…" {
		t.Fatal("max below 1 clips to the ellipsis")
	}
	if cibaPlainText("a\x01b") != "a b" || cibaPlainText("a​b") != "a b" {
		t.Fatal("control and format characters become spaces")
	}
	if !cibaUndisplayable(0xFFFD) || !cibaUndisplayable(0xFFFC) || cibaUndisplayable('a') {
		t.Fatal("U+FFFC and U+FFFD are undisplayable")
	}
	if !cibaSafePositive(9007199254740991) || cibaSafePositive(9007199254740992) || cibaSafePositive(0) {
		t.Fatal("safe positive integer bound")
	}
	if n := len(cibaRandomID()); n != 27 {
		t.Fatalf("a 20-byte id is 27 base64url characters, got %d", n)
	}
	if s, err := cibaIdentifier("a b", "verb"); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	if s, err := cibaPayeeText(5); err == nil || s != "" || !strings.Contains(err.Error(), "must be a string") {
		t.Fatalf("%q %v", s, err)
	}
	if got := CibaASCIIForm("ü<"); got != `\u{fc}<` {
		t.Fatalf("a word that is not a valid host falls back to escapes: %q", got)
	}
}

func TestCibaKillPingCallback(t *testing.T) {
	tok := "tok"
	flow := CibaPingFlow{AuthReqID: "id1", ClientNotificationToken: &tok}
	for _, c := range []struct {
		auth string
		body any
	}{
		{"nothing", map[string]any{"auth_req_id": "id1"}},
		{"Bearer wrong", map[string]any{"auth_req_id": "id1"}},
		{"Bearer tok", map[string]any{"auth_req_id": "other"}},
	} {
		if id, err := VerifyPingCallback(c.auth, c.body, flow); err == nil || id != "" {
			t.Fatalf("%q: %q %v", c.auth, id, err)
		}
	}
	if id, err := VerifyPingCallback("Bearer tok", map[string]any{"auth_req_id": "id1"}, flow); err != nil || id != "id1" {
		t.Fatalf("%q %v", id, err)
	}
}

func TestCibaKillRequestRefusals(t *testing.T) {
	su := l7xStepUp()
	delete(su, "verb")
	r, _ := ToCibaAuthRequest(su, CibaRequestOptions{})
	if r.Scope != "openid urn:atlas:pca:stepup:undefined" {
		t.Fatalf("a missing verb is the undefined scope: %q", r.Scope)
	}
	su = l7xStepUp()
	su["verb"] = `a"b`
	if _, err := ToCibaAuthRequest(su, CibaRequestOptions{}); err == nil || !strings.Contains(err.Error(), "scope-token") {
		t.Fatalf("%v", err)
	}
	su = l7xStepUp()
	su["id"] = math.NaN()
	if _, err := ToCibaAuthRequest(su, CibaRequestOptions{}); err == nil || strings.Contains(err.Error(), "auth_req_id must use") {
		t.Fatalf("the hash failure must surface: %v", err)
	}
	one := 1.0
	_, err := ToCibaAuthRequest(l7xStepUp(), CibaRequestOptions{BindingMessage: &CibaBindingMessageOptions{MaxChars: &one}})
	if err == nil || !strings.Contains(err.Error(), "refusing to truncate") {
		t.Fatalf("maxChars 1 is a valid cap that is too small: %v", err)
	}
}

func TestCibaKillBindingMessageClip(t *testing.T) {
	su := l7xStepUp()
	su["goal"] = "abcdefghijklmnopqrst"
	head := "Approve pay on acct"
	prefix := " — because you asked your agent to '"
	limit := float64(utf8.RuneCountInString(head+prefix) + 1 + 10)
	got, err := cibaBindingMessage(su, "your agent", limit)
	if err != nil || got != head+prefix+"abcdefghi…'" {
		t.Fatalf("%q %v", got, err)
	}
	if m, err := cibaCompactBindingMessage(map[string]any{"verb": "a b", "resource": "r"}, 50); err == nil || m != "" {
		t.Fatalf("%q %v", m, err)
	}
}

func TestCibaKillMemoryBroker(t *testing.T) {
	b := NewCibaBroker(func() float64 { return 1000 }, nil)
	if s, err := b.Poll("nope"); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	req, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Resolve(req.AuthReqID, "approve", "u"); err != nil {
		t.Fatalf("no notifier is a valid configuration: %v", err)
	}
	var seen []CibaSession
	b = NewCibaBroker(func() float64 { return 1000 }, func(s CibaSession) { seen = append(seen, s) })
	req, _ = b.Start(l7xStepUp(), CibaRequestOptions{})
	if _, err := b.Resolve(req.AuthReqID, "deny", "u"); err != nil || len(seen) != 1 {
		t.Fatalf("the notifier runs once after a decision: %v %d", err, len(seen))
	}
}

func TestCibaKillStores(t *testing.T) {
	if _, err := cibaCloneJSON(math.NaN()); err == nil || !strings.Contains(err.Error(), "unsupported value") {
		t.Fatalf("a marshal failure surfaces as itself: %v", err)
	}
	m := NewMemoryApprovalStore()
	if ok, err := m.Cas("k", 0, "v"); !ok || err != nil {
		t.Fatal("first write")
	}
	if v, _ := m.Get("k"); v == nil || v.Version != 1 {
		t.Fatalf("version after one write: %+v", v)
	}
	if ok, _ := m.Cas("k", 0, "w"); ok {
		t.Fatal("a stale version must lose")
	}
	if ok, _ := m.Cas("k", 1, "w"); !ok {
		t.Fatal("the current version must win")
	}

	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := NewFileApprovalStore(bad).Get("k"); err == nil || v != nil {
		t.Fatalf("a corrupt file is an error: %v %v", v, err)
	}
	if ok, err := NewFileApprovalStore(filepath.Join(dir, "no", "such", "f.json")).Cas("k", 0, "v"); ok || err == nil {
		t.Fatalf("a failed write is not a success: %v %v", ok, err)
	}
}

func TestCibaKillDurableConfig(t *testing.T) {
	if _, err := NewDurableCibaBroker(NewMemoryApprovalStore(), nil, nil, nil); err != nil {
		t.Fatalf("a nil ttl is the default: %v", err)
	}
	half := 0.0005
	if _, err := NewDurableCibaBroker(NewMemoryApprovalStore(), nil, &half, nil); err != nil {
		t.Fatalf("a sub-millisecond ttl is positive: %v", err)
	}
	zero := 0.0
	if _, err := NewDurableCibaBroker(NewMemoryApprovalStore(), nil, &zero, nil); err == nil {
		t.Fatal("a zero ttl is refused")
	}
}

func TestCibaKillAsRec(t *testing.T) {
	if _, err := cibaAsRec(l7xRecMap("x")); err != nil {
		t.Fatal(err)
	}
	for _, drop := range []string{"createdAt", "expiresAt", "interval"} {
		m := l7xRecMap("x")
		delete(m, drop)
		if _, err := cibaAsRec(m); err == nil {
			t.Fatalf("a record without %s is malformed", drop)
		}
	}
	m := l7xRecMap("x")
	m["consumed"] = "yes"
	if _, err := cibaAsRec(m); err == nil {
		t.Fatal("a record that does not decode is malformed")
	}
	m = l7xRecMap("x")
	m["request"] = map[string]any{}
	if _, err := cibaAsRec(m); err == nil {
		t.Fatal("a record without an auth_req_id is malformed")
	}
	if _, err := cibaAsRec("x"); err == nil {
		t.Fatal("a non-object record is malformed")
	}
}

func TestCibaKillDurableErrors(t *testing.T) {
	boom := errors.New("boom")
	es := &l7xStore{inner: NewMemoryApprovalStore(), getErr: boom}
	b := l7xBroker(t, es)
	if _, err := b.Poll("x"); err != boom {
		t.Fatalf("poll: %v", err)
	}
	if s, err := b.Get("x"); err != boom || s != nil {
		t.Fatalf("get: %v", err)
	}
	if _, err := b.Start(l7xStepUp(), CibaRequestOptions{}); err != boom {
		t.Fatalf("start: %v", err)
	}

	st := &l7xStore{inner: NewMemoryApprovalStore()}
	b = l7xBroker(t, st)
	if s, err := b.Poll("nope"); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	if _, err := b.Resolve("nope", "approve", "u"); err == nil || !strings.Contains(err.Error(), "unknown auth_req_id") {
		t.Fatalf("a failing step is returned: %v", err)
	}
	st.inner.Cas("a:rid", 0, l7xRecMap("rid"))
	st.casErr = boom
	if _, err := b.Token("rid"); err != boom {
		t.Fatalf("a store failure is returned: %v", err)
	}
	st.casErr, st.casFalse, st.cas = nil, true, 0
	if _, err := b.Token("rid"); err == nil || !strings.Contains(err.Error(), "contention") || st.cas != 8 {
		t.Fatalf("token gives up after 8 tries: %v %d", err, st.cas)
	}
}

func TestCibaKillDurableStart(t *testing.T) {
	st := &l7xStore{inner: NewMemoryApprovalStore()}
	b := l7xBroker(t, st)
	req, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil || st.gets != 1 || st.cas != 2 {
		t.Fatalf("a successful start is one read and two writes: %v gets=%d cas=%d", err, st.gets, st.cas)
	}
	again, err := b.Start(l7xStepUp(), CibaRequestOptions{})
	if err != nil || again.AuthReqID != req.AuthReqID {
		t.Fatalf("a live request is reused: %v", err)
	}

	cf := &l7xStore{inner: NewMemoryApprovalStore(), casFalse: true}
	if _, err := l7xBroker(t, cf).Start(l7xStepUp(), CibaRequestOptions{}); err == nil || !strings.Contains(err.Error(), "contention") || cf.cas != 8 {
		t.Fatalf("start gives up after 8 tries: %v %d", err, cf.cas)
	}

	ghost := NewMemoryApprovalStore()
	ghost.Cas("s:s1", 0, "ghost")
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("an index pointing at no record must start a new request: %v", r)
		}
	}()
	if _, err := l7xBroker(t, ghost).Start(l7xStepUp(), CibaRequestOptions{}); err != nil {
		t.Fatal(err)
	}
}
