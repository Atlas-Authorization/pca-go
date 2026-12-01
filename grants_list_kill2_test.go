package pca

import (
	"errors"
	"strings"
	"testing"
)

func n5xListArgs(t *testing.T, cand ListCandidates, acc ListReadAccumulator) ListAuthorizedArgs {
	t.Helper()
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return ListAuthorizedArgs{
		Subject: "sub", ResourceType: "doc", FilterID: "f", PolicyDigest: "p", FreshAtDigest: "r", Limit: 2,
		Permits: func(string) bool { return true }, Candidates: cand, Reads: acc, Now: jsNumber(1000), Signing: kp,
	}
}

// A cursor resumed inside a later page carries that page's token and the number of objects already taken from it.
func TestN5xListCursorInner(t *testing.T) {
	next := "p2"
	a := n5xListArgs(t, func(q ListPageQuery) (ListCandidatePage, error) {
		if q.Cursor == nil {
			return ListCandidatePage{Objects: []string{"a"}, Next: &next}, nil
		}
		return ListCandidatePage{Objects: []string{"b", "c"}}, nil
	}, &glKillAcc{})
	res, err := ListAuthorized(a)
	if err != nil || len(res.Objects) != 2 || res.NextCursor == "" {
		t.Fatalf("%v %v", res, err)
	}
	body := res.NextCursor[:strings.Index(res.NextCursor, ".")]
	raw, ok := DecodeB64uStrict(body, -1)
	if !ok || !strings.Contains(string(raw), `"inner":"p2"`) || !strings.Contains(string(raw), `"skip":1`) {
		t.Fatalf("cursor %s", raw)
	}
}

func TestN5xListCursorsBindToTheLimit(t *testing.T) {
	next := "p2"
	cand := func(q ListPageQuery) (ListCandidatePage, error) {
		if q.Cursor == nil {
			return ListCandidatePage{Objects: []string{"a"}, Next: &next}, nil
		}
		return ListCandidatePage{Objects: []string{"b", "c"}}, nil
	}
	a := n5xListArgs(t, cand, &glKillAcc{})
	res, err := ListAuthorized(a)
	if err != nil || res.NextCursor == "" {
		t.Fatalf("%v %v", res, err)
	}
	a.Cursor = &res.NextCursor
	a.Limit = 3
	_, err = ListAuthorized(a)
	var le *ListError
	if !errors.As(err, &le) || le.Code != "bad_cursor" || le.Message != "subject, type, filter, policy or limit changed between pages" {
		t.Fatalf("got %v", err)
	}
	a.Cursor = &next // not a cursor at all
	_, err = ListAuthorized(a)
	if !errors.As(err, &le) || le.Code != "bad_cursor" || le.Message != "the page cursor is malformed, forged or from another signer" {
		t.Fatalf("got %v", err)
	}
}

// A resumed page is charged for the part not yet scanned.
func TestN5xListResumedPageChargesTheRemainder(t *testing.T) {
	next := "p2"
	cand := func(q ListPageQuery) (ListCandidatePage, error) {
		if q.Cursor == nil {
			return ListCandidatePage{Objects: []string{"a"}, Next: &next}, nil
		}
		return ListCandidatePage{Objects: []string{"b", "c"}}, nil
	}
	a := n5xListArgs(t, cand, &glKillAcc{})
	res, err := ListAuthorized(a)
	if err != nil || res.NextCursor == "" {
		t.Fatalf("%v %v", res, err)
	}
	acc := &glKillAcc{}
	a.Reads = acc
	a.Cursor = &res.NextCursor
	res2, err := ListAuthorized(a)
	if err != nil || len(res2.Objects) != 1 || res2.Objects[0] != "c" {
		t.Fatalf("%v %v", res2, err)
	}
	if len(acc.units) != 1 || acc.units[0] != 1 {
		t.Fatalf("one object remains on the resumed page: %v", acc.units)
	}
}

func TestN5xListCandidateErrorIsReturned(t *testing.T) {
	boom := errors.New("source down")
	a := n5xListArgs(t, func(q ListPageQuery) (ListCandidatePage, error) { return ListCandidatePage{}, boom }, &glKillAcc{})
	if _, err := ListAuthorized(a); err != boom {
		t.Fatalf("got %v", err)
	}
}

// A caller's scan budget is capped at 1000 objects.
func TestN5xListScanBudgetIsCapped(t *testing.T) {
	next := "more"
	calls := 0
	a := n5xListArgs(t, func(q ListPageQuery) (ListCandidatePage, error) {
		calls++
		return ListCandidatePage{Objects: []string{"o"}, Next: &next}, nil
	}, &glKillAcc{})
	a.Limit = 1
	a.Permits = func(string) bool { return false }
	big := int64(1001)
	a.MaxScan = &big
	res, err := ListAuthorized(a)
	if err != nil || res.NextCursor == "" {
		t.Fatalf("%v %v", res, err)
	}
	if calls != 1000 {
		t.Fatalf("scanned %d pages, want 1000", calls)
	}
}

// A cursor without an inner page token omits the member.
func TestN5xListEncCursorWithoutInner(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := grantsEncCursor(nil, 3, "b", "s", kp)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := DecodeB64uStrict(cur[:strings.Index(cur, ".")], -1)
	if !ok || string(raw) != `{"v":1,"skip":3,"bind":"b","signer":"s"}` {
		t.Fatalf("cursor %s", raw)
	}
}
