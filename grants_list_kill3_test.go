package pca

import "testing"

// A cursor taken inside the first page has no inner token: the resumed scan starts at the first page (a nil cursor).
func TestM2xListCursorWithoutInnerResumesFromTheStart(t *testing.T) {
	var seen []*string
	cand := func(q ListPageQuery) (ListCandidatePage, error) {
		seen = append(seen, q.Cursor)
		return ListCandidatePage{Objects: []string{"a", "b", "c"}}, nil
	}
	a := n5xListArgs(t, cand, &glKillAcc{})
	res, err := ListAuthorized(a)
	if err != nil || len(res.Objects) != 2 || res.NextCursor == "" {
		t.Fatalf("precondition: %v %v", res, err)
	}
	seen = nil
	a.Cursor = &res.NextCursor
	if _, err := ListAuthorized(a); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 || seen[0] != nil {
		t.Fatalf("the resumed scan must start at the first page, got cursor %v", seen)
	}
}
