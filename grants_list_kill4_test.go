package pca

import "testing"

func TestP2xGrantsJSONStringSpaceIsLiteral(t *testing.T) {
	if got := grantsJSONString("a b"); got != `"a b"` {
		t.Fatalf("%s", got)
	}
	if got := grantsJSONString("\x1f"); got != `"\u001f"` {
		t.Fatalf("%s", got)
	}
}

func TestP2xCandidatesFromRelationStampsSubjectAndRelation(t *testing.T) {
	var seen ListPageQuery
	rel := &ListRelation{Name: "r", ListObjects: func(q ListPageQuery) (ListCandidatePage, error) {
		seen = q
		return ListCandidatePage{}, nil
	}}
	c, err := CandidatesFromRelation(rel, "alice", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c(ListPageQuery{Type: "doc", Subject: "x", Relation: "y"}); err != nil {
		t.Fatal(err)
	}
	if seen.Subject != "alice" || seen.Relation != "viewer" || seen.Type != "doc" {
		t.Fatalf("%+v", seen)
	}
}

func TestP2xListAuthorizedRefusesAnUncanonicalBind(t *testing.T) {
	a := glKillArgs(t, []string{"a"}, nil, &glKillAcc{})
	a.Subject = "\xff"
	res, err := ListAuthorized(a)
	if err == nil || err.Error() != "listBind: not canonicalizable" || res != nil {
		t.Fatalf("%v %v", res, err)
	}
}
