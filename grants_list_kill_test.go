package pca

import (
	"errors"
	"testing"
)

type glKillAcc struct{ units []float64 }

func (a *glKillAcc) Charge(key string, units, now float64) bool {
	a.units = append(a.units, units)
	return true
}

func glKillArgs(t *testing.T, objs []string, next *string, acc ListReadAccumulator) ListAuthorizedArgs {
	t.Helper()
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return ListAuthorizedArgs{
		Subject: "sub", ResourceType: "doc", FilterID: "f", PolicyDigest: "p", FreshAtDigest: "r", Limit: 5,
		Permits: func(string) bool { return true },
		Candidates: func(q ListPageQuery) (ListCandidatePage, error) {
			return ListCandidatePage{Objects: objs, Next: next}, nil
		},
		Reads: acc, Now: jsNumber(1000), Signing: kp,
	}
}

func TestListAuthorizedKillEmptyPageChargesOneUnit(t *testing.T) {
	acc := &glKillAcc{}
	res, err := ListAuthorized(glKillArgs(t, nil, nil, acc))
	if err != nil || len(res.Objects) != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if len(acc.units) != 1 || acc.units[0] != 1 {
		t.Fatalf("an empty page is charged one unit: %v", acc.units)
	}
	acc = &glKillAcc{}
	if _, err := ListAuthorized(glKillArgs(t, []string{"a", "b", "c"}, nil, acc)); err != nil || len(acc.units) != 1 || acc.units[0] != 3 {
		t.Fatalf("a page of three is charged three units: %v %v", acc.units, err)
	}
}

func TestListAuthorizedKillObjectsMustBeCanonical(t *testing.T) {
	_, err := ListAuthorized(glKillArgs(t, []string{"\xff"}, nil, &glKillAcc{}))
	if err == nil || err.Error() != "objectsDigest: not canonicalizable" {
		t.Fatalf("an object id that cannot be canonicalized must be refused: %v", err)
	}
}

func TestListAuthorizedKillCursorSigningFailure(t *testing.T) {
	old := signBodyFault
	defer func() { signBodyFault = old }()
	boom := errors.New("cursor signing failed")
	signBodyFault = func(domain string) error {
		if domain == listCursorDomain {
			return boom
		}
		return nil
	}
	next := "page2"
	a := glKillArgs(t, []string{"a", "b", "c"}, &next, &glKillAcc{})
	a.Limit = 2 // the page fills and another page follows, so a next-page cursor must be signed
	if _, err := ListAuthorized(a); err != boom {
		t.Fatalf("a failing cursor signature must be returned: %v", err)
	}
}
