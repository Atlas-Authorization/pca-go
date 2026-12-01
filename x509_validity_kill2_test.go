package pca

import "testing"

func TestN7xOpenSslTimeUnparsableIsZero(t *testing.T) {
	if ms, ok := ParseOpenSslTime("junk"); ok || ms != 0 {
		t.Fatalf("%d %v", ms, ok)
	}
}

func TestN7xX509ValidityUsesTheDateMembers(t *testing.T) {
	from, to := int64(1000), int64(2000)
	c := X509ValidityLike{ValidFrom: "junk", ValidTo: "junk", ValidFromDate: &from, ValidToDate: &to}
	f, e, fo, eo := X509ValidityMs(c)
	if f != 1000 || e != 2000 || !fo || !eo {
		t.Fatalf("%d %d %v %v", f, e, fo, eo)
	}
}

func TestN7xX509ValidAtSkewWorksOnBothEnds(t *testing.T) {
	from, to := int64(1000), int64(2000)
	c := X509ValidityLike{ValidFromDate: &from, ValidToDate: &to}
	for _, tc := range []struct {
		now  int64
		want bool
	}{{2500, true}, {2600, true}, {2601, false}, {500, true}, {400, true}, {399, false}} {
		if got := X509ValidAt(c, tc.now, 600); got != tc.want {
			t.Errorf("now %d: %v", tc.now, got)
		}
	}
}
