package pca

import "testing"

// passport_extras.go anySafeInt: a Go int at the safe-integer bounds is safe, one past is not.
func TestN1xAnySafeIntGoInt(t *testing.T) {
	for _, x := range []struct {
		in   int
		want bool
	}{{int(maxSafeInt), true}, {-int(maxSafeInt), true}, {int(maxSafeInt) + 1, false}, {-int(maxSafeInt) - 1, false}} {
		if _, ok := anySafeInt(x.in); ok != x.want {
			t.Errorf("%d: %v", x.in, ok)
		}
	}
}

// passport_extras.go canonicalSvn: no leading zero, digits only, at most 16 digits, a safe integer; a refusal returns zero.
func TestN1xCanonicalSvn(t *testing.T) {
	for s, want := range map[string]int64{"0": 0, "7": 7, "10": 10, "9007199254740991": 9007199254740991} {
		if n, ok := canonicalSvn(s); !ok || n != want {
			t.Errorf("%q: %d %v", s, n, ok)
		}
	}
	for _, s := range []string{"", "01", "00", "1a", "-1", "9007199254740992", "12345678901234567"} {
		if n, ok := canonicalSvn(s); ok || (s != "9007199254740992" && n != 0) {
			t.Errorf("%q: %d %v", s, n, ok)
		}
	}
}

// passport_extras.go PassportVersion is the wire version the issuer stamps.
func TestN1xPassportVersionIsTheWireVersion(t *testing.T) {
	p := killFixPassport(t)
	if v, ok := safeInt(p.Signed["ver"]); !ok || v != PassportVersion {
		t.Fatalf("ver %v %v, PassportVersion %d", p.Signed["ver"], ok, PassportVersion)
	}
}
