package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestK9xMaaSafeIntRefusesNegativeZeroFloat(t *testing.T) {
	if n, ok := maaSafeInt(math.Copysign(0, -1)); ok || n != 0 {
		t.Fatalf("got %d %v", n, ok)
	}
}

func TestK9xMaaOrderedSetKeepsEachValueOnce(t *testing.T) {
	s := newMaaOrderedSet()
	s.add("a")
	s.add("b")
	s.add("a")
	if len(s.list) != 2 || s.list[0] != "a" || s.list[1] != "b" {
		t.Fatalf("got %v", s.list)
	}
}

func TestK9xMaaSoleCnIgnoresEmptyLines(t *testing.T) {
	for _, in := range []string{"CN=abc\n", "\nCN=abc", "\n\nCN=abc\n\n"} {
		if cn, ok := maaSoleCn(in); !ok || cn != "abc" {
			t.Errorf("%q: %q %v", in, cn, ok)
		}
	}
}

// The largest allowed x5c entry (131072 UTF-16 units) passes the length check; one more does not.
func TestK9xMaaJwksX5cLengthBoundary(t *testing.T) {
	const msg = "MAA certs: key without a well-formed x5c"
	mk := func(n int) any {
		return map[string]any{"keys": []any{map[string]any{"x5c": []any{strings.Repeat("A", n)}}}}
	}
	if _, err := parseMaaJwks(mk(maaMaxX5cB64)); err != nil && err.Error() == msg {
		t.Fatalf("exactly the limit must pass the x5c length check: %v", err)
	}
	if _, err := parseMaaJwks(mk(maaMaxX5cB64 + 1)); err == nil || err.Error() != msg {
		t.Fatalf("one over the limit must be refused: %v", err)
	}
}

type k9xFailSetStore struct{ MaaKeyStateStore }

func (k9xFailSetStore) Set(string, MaaKeyState) error { return errors.New("disk full") }

// A store that cannot persist the new state fails the lookup instead of returning an empty success.
func TestK9xMaaTrustReportsAFailedPersist(t *testing.T) {
	der, now := l2fSelfNow(t)
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true}
	tr := l2fTrustOf(t, pol, k9xFailSetStore{CreateMemoryMaaKeyStateStore()}, l2fFetchOf(der))
	r := tr.GetTrustAnchors(l2fIss, now, nil)
	if r.Ok || r.Code != MaaFetchFailed || r.Reason != "disk full" {
		t.Fatalf("%+v", r)
	}
}

// The re-pin manifest is checked against the caller's clock, not the process clock.
func TestK9xMaaRepinUsesTheCallersClock(t *testing.T) {
	der, _ := l2fSelfNow(t)
	far := time.Now().UnixMilli() + 3650*86_400_000
	ed := l2gEd(t)
	repin := &MaaRepin{Manifest: l2gManifest(t, far, ed, l2gEntry("maa-signing-spki", strings.Repeat("a", 64), l2fIss)), Verify: VerifyAllowlistOptions{IssuerKeys: l2gKeys(ed)}}
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true}
	r := l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), l2fFetchOf(der)).GetTrustAnchors(l2fIss, far, repin)
	if r.Code == MaaRepinInvalid {
		t.Fatalf("a manifest valid at the caller's clock was refused: %+v", r)
	}
}
