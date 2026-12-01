package pca

import (
	"math"
	"strings"
	"testing"
)

func p4xSignedAllowlist(t *testing.T) (map[string]any, VerifyAllowlistOptions) {
	t.Helper()
	ed, _ := KeyPairFromSeedB64u(b64.EncodeToString(fill(32, 2)))
	body := map[string]any{"version": int64(3), "issuedAt": int64(10), "notBefore": int64(10), "expiresAt": int64(1000), "entries": []any{
		map[string]any{"kind": "tdx-mrtd", "value": strings.Repeat("ab", 48), "label": "mrtd"},
	}}
	man, err := SignAllowlistManifest(body, "op", "ed25519", ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return man, VerifyAllowlistOptions{IssuerKeys: map[string]AllowlistIssuerKey{"op": {Alg: "ed25519", EdPub: ed.Public}}, NowMs: 100}
}

// A negative clock skew is no skew at all: a manifest one millisecond early stays not yet valid.
func TestP4xAllowlistNegativeSkewIsZero(t *testing.T) {
	man, opts := p4xSignedAllowlist(t)
	opts.NowMs = 9
	if r := VerifyAllowlistManifest(man, opts); r.OK || r.Code != "not-yet-valid" {
		t.Fatalf("no skew: %+v", r)
	}
	for _, s := range []float64{-5, 0} {
		s := s
		o := opts
		o.ClockSkewMs = &s
		if r := VerifyAllowlistManifest(man, o); r.OK || r.Code != "not-yet-valid" {
			t.Fatalf("skew %v: %+v", s, r)
		}
	}
	one := 1.0
	opts.ClockSkewMs = &one
	if r := VerifyAllowlistManifest(man, opts); !r.OK {
		t.Fatalf("a 1 ms skew admits it: %+v", r)
	}
}

// Every non-finite tunable is refused by name, both infinities included.
func TestP4xAllowlistNonFiniteOptionsRefused(t *testing.T) {
	man, opts := p4xSignedAllowlist(t)
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		v := v
		o := opts
		o.ClockSkewMs = &v
		if r := VerifyAllowlistManifest(man, o); r.OK || r.Code != "malformed" || r.Reason != "clockSkewMs must be a finite number" {
			t.Fatalf("skew %v: %+v", v, r)
		}
		o = opts
		o.MaxLifetimeMs = &v
		if r := VerifyAllowlistManifest(man, o); r.OK || r.Code != "malformed" || r.Reason != "maxLifetimeMs must be a finite number" {
			t.Fatalf("lifetime %v: %+v", v, r)
		}
	}
}

// The driver slot is 16 characters: 17 is refused with the kind's own message, 16 is fine.
func TestP4xAllowlistDriverValueLengthBoundary(t *testing.T) {
	const msg = "nvidia-driver-version must be a dotted version of at most 16 chars"
	if got := alValueError("nvidia-driver-version", "123456.123456.1.1", "l"); got != msg {
		t.Fatalf("17 chars: %q", got)
	}
	if got := alValueError("nvidia-driver-version", "123456.123456.12", "l"); got != "" {
		t.Fatalf("16 chars: %q", got)
	}
}

// Revoking against a body that does not parse is an error, not an empty next body.
func TestP4xRevokeAllowlistEntryBadPrev(t *testing.T) {
	next, err := RevokeAllowlistEntry(map[string]any{"version": 0}, "tdx-mrtd", strings.Repeat("ab", 48), "", 20, 20, 2000)
	if err == nil || next != nil {
		t.Fatalf("got %v %v", next, err)
	}
}
