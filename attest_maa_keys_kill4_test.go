package pca

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestN6vMaaFetchStatusLowerBoundary(t *testing.T) {
	o := func(status int) FetchMaaCertsOptions {
		return FetchMaaCertsOptions{Fetch: func(string, int64, int64) (MaaFetchResponse, error) {
			return MaaFetchResponse{Status: status, ContentLength: -1, Body: []byte(`{"keys":[{"kid":"k1","kty":"RSA","x5c":["AAAA"]}]}`)}, nil
		}}
	}
	if _, err := FetchMaaCerts(l2fIss, o(200)); err != nil {
		t.Errorf("status 200: %v", err)
	}
	if _, err := FetchMaaCerts(l2fIss, o(199)); err == nil || err.Error() != "MAA certs fetch failed: HTTP 199" {
		t.Errorf("status 199 is not a success: %v", err)
	}
}

func n6vRsaCert(t *testing.T, bitLen int, e int) *attCert {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bitLen-1))
	n.Add(n, big.NewInt(1)) // odd, exactly bitLen bits
	return l2eCertOf(t, &rsa.PublicKey{N: n, E: e})
}

func TestN6vMaaKeyStrengthRsaBounds(t *testing.T) {
	if s, err := maaKeyStrengthError(n6vRsaCert(t, 8192, 65537)); err != nil || s != "" {
		t.Errorf("8192 bits is the largest allowed size: %q %v", s, err)
	}
	if s, err := maaKeyStrengthError(n6vRsaCert(t, 8193, 65537)); err != nil || s != "RSA key size 8193 outside 2048..8192" {
		t.Errorf("8193 bits: %q %v", s, err)
	}
	if s, err := maaKeyStrengthError(n6vRsaCert(t, 2048, 2)); err != nil || s != "RSA public exponent must be odd, at least 3 and at most 32 bits" {
		t.Errorf("an even exponent in an allowed size: %q %v", s, err)
	}
}

func TestN6vMaaSafeIntOtherTypesAndFloats(t *testing.T) {
	for _, x := range []struct {
		in   any
		want int64
		ok   bool
	}{
		{float64(0), 0, true}, {float64(-5), -5, true}, {nil, 0, false}, {true, 0, false}, {[]any{}, 0, false}, {1.5, 0, false},
	} {
		if got, ok := maaSafeInt(x.in); got != x.want || ok != x.ok {
			t.Errorf("maaSafeInt(%v): %d %v", x.in, got, ok)
		}
	}
}

func TestN6vMaaLiveSkewBothEnds(t *testing.T) {
	const now, skew = int64(1_000_000), int64(100)
	at := func(nb, na int64) int { return len(maaLive([]MaaAnchorRecord{{Spki: "a", NotBeforeMs: nb, NotAfterMs: na}}, now, skew)) }
	if at(now+skew, now+10_000) != 1 {
		t.Error("an anchor that starts exactly one skew ahead is live")
	}
	if at(now+skew+1, now+10_000) != 0 {
		t.Error("an anchor that starts beyond the skew is not live")
	}
	if at(now-10_000, now-skew) != 1 {
		t.Error("an anchor that ended exactly one skew ago is live")
	}
	if at(now-10_000, now-skew-1) != 0 {
		t.Error("an anchor that ended beyond the skew is not live")
	}
}

func TestN6vMaaTrustNeedsStore(t *testing.T) {
	_, err := NewMaaKeyTrust(MaaKeyTrustOptions{Policy: MaaKeyPolicy{TrustedIssuers: []string{l2fIss}},
		Fetch: func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") }})
	if err == nil || err.Error() != "createMaaKeyTrust: a store is required" {
		t.Fatalf("%v", err)
	}
}

func TestN6vMaaTrustClockMustBeSafeInteger(t *testing.T) {
	tr := l2fTrustOf(t, MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true}, CreateMemoryMaaKeyStateStore(),
		func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") })
	r := tr.GetTrustAnchors(l2fIss, maaMaxSafeInt+1, nil)
	if r.Ok || r.Code != MaaClockRegression || r.Reason != "nowMs must be an integer" {
		t.Fatalf("%+v", r)
	}
}

func TestN6vMaaTrustPassesFetchLimits(t *testing.T) {
	var gotTimeout, gotMax int64
	to, mx := int64(1234), int64(5678)
	tr := l2fTrustOf(t, MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, FetchTimeoutMs: &to, MaxBodyBytes: &mx},
		CreateMemoryMaaKeyStateStore(), func(_ string, a, b int64) (MaaFetchResponse, error) {
			gotTimeout, gotMax = a, b
			return MaaFetchResponse{}, errors.New("down")
		})
	tr.GetTrustAnchors(l2fIss, time.Now().UnixMilli(), nil)
	if gotTimeout != 1234 || gotMax != 5678 {
		t.Fatalf("the policy's fetch limits are used: %d %d", gotTimeout, gotMax)
	}
}

// A clock exactly one skew behind the last persisted fetch is tolerated; one millisecond further is a regression.
func TestN6vMaaTrustClockRegressionBoundary(t *testing.T) {
	store := CreateMemoryMaaKeyStateStore()
	const fetched = int64(10_000_000_000)
	err := store.Set(l2fIss, MaaKeyState{V: 1, Issuer: l2fIss, FetchedAtMs: fetched, Anchors: []MaaAnchorRecord{{
		Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: 1_000_000, NotAfterMs: 1_000_000_000_000_000, FirstSeenMs: 1_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	tr := l2fTrustOf(t, MaaKeyPolicy{TrustedIssuers: []string{l2fIss}}, store,
		func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") })
	if r := tr.GetTrustAnchors(l2fIss, fetched-60_000, nil); !r.Ok || r.Source != "stale-cache" {
		t.Errorf("exactly one skew behind: %+v", r)
	}
	if r := tr.GetTrustAnchors(l2fIss, fetched-60_001, nil); r.Ok || r.Code != MaaClockRegression {
		t.Errorf("beyond the skew: %+v", r)
	}
}

func n6vManyKeysFetch(ders [][]byte) MaaFetch {
	var keys []string
	for i, d := range ders {
		keys = append(keys, `{"kid":"k`+string(rune('a'+i))+`","kty":"EC","x5c":["`+l2fB64(d)+`"]}`)
	}
	body := []byte(`{"keys":[` + strings.Join(keys, ",") + `]}`)
	return func(string, int64, int64) (MaaFetchResponse, error) {
		return MaaFetchResponse{Status: 200, ContentLength: -1, Body: body}, nil
	}
}

func n6vSelfSignedSet(t *testing.T, n int) ([][]byte, []string) {
	t.Helper()
	now := time.Now()
	var ders [][]byte
	var spkis []string
	for i := 0; i < n; i++ {
		d := l2fSelfSigned(t, l2fIss, now.Add(-time.Hour), now.Add(30*24*time.Hour))
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		ders = append(ders, d)
		spkis = append(spkis, l2fSpkiHex(c))
	}
	return ders, spkis
}

func TestN6vMaaInitialKeyCap(t *testing.T) {
	now := time.Now().UnixMilli()
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true}
	eight, _ := n6vSelfSignedSet(t, 8)
	if r := l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), n6vManyKeysFetch(eight)).GetTrustAnchors(l2fIss, now, nil); !r.Ok || len(r.RootSpkiSha256) != 8 {
		t.Errorf("an initial set of exactly eight keys is accepted: %+v", r)
	}
	nine, spkis := n6vSelfSignedSet(t, 9)
	if r := l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), n6vManyKeysFetch(nine)).GetTrustAnchors(l2fIss, now, nil); r.Ok || r.Code != MaaTooManyNewKeys {
		t.Errorf("nine unapproved initial keys exceed the cap: %+v", r)
	}
	// every key approved by a signed re-pin: the cap does not apply
	ed := l2gEd(t)
	var entries []any
	for _, s := range spkis {
		entries = append(entries, l2gEntry("maa-signing-spki", s, l2fIss))
	}
	repin := &MaaRepin{Manifest: l2gManifest(t, now, ed, entries...), Verify: VerifyAllowlistOptions{IssuerKeys: l2gKeys(ed)}}
	strict := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true}
	if r := l2fTrustOf(t, strict, CreateMemoryMaaKeyStateStore(), n6vManyKeysFetch(nine)).GetTrustAnchors(l2fIss, now, repin); !r.Ok || len(r.RootSpkiSha256) != 9 {
		t.Errorf("nine keys all approved by a signed re-pin: %+v", r)
	}
}

// An approved key rescues a new set that shares nothing with the previous one.
func TestN6vMaaRepinCoversNoOverlap(t *testing.T) {
	now := time.Now().UnixMilli()
	ders, spkis := n6vSelfSignedSet(t, 1)
	store := CreateMemoryMaaKeyStateStore()
	err := store.Set(l2fIss, MaaKeyState{V: 1, Issuer: l2fIss, FetchedAtMs: now - 7_200_000, Anchors: []MaaAnchorRecord{{
		Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: now - 10_000_000, NotAfterMs: now + 10_000_000_000, FirstSeenMs: now - 10_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true}
	if r := l2fTrustOf(t, pol, store, n6vManyKeysFetch(ders)).GetTrustAnchors(l2fIss, now, nil); r.Ok || r.Code != MaaNoOverlap {
		t.Fatalf("no shared key and no re-pin: %+v", r)
	}
	ed := l2gEd(t)
	repin := &MaaRepin{Manifest: l2gManifest(t, now, ed, l2gEntry("maa-signing-spki", spkis[0], l2fIss)), Verify: VerifyAllowlistOptions{IssuerKeys: l2gKeys(ed)}}
	if r := l2fTrustOf(t, pol, store, n6vManyKeysFetch(ders)).GetTrustAnchors(l2fIss, now, repin); !r.Ok || r.Source != "fetched" {
		t.Errorf("a signed re-pin covers the new key: %+v", r)
	}
}

type n6vChain struct {
	root, mid1, mid2 *l13Ca
	leaf             []byte
	leafCert         *x509.Certificate
}

// n6vTwoMidChain is leaf <- mid2 <- mid1 <- root.
func n6vTwoMidChain(t *testing.T) *n6vChain {
	t.Helper()
	c := &n6vChain{root: l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())}
	c.mid1 = l13MakeCa(t, "Mid1", l13Key(t, elliptic.P256()), c.root, -1, l13Day())
	c.mid2 = l13MakeCa(t, "Mid2", l13Key(t, elliptic.P256()), c.mid1, -1, l13Day())
	l13Serial++
	key := l13Key(t, elliptic.P256())
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.mid2.cert, &key.PublicKey, c.mid2.key)
	if err != nil {
		t.Fatal(err)
	}
	c.leaf = der
	if c.leafCert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestN6vMaaChainIntermediateSelection(t *testing.T) {
	c := n6vTwoMidChain(t)
	jw := l2fJwks(c.leaf, c.mid2.der, c.mid1.der, c.root.der)
	eval := func(inters ...string) MaaJwksEvaluation {
		pol := MaaKeyPolicy{ChainRootSpkiSha256: []string{l2fSpkiHex(c.root.cert)}, ChainIntermediateSpkiSha256: inters}
		return EvaluateMaaJwks(jw, l2fIss, &pol, time.Now().UnixMilli())
	}
	ev := eval(l2fSpkiHex(c.mid1.cert), l2fSpkiHex(c.mid2.cert))
	if len(ev.Accepted) != 1 || ev.Accepted[0].Kind != "chained-intermediate" || ev.Accepted[0].Spki != l2fSpkiHex(c.mid2.cert) {
		t.Errorf("the first pinned intermediate from the leaf is the anchor: %+v", ev)
	}
	// the leaf is not an intermediate, even when its key is listed
	ev = eval(l2fSpkiHex(c.leafCert))
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "chain does not pass through a pinned intermediate" {
		t.Errorf("a pinned leaf key does not stand in for an intermediate: %+v", ev)
	}
}
