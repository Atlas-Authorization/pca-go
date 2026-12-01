package pca

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestP6xMaaPolicyCloneCopiesLeafCn(t *testing.T) {
	p := l2fChain(t, false, pkix.Name{CommonName: "leaf"}, nil, false)
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true,
		ChainRootSpkiSha256: []string{l2fSpkiHex(p.root.cert)}, ChainLeafCn: []string{"leaf"}}
	tr := l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), l2fFetchOf(p.x5c()...))
	pol.ChainLeafCn[0] = "other"
	r := tr.GetTrustAnchors(l2fIss, time.Now().UnixMilli(), nil)
	if !r.Ok || len(r.Anchors) != 1 || r.Anchors[0].Kind != "chained-root" {
		t.Fatalf("the leaf CN list was copied when the trust was made: %+v", r)
	}
}

func TestP6xFetchMaaCertsNeedsAFetch(t *testing.T) {
	r, err := FetchMaaCerts(l2fIss, FetchMaaCertsOptions{})
	if r != nil || err == nil || err.Error() != "fetchMaaCerts: a fetch implementation must be injected" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP6xFetchMaaCertsStatusUpperBoundary(t *testing.T) {
	o := func(status int) FetchMaaCertsOptions {
		return FetchMaaCertsOptions{Fetch: func(string, int64, int64) (MaaFetchResponse, error) {
			return MaaFetchResponse{Status: status, ContentLength: -1, Body: []byte(`{"keys":[{"kid":"k1","kty":"RSA","x5c":["AAAA"]}]}`)}, nil
		}}
	}
	if _, err := FetchMaaCerts(l2fIss, o(299)); err != nil {
		t.Errorf("status 299 is a success: %v", err)
	}
	if _, err := FetchMaaCerts(l2fIss, o(300)); err == nil || err.Error() != "MAA certs fetch failed: HTTP 300" {
		t.Errorf("status 300 is not: %v", err)
	}
}

func p6xBlockedSenders() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	c := 0
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(g, "[chan send") && strings.Contains(g, "FetchMaaCerts") {
			c++
		}
	}
	return c
}

func TestP6xFetchMaaCertsTimedOutFetchLeavesNoBlockedSender(t *testing.T) {
	release := make(chan struct{})
	finished := make(chan struct{})
	_, err := FetchMaaCerts(l2fIss, FetchMaaCertsOptions{TimeoutMs: 20, Fetch: func(string, int64, int64) (MaaFetchResponse, error) {
		defer close(finished)
		<-release
		return MaaFetchResponse{}, nil
	}})
	if err == nil || !strings.Contains(err.Error(), "timed out after 20 ms") {
		t.Fatalf("a stuck fetch must time out: %v", err)
	}
	close(release)
	<-finished
	for i := 0; i < 50; i++ {
		if p6xBlockedSenders() != 0 {
			t.Fatal("the fetch goroutine is stuck sending its late result")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestP6xMaaSoleCnRefusesZeroOrManyLines(t *testing.T) {
	for _, in := range []string{"", "\n\n", "CN=a\nCN=b"} {
		if cn, ok := maaSoleCn(in); ok || cn != "" {
			t.Errorf("%q: %q %v", in, cn, ok)
		}
	}
}

func TestP6xMaaEvaluateMaxKeyAgeIsFourHundredDays(t *testing.T) {
	const day = int64(86_400_000)
	nb := time.Unix(1_800_000_000, 0)
	jw := l2fJwks(l2fSelfSigned(t, l2fIss, nb, nb.Add(500*24*time.Hour)))
	from := nb.UnixMilli()
	if ev := EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, from+400*day); len(ev.Accepted) != 1 {
		t.Errorf("a key exactly 400 days old is accepted: %+v", ev)
	}
	ev := EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, from+400*day+1)
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "key older than maxKeyAgeMs" {
		t.Errorf("a key one millisecond older is not: %+v", ev)
	}
}

func TestP6xMaaEvaluateRefusesAnUnreadableKey(t *testing.T) {
	now := time.Now()
	der := l2fSelfSigned(t, l2fIss, now.Add(-time.Hour), now.Add(time.Hour))
	oid := []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	i := bytes.Index(der, oid)
	if i < 0 {
		t.Fatal("the public key algorithm OID is not in the certificate")
	}
	der[i+len(oid)-1] = 0x05
	ev := EvaluateMaaJwks(l2fJwks(der), l2fIss, &MaaKeyPolicy{}, now.UnixMilli())
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "error:1E08010C:DECODER routines::unsupported" {
		t.Fatalf("%+v", ev)
	}
}

func p6xForgedRootEval(t *testing.T, issuerName string, signWithOwnKey bool) MaaJwksEvaluation {
	t.Helper()
	now := time.Now()
	ownKey := l13Key(t, elliptic.P256())
	signKey := ownKey
	if !signWithOwnKey {
		signKey = l13Key(t, elliptic.P256())
	}
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(9101), Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.Add(-2 * time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLen: -1}
	signer := &x509.Certificate{SerialNumber: big.NewInt(9102), Subject: pkix.Name{CommonName: issuerName}, PublicKey: &signKey.PublicKey}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, signer, &ownKey.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := l13Key(t, elliptic.P256())
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(9103), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, root, &leafKey.PublicKey, ownKey)
	if err != nil {
		t.Fatal(err)
	}
	pol := MaaKeyPolicy{ChainRootSpkiSha256: []string{l2fSpkiHex(root)}}
	return EvaluateMaaJwks(l2fJwks(leafDER, rootDER), l2fIss, &pol, now.UnixMilli())
}

func TestP6xMaaChainRootMustBeSelfSignedByNameAndSignature(t *testing.T) {
	const want = "chain does not end in a self-signed root"
	for name, ev := range map[string]MaaJwksEvaluation{
		"issuer name equals subject, signed by another key": p6xForgedRootEval(t, "Root", false),
		"signed by its own key, issuer name differs":        p6xForgedRootEval(t, "Other", true),
	} {
		if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != want {
			t.Errorf("%s: %+v", name, ev)
		}
	}
	if ev := p6xForgedRootEval(t, "Root", true); len(ev.Accepted) != 1 {
		t.Errorf("a genuine self-signed root is accepted: %+v", ev)
	}
}

func TestP6xMaaSafeIntFloatBoundary(t *testing.T) {
	if n, ok := maaSafeInt(float64(maaMaxSafeInt)); !ok || n != maaMaxSafeInt {
		t.Errorf("the largest safe float: %d %v", n, ok)
	}
	if n, ok := maaSafeInt(-float64(maaMaxSafeInt)); !ok || n != -maaMaxSafeInt {
		t.Errorf("the smallest safe float: %d %v", n, ok)
	}
	if n, ok := maaSafeInt(float64(maaMaxSafeInt) + 1); ok || n != 0 {
		t.Errorf("2^53 is unsafe: %d %v", n, ok)
	}
}

func p6xPriorState(t *testing.T, now int64) MaaKeyStateStore {
	t.Helper()
	store := CreateMemoryMaaKeyStateStore()
	err := store.Set(l2fIss, MaaKeyState{V: 1, Issuer: l2fIss, FetchedAtMs: now - 7_200_000, Anchors: []MaaAnchorRecord{{
		Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: now - 10_000_000, NotAfterMs: now + 10_000_000_000, FirstSeenMs: now - 10_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestP6xMaaFreshCacheAtTheExactFetchTime(t *testing.T) {
	store := CreateMemoryMaaKeyStateStore()
	const fetched = int64(10_000_000)
	err := store.Set(l2fIss, MaaKeyState{V: 1, Issuer: l2fIss, FetchedAtMs: fetched, Anchors: []MaaAnchorRecord{{
		Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: 1_000_000, NotAfterMs: 1_000_000_000_000, FirstSeenMs: 1_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	tr := l2fTrustOf(t, MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true}, store,
		func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") })
	if r := tr.GetTrustAnchors(l2fIss, fetched, nil); !r.Ok || r.Source != "cache" {
		t.Fatalf("a cache fetched this very millisecond is fresh: %+v", r)
	}
}

func TestP6xMaaBuiltinPinApprovesARotatedKey(t *testing.T) {
	now := time.Now().UnixMilli()
	ders, spkis := n6vSelfSignedSet(t, 1)
	ed := l2gEd(t)
	src := &BuiltinMaaPinsSource{IssuerKeys: l2gKeys(ed), Manifest: l2gManifest(t, now, ed,
		l2gEntry("maa-signing-spki", spkis[0], l2fIss),
		l2gEntry("maa-chain-root-spki", strings.Repeat("c", 64), "root"),
		l2gEntry("maa-chain-intermediate-spki", strings.Repeat("d", 64), "mid"),
		l2gEntry("attest-corroboration", strings.Repeat("b", 64), "vantages=3;method=test"))}
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, BuiltinPinsSource: src}
	r := l2fTrustOf(t, pol, p6xPriorState(t, now), n6vManyKeysFetch(ders)).GetTrustAnchors(l2fIss, now, nil)
	if !r.Ok || r.Source != "fetched" || !reflect.DeepEqual(r.RootSpkiSha256, spkis) {
		t.Fatalf("a key the release pinned needs no overlap with the previous set: %+v", r)
	}
}

func TestP6xMaaNewKeysBeyondTheCapAreCounted(t *testing.T) {
	now := time.Now().UnixMilli()
	ders, _ := n6vSelfSignedSet(t, 3)
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true}
	r := l2fTrustOf(t, pol, p6xPriorState(t, now), n6vManyKeysFetch(ders)).GetTrustAnchors(l2fIss, now, nil)
	if r.Ok || r.Code != MaaTooManyNewKeys {
		t.Fatalf("three unapproved new keys exceed maxNewKeysPerFetch: %+v", r)
	}
}

func TestP6xMaaCorroborateGates(t *testing.T) {
	r := CorroborateMaaKeySets(nil, 2, l2fIss, maaMaxSafeInt+1, nil)
	if r.Ok || r.Code != "malformed" || r.Reason != "issuer/nowMs invalid" {
		t.Fatalf("an unsafe clock: %+v", r)
	}
	der, now := l2fSelfNow(t)
	jw := l2fJwks(der)
	obs := []MaaVantageObservation{{Vantage: "b", Issuer: l2fIss, Jwks: jw}, {Vantage: "a", Issuer: l2fIss, Jwks: jw}}
	r = CorroborateMaaKeySets(obs, 2, l2fIss, now, nil)
	if !r.Ok || r.K != 2 || r.Issuer != l2fIss || !reflect.DeepEqual(r.Vantages, []string{"a", "b"}) || len(r.Spkis) != 1 {
		t.Fatalf("two vantages that saw the same key set agree: %+v", r)
	}
}

func TestP6xMaaPanicsInTheCalleesAreContained(t *testing.T) {
	oldKey, oldJwks := maaEvaluateKeyFn, maaEvaluateJwksFn
	defer func() { maaEvaluateKeyFn, maaEvaluateJwksFn = oldKey, oldJwks }()
	maaEvaluateKeyFn = func(MaaJwk, string, *MaaKeyPolicy, int64, int64, int64, map[string]bool, map[string]bool, map[string]MaaAnchorRecord) (*MaaAnchorRecord, error) {
		panic("boom")
	}
	kid := "k"
	ev := EvaluateMaaJwks(&MaaJwks{Keys: []MaaJwk{{Kid: &kid, X5c: []string{"AAAA"}}}}, l2fIss, &MaaKeyPolicy{}, 1000)
	if len(ev.Accepted) != 0 || !reflect.DeepEqual(ev.Rejected, []MaaRejectedKey{{"k", "boom"}}) {
		t.Fatalf("%+v", ev)
	}
	maaEvaluateJwksFn = func(*MaaJwks, string, *MaaKeyPolicy, int64) MaaJwksEvaluation { panic("kaput") }
	r := CorroborateMaaKeySets([]MaaVantageObservation{{Vantage: "a", Issuer: l2fIss, Jwks: &MaaJwks{}}}, 2, l2fIss, 1000, nil)
	if r.Ok || r.Code != "malformed" || r.Reason != "kaput" {
		t.Fatalf("%+v", r)
	}
}
