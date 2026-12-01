package pca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

const l2fIss = "https://x.attest.azure.net"

func l2fB64(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

func l2fJwks(ders ...[]byte) *MaaJwks {
	jk := MaaJwk{}
	for _, d := range ders {
		jk.X5c = append(jk.X5c, l2fB64(d))
	}
	return &MaaJwks{Keys: []MaaJwk{jk}}
}

func l2fSpkiHex(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// l2fSelfSigned is a P-256 self-signed cert named cn valid from nb to na.
func l2fSelfSigned(t *testing.T, cn string, nb, na time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestL2FMaaEvaluateValidityBoundaries(t *testing.T) {
	nb := time.Unix(1_800_000_000, 0)
	na := nb.Add(30 * 24 * time.Hour)
	jw := l2fJwks(l2fSelfSigned(t, l2fIss, nb, na))
	from, to := nb.UnixMilli(), na.UnixMilli()
	// the default tolerance is exactly 60 s on both sides
	ev := EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, from-60_000)
	if len(ev.Accepted) != 1 || len(ev.Rejected) != 0 {
		t.Fatalf("60 s before notBefore is inside the tolerance: %+v", ev)
	}
	if a := ev.Accepted[0]; a.Kind != "self-signed" || a.NotBeforeMs != from || a.NotAfterMs != to || len(a.Spki) != 64 {
		t.Errorf("record %+v", a)
	}
	ev = EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, from-60_001)
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "cert 0: not yet valid" {
		t.Errorf("61 s before notBefore is outside it: %+v", ev)
	}
	if ev = EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, to+60_000); len(ev.Accepted) != 1 {
		t.Errorf("60 s after notAfter is inside the tolerance: %+v", ev)
	}
	ev = EvaluateMaaJwks(jw, l2fIss, &MaaKeyPolicy{}, to+60_001)
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "cert 0: expired" {
		t.Errorf("61 s after notAfter is outside it: %+v", ev)
	}
}

func TestL2FMaaEvaluateUnparsableValidity(t *testing.T) {
	nb := time.Unix(1_800_000_000, 0)
	der := l2fSelfSigned(t, l2fIss, nb, nb.Add(time.Hour))
	at := bytes.Index(der, []byte(nb.UTC().Format("060102150405Z")))
	if at < 0 {
		t.Fatal("notBefore not found in the DER")
	}
	der[at] = 'X'
	ev := EvaluateMaaJwks(l2fJwks(der), l2fIss, &MaaKeyPolicy{}, nb.UnixMilli())
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "cert 0: unparsable validity" {
		t.Errorf("a validity that does not parse is refused: %+v", ev)
	}
}

func TestL2FMaaEvaluateKeyStrengthRefusals(t *testing.T) {
	nb := time.Unix(1_800_000_000, 0)
	// an Ed25519 key is readable but not allowed
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: l2fIss}, NotBefore: nb, NotAfter: nb.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ev := EvaluateMaaJwks(l2fJwks(der), l2fIss, &MaaKeyPolicy{}, nb.UnixMilli())
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "key type 'ed25519' not allowed" {
		t.Errorf("ed25519: %+v", ev)
	}
	// a key algorithm the reader does not know is an error, not silence
	der = l2fSelfSigned(t, l2fIss, nb, nb.Add(time.Hour))
	oid := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	at := bytes.Index(der, oid)
	if at < 0 {
		t.Fatal("key algorithm not found in the DER")
	}
	der[at+len(oid)-1] = 0x7f
	ev = EvaluateMaaJwks(l2fJwks(der), l2fIss, &MaaKeyPolicy{}, nb.UnixMilli())
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "error:1E08010C:DECODER routines::unsupported" {
		t.Errorf("unknown key algorithm: %+v", ev)
	}
}

func TestL2FMaaRsaExponent(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const want = "RSA public exponent must be odd, at least 3 and at most 32 bits"
	even := l2eCertOf(t, &rsa.PublicKey{N: k.N, E: 4})
	if s, err := maaKeyStrengthError(even); err != nil || s != want {
		t.Errorf("an even exponent: %q %v", s, err)
	}
	if s, err := maaKeyStrengthError(l2eCertOf(t, &rsa.PublicKey{N: k.N, E: 3})); err != nil || s != "" {
		t.Errorf("exponent 3 is the smallest allowed: %q %v", s, err)
	}
	if maaSafeVerify(&attCert{}, even) {
		t.Error("a signer with an even exponent verifies nothing")
	}
}

func TestL2FMaaMemoryStoreGet(t *testing.T) {
	s := CreateMemoryMaaKeyStateStore()
	if v, ok, err := s.Get(l2fIss); ok || v != nil || err != nil {
		t.Errorf("an issuer never stored: %v %v %v", v, ok, err)
	}
	if err := s.Set(l2fIss, MaaKeyState{V: 1, Issuer: l2fIss, Anchors: []MaaAnchorRecord{}}); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.Get(l2fIss); !ok || v == nil || err != nil {
		t.Errorf("a stored issuer: %v %v %v", v, ok, err)
	}
}

func TestL2FMaaBuild(t *testing.T) {
	res := maaBuild("fetched", []MaaAnchorRecord{{Spki: "b"}, {Spki: "a"}, {Spki: "b"}}, nil, nil, nil)
	if !res.Ok || strings.Join(res.RootSpkiSha256, ",") != "a,b" {
		t.Errorf("the anchor set is sorted and de-duplicated: %+v", res)
	}
	res = maaBuild("fetched", nil, nil, nil, nil)
	if res.Ok || res.Code != MaaNoValidKeys || res.Reason != "no unexpired, un-revoked signing keys remain" {
		t.Errorf("no anchors is a failure: %+v", res)
	}
}

type l2fStore struct {
	inner    *MemoryMaaKeyStateStore
	getErr   error
	setErr   error
	getPanic bool
}

func (s *l2fStore) Get(issuer string) (any, bool, error) {
	if s.getPanic {
		panic("boom")
	}
	if s.getErr != nil {
		return nil, false, s.getErr
	}
	return s.inner.Get(issuer)
}

func (s *l2fStore) Set(issuer string, st MaaKeyState) error {
	if s.setErr != nil {
		return s.setErr
	}
	return s.inner.Set(issuer, st)
}

func l2fFetchOf(ders ...[]byte) MaaFetch {
	var keys []string
	for _, d := range ders {
		keys = append(keys, `"`+l2fB64(d)+`"`)
	}
	body := []byte(`{"keys":[{"kid":"k1","kty":"EC","x5c":[` + strings.Join(keys, ",") + `]}]}`)
	return func(string, int64, int64) (MaaFetchResponse, error) {
		return MaaFetchResponse{Status: 200, ContentLength: -1, Body: body}, nil
	}
}

func l2fTrustOf(t *testing.T, p MaaKeyPolicy, store MaaKeyStateStore, fetch MaaFetch) *MaaKeyTrust {
	t.Helper()
	tr, err := NewMaaKeyTrust(MaaKeyTrustOptions{Policy: p, Store: store, Fetch: fetch})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func l2fSelfNow(t *testing.T) ([]byte, int64) {
	now := time.Now()
	return l2fSelfSigned(t, l2fIss, now.Add(-time.Hour), now.Add(30*24*time.Hour)), now.UnixMilli()
}

func TestL2FMaaTrustStoreFailures(t *testing.T) {
	der, now := l2fSelfNow(t)
	policy := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true}
	down := func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") }

	r := l2fTrustOf(t, policy, &l2fStore{inner: CreateMemoryMaaKeyStateStore(), getErr: errors.New("get failed")}, down).GetTrustAnchors(l2fIss, now, nil)
	if r.Ok || r.Code != MaaFetchFailed || r.Reason != "get failed" {
		t.Errorf("a store that cannot be read fails the call: %+v", r)
	}
	r = l2fTrustOf(t, policy, &l2fStore{inner: CreateMemoryMaaKeyStateStore(), getPanic: true}, down).GetTrustAnchors(l2fIss, now, nil)
	if r.Ok || r.Code != MaaFetchFailed || r.Reason != "boom" {
		t.Errorf("a panic is a failure, not a crash: %+v", r)
	}
	r = l2fTrustOf(t, policy, &l2fStore{inner: CreateMemoryMaaKeyStateStore(), setErr: errors.New("set failed")}, l2fFetchOf(der)).GetTrustAnchors(l2fIss, now, nil)
	if r.Ok || r.Code != MaaFetchFailed || r.Reason != "set failed" {
		t.Errorf("a state that cannot be saved fails the call: %+v", r)
	}
	mem := CreateMemoryMaaKeyStateStore()
	r = l2fTrustOf(t, policy, mem, l2fFetchOf(der)).GetTrustAnchors(l2fIss, now, nil)
	if !r.Ok || r.Source != "fetched" || len(r.RootSpkiSha256) != 1 || len(mem.Snapshot()[l2fIss].Anchors) != 1 {
		t.Errorf("a first fetch under trust-on-first-use: %+v", r)
	}
}

// The policy is copied: the caller editing its slices afterwards changes nothing the trust enforces.
func TestL2FMaaPolicyIsCopied(t *testing.T) {
	der, now := l2fSelfNow(t)
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	zeros := strings.Repeat("0", 64)
	p := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, InitialPins: map[string][]string{l2fIss: {l2fSpkiHex(c)}}}
	tr := l2fTrustOf(t, p, CreateMemoryMaaKeyStateStore(), l2fFetchOf(der))
	p.TrustedIssuers[0] = "https://evil.attest.azure.net"
	p.InitialPins[l2fIss][0] = zeros
	r := tr.GetTrustAnchors(l2fIss, now, nil)
	if !r.Ok || r.Source != "fetched" {
		t.Errorf("issuer and pins were copied when the trust was made: %+v", r)
	}
}

type l2fPki struct {
	root, mid *l13Ca
	leaf      []byte
}

// l2fChain is leaf <- (mid <-) root with the given leaf subject and extensions.
func l2fChain(t *testing.T, withMid bool, sub pkix.Name, exts []pkix.Extension, leafCA bool) *l2fPki {
	t.Helper()
	p := &l2fPki{root: l13MakeCa(t, "Root", l13Key(t, elliptic.P256()), nil, -1, l13Day())}
	issuer := p.root
	if withMid {
		p.mid = l13MakeCa(t, "Mid", l13Key(t, elliptic.P256()), p.root, -1, l13Day())
		issuer = p.mid
	}
	l13Serial++
	key := l13Key(t, elliptic.P256())
	tpl := &x509.Certificate{SerialNumber: big.NewInt(l13Serial), Subject: sub, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: leafCA, KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: exts}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer.cert, &key.PublicKey, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	p.leaf = der
	return p
}

func (p *l2fPki) x5c() [][]byte {
	out := [][]byte{p.leaf}
	if p.mid != nil {
		out = append(out, p.mid.der)
	}
	return append(out, p.root.der)
}

func (p *l2fPki) eval(t *testing.T, pol MaaKeyPolicy) MaaJwksEvaluation {
	t.Helper()
	pol.ChainRootSpkiSha256 = []string{l2fSpkiHex(p.root.cert)}
	return EvaluateMaaJwks(l2fJwks(p.x5c()...), l2fIss, &pol, time.Now().UnixMilli())
}

func TestL2FMaaChainAcceptedAndProfileRefusals(t *testing.T) {
	cn := pkix.Name{CommonName: "leaf"}
	ok := l2fChain(t, false, cn, nil, false)
	ev := ok.eval(t, MaaKeyPolicy{})
	if len(ev.Accepted) != 1 || len(ev.Rejected) != 0 || ev.Accepted[0].Kind != "chained-root" || ev.Accepted[0].Spki != l2fSpkiHex(ok.root.cert) {
		t.Fatalf("a leaf under a pinned root: %+v", ev)
	}
	crit := l2fChain(t, false, cn, []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}, false)
	ev = crit.eval(t, MaaKeyPolicy{})
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "chain profile: certificate at depth 0 has an unrecognised critical extension 1.2.3.4.5" {
		t.Errorf("an unrecognised critical extension: %+v", ev)
	}
	ca := l2fChain(t, false, cn, nil, true)
	ev = ca.eval(t, MaaKeyPolicy{})
	if len(ev.Accepted) != 0 || len(ev.Rejected) != 1 ||
		ev.Rejected[0].Reason != "chain profile: leaf certificate asserts BasicConstraints CA:TRUE (an end-entity must not be a CA)" {
		t.Errorf("a CA leaf: %+v", ev)
	}
}

func TestL2FMaaChainLeafCn(t *testing.T) {
	with := l2fChain(t, false, pkix.Name{CommonName: "leaf"}, nil, false)
	if ev := with.eval(t, MaaKeyPolicy{ChainLeafCn: []string{"leaf"}}); len(ev.Accepted) != 1 {
		t.Errorf("an allowed leaf CN: %+v", ev)
	}
	if ev := with.eval(t, MaaKeyPolicy{ChainLeafCn: []string{"other"}}); len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "chained leaf CN not allowed" {
		t.Errorf("another leaf CN: %+v", ev)
	}
	// a leaf with no CN at all is not the empty CN
	without := l2fChain(t, false, pkix.Name{Organization: []string{"o"}}, nil, false)
	if ev := without.eval(t, MaaKeyPolicy{ChainLeafCn: []string{""}}); len(ev.Accepted) != 0 || len(ev.Rejected) != 1 || ev.Rejected[0].Reason != "chained leaf CN not allowed" {
		t.Errorf("no CN is not the empty string: %+v", ev)
	}
}

// The chain pins are copied too: editing the caller's slices after the trust was made must not unpin the root or the intermediate.
func TestL2FMaaChainPinsAreCopied(t *testing.T) {
	p := l2fChain(t, true, pkix.Name{CommonName: "leaf"}, nil, false)
	zeros := strings.Repeat("0", 64)
	pol := MaaKeyPolicy{TrustedIssuers: []string{l2fIss}, DisableBuiltinPins: true, AllowTrustOnFirstUse: true,
		ChainRootSpkiSha256: []string{l2fSpkiHex(p.root.cert)}, ChainIntermediateSpkiSha256: []string{l2fSpkiHex(p.mid.cert)}}
	tr := l2fTrustOf(t, pol, CreateMemoryMaaKeyStateStore(), l2fFetchOf(p.x5c()...))
	pol.ChainRootSpkiSha256[0] = zeros
	pol.ChainIntermediateSpkiSha256[0] = zeros
	r := tr.GetTrustAnchors(l2fIss, time.Now().UnixMilli(), nil)
	if !r.Ok || len(r.Anchors) != 1 || r.Anchors[0].Kind != "chained-intermediate" || r.Anchors[0].Spki != l2fSpkiHex(p.mid.cert) {
		t.Errorf("the root and the intermediate stay pinned: %+v", r)
	}
	if fmt.Sprint(r.RootSpkiSha256) != "["+l2fSpkiHex(p.mid.cert)+"]" {
		t.Errorf("anchor set %v", r.RootSpkiSha256)
	}
}
