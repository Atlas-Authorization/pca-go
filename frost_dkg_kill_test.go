package pca

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// dkgKillParties runs round 1 for n parties with fixed coefficients and returns the states and packages.
func dkgKillParties(t *testing.T, th, n int, sid []byte) ([]*DkgParticipantState, []DkgRound1Package) {
	t.Helper()
	states := make([]*DkgParticipantState, n)
	pkgs := make([]DkgRound1Package, n)
	for i := 0; i < n; i++ {
		coeffs := make([][]byte, th)
		for j := range coeffs {
			coeffs[j] = bytes.Repeat([]byte{byte(10*(i+1) + j + 1)}, 32)
		}
		r, err := DkgRound1(int64(i+1), th, n, sid, DkgRound1Opts{Coefficients: coeffs, PopNonce: bytes.Repeat([]byte{byte(100 + i)}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		states[i], pkgs[i] = r.State, r.Package
	}
	return states, pkgs
}

// dkgKillInbox is what party `to` receives from every other party.
func dkgKillInbox(t *testing.T, states []*DkgParticipantState, pkgs []DkgRound1Package, to int64) []DkgReceivedShare {
	t.Helper()
	var out []DkgReceivedShare
	for _, st := range states {
		if st.Identifier == to {
			continue
		}
		sh, err := DkgRound2(st, pkgs)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sh {
			if s.To == to {
				out = append(out, DkgReceivedShare{From: s.From, SessionID: s.SessionID, Share: s.Share, Sig: s.Sig})
			}
		}
	}
	return out
}

func dkgKillBasePoint() []byte { return frostBase(frostIDScalar(1)).Bytes() }

func TestDkgKillRandFailureIsReported(t *testing.T) {
	old := frostNetRand
	frostNetRand = func() ([]byte, error) { return nil, errors.New("no entropy") }
	defer func() { frostNetRand = old }()
	if _, err := dkgRandScalar(); err == nil {
		t.Fatal("a failed entropy read was ignored")
	}
}

func TestDkgKillVSSRefusesUndecodableCommitment(t *testing.T) {
	_, want := Unb64u("!!!")
	_, err := dkgVSS(frostIDScalar(1), []string{"!!!"}, 1)
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("%v want %v", err, want)
	}
	if ok, err := dkgVSS(frostIDScalar(0), nil, 1); ok || err != nil {
		t.Fatalf("no commitments: %v %v", ok, err)
	}
}

func TestDkgKillShareSigRefusals(t *testing.T) {
	cv, err := dkgCommitVecOf([]string{B64u(dkgKillBasePoint())})
	if err != nil {
		t.Fatal(err)
	}
	// a non-canonical s (>= the group order) is a bad signature, not a crash
	bad := append(dkgKillBasePoint(), bytes.Repeat([]byte{0xff}, 32)...)
	if dkgVerifyShareSig(B64u(bad), []byte("s"), 1, 2, []byte{1}, cv) {
		t.Fatal("non-canonical s accepted")
	}
	// a package whose commitments do not decode refuses cleanly
	good := append(dkgKillBasePoint(), frostIDScalar(1).Bytes()...)
	if dkgVerifyShareSigAgainstPackage(B64u(good), []byte("s"), 1, 2, []byte{1}, DkgRound1Package{CoefficientCommitments: []string{"!!!"}}) {
		t.Fatal("undecodable commitments accepted")
	}
}

func TestDkgKillSignShareNeedsPolynomial(t *testing.T) {
	pkg := DkgRound1Package{CoefficientCommitments: []string{B64u(dkgKillBasePoint())}}
	for name, coeffs := range map[string][][]byte{"empty": {}, "oversize": {make([]byte, 65)}} {
		st := &DkgParticipantState{Identifier: 1, T: 1, N: 1, SessionID: []byte("s"), Coefficients: coeffs, Package: pkg}
		_, err := DkgSignShare(st, 2, []byte{1})
		if err == nil || err.Error() != "dkgSignShare: no secret polynomial" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDkgKillRound1ParameterBounds(t *testing.T) {
	for _, c := range [][2]int{{3, 2}, {0, 1}, {0, 0}} {
		_, err := DkgRound1(1, c[0], c[1], []byte("s"), DkgRound1Opts{})
		if err == nil || !strings.Contains(err.Error(), "need 1 <= t <= n") {
			t.Errorf("t=%d n=%d: %v", c[0], c[1], err)
		}
	}
}

func TestDkgKillRebutSurfacesSigningFailure(t *testing.T) {
	st := &DkgParticipantState{Identifier: 2, T: 1, N: 2, SessionID: []byte("s"), Coefficients: [][]byte{bytes.Repeat([]byte{3}, 32)}}
	c := DkgComplaint{Accused: 2, Accuser: 1, SessionID: B64u([]byte("s"))}
	if _, err := DkgRebut(2, c, st); err == nil || !strings.Contains(err.Error(), "empty commitment vector") {
		t.Fatalf("%v", err)
	}
}

func TestDkgKillResolveBlameMalformedRebuttal(t *testing.T) {
	sid := []byte("blame-session")
	states, pkgs := dkgKillParties(t, 2, 2, sid)
	c := DkgComplaint{Accused: 1, Accuser: 2, SessionID: B64u(sid), RevealedShare: B64u([]byte{1})}
	// an undecodable presented share is the accuser's fault
	reb := &DkgRebuttal{Accused: 1, Accuser: 2, SessionID: B64u(sid), PresentedShare: "!!!"}
	got := DkgResolveBlame(c, reb, pkgs)
	if got.Guilty != 2 || got.Reason != "malformed complaint — inadmissible" {
		t.Fatalf("%+v", got)
	}
	// a validly signed but non-canonical presented share is malformed too
	big := bytes.Repeat([]byte{0xff}, 32)
	sig, err := DkgSignShare(states[0], 2, big)
	if err != nil {
		t.Fatal(err)
	}
	reb = &DkgRebuttal{Accused: 1, Accuser: 2, SessionID: B64u(sid), PresentedShare: B64u(big), ShareSig: sig}
	got = DkgResolveBlame(c, reb, pkgs)
	if got.Guilty != 2 || got.Reason != "malformed complaint — inadmissible" {
		t.Fatalf("%+v", got)
	}
}

func TestDkgKillEchoesSkipNonQualifiedAndOrderReasons(t *testing.T) {
	sid := []byte("echo-session")
	s := B64u(sid)
	e1, e2 := DkgEcho{1, s, "d"}, DkgEcho{2, s, "d"}
	out := DkgCheckEchoes([]int64{1, 2}, []DkgEcho{{9, "other", "x"}, e1, e2}, sid)
	if !out.Agreed || out.Digest != "d" {
		t.Fatalf("%+v", out)
	}
}

func TestDkgKillFinalizeRefusals(t *testing.T) {
	sid := []byte("finalize-session")
	states, pkgs := dkgKillParties(t, 2, 3, sid)
	recv := dkgKillInbox(t, states, pkgs, 1)
	if _, err := DkgFinalize(1, states[0], recv, pkgs, nil, nil); err != nil {
		t.Fatal(err)
	}
	// echo order: the lowest qualified id is reported first
	_, err := DkgFinalize(1, states[0], recv, pkgs, nil, &DkgAgreement{Echoes: []DkgEcho{{2, B64u(sid), "d"}}})
	if err == nil || !strings.Contains(err.Error(), "missing echo from qualified participant 1") {
		t.Fatalf("%v", err)
	}
	// a missing share of a qualified peer
	_, err = DkgFinalize(1, states[0], recv[:1], pkgs, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "missing received share from qualified participant 3") {
		t.Fatalf("%v", err)
	}
	// a 64-byte share is within range: it fails the final consistency check, not the length check
	long := append([]DkgReceivedShare{}, recv...)
	long[1].Share = bytes.Repeat([]byte{1}, 64)
	_, err = DkgFinalize(1, states[0], long, pkgs, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("%v", err)
	}
	// an undecodable commitment surfaces the decoding error
	cp := append([]DkgRound1Package{}, pkgs...)
	cc := append([]string{}, cp[2].CoefficientCommitments...)
	cc[0] = "!!!"
	cp[2].CoefficientCommitments = cc
	_, want := Unb64u("!!!")
	_, err = DkgFinalize(1, states[0], recv, cp, nil, nil)
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("%v want %v", err, want)
	}
}

func TestDkgKillSimulateRefusals(t *testing.T) {
	for _, c := range [][2]int{{0, 3}, {3, 2}} {
		_, err := FrostDkgSimulate(c[0], c[1], DkgSimulateOpts{})
		if err == nil || !strings.Contains(err.Error(), "frostDkgSimulate: need 1 <= t <= n") {
			t.Errorf("t=%d n=%d: %v", c[0], c[1], err)
		}
	}
	_, err := FrostDkgSimulate(2, 3, DkgSimulateOpts{Identifiers: []int64{1, 2}})
	if err == nil || !strings.Contains(err.Error(), "identifiers.length must equal n") {
		t.Fatalf("%v", err)
	}
	_, err = FrostDkgSimulate(3, 3, DkgSimulateOpts{Cheaters: []int64{1}, SessionID: []byte("cheat-session")})
	if err == nil || !strings.Contains(err.Error(), "frostDkgSimulate: only 2 qualified") {
		t.Fatalf("%v", err)
	}
	opts := DkgSimulateOpts{SessionID: []byte("equivocation-session")}
	if _, err := FrostDkgSimulate(1, 1, opts); err != nil {
		t.Fatal(err)
	}
	opts.EquivocateEchoFor = 1
	if _, err := FrostDkgSimulate(1, 1, opts); err == nil {
		t.Fatal("an echo over a different transcript view was accepted")
	}
}
