package pca

import (
	"errors"
	"math"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

type p8xProvider struct {
	id   string
	resp func(challenge []byte) ([]byte, error)
}

func (p p8xProvider) ID() string                        { return p.id }
func (p p8xProvider) Response(c []byte) ([]byte, error) { return p.resp(c) }

var errP8xBoom = errors.New("p8x boom")

func TestP8xFuzzyEnrollPropagatesRandomnessFailures(t *testing.T) {
	bits := make([]byte, 15)
	params := FuzzyExtractorParams{Rep: 5, MessageBits: 3}
	for failAt := 1; failAt <= 2; failAt++ {
		calls := 0
		key, _, err := FuzzyEnroll(bits, params, func(n int) ([]byte, error) {
			calls++
			if calls == failAt {
				return nil, errP8xBoom
			}
			return fill(n, 0x5a), nil
		})
		if err != errP8xBoom || key != nil {
			t.Fatalf("call %d failing: %v %v", failAt, key, err)
		}
	}
}

func TestP8xFuzzyEnrollRefusesZeroMessageBits(t *testing.T) {
	key, _, err := FuzzyEnroll(nil, FuzzyExtractorParams{Rep: 3, MessageBits: 0}, pufTestRandom)
	if err == nil || key != nil || err.Error() != "fuzzyEnroll: messageBits must be a positive integer" {
		t.Fatalf("%v %v", key, err)
	}
}

// A response whose bit count is not a multiple of eight round-trips: the packed sketch is ceil(n/8) bytes.
func TestP8xFuzzyReproduceOddBitCount(t *testing.T) {
	bits := []byte{1, 0, 1, 1, 0, 0, 1, 1, 0}
	key, helper, err := FuzzyEnroll(bits, FuzzyExtractorParams{Rep: 3, MessageBits: 3}, pufTestRandom)
	if err != nil {
		t.Fatal(err)
	}
	again, err := FuzzyReproduce(bits, helper)
	if err != nil || string(again) != string(key) {
		t.Fatalf("%v", err)
	}
}

func TestP8xPufSignerErrors(t *testing.T) {
	for _, alg := range []string{"ed25519", "ml-dsa-65", "ml-dsa-87"} {
		pub, opts, ed, err := pufSigner(alg, []byte{1, 2, 3})
		if err == nil || pub != "" || opts != nil || ed != nil {
			t.Fatalf("%s: %q %v %v %v", alg, pub, opts, ed, err)
		}
	}
	pub, opts, ed, err := pufSigner("rsa", fill(32, 1))
	if err == nil || pub != "" || opts != nil || ed != nil || !strings.Contains(err.Error(), "unsupported derived suite 'rsa'") {
		t.Fatalf("%q %v %v %v", pub, opts, ed, err)
	}
}

func TestP8xEnrollPufErrors(t *testing.T) {
	bad := p8xProvider{id: "bad", resp: func([]byte) ([]byte, error) { return nil, errP8xBoom }}
	o := EnrollPufOptions{FuzzyExtractorParams: FuzzyExtractorParams{Rep: 5, MessageBits: 32}, Alg: "ed25519", RandomBytes: pufTestRandom}
	if e, err := EnrollPuf(bad, []byte("c"), o); err != errP8xBoom || e != nil {
		t.Fatalf("provider failure: %v %v", e, err)
	}
	// an unsupported suite is refused before the provider is asked
	o.Alg = "rsa"
	if e, err := EnrollPuf(bad, []byte("c"), o); e != nil || err == nil || !strings.Contains(err.Error(), "unsupported derived suite 'rsa'") {
		t.Fatalf("suite: %v %v", e, err)
	}
	// a response of the wrong length fails the extractor
	o.Alg = "ed25519"
	short := NewSimulatedPuf("short", fill(16, 1), 64, nil)
	if e, err := EnrollPuf(short, []byte("c"), o); e != nil || err == nil || !strings.Contains(err.Error(), "response length 64 != rep*messageBits 160") {
		t.Fatalf("length: %v %v", e, err)
	}
}

func TestP8xAttestPropagatesProviderFailure(t *testing.T) {
	good := NewSimulatedPuf("dev-p8", fill(16, 4), 160, nil)
	enr, err := EnrollPuf(good, []byte("c"), EnrollPufOptions{FuzzyExtractorParams: FuzzyExtractorParams{Rep: 5, MessageBits: 32}, Alg: "ed25519", RandomBytes: pufTestRandom})
	if err != nil {
		t.Fatal(err)
	}
	bad := p8xProvider{id: "dev-p8", resp: func([]byte) ([]byte, error) { return nil, errP8xBoom }}
	att, err := CreatePufAttestor(bad, *enr)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := att.Attest(PufClaims{Measurement: "m", HolderPub: "h", GrantRef: "g", Nonce: "n", Epoch: 1}); err != errP8xBoom || st != nil {
		t.Fatalf("%v %v", st, err)
	}
}

func TestP8xHelperCommitmentAndStatementMessageErrors(t *testing.T) {
	if c, err := pufHelperCommitment(FuzzyExtractorHelper{Sketch: "\xed\xa0\x80", Salt: "s", Rep: 3, MessageBits: 1, N: 3}); err == nil || c != "" {
		t.Fatalf("%q %v", c, err)
	}
	if m, err := pufStatementMessage(map[string]any{"x": math.NaN()}); err == nil || m != nil {
		t.Fatalf("%v %v", m, err)
	}
}

func TestP8xVerifyHardwareRecoversAPanic(t *testing.T) {
	v, err := CreatePufVerifier(PufVerifierOptions{
		Policy:            PufPolicy{Measurements: []string{"m"}},
		ResolveEnrollment: func(string, map[string]any, map[string]any) (PufEnrollment, bool) { return PufEnrollment{}, false },
		ResolveEvidence:   func(map[string]any, map[string]any) map[string]any { panic("p8x panic") },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := v.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if r.OK || r.Reason != "puf verification error (fail closed): p8x panic" {
		t.Fatalf("%+v", r)
	}
}

func p8xNeedSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
}

func TestP8xDefaultRunnerCapturesOutputAndStatus(t *testing.T) {
	p8xNeedSh(t)
	r := DefaultTpmCommandRunner("sh", []string{"-c", "printf ok"})
	if r == nil || r.Status == nil || *r.Status != 0 || string(r.Stdout) != "ok" || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	r = DefaultTpmCommandRunner("sh", []string{"-c", "echo out; echo err >&2; exit 3"})
	if r == nil || r.Status == nil || *r.Status != 3 || string(r.Stdout) != "out\n" || r.Stderr != "err\n" || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	r = DefaultTpmCommandRunner("pca-p8x-no-such-tool", nil)
	if r == nil || r.Status != nil || !strings.HasPrefix(r.Error, "pca-p8x-no-such-tool: ") {
		t.Fatalf("%+v", r)
	}
}

func TestP8xDefaultRunnerOutputCap(t *testing.T) {
	p8xNeedSh(t)
	for _, n := range []string{"700000", "1048576"} {
		r := DefaultTpmCommandRunner("sh", []string{"-c", "head -c " + n + " /dev/zero"})
		if r == nil || r.Status == nil || *r.Status != 0 || r.Error != "" {
			t.Fatalf("%s: %+v", n, r)
		}
		want := map[string]int{"700000": 700000, "1048576": 1 << 20}[n]
		if len(r.Stdout) != want {
			t.Fatalf("%s: got %d bytes", n, len(r.Stdout))
		}
	}
	// SIGPIPE is ignored so the tool survives the closed pipe and the cap error is what Run reports
	r := DefaultTpmCommandRunner("sh", []string{"-c", "trap '' PIPE; head -c 1500000 /dev/zero 2>/dev/null; exit 0"})
	if r == nil || r.Status != nil || !strings.Contains(r.Error, "output exceeds the cap") || len(r.Stdout) > 1<<20 {
		t.Fatalf("%+v", r)
	}
}
