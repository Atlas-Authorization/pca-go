package pca

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestP5xPcaStateRacyUnpairedRacerWaitsTheFullPairWait(t *testing.T) {
	s := newPcaStateRacyForTest()
	start := time.Now()
	s.meet("k")
	if el := time.Since(start); el < 2*time.Second {
		t.Fatalf("an unpaired racer gave up after %v, want the full 2s pair wait", el)
	}
}

func TestP5xPcaStateRacyPartnerWakesTheFirstRacerAtOnce(t *testing.T) {
	s := newPcaStateRacyForTest()
	done := make(chan struct{})
	go func() { s.meet("k"); close(done) }()
	for s.pendingFor("k") == nil {
		runtime.Gosched()
	}
	s.meet("k") // the partner
	if p := s.pendingFor("k"); p != nil {
		t.Fatal("a paired racer was left registered as waiting")
	}
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("the partner did not wake the first racer (it only gave up after its timeout)")
	}
}

func TestP5xPcaStateRacyFreshKeyAdmitsCounterZero(t *testing.T) {
	s := newPcaStateRacyForTest()
	s.HoldClaim("z")
	r, err := s.Claim("z", 0)
	if err != nil || !r.OK || r.LastCounter != nil {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestP5xPcaStateLoadAdapterErrors(t *testing.T) {
	_, err := PcaStateLoadAdapter("builtin:nope", nil)
	want := "unknown built-in pca-state adapter 'nope' (known: bad-read-then-write-claim, bad-unshared, bad-volatile, durable-file, in-memory)"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	_, err = PcaStateLoadAdapter("p5p-never-registered", nil)
	if err == nil || err.Error() != "p5p-never-registered: no pca-state adapter registered under this name (PcaStateRegisterAdapter)" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xPcaStateLoadAdapterReleasesTheRegistryLock(t *testing.T) {
	f := func(map[string]string) (PcaStateAdapter, error) { return PcaStateInMemoryAdapter(), nil }
	k12xWithin(t, "load then register", func() {
		PcaStateRegisterAdapter("p5p-a", f)
		_, _ = PcaStateLoadAdapter("p5p-a", nil)
		_, _ = PcaStateLoadAdapter("p5p-a", nil)
		PcaStateRegisterAdapter("p5p-b", f)
	})
}

// p5pWorkerFiles writes a worker config (and its fixture) for one race of counter 1.
func p5pWorkerFiles(t *testing.T) (cfgPath, outPath string) {
	t.Helper()
	dir := t.TempDir()
	fx, err := makePcaStateFixture(3)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := json.Marshal(fx)
	if err != nil {
		t.Fatal(err)
	}
	fxFile := filepath.Join(dir, "fx.json")
	if err := os.WriteFile(fxFile, fb, 0o600); err != nil {
		t.Fatal(err)
	}
	outPath = filepath.Join(dir, "out.jsonl")
	cb, err := json.Marshal(pcaStateWorkerCfg{Fixture: fxFile, Out: outPath, Mode: "race", Counter: 1, Rounds: 1, Copies: 1, Instances: 1})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, outPath
}

func p5pOpts(t *testing.T) string {
	b, err := json.Marshal(map[string]string{"dir": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestP5xPcaStateWorkerRunsAndReportsSuccess(t *testing.T) {
	cfg, out := p5pWorkerFiles(t)
	var errOut bytes.Buffer
	if code := pcaStateWorker([]string{PcaStateWorkerFlag, cfg, "builtin:durable-file", p5pOpts(t)}, &errOut); code != 0 || errOut.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errOut.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var line pcaStateWorkerLine
	if err := json.Unmarshal(bytes.TrimSpace(raw), &line); err != nil || line.Counter != 1 || line.Admitted != 1 || line.Replays != 0 || line.Errors != 0 {
		t.Fatalf("worker line %q: %+v %v", raw, line, err)
	}
}

func TestP5xPcaStateWorkerRefusesBadArguments(t *testing.T) {
	cfg, _ := p5pWorkerFiles(t)
	good := []string{PcaStateWorkerFlag, cfg, "builtin:durable-file", p5pOpts(t)}
	cases := map[string][]string{
		"too few":    good[:3],
		"too many":   append(append([]string{}, good...), "x"),
		"bad json":   {good[0], good[1], good[2], "{"},
		"not an obj": {good[0], good[1], good[2], "[1]"},
	}
	for name, argv := range cases {
		var errOut bytes.Buffer
		if code := pcaStateWorker(argv, &errOut); code != 1 || errOut.String() != "pca-state worker: bad arguments\n" {
			t.Errorf("%s: code %d stderr %q", name, code, errOut.String())
		}
	}
}

func TestP5xPcaStateWorkerReportsFailures(t *testing.T) {
	cfg, _ := p5pWorkerFiles(t)
	var errOut bytes.Buffer
	if code := pcaStateWorker([]string{PcaStateWorkerFlag, cfg, "p5p-unknown", "{}"}, &errOut); code != 1 ||
		errOut.String() != "pca-state worker failed: p5p-unknown: no pca-state adapter registered under this name (PcaStateRegisterAdapter)\n" {
		t.Fatalf("unknown adapter: code %d stderr %q", code, errOut.String())
	}
	errOut.Reset()
	missing := filepath.Join(t.TempDir(), "no-such-config.json")
	if code := pcaStateWorker([]string{PcaStateWorkerFlag, missing, "builtin:durable-file", p5pOpts(t)}, &errOut); code != 1 ||
		!strings.HasPrefix(errOut.String(), "pca-state worker failed: ") || !strings.Contains(errOut.String(), missing) || !strings.HasSuffix(errOut.String(), "\n") {
		t.Fatalf("missing config: code %d stderr %q", code, errOut.String())
	}
}

func TestP5xPcaStateCliMainOwnsAndRemovesTheDurableDirectory(t *testing.T) {
	var out, errOut bytes.Buffer
	code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:durable-file", PcaStateTests: []string{"claim-burst"}}, &out, &errOut)
	if code != 0 {
		t.Fatalf("code %d, out %q err %q", code, out.String(), errOut.String())
	}
	m := regexp.MustCompile(`\(([^)]*pcasc-pstate-durable-[^)]*)\)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no durable directory in the report: %q", out.String())
	}
	if _, err := os.Stat(m[1]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the directory made for the run was left behind: %v", err)
	}
}

func TestP5xPcaStateCliMainReportsUnloadableAdapters(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	var out, errOut bytes.Buffer
	if code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:durable-file"}, &out, &errOut); code != 2 || !strings.HasPrefix(errOut.String(), "cannot load adapter: ") {
		t.Fatalf("no temporary directory: code %d stderr %q", code, errOut.String())
	}
	errOut.Reset()
	if code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:nope"}, &out, &errOut); code != 2 ||
		!strings.HasPrefix(errOut.String(), "cannot load adapter: unknown built-in pca-state adapter 'nope' (known: ") {
		t.Fatalf("unknown adapter: code %d stderr %q", code, errOut.String())
	}
}

// The child processes of the run write to this process's stderr, so a failing child is visible.
func TestP5xPcaStateCliMainForwardsChildStderr(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	captured := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); captured <- string(b) }()
	old := os.Stderr
	os.Stderr = w
	var out, errOut bytes.Buffer
	pcaStateCliMain(StoreCliArgs{Adapter: "builtin:durable-file", PcaStateTests: []string{"processes"}}, &out, &errOut)
	os.Stderr = old
	w.Close()
	select {
	case got := <-captured:
		if !strings.Contains(got, "pca-state-worker") {
			t.Fatalf("the children's stderr was not forwarded: %q", got)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the captured stderr never closed")
	}
}
