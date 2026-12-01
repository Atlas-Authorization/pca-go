package pca

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestN6zPcaStateRefRestart(t *testing.T) {
	if err := (&pcaStateRef{}).Restart(); err != nil {
		t.Fatalf("an adapter without a restart func must report nil: %v", err)
	}
	n := 0
	a := &pcaStateRef{restart: func() error { n++; return errors.New("restart failed") }}
	if err := a.Restart(); err == nil || err.Error() != "restart failed" || n != 1 {
		t.Fatalf("restart ran %d times, err %v", n, err)
	}
}

func TestN6zDurableFileAdapterErrors(t *testing.T) {
	// no temporary directory can be made: the error is reported and no adapter returned
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if a, err := PcaStateDurableFileAdapter(""); err == nil || a != nil {
		t.Fatalf("adapter %v, err %v", a, err)
	}
	// a directory that cannot be opened makes Open fail
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := PcaStateDurableFileAdapter(filepath.Join(file, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if st, err := a.Open(); err == nil {
		t.Fatalf("opened a store under a regular file: %v", st)
	}
}

// ReleaseClaim: the released claimer is not waited for exactly once, and the hold is gone afterwards.
func TestN6zPcaStateRacyReleaseClaim(t *testing.T) {
	s := newPcaStateRacyForTest()
	s.HoldClaim("k")
	s.ReleaseClaim("k")
	done := make(chan struct{})
	go func() { s.meet("k"); close(done) }()
loop1:
	for {
		select {
		case <-done:
			break loop1
		default:
		}
		if s.pendingFor("k") != nil {
			t.Fatal("the racer released from the hold waited for a partner")
		}
		runtime.Gosched()
	}
	// the single free pass is used up and the hold is gone: the next racer waits
	done2 := make(chan struct{})
	go func() { s.meet("k"); close(done2) }()
	for s.pendingFor("k") == nil {
		select {
		case <-done2:
			t.Fatal("a second racer after the release did not wait for a partner")
		default:
		}
		runtime.Gosched()
	}
	s.meet("k") // the partner
	<-done2
}

func TestN6zPcaStateLoadAdapterOptionsAndRegistry(t *testing.T) {
	var seen map[string]string
	called := false
	PcaStateRegisterAdapter("n6z-opts", func(o map[string]string) (PcaStateAdapter, error) {
		seen, called = o, true
		return PcaStateInMemoryAdapter(), nil
	})
	if _, err := PcaStateLoadAdapter("n6z-opts", nil); err != nil || !called || seen == nil {
		t.Fatalf("nil options must reach the factory as an empty map: called %v seen %v err %v", called, seen, err)
	}
	if _, err := PcaStateLoadAdapter("n6z-opts", map[string]string{"a": "b"}); err != nil || seen["a"] != "b" {
		t.Fatalf("given options must reach the factory unchanged: %v %v", seen, err)
	}
}

type n6zTeardownAdapter struct {
	PcaStateAdapter
	torn int
}

func (a *n6zTeardownAdapter) Teardown() error { a.torn++; return nil }

// A teardown-capable adapter is torn down once the run ends; an adapter that is not a restarter runs without a Restart.
func TestN6zPcaStateCliMainTearsDown(t *testing.T) {
	td := &n6zTeardownAdapter{PcaStateAdapter: PcaStateInMemoryAdapter()}
	PcaStateRegisterAdapter("n6z-td", func(map[string]string) (PcaStateAdapter, error) { return td, nil })
	var out, errOut bytes.Buffer
	code := pcaStateCliMain(StoreCliArgs{Adapter: "n6z-td", PcaStateTests: []string{"claim-burst"}}, &out, &errOut)
	if code != 0 || td.torn != 1 {
		t.Fatalf("code %d, torn down %d times, out %q err %q", code, td.torn, out.String(), errOut.String())
	}
}

// The command hands the process checks a Worker: the check is run (the children cannot be the test binary, so it fails) and not skipped.
func TestN6zPcaStateCliMainSuppliesWorker(t *testing.T) {
	var out, errOut bytes.Buffer
	code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:durable-file", PcaStateTests: []string{"processes"}}, &out, &errOut)
	if strings.Contains(out.String(), "needs Worker") || code == 2 {
		t.Fatalf("code %d, out %q", code, out.String())
	}
}
