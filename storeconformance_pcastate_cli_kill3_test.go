package pca

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"
)

// k12xWithin fails the test if f does not return in time (a lock that was never released would hang it).
func k12xWithin(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return: a lock was left held", what)
	}
}

// An unpaired racer gives up after the pair wait, takes its own registration back and leaves the lock free.
func TestK12xPcaStateRacyUnpairedRacerCleansUp(t *testing.T) {
	s := newPcaStateRacyForTest()
	k12xWithin(t, "meet", func() { s.meet("k") })
	k12xWithin(t, "pendingFor", func() {
		if s.pendingFor("k") != nil {
			t.Error("a racer that gave up left its registration behind")
		}
	})
}

// A racer that gave up must not remove the registration of a later racer that took the key.
func TestK12xPcaStateRacyTimeoutKeepsOthersRegistration(t *testing.T) {
	s := newPcaStateRacyForTest()
	done := make(chan struct{})
	go func() { s.meet("k"); close(done) }()
	for s.pendingFor("k") == nil {
		runtime.Gosched()
	}
	other := make(chan struct{})
	s.mu.Lock()
	s.pending["k"] = other
	s.mu.Unlock()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the racer never gave up")
	}
	var got chan struct{}
	k12xWithin(t, "pendingFor", func() { got = s.pendingFor("k") })
	if got != other {
		t.Fatal("the timed-out racer removed another racer's registration")
	}
}

// The volatile adapter hands out a store whose claims a restart forgets, and its lock is released after every call.
func TestK12xPcaStateVolatileRestartForgetsClaims(t *testing.T) {
	a := PcaStateVolatileAdapter()
	r, ok := a.(StoreRestarter)
	if !ok {
		t.Fatal("the volatile adapter must be restartable")
	}
	k12xWithin(t, "volatile adapter", func() {
		st, err := a.Open()
		if err != nil {
			t.Error(err)
			return
		}
		if c, _ := st.Claim("k", 3); !c.OK {
			t.Error("first claim refused")
		}
		st2, _ := a.Open()
		if c, _ := st2.Claim("k", 3); c.OK {
			t.Error("the same store must remember the claim")
		}
		if err := r.Restart(); err != nil {
			t.Error(err)
		}
		if err := r.Restart(); err != nil {
			t.Error(err)
		}
		st3, _ := a.Open()
		if c, _ := st3.Claim("k", 3); !c.OK {
			t.Error("a restart must forget every claim")
		}
	})
}

func TestK12xPcaStateRegisterAdapterReleasesItsLock(t *testing.T) {
	f := func(map[string]string) (PcaStateAdapter, error) { return PcaStateInMemoryAdapter(), nil }
	k12xWithin(t, "register", func() {
		PcaStateRegisterAdapter("k12x-a", f)
		PcaStateRegisterAdapter("k12x-b", f)
	})
	if _, err := PcaStateLoadAdapter("k12x-b", nil); err != nil {
		t.Fatal(err)
	}
}

// Without --json the report is the text report, not JSON.
func TestK12xPcaStateCliMainTextReportByDefault(t *testing.T) {
	var out, errOut bytes.Buffer
	code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:in-memory", PcaStateTests: []string{"claim-burst"}}, &out, &errOut)
	if code != 0 || json.Valid(out.Bytes()) || strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
		t.Fatalf("code %d, out %q err %q", code, out.String(), errOut.String())
	}
	out.Reset()
	code = pcaStateCliMain(StoreCliArgs{Adapter: "builtin:in-memory", JSON: true, PcaStateTests: []string{"claim-burst"}}, &out, &errOut)
	if code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("code %d, out %q", code, out.String())
	}
}
