package pca

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
)

func newPcaStateRacyForTest() *pcaStateRacy {
	return &pcaStateRacy{m: map[string]int64{}, pending: map[string]chan struct{}{}, held: map[string]int{}, solo: map[string]int{}}
}

func (s *pcaStateRacy) pendingFor(key string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending[key]
}

// An explicit directory is used as given; an empty one becomes a fresh temporary directory.
func TestPcaStateDurableFileAdapterDirectory(t *testing.T) {
	dir := t.TempDir()
	a, err := PcaStateDurableFileAdapter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(a.Name(), "("+dir+")") {
		t.Fatalf("the given dir was replaced: %q", a.Name())
	}
	b, err := PcaStateDurableFileAdapter("")
	if err != nil {
		t.Fatal(err)
	}
	n := b.Name()
	i := strings.LastIndex(n, "(")
	made := n[i+1 : len(n)-1]
	defer os.RemoveAll(made)
	if made == "" || !strings.Contains(made, "pcasc-pstate-durable-") {
		t.Fatalf("no temporary dir: %q", n)
	}
	if st, err := os.Stat(made); err != nil || !st.IsDir() {
		t.Fatalf("temporary dir missing: %v", err)
	}
}

// A claimer the harness withholds does not wait for a partner.
func TestPcaStateRacyHeldClaimerDoesNotWait(t *testing.T) {
	s := newPcaStateRacyForTest()
	s.HoldClaim("k")
	done := make(chan struct{})
	go func() { s.meet("k"); close(done) }()
	for {
		select {
		case <-done:
			return
		default:
		}
		if s.pendingFor("k") != nil {
			t.Fatal("a withheld claimer registered itself as waiting")
		}
		runtime.Gosched()
	}
}

// The second racer of a pair releases the first one and leaves nothing waiting.
func TestPcaStateRacyPartnerIsReleased(t *testing.T) {
	s := newPcaStateRacyForTest()
	d1, d2 := make(chan struct{}), make(chan struct{})
	go func() { s.meet("k"); close(d1) }()
	var first chan struct{}
	for first == nil {
		first = s.pendingFor("k")
		runtime.Gosched()
	}
	go func() { s.meet("k"); close(d2) }()
	for d1 != nil || d2 != nil {
		select {
		case <-d1:
			d1 = nil
		case <-d2:
			d2 = nil
		default:
			if p := s.pendingFor("k"); p != nil && p != first {
				t.Fatal("the second racer did not pair with the first")
			}
			runtime.Gosched()
		}
	}
}

// A claim at or below the stored counter is refused with that counter, and an admitted claim is remembered.
func TestPcaStateRacyClaimCounters(t *testing.T) {
	s := newPcaStateRacyForTest()
	s.HoldClaim("k") // no partner to wait for
	r, err := s.Claim("k", 5)
	if err != nil || !r.OK {
		t.Fatalf("first claim: %v %v", r, err)
	}
	r, _ = s.Claim("k", 5)
	if r.OK || r.LastCounter == nil || *r.LastCounter != 5 {
		t.Fatalf("an equal counter was admitted: %+v", r)
	}
	r, _ = s.Claim("k", 4)
	if r.OK {
		t.Fatal("a lower counter was admitted")
	}
	if r, _ = s.Claim("k", 6); !r.OK {
		t.Fatal("a higher counter was refused")
	}
}

func TestPcaStateReportJSONNotesAndStatus(t *testing.T) {
	decode := func(r ConformanceReport) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(PcaStateReportJSON(r)), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := decode(ConformanceReport{Name: "x", Checks: []ConformanceCheck{{Name: "a", Status: "pass", Note: "why"}, {Name: "b", Status: "pass"}}})
	if m["status"] != "pass" || m["adapter"] != "x" {
		t.Fatalf("%v", m)
	}
	tests := m["tests"].([]any)
	a, b := tests[0].(map[string]any), tests[1].(map[string]any)
	if a["note"] != "why" {
		t.Fatalf("note lost: %v", a)
	}
	if _, has := b["note"]; has {
		t.Fatalf("empty note emitted: %v", b)
	}
	if m = decode(ConformanceReport{Name: "x", Checks: []ConformanceCheck{{Name: "a", Status: "fail"}}}); m["status"] != "fail" {
		t.Fatalf("%v", m)
	}
}

// The durable-file adapter keeps an explicit directory option, and a restartable adapter is restarted (so the volatile control fails).
func TestPcaStateCliMainOptionsAndRestart(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	code := pcaStateCliMain(StoreCliArgs{Adapter: "builtin:durable-file", Options: map[string]string{"dir": dir}, PcaStateTests: []string{"claim-burst"}}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "("+dir+")") {
		t.Fatalf("code %d, out %q err %q", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = pcaStateCliMain(StoreCliArgs{Adapter: "builtin:bad-volatile", PcaStateTests: []string{"claim-durability"}}, &out, &errOut)
	if code != 1 {
		t.Fatalf("a volatile store passed durability (code %d): %s", code, out.String())
	}
}
