package pca

import (
	"errors"
	"strings"
	"testing"
)

// p5xTearGuardAdapter refuses to open once it has been torn down, so a Teardown that runs before the run (not after it) shows.
type p5xTearGuardAdapter struct {
	killCliAdapter
	torn *int
}

func (a p5xTearGuardAdapter) Open() (StoreClient, error) {
	if *a.torn > 0 {
		return nil, errors.New("opened after teardown")
	}
	return a.killCliAdapter.Open()
}

func (a p5xTearGuardAdapter) Teardown() error { *a.torn++; return nil }

func TestP5xCliTearsTheAdapterDownOnlyAfterTheRun(t *testing.T) {
	torn := 0
	StoreRegisterAdapter("p5x-tear-guard", func(map[string]string) (StoreAdapter, error) {
		return p5xTearGuardAdapter{killCliAdapter: killCliAdapter{name: "p5x-tear-guard", consume: func() (bool, error) { return false, errors.New("boom") }}, torn: &torn}, nil
	})
	var out, errOut strings.Builder
	code := StoreCliMain([]string{"--adapter", "p5x-tear-guard", "--tests", "burst", "--clients", "2", "--rounds", "1"}, &out, &errOut)
	if code != 3 || errOut.String() != "" {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
	if torn != 1 {
		t.Fatalf("Teardown called %d times, want once", torn)
	}
}
