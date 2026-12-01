package pca

import (
	"errors"
	"testing"
)

// A tool failure is returned to the caller as is, and its result is not recorded.
func TestM5xAdapterGuardReturnsToolError(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("tool boom")
	run := func(p map[string]any, c *PcaCall) (string, error) { return "partial", boom }
	spec := AdapterGuardSpec{Verb: "github.push", NoFailFast: true, Resource: func(map[string]any) string { return "repo:x" }}
	out, err := AdapterGuard(agent, spec, run)(map[string]any{}, nil)
	if !errors.Is(err, boom) || out != "" {
		t.Fatalf("got %q %v", out, err)
	}
}
