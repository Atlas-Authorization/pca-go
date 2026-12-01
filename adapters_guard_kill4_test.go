package pca

import (
	"errors"
	"math"
	"testing"
)

// The denial names the verb, the resolved resource and the dry run's own reason (or "denied" when it gave none).
func TestP4xAdapterGuardDenialCarriesResourceAndReason(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(p map[string]any, c *PcaCall) (string, error) { return "ok", nil }
	spec := AdapterGuardSpec{Verb: "github.push", Resource: func(map[string]any) string { return "repo:x" }}
	probe, err := agent.Act("github.push", "repo:x", map[string]any{}, &ActOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if probe.DryRun.Allowed {
		t.Fatal("precondition: github.push is denied for the example agent")
	}
	want := probe.DryRun.Reason
	if want == "" {
		want = "denied"
	}
	_, err = AdapterGuard(agent, spec, run)(map[string]any{}, nil)
	var d *PcaDenied
	if !errors.As(err, &d) || d.Resource != "repo:x" || d.Reason != want {
		t.Fatalf("got %v; want resource repo:x reason %q", err, want)
	}
	// no Resource function: the resource is empty, and nothing panics
	spec.Resource = nil
	_, err = AdapterGuard(agent, spec, run)(map[string]any{}, nil)
	if !errors.As(err, &d) || d.Resource != "" {
		t.Fatalf("no resolver: %v", err)
	}
}

// A call that cannot even be built never reaches the tool.
func TestP4xAdapterGuardActErrorSkipsTool(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	run := func(p map[string]any, c *PcaCall) (string, error) { ran++; return "ok", nil }
	spec := AdapterGuardSpec{Verb: "github.push", NoFailFast: true, Resource: func(map[string]any) string { return "repo:x" }}
	out, err := AdapterGuard(agent, spec, run)(map[string]any{"x": math.NaN()}, nil)
	if err == nil || ran != 0 || out != "" {
		t.Fatalf("got %q %v ran=%d", out, err, ran)
	}
}

// A tool result the recorder refuses fails the call instead of returning an unrecorded result.
func TestP4xAdapterGuardRecordErrorFailsCall(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(p map[string]any, c *PcaCall) (string, error) { return l2eBad, nil }
	spec := AdapterGuardSpec{Verb: "github.push", NoFailFast: true, Resource: func(map[string]any) string { return "repo:x" }}
	out, err := AdapterGuard(agent, spec, run)(map[string]any{}, nil)
	if err == nil || out != "" {
		t.Fatalf("got %q %v", out, err)
	}
}
