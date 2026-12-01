package pca

import "testing"

func TestAdapterGuardKillPassesCounterAndClockToTheAgent(t *testing.T) {
	agent, err := ControlBuildExampleAgent(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seen map[string]any
	run := func(p map[string]any, c *PcaCall) (string, error) { seen = c.PCActn; return "ok", nil }
	spec := AdapterGuardSpec{Verb: "github.push", NoFailFast: true, Resource: func(map[string]any) string { return "repo:x" }}
	counter := int64(41)
	if _, err := AdapterGuard(agent, spec, run)(map[string]any{}, &AdapterGuardOptions{Counter: &counter, Now: 1700000000000}); err != nil {
		t.Fatal(err)
	}
	if c, _ := jsNum(seen["counter"]); c != 41 {
		t.Errorf("counter %v", seen["counter"])
	}
	if iat, _ := jsNum(seen["iat"]); iat != 1700000000000 {
		t.Errorf("iat %v", seen["iat"])
	}
}
