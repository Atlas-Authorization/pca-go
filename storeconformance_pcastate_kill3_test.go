package pca

import (
	"os"
	"strings"
	"testing"
)

func TestPcaStateK15xSelfReexecRunsTheNamedTestAndSurfacesItsStderr(t *testing.T) {
	cmd := PcaStateSelfReexec("TestSomething")("/tmp/cfg.json")
	if cmd.Stderr != os.Stderr {
		t.Fatalf("a child's stderr reaches ours: %v", cmd.Stderr)
	}
	if len(cmd.Args) != 2 || cmd.Args[0] != os.Args[0] || cmd.Args[1] != "-test.run=^TestSomething$" {
		t.Fatalf("args %v", cmd.Args)
	}
	found := false
	for _, e := range cmd.Env {
		if e == PcaStateWorkerEnv+"=/tmp/cfg.json" {
			found = true
		}
	}
	if !found {
		t.Fatal("the config path is handed to the child through the environment")
	}
}

func TestPcaStateK15xNonDurableStoreSkipsTheDurabilityClaim(t *testing.T) {
	b := newL7pBack()
	conf := b.conf("l7p")
	conf.Durable = false
	rep := RunPcaStateConformance(PcaStateConformance{StateStoreConformance: conf, Tests: []string{"claim-durability"}})
	want := ConformanceCheck{Name: "claim-durability", Status: "skip", Note: "Durable is false (state dies with the process)"}
	if len(rep.Checks) != 1 || rep.Checks[0] != want {
		t.Fatalf("%+v", rep.Checks)
	}
	if !strings.Contains(rep.String(), "claim-durability") {
		t.Fatalf("the skip is reported:\n%s", rep)
	}
}
