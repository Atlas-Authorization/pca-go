package pcaeino

import (
	"context"
	"strings"
	"testing"
)

// A failure while building the proof is returned as is, not folded into the "mapping declined" refusal.
func TestKill2ProofBuildErrorIsNotADecline(t *testing.T) {
	found := false
	for _, in := range []string{`{"a":"\ud800"}`, `{"n":1e5}`, `{"n":1.5}`, `{"a":"` + loneSurrogate + `"}`} {
		ag := newAgent(t)
		inner := &scriptedTool{name: "refund", out: "ok"}
		w, _ := WithPCA(ag, Spec{Mapping: refundOnly}, inner)
		out, err := w.InvokableRun(context.Background(), in)
		if err == nil || out != "" || inner.ran != 0 {
			continue
		}
		if !strings.Contains(err.Error(), "declined") && !strings.Contains(err.Error(), "not valid JSON") {
			found = true
		}
	}
	if !found {
		t.Fatal("no argument set made proof building fail with its own error")
	}
}
