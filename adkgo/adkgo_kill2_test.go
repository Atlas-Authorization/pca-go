package pcaadk

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKillRefusalsNameTheirRealCause(t *testing.T) {
	ag := newAgent(t)
	inner := &fakeRun{name: "refund"}
	w, _ := WithPCA(ag, Spec{Mapping: mapping}, inner)
	_, err := w.(runnableTool).Run(nil, make(chan int))
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("an unmarshalable argument must surface the marshal error: %v", err)
	}
	for _, raw := range []string{`{"n":9007199254740993}`, `{"s":"\ud800"}`} {
		_, err = w.(runnableTool).Run(nil, json.RawMessage(raw))
		if err == nil || strings.Contains(err.Error(), "no PCActn") || inner.ran != 0 {
			t.Fatalf("%s: the Act error must be returned, not reported as unmapped: %v ran=%d", raw, err, inner.ran)
		}
	}
}
