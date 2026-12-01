package pca

import (
	"errors"
	"testing"
)

func n7yAzPropFailure(x any) (msg string) {
	defer func() {
		if th, ok := recover().(*anlThrow); ok {
			msg = th.msg
		}
	}()
	azProp(x, "k")
	return ""
}

// Reading a member of null and of undefined name the right one.
func TestN7yAzPropNamesNullAndUndefined(t *testing.T) {
	if got := n7yAzPropFailure(nil); got != "Cannot read properties of null (reading 'k')" {
		t.Errorf("null: %q", got)
	}
	if got := n7yAzPropFailure(azUndef); got != "Cannot read properties of undefined (reading 'k')" {
		t.Errorf("undefined: %q", got)
	}
}

func TestN7yAzErrTextByKind(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{{"boom", "boom"}, {errors.New("bad"), "bad"}, {42, "42"}, {"", "unknown"}} {
		if got := azErrText(c.in); got != c.want {
			t.Errorf("%#v: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestN7yAzEnvFromContextDropsThePcaKeys(t *testing.T) {
	got := azEnvFromContext(map[string]any{"a": 1.0, AuthzenActionKey: "x", AuthzenApprovalKey: "y"})
	if len(got) != 1 || got["a"] != 1.0 {
		t.Errorf("got %v", got)
	}
	if got := azEnvFromContext(map[string]any{AuthzenActionKey: "x"}); got != nil {
		t.Errorf("only PCA keys leaves no env: %v", got)
	}
}

// A fresh budget starts at the envelope's bMax, or at zero when there is no envelope.
func TestN7yAzFreshBudget(t *testing.T) {
	b := azFreshBudget(pvnGrant(nil, nil), 100)
	if b["B"] != 3.0 || b["tau"] != jsNumber(100) || b["asOf"] != jsNumber(100) {
		t.Errorf("with an envelope: %v", b)
	}
	b = azFreshBudget(nil, 100)
	if b["B"] != 0 || b["tau"] != jsNumber(100) {
		t.Errorf("without one: %v", b)
	}
}

// The step-up tier is 3 from a required threshold of 3 up, otherwise 2.
func TestN7yAzApprovalRequiredTier(t *testing.T) {
	p := map[string]any{"action": map[string]any{"verb": "v", "resource": "r", "params_digest": "d"}}
	for _, c := range []struct {
		th   map[string]any
		tier int
	}{{map[string]any{"t": 3.0}, 3}, {map[string]any{"t": 4.0}, 3}, {map[string]any{"t": 2.0}, 2}, {map[string]any{}, 2}, {map[string]any{"t": "3"}, 2}} {
		out := azApprovalRequired(p, &AuthzenDecision{RequiredThreshold: c.th}, nil, 7)
		pending := ixM(ixM(out["context"])[AuthzenApprovalKey])
		if pending["tier"] != c.tier {
			t.Errorf("threshold %v: tier %v want %d", c.th, pending["tier"], c.tier)
		}
	}
}

// A request item's own context wins, else the defaults' one, else the evaluation has none.
func TestN7yAzMergeEvaluationContext(t *testing.T) {
	defaults := azKillReq()
	if got := azMergeEvaluation(defaults, map[string]any{}); got == nil {
		t.Fatal("complete by defaults")
	} else if _, has := got["context"]; has {
		t.Errorf("no context anywhere: %v", got["context"])
	}
	defaults["context"] = "from-defaults"
	if got := azMergeEvaluation(defaults, map[string]any{}); got["context"] != "from-defaults" {
		t.Errorf("defaults context: %v", got["context"])
	}
	if got := azMergeEvaluation(defaults, map[string]any{"context": "own"}); got["context"] != "own" {
		t.Errorf("own context: %v", got["context"])
	}
}
