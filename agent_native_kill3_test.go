package pca

import (
	"encoding/base64"
	"strings"
	"testing"
)

func k6xSalt() string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// agent_native.go VerifyRationale: a reveal is refused for a non-string rationale, an over-long one or a weak salt, even when the
// commitment was made over exactly those values.
func TestK6xVerifyRationaleRevealShape(t *testing.T) {
	commit := func(salt, rat string) map[string]any {
		d, err := anCommitDigest("d", salt, rat)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"v": 1.0, "action_digest": "d", "commitment": d}
	}
	salt := k6xSalt()
	if !VerifyRationale(commit(salt, "why"), map[string]any{"rationale": "why", "salt": salt}) {
		t.Fatal("a matching reveal opens the commitment")
	}
	if VerifyRationale(commit(salt, ""), map[string]any{"rationale": 5.0, "salt": salt}) {
		t.Fatal("a non-string rationale is refused")
	}
	long := strings.Repeat("a", MaxRationaleLen+1)
	if VerifyRationale(commit(salt, long), map[string]any{"rationale": long, "salt": salt}) {
		t.Fatal("an over-long rationale is refused")
	}
	atMax := strings.Repeat("a", MaxRationaleLen)
	if !VerifyRationale(commit(salt, atMax), map[string]any{"rationale": atMax, "salt": salt}) {
		t.Fatal("a rationale of exactly the maximum length is accepted")
	}
	weak := "AAAA"
	if VerifyRationale(commit(weak, "why"), map[string]any{"rationale": "why", "salt": weak}) {
		t.Fatal("a weak salt is refused")
	}
}

// agent_native.go DescribeEnvelope: a caveat object whose type is not a string is malformed, and the unsatisfiable names come out sorted.
func TestK6xDescribeEnvelopeMalformedTypeAndSortedNames(t *testing.T) {
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(map[string]any{"type": 5.0}))); got != "<malformed>" {
		t.Fatalf("a caveat with a numeric type: %q", got)
	}
	var cv []any
	var want []string
	for i := 9; i >= 0; i-- {
		name := "unknown_" + string(rune('a'+i))
		cv = append(cv, map[string]any{"type": name})
	}
	for i := 0; i < 10; i++ {
		want = append(want, "unknown_"+string(rune('a'+i)))
	}
	if got := n8xUnsat(n8xDescribe(t, nil, killGrantCaveats(cv...))); got != strings.Join(want, ",") {
		t.Fatalf("unsatisfiable %q, want %q", got, strings.Join(want, ","))
	}
}

// agent_native.go EnvelopePermits: a notBefore hint is inclusive of the instant it names.
func TestK6xEnvelopePermitsNotBeforeInclusive(t *testing.T) {
	env := n8xEnv("remainingBudgetHints", map[string]any{"notBefore": 5.0})
	at, before := 5.0, 4.5
	if !EnvelopePermits(env, "v", "r", &at, nil) {
		t.Fatal("at notBefore the envelope permits")
	}
	if EnvelopePermits(env, "v", "r", &before, nil) {
		t.Fatal("before notBefore the envelope refuses")
	}
}

// agent_native.go EnvelopePermitsToolCall: a call with no tool member is named "undefined" in the refusal.
func TestK6xEnvelopePermitsToolCallMissingTool(t *testing.T) {
	env := n8xEnv("tools", []any{"a"})
	ok, why := EnvelopePermitsToolCall(env, map[string]any{"args": map[string]any{}})
	if ok || why != `tool "undefined" not authorized` {
		t.Fatalf("%v %q", ok, why)
	}
}
