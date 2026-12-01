package pca

import (
	"errors"
	"math"
	"testing"
)

func TestN6yA2AJcsUndefinedAndMaxMagnitude(t *testing.T) {
	if b, err := A2AJcsBytes(acpU); err == nil || b != nil || err.Error() != "jcs: unsupported type undefined" {
		t.Fatalf("undefined: %q %v", b, err)
	}
	for _, f := range []float64{math.MaxFloat64, -math.MaxFloat64} {
		if b, err := A2AJcsBytes(f); err != nil || len(b) == 0 {
			t.Fatalf("%v is finite: %q %v", f, b, err)
		}
	}
}

func TestN6yA2AIssueRefusesANonObjectCard(t *testing.T) {
	for _, c := range []any{"card", nil, 3.0} {
		out, err := A2AIssueSignedAgentCard(c, map[string]any{}, nil)
		if out != nil || err == nil || err.Error() != "issueSignedAgentCard: the card must be an object" {
			t.Fatalf("%v: %v %v", c, out, err)
		}
	}
}

func TestN6yA2AAssertSegmentsRefusesANonObjectHeader(t *testing.T) {
	err := a2acAssertSegments(b64.EncodeToString([]byte("[1]")), "AAAA")
	if err == nil || err.Error() != "non-canonical compact JWS: not-an-object" {
		t.Fatalf("got %v", err)
	}
}

func TestN6yA2AFlattenedVerifyHeaderGates(t *testing.T) {
	reached := errors.New("resolver reached")
	resolve := func(map[string]any) (*JOSEKey, error) { return nil, reached }
	run := func(hdr string) error {
		_, err := a2acFlattenedVerify(b64.EncodeToString([]byte(hdr)), "x", "AAAA", resolve)
		return err
	}
	const crit = `"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present`
	for _, hdr := range []string{`{"alg":"EdDSA","crit":[""],"b64":true}`, `{"alg":"EdDSA","crit":[5],"b64":true}`} {
		if err := run(hdr); err == nil || err.Error() != crit {
			t.Errorf("%s: %v", hdr, err)
		}
	}
	const noAlg = `JWS "alg" (Algorithm) Header Parameter missing or invalid`
	for _, hdr := range []string{`{"alg":""}`, `{}`} {
		if err := run(hdr); err == nil || err.Error() != noAlg {
			t.Errorf("%s: %v", hdr, err)
		}
	}
	if err := run(`{"alg":"EdDSA"}`); !errors.Is(err, reached) {
		t.Errorf("a valid header reaches the resolver: %v", err)
	}
}

// A skill whose verb is undefined is never revealed, even when an envelope also has no verb.
func TestN6yA2AExtendedCardSkipsAnUndefinedVerb(t *testing.T) {
	out, err := A2AExtendedAgentCard(map[string]any{}, map[string]any{
		"authenticated": true,
		"envelopes":     []any{map[string]any{"policyDigest": "d"}},
		"hiddenSkills":  []any{map[string]any{"id": "s"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sk, _ := out["skills"].([]any); len(sk) != 0 {
		t.Fatalf("skills %v", sk)
	}
}

// A failing verb mapping is reported, not skipped.
func TestN6yA2AExtendedCardVerbMappingErrorPropagates(t *testing.T) {
	boom := errors.New("verb boom")
	_, err := A2AExtendedAgentCard(map[string]any{}, map[string]any{
		"authenticated": true,
		"envelopes":     []any{map[string]any{"verb": "a", "policyDigest": "d"}},
		"hiddenSkills":  []any{map[string]any{"id": "s"}},
	}, func(any) (any, error) { return nil, boom })
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}
