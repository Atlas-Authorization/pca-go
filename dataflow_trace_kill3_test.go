package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestP2xTraceDurationMillisecondUnit(t *testing.T) {
	r, err := ParseTraceRule("r1", "never any after any within 10ms", nil)
	if err != nil || r.WithinMs != 10 {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP2xTraceSelectorResourceLengthBounds(t *testing.T) {
	one, err := ParseTraceRule("r1", "never any after resource:x within 1m", nil)
	if err != nil || len(one.After.Resources) != 1 || one.After.Resources[0] != "x" {
		t.Fatalf("a one-character prefix: %v %v", one, err)
	}
	if _, err := ParseTraceRule("r1", "never any after resource: within 1m", nil); err == nil {
		t.Fatal("an empty prefix is refused")
	}
	max := strings.Repeat("p", 256)
	if r, err := ParseTraceRule("r1", "never any after resource:"+max+" within 1m", nil); err != nil || r.After.Resources[0] != max {
		t.Fatalf("a 256-character prefix: %v %v", r, err)
	}
	var ce *CodedError
	_, err = ParseTraceRule("r1", "never any after resource:"+max+"p within 1m", nil)
	if !errors.As(err, &ce) || ce.Code != "selector" {
		t.Fatalf("a 257-character prefix: %v", err)
	}
}

func TestP2xCompileTraceRulesTraitMatchingNothing(t *testing.T) {
	table := VerbTable{"a": {Traits: []string{"t"}}, "b": {Traits: []string{"u"}}}
	rule := TraceRule{ID: "r1", Never: TraceSelector{Tools: []string{"b"}}, After: TraceSelector{Traits: []string{"nomatch"}}, WithinMs: 1000}
	_, err := CompileTraceRules([]TraceRule{rule}, table)
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "empty_selector" || ce.Msg != "rule 'r1' after: trait 'nomatch' matches no action" {
		t.Fatalf("%v", err)
	}
}

func TestP2xCompileTraceRulesRefusesAnInvalidCompiledCaveat(t *testing.T) {
	long := strings.Repeat("a", 257)
	table := VerbTable{long: {Traits: []string{"t"}}, "b": {Traits: []string{"u"}}}
	rule := TraceRule{ID: "r1", Never: TraceSelector{Tools: []string{"b"}}, After: TraceSelector{Traits: []string{"t"}}, WithinMs: 1000}
	_, err := CompileTraceRules([]TraceRule{rule}, table)
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "internal" || !strings.HasPrefix(ce.Msg, "rule 'r1' compiled to an invalid caveat: ") {
		t.Fatalf("%v", err)
	}
}
