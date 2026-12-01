package pca

import (
	"errors"
	"reflect"
	"testing"
)

func TestP5xCapabilityReaders(t *testing.T) {
	if r, ok := NewCapability([]string{"a"}, true, nil).Readers(); ok || r != nil {
		t.Fatalf("unrestricted: %v %v", r, ok)
	}
	if r, ok := NewCapability([]string{"a"}, true, []string{}).Readers(); !ok || len(r) != 0 {
		t.Fatalf("empty allow-list: %v %v", r, ok)
	}
	c := NewCapability([]string{"a"}, true, []string{"x", "y", "x"})
	r, ok := c.Readers()
	if !ok || !reflect.DeepEqual(r, []string{"x", "y"}) {
		t.Fatalf("restricted: %v %v", r, ok)
	}
	r[0] = "changed"
	if r2, _ := c.Readers(); r2[0] != "x" {
		t.Fatalf("Readers must return a copy: %v", r2)
	}
}

func TestP5xJsSortStringsKeepsOrderOfEqualUnits(t *testing.T) {
	// both invalid bytes decode to U+FFFD, so they compare equal and must keep their input order
	got := jsSortStrings([]string{"\xff", "\xfe"})
	if got[0] != "\xff" || got[1] != "\xfe" {
		t.Fatalf("%q", got)
	}
}

func TestP5xCombineCapsSkipsUnrestricted(t *testing.T) {
	open := NewCapability([]string{"o"}, true, nil)
	only := CombineCaps([]Capability{open})
	if r, ok := only.Readers(); ok || r != nil {
		t.Fatalf("an unrestricted input stays unrestricted: %v %v", r, ok)
	}
	res := NewCapability([]string{"r"}, true, []string{"a", "b"})
	for _, caps := range [][]Capability{{res, open}, {open, res}} {
		got, ok := CombineCaps(caps).Readers()
		if !ok || !reflect.DeepEqual(got, []string{"a", "b"}) {
			t.Fatalf("restricted readers must survive an unrestricted sibling: %v %v", got, ok)
		}
	}
	disjoint := NewCapability([]string{"s"}, true, []string{"c"})
	got, ok := CombineCaps([]Capability{res, disjoint}).Readers()
	if !ok || len(got) != 0 {
		t.Fatalf("an empty intersection still restricts: %v %v", got, ok)
	}
}

type p5xPanicGov struct{}

func (p5xPanicGov) SinkFor(PcaStyleAction) (*Sink, error) { panic("boom") }

func TestP5xSafeSinkForTurnsPanicIntoError(t *testing.T) {
	s, err := safeSinkFor(p5xPanicGov{}, PcaStyleAction{})
	if s != nil || err == nil || err.Error() != "governor panicked" {
		t.Fatalf("%v %v", s, err)
	}
}

func TestP5xDualContextPropagatesHandlerErrors(t *testing.T) {
	q := FromTrustedQuery("q", nil)
	planErr := errors.New("plan failed")
	called := false
	p, r, err := DualContext(q, func(any) (any, error) { return nil, planErr }, func(any) (*Tagged, error) { called = true; return q, nil })
	if err != planErr || p != nil || r != nil || called {
		t.Fatalf("plan error: %v %v %v %t", p, r, err, called)
	}
	qErr := errors.New("quarantine failed")
	p, r, err = DualContext(q, func(any) (any, error) { return "plan", nil }, func(any) (*Tagged, error) { return q, qErr })
	if err != qErr || p != nil || r != nil {
		t.Fatalf("quarantine error: %v %v %v", p, r, err)
	}
}
