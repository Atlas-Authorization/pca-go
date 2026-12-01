package pca

import (
	"errors"
	"math"
	"testing"
)

func oaKillAgent(t *testing.T) *FacadeAgent {
	t.Helper()
	a, err := TestAgent(TestAgentOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func oaKillRes(map[string]any) string { return "stripe" }

func TestOAAttachPCARequiresEveryPart(t *testing.T) {
	a := oaKillAgent(t)
	tool := &OATool{Name: "refund", Execute: func(any, any) (any, error) { return "ok", nil }}
	if w, err := OAAttachPCA(nil, "refund", oaKillRes, tool, nil, true); err == nil || w != nil {
		t.Fatal("a nil agent must be refused")
	}
	if w, err := OAAttachPCA(a, "refund", oaKillRes, nil, nil, true); err == nil || w != nil {
		t.Fatal("a nil tool must be refused")
	}
	if w, err := OAAttachPCA(a, "refund", nil, tool, nil, true); err == nil || w != nil {
		t.Fatal("a nil resource mapper must be refused")
	}
}

func TestOAAttachPCAExecuteFormIsGuarded(t *testing.T) {
	a := oaKillAgent(t)
	ran := 0
	tool := &OATool{Name: "refund", Execute: func(any, any) (any, error) { ran++; return "ok", nil }}
	var proof *PcaCall
	w, err := OAAttachPCA(a, "refund", oaKillRes, tool, func(c *PcaCall, _ map[string]any) error { proof = c; return nil }, true)
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.Execute(map[string]any{"amount": 10}, nil)
	if err != nil || out != "ok" || ran != 1 || proof == nil || proof.Encoded == "" {
		t.Fatalf("out=%v err=%v ran=%d proof=%v", out, err, ran, proof)
	}
	if _, err := w.Execute("not an object", nil); err == nil || ran != 1 {
		t.Fatal("non-object arguments must be refused without running")
	}
}

// A failing dry run refuses the call with the dry run's own reason; an allowed call is never refused.
func TestOAAttachPCAFailFastDenial(t *testing.T) {
	a := oaKillAgent(t)
	ran := 0
	tool := &OATool{Name: "wire", Execute: func(any, any) (any, error) { ran++; return "ok", nil }}
	w, err := OAAttachPCA(a, "wire", oaKillRes, tool, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Execute(map[string]any{}, nil)
	var denied *OAPcaDenied
	if !errors.As(err, &denied) || ran != 0 {
		t.Fatalf("want *OAPcaDenied, ran=%d err=%v", ran, err)
	}
	want := a.DryRun("wire", "stripe", map[string]any{}, 0)
	if want.Allowed || want.Reason == "" || denied.Reason != want.Reason || denied.Verb != "wire" || denied.Resource != "stripe" {
		t.Fatalf("denied %+v, dry run %+v", denied, want)
	}
	loose, err := OAAttachPCA(a, "wire", oaKillRes, tool, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loose.Execute(map[string]any{}, nil); err != nil || ran != 1 {
		t.Fatalf("failFast=false must run the tool: err=%v ran=%d", err, ran)
	}
	ok := &OATool{Name: "refund", Execute: func(any, any) (any, error) { return "fine", nil }}
	good, err := OAAttachPCA(a, "refund", oaKillRes, ok, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := good.Execute(map[string]any{"amount": 10}, nil); err != nil || out != "fine" {
		t.Fatalf("an allowed call must run: out=%v err=%v", out, err)
	}
}

func TestOAAttachPCAPropagatesErrors(t *testing.T) {
	a := oaKillAgent(t)
	boom := errors.New("boom")
	ran := 0
	tool := &OATool{Name: "refund", Execute: func(any, any) (any, error) { ran++; return nil, boom }}
	// the proof source refuses: the tool does not run
	w, err := OAAttachPCA(a, "refund", oaKillRes, tool, func(*PcaCall, map[string]any) error { return boom }, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Execute(map[string]any{"amount": 10}, nil); !errors.Is(err, boom) || ran != 0 {
		t.Fatalf("proof source error: err=%v ran=%d", err, ran)
	}
	// the tool fails: its error comes back
	w, err = OAAttachPCA(a, "refund", oaKillRes, tool, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Execute(map[string]any{"amount": 10}, nil); !errors.Is(err, boom) || ran != 1 {
		t.Fatalf("tool error: err=%v ran=%d", err, ran)
	}
	// arguments that are not JSON cannot carry a proof: Act refuses them, the tool does not run
	if _, err := w.Execute(map[string]any{"x": math.NaN()}, nil); err == nil || ran != 1 {
		t.Fatalf("non-JSON arguments: err=%v ran=%d", err, ran)
	}
}
