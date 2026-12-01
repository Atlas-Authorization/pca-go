package pca

import (
	"encoding/base64"
	"errors"
	"testing"
)

func lane1OaProof(verb string) map[string]any {
	return map[string]any{"action": map[string]any{"verb": verb}}
}

func lane1OaAllow(map[string]any) (OAVerdict, error) { return OAVerdict{Allow: true}, nil }

func lane1OaDeny(map[string]any) (OAVerdict, error) { return OAVerdict{}, nil }

type lane1OaRec struct{ name string }

func (r *lane1OaRec) Tool(string, any) (map[string]any, error) { return nil, errors.New("recorder " + r.name) }

func TestLane1OaProvenanceFrom(t *testing.T) {
	if OAProvenanceFrom(nil) != nil || OAProvenanceFrom("") != nil || OAProvenanceFrom(float64(5)) != nil || OAProvenanceFrom("not json!!") != nil {
		t.Error("nil, empty, a number and undecodable text are no bundle")
	}
	rec := map[string]any{"a": "b"}
	if m, ok := OAProvenanceFrom(rec).(map[string]any); !ok || m["a"] != "b" {
		t.Errorf("an object is the bundle: %v", OAProvenanceFrom(rec))
	}
	if m, ok := OAProvenanceFrom(`{"a":"b"}`).(map[string]any); !ok || m["a"] != "b" {
		t.Errorf("JSON text is parsed: %v", OAProvenanceFrom(`{"a":"b"}`))
	}
	enc := base64.RawURLEncoding.EncodeToString([]byte(`{"a":"b"}`))
	if m, ok := OAProvenanceFrom(enc).(map[string]any); !ok || m["a"] != "b" {
		t.Errorf("a base64url header value is decoded: %v", OAProvenanceFrom(enc))
	}
}

func TestLane1OaAssertProofFullDecision(t *testing.T) {
	p := lane1OaProof("v")
	deny := func(map[string]any) oaDecision {
		return oaDecision{kind: "policy", reason: "nope", checks: map[string]any{"c": "fail"}}
	}
	_, _, err := oaAssertProof(p, nil, "", "lbl", deny)
	var d *OAToolDenied
	if !errors.As(err, &d) || d.Kind != "policy" || d.Message != "nope" {
		t.Fatalf("a full-policy refusal is the decision itself: %v", err)
	}
	allow := func(map[string]any) oaDecision { return oaDecision{allow: true} }
	if _, v, err := oaAssertProof(p, nil, "", "lbl", allow); err != nil || !v.Allow {
		t.Errorf("a full-policy allow passes: %v %v", v, err)
	}
}

func TestLane1OaParseArgsBytes(t *testing.T) {
	m, ok := oaParseArgs([]byte(`{"a":1}`)).(map[string]any)
	if !ok || m["a"] == nil {
		t.Errorf("raw bytes are parsed as JSON: %v", oaParseArgs([]byte(`{"a":1}`)))
	}
	if oaParseArgs([]byte(`{`)) != nil || oaParseArgs("{") != nil {
		t.Error("text that is not JSON is nil")
	}
}

func lane1OaFullSetup(t *testing.T) (OAToolOptions, map[string]any, *int) {
	t.Helper()
	d := authorizeFixtures(t)
	c := d["cases"].([]any)[0].(map[string]any)
	s := c["steps"].([]any)[0].(map[string]any)
	op := fixOp(s["operation"].(map[string]any))
	revoked := false
	tmpl := fixInput(d, c["grant"].(map[string]any), NewMemoryStateStore(), &revoked)
	count := new(int)
	tmpl.ArgProvenance = &ArgProvenanceOptions{Mediators: harnessPins(), Bundle: func(_ map[string]any, o Operation) (any, error) {
		*count++
		rec, err := harnessRecorder()
		if err != nil {
			return nil, err
		}
		return PrincipalDirectProvenance(rec, o)
	}}
	aud := d["audience"].(string)
	now := fixNum(d["now"])
	pcactn := s["pcactn"]
	return OAToolOptions{Authorize: &tmpl, Audience: &aud, AudienceSet: true, Verb: op.Verb, Resource: op.Resource,
		Now: func() int64 { return now }, Require: func(_, _ any) any { return pcactn }}, op.Params, count
}

func lane1OaTool() *OATool {
	return &OATool{Name: "pay", Execute: func(any, any) (any, error) { return "done", nil }}
}

func TestLane1OaFullModeAllowsAndNeedsAnAudience(t *testing.T) {
	o, params, _ := lane1OaFullSetup(t)
	w, err := OAWithPcaTool(lane1OaTool(), o)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.Execute(params, nil); err != nil || out != "done" {
		t.Fatalf("the full policy admits the fixture call: %v %v", out, err)
	}
	o2, _, _ := lane1OaFullSetup(t)
	o2.Audience, o2.AudienceSet = nil, false
	if _, err := OAWithPcaTool(lane1OaTool(), o2); err == nil || err.Error() != "withPcaTool: full policy mode is missing Audience" {
		t.Errorf("no audience is a configuration error: %v", err)
	}
}

func TestLane1OaFullModeOperationSources(t *testing.T) {
	o, params, _ := lane1OaFullSetup(t)
	fixed := Operation{Verb: o.Verb, Resource: o.Resource, Params: params}
	o.Verb, o.Resource = "", ""
	o.Operation = func(any, any) (*Operation, error) { return &fixed, nil }
	w, err := OAWithPcaTool(lane1OaTool(), o)
	if err != nil {
		t.Fatalf("an Operation callback needs no verb or resource: %v", err)
	}
	if out, err := w.Execute(params, nil); err != nil || out != "done" {
		t.Fatalf("%v %v", out, err)
	}
	o3, _, _ := lane1OaFullSetup(t)
	o3.Resource = ""
	if _, err := OAWithPcaTool(lane1OaTool(), o3); err == nil {
		t.Error("with no Operation callback, verb and resource are both required")
	}
}

func TestLane1OaFullModeProvenanceSource(t *testing.T) {
	o, params, count := lane1OaFullSetup(t)
	o.Provenance = func(_, _ any) any { return map[string]any{"receipts": []any{}} }
	w, err := OAWithPcaTool(lane1OaTool(), o)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Execute(params, nil)
	if *count != 0 {
		t.Errorf("a presented bundle replaces the bundle callback: it ran %d times", *count)
	}
	o2, params2, count2 := lane1OaFullSetup(t)
	w2, err := OAWithPcaTool(lane1OaTool(), o2)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w2.Execute(params2, nil); err != nil || out != "done" || *count2 != 1 {
		t.Errorf("with no bundle presented the callback supplies it: %v %v %d", out, err, *count2)
	}
}

func TestLane1OaRunContextDefaultsToAnObject(t *testing.T) {
	var got any
	called := false
	w, err := OAWithPcaTool(lane1OaTool(), OAToolOptions{Mode: "signature-only", Verify: lane1OaAllow,
		Require: func(_, rc any) any { got, called = rc, true; return lane1OaProof("v") }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Execute(map[string]any{}, nil); err != nil || !called {
		t.Fatal(err)
	}
	if m, ok := got.(map[string]any); !ok || m == nil || len(m) != 0 {
		t.Errorf("the proof source sees {} for a missing run context: %#v", got)
	}
}

func TestLane1OaRecorderErrorPropagates(t *testing.T) {
	w, err := OAWithPcaTool(lane1OaTool(), OAToolOptions{Mode: "signature-only", Verify: lane1OaAllow,
		Require:  func(_, _ any) any { return lane1OaProof("v") },
		Recorder: &lane1OaRec{name: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.Execute(map[string]any{}, nil); err == nil || err.Error() != "recorder x" || out != nil {
		t.Errorf("a recorder failure fails the call: %v %v", out, err)
	}
}

func TestLane1OaTextFormIsGuarded(t *testing.T) {
	ran := 0
	tool := &OATool{Name: "pay", OnInvokeTool: func(any, any) (any, error) { ran++; return "r", nil }}
	var seen any
	opts := OAToolOptions{Mode: "signature-only", Verify: lane1OaDeny,
		Require: func(in, _ any) any { seen = in; return lane1OaProof("v") }}
	w, err := OAWithPcaTool(tool, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.OnInvokeTool(nil, `{"a":1}`)
	var d *OAToolDenied
	if !errors.As(err, &d) || ran != 0 {
		t.Fatalf("the text form is guarded: %v ran=%d", err, ran)
	}
	if m, ok := seen.(map[string]any); !ok || m["a"] == nil {
		t.Errorf("the proof source sees the parsed arguments: %#v", seen)
	}
	opts.Verify = lane1OaAllow
	w, err = OAWithPcaTool(tool, opts)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.OnInvokeTool(nil, []byte(`{"a":1}`)); err != nil || out != "r" || ran != 1 {
		t.Errorf("a verified text call runs: %v %v %d", out, err, ran)
	}
}

func TestLane1OaMergeOptionsKeepsBase(t *testing.T) {
	hit := ""
	baseRec := &lane1OaRec{name: "base"}
	aud := "ba"
	base := OAToolOptions{
		Require:    func(_, _ any) any { return "base-require" },
		Provenance: func(_, _ any) any { return "base-prov" },
		Verb:       "bv", Resource: "br",
		OnDeny:     func(*OAToolDenied, any) { hit = "base-deny" },
		OnVerified: func(OAVerdict, map[string]any, any) { hit = "base-verified" },
		Recorder:   baseRec,
		Now:        func() int64 { return 11 },
		Audience:   &aud, AudienceSet: true,
	}
	out := oaMergeOptions(base, &OAToolOptions{})
	if out.Require == nil || out.Require(nil, nil) != "base-require" {
		t.Error("require falls back to the shared one")
	}
	if out.Provenance == nil || out.Provenance(nil, nil) != "base-prov" {
		t.Error("provenance falls back to the shared one")
	}
	if out.Verb != "bv" || out.Resource != "br" {
		t.Errorf("verb and resource fall back: %q %q", out.Verb, out.Resource)
	}
	if out.OnDeny == nil || out.OnVerified == nil {
		t.Fatal("the callbacks fall back")
	}
	out.OnDeny(nil, nil)
	if hit != "base-deny" {
		t.Error("onDeny is the shared one")
	}
	out.OnVerified(OAVerdict{}, nil, nil)
	if hit != "base-verified" {
		t.Error("onVerified is the shared one")
	}
	if out.Recorder != OARecorder(baseRec) {
		t.Error("the recorder falls back")
	}
	if out.Now == nil || out.Now() != 11 {
		t.Error("the clock falls back")
	}
	if out.Audience == nil || *out.Audience != "ba" || !out.AudienceSet {
		t.Error("the audience falls back")
	}
}

func TestLane1OaMergeOptionsOverrides(t *testing.T) {
	hit := ""
	aud, oAud := "ba", "oa"
	overRec := &lane1OaRec{name: "over"}
	base := OAToolOptions{
		Require:    func(_, _ any) any { return "base-require" },
		Provenance: func(_, _ any) any { return "base-prov" },
		Verb:       "bv", Resource: "br",
		OnDeny:     func(*OAToolDenied, any) { hit = "base-deny" },
		OnVerified: func(OAVerdict, map[string]any, any) { hit = "base-verified" },
		Recorder:   &lane1OaRec{name: "base"},
		Now:        func() int64 { return 11 },
		Audience:   &aud, AudienceSet: true,
	}
	over := &OAToolOptions{
		Require:    func(_, _ any) any { return "over-require" },
		Provenance: func(_, _ any) any { return "over-prov" },
		Verb:       "ov", Resource: "or",
		OnDeny:     func(*OAToolDenied, any) { hit = "over-deny" },
		OnVerified: func(OAVerdict, map[string]any, any) { hit = "over-verified" },
		Recorder:   overRec,
		Now:        func() int64 { return 22 },
		Audience:   &oAud, AudienceSet: true,
	}
	out := oaMergeOptions(base, over)
	if out.Require(nil, nil) != "over-require" || out.Provenance(nil, nil) != "over-prov" {
		t.Error("the per-tool sources win")
	}
	if out.Verb != "ov" || out.Resource != "or" {
		t.Errorf("verb and resource override: %q %q", out.Verb, out.Resource)
	}
	out.OnDeny(nil, nil)
	if hit != "over-deny" {
		t.Error("onDeny overrides")
	}
	out.OnVerified(OAVerdict{}, nil, nil)
	if hit != "over-verified" {
		t.Error("onVerified overrides")
	}
	if out.Recorder != OARecorder(overRec) || out.Now() != 22 {
		t.Error("recorder and clock override")
	}
	if out.Audience == nil || *out.Audience != "oa" || !out.AudienceSet {
		t.Error("an audience given per tool wins")
	}
}

func TestLane1OaGuardrailLabelIsTheVerb(t *testing.T) {
	g := OAInputGuardrail(lane1OaAllow, func(any) any { return nil }, "refund", "")
	r, err := g.Execute(map[string]any{})
	if err != nil || !r.TripwireTriggered || r.OutputInfo["verb"] != "refund" || r.OutputInfo["kind"] != "missing" {
		t.Errorf("a verb names the guardrail's refusal: %+v %v", r, err)
	}
	g = OAInputGuardrail(lane1OaAllow, func(any) any { return nil }, "", "")
	if r, _ := g.Execute(map[string]any{}); r.OutputInfo["verb"] != "(run)" {
		t.Errorf("no verb keeps the default label: %+v", r)
	}
}

func lane1OaReviewOpts(kind string, seen *struct {
	params any
	opts   map[string]any
}, err error, mapped map[string]any) OAReviewOptions {
	return OAReviewOptions{
		Intent: func(string, any) map[string]any { return mapped },
		Review: func(_ any, _, _, params any, opts map[string]any) (map[string]any, error) {
			seen.params, seen.opts = params, opts
			if err != nil {
				return nil, err
			}
			return map[string]any{"kind": kind, "request": "req"}, nil
		},
		Opts: map[string]any{"a": nil, "b": float64(1)},
	}
}

func TestLane1OaReviewToolCall(t *testing.T) {
	if r, err := OAReviewToolCall(nil, "t", nil, OAReviewOptions{}); err == nil || r != nil {
		t.Errorf("no intent is refused: %v %v", r, err)
	}
	noReview := OAReviewOptions{Intent: func(string, any) map[string]any { return map[string]any{"verb": "v"} }}
	if r, err := OAReviewToolCall(nil, "t", nil, noReview); err == nil || r != nil {
		t.Errorf("an intended action with no review is refused: %v %v", r, err)
	}
	autoNoReview := OAReviewOptions{Intent: func(string, any) map[string]any { return nil }}
	if r, err := OAReviewToolCall(nil, "t", nil, autoNoReview); err != nil || adapterGet(r["review"], "kind") != "auto" {
		t.Errorf("an unguarded call needs no review: %v %v", r, err)
	}
	var seen struct {
		params any
		opts   map[string]any
	}
	input := map[string]any{"x": float64(1)}
	r, err := OAReviewToolCall(nil, "t", input, lane1OaReviewOpts("auto", &seen, nil, map[string]any{"verb": "v", "resource": "r"}))
	if err != nil || r["tool"] != "t" || adapterGet(r["review"], "kind") != "auto" {
		t.Fatalf("%v %v", r, err)
	}
	if m, ok := seen.params.(map[string]any); !ok || m["x"] != float64(1) {
		t.Errorf("with no params the input is reviewed: %#v", seen.params)
	}
	if len(seen.opts) != 1 || seen.opts["b"] != float64(1) {
		t.Errorf("nil options are dropped: %v", seen.opts)
	}
	_, err = OAReviewToolCall(nil, "t", input, lane1OaReviewOpts("auto", &seen, nil, map[string]any{"verb": "v", "params": map[string]any{"p": float64(2)}}))
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := seen.params.(map[string]any); !ok || m["p"] != float64(2) || m["x"] != nil {
		t.Errorf("the intent's own params are reviewed: %#v", seen.params)
	}
	boom := errors.New("boom")
	if r, err := OAReviewToolCall(nil, "t", input, lane1OaReviewOpts("auto", &seen, boom, map[string]any{"verb": "v"})); !errors.Is(err, boom) || r != nil {
		t.Errorf("a review failure is returned: %v %v", r, err)
	}
}

func TestLane1OaNeedsApproval(t *testing.T) {
	var seen struct {
		params any
		opts   map[string]any
	}
	mapped := map[string]any{"verb": "v", "resource": "r"}
	mk := func(kind string, err error, o OANeedsApprovalOptions) func(any, any) (bool, error) {
		o.OAReviewOptions = lane1OaReviewOpts(kind, &seen, err, mapped)
		o.ToolName = "tool"
		return OANeedsApproval(nil, o)
	}
	boom := errors.New("boom")
	if need, err := mk("auto", boom, OANeedsApprovalOptions{})(nil, nil); need || !errors.Is(err, boom) {
		t.Errorf("a review failure is (false, err): %v %v", need, err)
	}
	if need, err := mk("auto", nil, OANeedsApprovalOptions{})(nil, nil); need || err != nil {
		t.Errorf("auto needs no approval: %v %v", need, err)
	}
	var steps []map[string]any
	if need, err := mk("deny", nil, OANeedsApprovalOptions{OnStepUp: func(s map[string]any) { steps = append(steps, s) }})(nil, nil); !need || err != nil || len(steps) != 0 {
		t.Errorf("a deny interrupts the run and is no step-up: %v %v %v", need, err, steps)
	}
	if need, err := mk("deny", nil, OANeedsApprovalOptions{DenyRejects: true})(nil, nil); need || err != nil {
		t.Errorf("a deny the approver rejects does not interrupt: %v %v", need, err)
	}
	if need, err := mk("step_up", nil, OANeedsApprovalOptions{})(nil, nil); !need || err != nil {
		t.Errorf("a step-up with no hooks interrupts: %v %v", need, err)
	}
	if need, err := mk("step_up", nil, OANeedsApprovalOptions{Approved: func(any) bool { return true }, OnStepUp: func(s map[string]any) { steps = append(steps, s) }})(nil, nil); need || err != nil || len(steps) != 0 {
		t.Errorf("an approved step-up runs: %v %v %v", need, err, steps)
	}
	var asked any
	need, err := mk("step_up", nil, OANeedsApprovalOptions{
		Approved: func(r any) bool { asked = r; return false },
		OnStepUp: func(s map[string]any) { steps = append(steps, s) }})(nil, nil)
	if !need || err != nil || asked != "req" || len(steps) != 1 || steps[0]["tool"] != "tool" || steps[0]["request"] != "req" {
		t.Errorf("an unapproved step-up is announced and interrupts: %v %v %v %v", need, err, asked, steps)
	}
}
