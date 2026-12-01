package pca

import (
	"errors"
	"strings"
	"testing"
)

type kill2Labeled struct{}

func (kill2Labeled) VerifyHardware(doc, ctx map[string]any, nowMs int64, e ExpectedAttestationBinding) HardwareResult {
	return HardwareResult{}
}
func (kill2Labeled) Assurance() AssuranceLabel { return AssuranceLabel{Level: "hardware", Vendor: "v"} }

type kill2Ledger struct {
	appendErr error
}

func (l kill2Ledger) Head() (int64, string) { return 0, "root" }
func (l kill2Ledger) AppendCommitment(c string) (int64, error) {
	if l.appendErr != nil {
		return 0, l.appendErr
	}
	return 7, nil
}
func (l kill2Ledger) Principal() string { return "p" }

func kill2Root(id string, required bool, res HardwareResult) MultiRootAttestationRoot {
	return MultiRootAttestationRoot{ID: id, Required: required, Verifier: AttestationHardwareFunc(func(doc, ctx map[string]any, nowMs int64, e ExpectedAttestationBinding) HardwareResult {
		return res
	})}
}

func kill2Pass(m map[string]any) HardwareResult {
	return HardwareResult{OK: true, Bound: true, Measured: m}
}

func TestAttestationCoreKill2BindingB64uError(t *testing.T) {
	s, err := AttestationBindingB64u(ExpectedAttestationBinding{})
	if err == nil || s != "" {
		t.Errorf("empty fields: %q %v", s, err)
	}
}

func TestAttestationCoreKill2DevAttestor(t *testing.T) {
	if _, err := CreateDevAttestor([]byte{1, 2}, nil); err == nil {
		t.Error("a short seed must be refused")
	}
	a, err := CreateDevAttestor(make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	h, g, ep := "h", "g", int64(1)
	for name, c := range map[string]AttestationClaims{
		"holder only": {Nonce: "n", HolderPub: &h},
		"epoch only":  {Nonce: "n", Epoch: &ep},
		"holder+epoch": {Nonce: "n", HolderPub: &h, Epoch: &ep},
		"holder+grant": {Nonce: "n", HolderPub: &h, GrantRef: &g},
	} {
		d, err := a.Attest(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, has := d["binding"]; has {
			t.Errorf("%s: a partial binding claim carries no binding", name)
		}
	}
	d, err := a.Attest(AttestationClaims{Nonce: "n", HolderPub: &h, GrantRef: &g, Epoch: &ep})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := d["binding"]; !has {
		t.Error("a full binding claim carries the binding")
	}
}

func TestAttestationCoreKill2BindList(t *testing.T) {
	got := bindList([]string{"a", "b"})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("%v", got)
	}
}

func TestAttestationCoreKill2RegistrySkipsNonceless(t *testing.T) {
	reg := AttestationRegistry([]map[string]any{{"mode": "software"}, {"nonce": "n", "mode": "x"}})
	ctx := func(q string) map[string]any {
		return map[string]any{"pcactn": map[string]any{"attestation": map[string]any{"quote_digest": q}}}
	}
	if reg(ctx("")) != nil {
		t.Error("a document without a nonce is not registered under the empty nonce")
	}
	if d := reg(ctx("n")); d == nil || d["mode"] != "x" {
		t.Errorf("%v", d)
	}
}

func TestAttestationCoreKill2NonceStoreMax(t *testing.T) {
	if _, err := NewMemoryNonceStore(0, MemoryNonceStoreOptions{}); err == nil || !strings.Contains(err.Error(), "max must be a positive integer") {
		t.Errorf("%v", err)
	}
	// a zero retention takes the default, so a replay inside it is refused
	s, err := NewMemoryNonceStore(1, MemoryNonceStoreOptions{Now: func() int64 { return 5 }})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Consume("a") || s.Consume("a") {
		t.Error("default retention keeps the nonce")
	}
}

func kill2InsecureCtx() map[string]any {
	return map[string]any{"grant": map[string]any{"holder": "h"},
		"pcactn": map[string]any{"grant_ref": "g", "attestation": map[string]any{"quote_digest": "n"}}}
}

func TestAttestationCoreKill2InsecureMissingEpoch(t *testing.T) {
	v := CreateAttestationVerifier(AttestationVerifierOpts{InsecureSelfDeclaredNonce: true,
		ResolveDocument: func(ctx map[string]any) map[string]any { return map[string]any{"nonce": "n"} }})
	r := v.Verify(kill2InsecureCtx())
	if r.OK || !strings.Contains(r.Reason, "not constructible") {
		t.Errorf("%+v", r)
	}
}

func TestAttestationCoreKill2DefaultClock(t *testing.T) {
	ctx := kill2InsecureCtx()
	ctx["pcactn"].(map[string]any)["attestation"].(map[string]any)["epoch"] = float64(1)
	v := CreateAttestationVerifier(AttestationVerifierOpts{InsecureSelfDeclaredNonce: true,
		ResolveDocument: func(ctx map[string]any) map[string]any { return map[string]any{"nonce": "x"} }})
	r := v.Verify(ctx)
	if r.OK || !strings.Contains(r.Reason, "does not match the server-issued nonce") {
		t.Errorf("%+v", r)
	}
}

func TestAttestationCoreKill2VerifierLabel(t *testing.T) {
	un := CreateAttestationVerifier(AttestationVerifierOpts{HardwareVerifier: AttestationHardwareFunc(func(doc, ctx map[string]any, n int64, e ExpectedAttestationBinding) HardwareResult {
		return HardwareResult{}
	})})
	if got := un.Assurance(); got.Level != "unknown" {
		t.Errorf("unlabelled hardware verifier: %+v", got)
	}
	lb := CreateAttestationVerifier(AttestationVerifierOpts{HardwareVerifier: kill2Labeled{}})
	if got := lb.Assurance(); got.Level != "hardware" || got.Vendor != "v" {
		t.Errorf("labelled hardware verifier: %+v", got)
	}
}

func TestAttestationCoreKill2MultiRoot(t *testing.T) {
	mk := func(roots ...MultiRootAttestationRoot) *MultiRootVerifier {
		m, err := CreateMultiRootVerifier(roots, 1)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	run := func(m *MultiRootVerifier) HardwareResult {
		return m.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	}
	// a required root failing without a reason is reported as invalid
	r := run(mk(kill2Root("a", true, HardwareResult{})))
	if r.OK || r.Reason != "required attestation root 'a' failed: invalid" {
		t.Errorf("%+v", r)
	}
	// both optional digests are chosen and carried to the merged identity
	r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{"model_id": "m", "system_prompt_digest": "s", "tool_manifest_digest": "t",
		"weights_digest": "w", "weights_measured": true, "runtime_measurement": "r"}))))
	if !r.OK || r.Measured["system_prompt_digest"] != "s" || r.Measured["tool_manifest_digest"] != "t" || r.Measured["weights_measured"] != true {
		t.Errorf("%+v", r)
	}
	// only a system prompt digest: no tool manifest digest in the merged identity
	r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{"system_prompt_digest": "s"}))))
	if _, has := r.Measured["tool_manifest_digest"]; has || r.Measured["system_prompt_digest"] != "s" {
		t.Errorf("%+v", r.Measured)
	}
	r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{"tool_manifest_digest": "t"}))))
	if _, has := r.Measured["system_prompt_digest"]; has || r.Measured["tool_manifest_digest"] != "t" {
		t.Errorf("%+v", r.Measured)
	}
	// weights counted measured only when a root that measured them carries the chosen digest
	r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{"weights_digest": "w", "weights_measured": false})),
		kill2Root("b", false, kill2Pass(map[string]any{"weights_digest": "w", "weights_measured": true}))))
	if !r.OK || r.Measured["weights_measured"] != true {
		t.Errorf("%+v", r)
	}
	r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{"weights_digest": "w", "weights_measured": false}))))
	if r.Measured["weights_measured"] != false {
		t.Errorf("%+v", r)
	}
	// the prompt and tool-manifest digests take part in the conflict check
	for _, k := range []string{"system_prompt_digest", "tool_manifest_digest"} {
		r = run(mk(kill2Root("a", false, kill2Pass(map[string]any{k: "x"})), kill2Root("b", false, kill2Pass(map[string]any{k: "y"}))))
		if r.OK || r.Reason != "multi-root attestation identity conflict: roots 'a' and 'b' disagree on "+k {
			t.Errorf("%s: %+v", k, r)
		}
	}
	// a nil verifier panics inside and is contained
	var nilM *MultiRootVerifier
	r = nilM.VerifyHardware(nil, nil, 0, ExpectedAttestationBinding{})
	if r.OK || !strings.HasPrefix(r.Reason, "multi-root attestation error (fail closed)") {
		t.Errorf("%+v", r)
	}
}

func TestAttestationCoreKill2DigestErrors(t *testing.T) {
	if s, err := AttestationDigestBody(map[string]any{"a": make(chan int)}); err == nil || s != "" {
		t.Errorf("%q %v", s, err)
	}
	bad := VerifiedAttestationEvidence{Identity: MeasuredIdentity{ModelID: "\xff"}}
	if _, err := AnchorAttestationEvidence(bad, AttestationAnchorOptions{Ledger: kill2Ledger{}}); err == nil {
		t.Error("an undigestable evidence is an error")
	}
	if _, err := AttestationEvidenceDigest(bad); err == nil {
		t.Error("an undigestable evidence is an error")
	}
	ok := VerifiedAttestationEvidence{Binding: ExpectedAttestationBinding{Epoch: 1}}
	want := errors.New("append failed")
	if _, err := AnchorAttestationEvidence(ok, AttestationAnchorOptions{Ledger: kill2Ledger{appendErr: want}}); err != want {
		t.Errorf("append error is returned as is: %v", err)
	}
	if a, err := AnchorAttestationEvidence(ok, AttestationAnchorOptions{Ledger: kill2Ledger{}}); err != nil || a.Index != 7 || a.Sth != nil {
		t.Errorf("%+v %v", a, err)
	}
}

func TestAttestationCoreKill2SignerFailure(t *testing.T) {
	ev := VerifiedAttestationEvidence{Binding: ExpectedAttestationBinding{Epoch: 1}}
	signer := func(seed []byte, head map[string]any, s *SuiteOpts) (map[string]any, error) { return nil, errors.New("boom") }
	o := AttestationAnchorOptions{Ledger: kill2Ledger{}, GuardianSeed: make([]byte, 32), SignTreeHead: signer, Required: true}
	if _, err := AnchorAttestationEvidence(ev, o); err == nil || !strings.Contains(err.Error(), "tree-head signing failed: boom") {
		t.Errorf("%v", err)
	}
	o.Required = false
	if a, err := AnchorAttestationEvidence(ev, o); err != nil || a.Sth != nil {
		t.Errorf("%+v %v", a, err)
	}
}
