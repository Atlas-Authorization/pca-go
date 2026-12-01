package pca

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestLane8XMLNamespaceLookup(t *testing.T) {
	uri, ok := (&xmlNode{}).lookupNS("xml")
	if !ok || uri != "http://www.w3.org/XML/1998/namespace" {
		t.Fatalf("xml prefix: %q %v", uri, ok)
	}
}

func TestLane8ApiProfilesRejectBadRenders(t *testing.T) {
	_, err := ActionSpcExpectation(map[string]any{"unreviewed": true}, "https://shop.example", "")
	if err == nil || !strings.Contains(err.Error(), "psd2_unlinkable") {
		t.Fatalf("spc: %v", err)
	}
	_, err = ActionCibaApprovalDetails(map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "approvalRenderDigest") {
		t.Fatalf("ciba: %v", err)
	}
}

func TestLane8SettleStaleZeroTimeout(t *testing.T) {
	st := NewMemoryOperationStore()
	p := OperationRecord{ID: "z", State: OpPending, StartedAt: 10}
	if _, _, err := st.Create(p); err != nil {
		t.Fatal(err)
	}
	got, err := settleStale(st, p, 11, 0)
	if err != nil || got.State != OpAborted {
		t.Fatalf("zero timeout settles: %+v %v", got, err)
	}
}

func TestLane8TypeTagMatchUndecidable(t *testing.T) {
	if m, d := typeTagMatch(5, "x"); m || d {
		t.Fatalf("non-string non-object: %v %v", m, d)
	}
}

func lane8Signer(t *testing.T) *KeyPair {
	t.Helper()
	k, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestLane8OpenOptimisticNonFiniteOptions(t *testing.T) {
	negInf := math.Inf(-1)
	pc := map[string]any{"action": map[string]any{"reversibility_class": "R2"}}
	// a -Infinity server time or issued_at is not finite: it falls back to the defaults instead of being used
	body, err := OpenOptimistic(pc, OpenOptimisticOptions{ServerNow: &negInf, IssuedAt: &negInf}, lane8Signer(t))
	if err != nil {
		t.Fatalf("-Infinity options fall back: %v", err)
	}
	iss, err := body["issued_at"].(json.Number).Float64()
	if err != nil || iss < 1e12 {
		t.Fatalf("issued_at defaults to now: %v %v", iss, err)
	}
	// nothing given: server time is the clock, not zero
	body, err = OpenOptimistic(pc, OpenOptimisticOptions{}, lane8Signer(t))
	if err != nil {
		t.Fatal(err)
	}
	if iss, _ = body["issued_at"].(json.Number).Float64(); iss < 1e12 {
		t.Fatalf("server time defaults to the clock: %v", iss)
	}
}

func TestLane8OpenOptimisticUnhashable(t *testing.T) {
	pc := map[string]any{"x": math.NaN()}
	if body, err := OpenOptimistic(pc, OpenOptimisticOptions{}, lane8Signer(t)); err == nil || body != nil {
		t.Fatalf("an unhashable PCActn must be refused: %v %v", body, err)
	}
}

func TestLane8LearnerViewErrorsAreReturned(t *testing.T) {
	v := NewIntentLearnerView(&IntentLearner{omega: map[string]any{}}, nil)
	if got, err := v.Vetoed("nope", nil); err == nil || got {
		t.Fatalf("Vetoed over an unknown verb: %v %v", got, err)
	}
	if got, err := WalletPriorAdmittedPpm(nil, nil, nil, nil); err == nil || got != 0 {
		t.Fatalf("WalletPriorAdmittedPpm over a malformed omega: %v %v", got, err)
	}
}

func TestLane8RegexBudgetAmbientAndScale(t *testing.T) {
	// a budget that IS the ambient provider's budget does not chain to itself
	b := &regexBudget{}
	SetRegexBudgetProvider(func() *RegexBudget { return b })
	ok := b.chargeProg(1, 1, 1)
	SetRegexBudgetProvider(nil)
	if !ok || b.evaluations != 1 {
		t.Fatalf("self-ambient charge: %v %d", ok, b.evaluations)
	}
	// a request-scale budget multiplies every per-document cap
	if !(&regexBudget{scale: regexRequestScale, evaluations: maxRegexEvaluationsPerDoc * 2}).chargeProg(1, 1, 0) {
		t.Fatal("evaluations cap is multiplied by the scale")
	}
	if !(&regexBudget{scale: regexRequestScale}).chargeProg(maxRegexSourceCharsPerDoc*2, 1, 0) {
		t.Fatal("source-chars cap is multiplied by the scale")
	}
	if !(&regexBudget{scale: regexRequestScale}).chargeProg(1, 1, maxRegexStepsPerDoc/2) {
		t.Fatal("steps cap is multiplied by the scale")
	}
	if (&regexBudget{scale: regexRequestScale}).chargeProg(1, 1, maxRegexStepsPerDoc*regexRequestScale) {
		t.Fatal("steps beyond the scaled cap are refused")
	}
}

func TestLane8FheClaimScaleBoundaries(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	actn := map[string]any{
		"risk_claim": map[string]any{"inputs": map[string]any{"semanticDistance": jsNumber(1), "reversibility": jsNumber(1), "blastRadius": jsNumber(0),
			"taint": jsNumber(0), "confidence": jsNumber(1), "age": jsNumber(0)}}, // transforms to [1 0 0 0 0 0]
		"action": map[string]any{"params_digest": "d"}, "aud": "a", "counter": jsNumber(1),
	}
	var saw []int64
	enc := func(pk string, scaled []int64) (string, error) { saw = scaled; return "ct", nil }
	run := func(scale float64) error {
		_, err := FheEncryptedRiskClaim(actn, "pk", map[string]any{"scale": jsNumber(scale)}, secret, "ctx", enc)
		return err
	}
	if err := run(9007199254740991); err != nil || len(saw) != 6 || saw[0] != 9007199254740991 {
		t.Fatalf("the largest safe integer is accepted: %v %v", err, saw)
	}
	if err := run(9007199254740992); err == nil || !strings.Contains(err.Error(), "safe integers") {
		t.Fatalf("2^53 is refused: %v", err)
	}
	if err := run(0.5); err == nil || !strings.Contains(err.Error(), "scale must be a positive integer") {
		t.Fatalf("a bad scale is refused: %v", err)
	}
}

func TestLane8WalletAnswerChecks(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(over map[string]any) any {
		body := map[string]any{"v": jsNumber(1), "principal": kp.Public, "nonce": "abcdefgh", "action_digest": "d", "answer": "approve"}
		for k, v := range over {
			body[k] = v
		}
		out, err := WalletSignAnswer(body, seed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !walletAnswerOK(signed(nil), kp.Public) {
		t.Fatal("a well-formed signed answer with an 8-character nonce is accepted")
	}
	if walletAnswerOK(signed(map[string]any{"nonce": "abcdefg"}), kp.Public) {
		t.Fatal("a 7-character nonce is refused")
	}
	if walletAnswerOK(signed(map[string]any{"principal": "someone-else"}), kp.Public) {
		t.Fatal("an answer naming another principal is refused even if its signature is valid")
	}
	if walletAnswerOK(signed(map[string]any{"v": jsNumber(2)}), kp.Public) {
		t.Fatal("an unknown version is refused even if its signature is valid")
	}
	if good, err := walletVerifyKind("p", "k", map[string]any{"x": math.NaN()}, "s"); good || err == nil {
		t.Fatalf("an unhashable body: %v %v", good, err)
	}
}

func TestLane8EatCoSignDefaultsToClock(t *testing.T) {
	kp, err := GeneratePqKeyPair("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	out, err := EatCoSignAttestation(map[string]any{"tier": "t", "trustworthy": true}, EatCoSignOptions{Pq: kp})
	if err != nil {
		t.Fatal(err)
	}
	at, err := out["cosig"].(map[string]any)["cosignedAt"].(json.Number).Float64()
	if err != nil || at < 1e12 {
		t.Fatalf("cosignedAt defaults to the clock: %v %v", at, err)
	}
}

func TestLane8AssuranceRequirementJSON(t *testing.T) {
	var r AssuranceRequirement
	if err := r.UnmarshalJSON([]byte(`[1]`)); err != nil || r.invalid != "assurance: unknown assurance requirement(s): invalid (fail closed)" {
		t.Fatalf("a non-object requirement fails closed: %v %q", err, r.invalid)
	}
	var z AssuranceRequirement
	if err := z.UnmarshalJSON([]byte(`{"zk": [ 1 ]}`)); err != nil || z.invalid != "assurance: unknown zk requirement [1] (fail closed)" {
		t.Fatalf("the refused value is shown compact: %v %q", err, z.invalid)
	}
	var th AssuranceRequirement
	if err := th.UnmarshalJSON([]byte(`{"threshold":["frost","mpc"]}`)); err != nil || th.invalid != "" || len(th.Threshold) != 2 || th.Threshold[0] != "frost" || th.Threshold[1] != "mpc" {
		t.Fatalf("threshold schemes are kept: %+v %v", th, err)
	}
	for _, k := range []string{"allowAwaitingAudit", "allowPreview"} {
		var a AssuranceRequirement
		if err := a.UnmarshalJSON([]byte(`{"` + k + `":true}`)); err != nil || !a.AllowAwaitingAudit || a.invalid != "" {
			t.Fatalf("%s true: %+v %v", k, a, err)
		}
		var f AssuranceRequirement
		if err := f.UnmarshalJSON([]byte(`{"` + k + `":false}`)); err != nil || f.AllowAwaitingAudit {
			t.Fatalf("%s false: %+v %v", k, f, err)
		}
	}
}

func lane8RagFixture() (any, []any, []any) {
	pol := []any{map[string]any{"verb": "can_view", "resource": "document:*"}}
	docs := []any{map[string]any{"id": "d", "acl": map[string]any{"relation": "can_view", "object": "document:d"}}}
	return "user:alice", docs, pol
}

func TestLane8RagFilterRecorderAndHashing(t *testing.T) {
	who, docs, pol := lane8RagFixture()
	out, dec, err := RagFilterDocuments(who, docs, pol, nil)
	if err != nil || len(out) != 1 {
		t.Fatalf("fixture must admit the document: %v %v %v", out, dec, err)
	}
	if out, _, err := RagFilterDocuments(who, docs, pol, &RagFilterOptions{}); err != nil || len(out) != 1 {
		t.Fatalf("options without a recorder: %v %v", out, err)
	}
	rec, err := NewProvenanceRecorder(ProvenanceRecorderOptions{Mediator: "rag-harness", Kid: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	if out, _, err := RagFilterDocuments(who, docs, pol, &RagFilterOptions{Recorder: rec}); err != nil || len(out) != 1 {
		t.Fatalf("with a recorder: %v %v", out, err)
	}
	if n := len(rec.Receipts()); n != 1 {
		t.Fatalf("every admitted document is recorded as retrieval content: %d receipts", n)
	}
	bad := []any{map[string]any{"id": "\xed\xa0\x80"}}
	if out, dec, err := RagFilterDocuments(who, bad, pol, nil); err == nil {
		t.Fatalf("an id with no canonical form is an error: %v %v", out, dec)
	}
}
