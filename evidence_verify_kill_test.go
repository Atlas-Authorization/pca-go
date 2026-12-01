package pca

import (
	"strings"
	"testing"
)

// Kill tests for evidence_verify.go: small edits of the reference's walkthrough bundle (loaded from the shared corpus), each
// asserting the one finding the edit must change.

func evkLoad(t *testing.T, prefix string) (map[string]any, map[string]any) {
	t.Helper()
	var b, tr map[string]any
	baseEachOrdered(t, "ref-evidence-bundle-py.json.gz", func(c *baseCase) {
		if b == nil && strings.HasPrefix(c.Name, prefix) {
			b, tr = vecObj(vecArg(c.Args, 0)), vecObj(vecArg(c.Args, 1))
		}
	})
	if b == nil {
		t.Fatalf("corpus case %q not found", prefix)
	}
	if tr == nil {
		tr = map[string]any{}
	}
	return b, tr
}

func evkCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func evkFinds(rep map[string]any, code string) []map[string]any {
	var out []map[string]any
	for _, x := range evL(rep["findings"]) {
		if m := evM(x); m["code"] == code {
			out = append(out, m)
		}
	}
	return out
}

func evkStat(rep map[string]any, code string) string {
	var s []string
	for _, m := range evkFinds(rep, code) {
		s = append(s, m["status"].(string))
	}
	return strings.Join(s, ",")
}

func evkOf(rep map[string]any, code, ref string) map[string]any {
	for _, m := range evkFinds(rep, code) {
		for _, r := range evL(m["refs"]) {
			if r == ref {
				return m
			}
		}
	}
	return nil
}

func TestEvKillHelpers(t *testing.T) {
	if evSign(-2) != -1 || evSign(0) != 0 || evSign(3) != 1 {
		t.Fatalf("evSign %d %d %d", evSign(-2), evSign(0), evSign(3))
	}
	if evU16Less("a", "a") || !evU16Less("a", "b") || evU16Less("b", "a") {
		t.Fatal("evU16Less")
	}
	if got := evNumOr0(map[string]any{"k": "abc"}, "k"); got != 0 {
		t.Fatalf("a non-numeric member counts as 0, got %v", got)
	}
	l := []any{"a", "b", "c", "d"}
	if got := evJoin(l, 3); got != "a; b; c" {
		t.Fatalf("evJoin 3: %q", got)
	}
	if got := evJoin(l, 9); got != "a; b; c; d" {
		t.Fatalf("evJoin 9: %q", got)
	}
	if !evEqN(nil, nil) || evEqN(nil, "x") || evEqN("x", nil) || !evEqN("a", "a") || evEqN("a", "b") {
		t.Fatal("evEqN")
	}
	f := &evFindings{}
	f.add("shape", "pass", nil, nil)
	if rep := evFinish(f, "d", evEmptySummary()); rep["consistent"] != true {
		t.Fatalf("one passing finding is consistent: %v", rep["consistent"])
	}
	f2 := &evFindings{}
	f2.add("principal.pinned", "pass", []string{"k"}, nil)
	f2.add("principal.pinned", "fail", []string{"k"}, nil)
	if rep := evFinish(f2, "d", evEmptySummary()); rep["attributed"] != false {
		t.Fatalf("a failed pin finding withdraws attribution: %v", rep["attributed"])
	}
}

func TestEvKillNotCanonicalizable(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evL(b["pcactns"])[0])["x"] = make(chan int)
	// the verifier's own steps: normalise, then digest (the digest is where an unsupported member type is refused)
	nb, nerr := NormalizeEvidenceBundle(b)
	if nerr == nil {
		_, nerr = EvidenceBundleDigest(nb)
	}
	if nerr == nil {
		t.Fatal("fixture broken: a channel member must make the bundle not canonicalizable")
	}
	rep := VerifyEvidenceBundle(b, tr)
	var texts []string
	for _, m := range evkFinds(rep, "shape") {
		texts = append(texts, m["text"].(string))
	}
	if len(texts) != 1 || !strings.Contains(texts[0], "(not canonicalizable: "+nerr.Error()+")") {
		t.Fatalf("shape findings %v, normalize error %v", texts, nerr)
	}
}

// evkSessionPcactn rewires the first PCActn to carry an intent_session whose session, root and schema are right and whose acc is
// the given value (its capability chain names no bundled grant, so no grant seq is compared).
func evkSessionPcactn(t *testing.T, b map[string]any, acc any) {
	t.Helper()
	S := evM(b["session_root"])
	sRef, ok := SessionRootDigest(S)
	if !ok {
		t.Fatal("session root digest")
	}
	sd, ok := actionSchemaDigest(evM(b["schema"])["doc"])
	if !ok {
		t.Fatal("schema digest")
	}
	p := evM(evL(b["pcactns"])[0])
	p["cap_chain"] = []any{map[string]any{"id": "nowhere"}}
	p["intent_session"] = map[string]any{"session": S["session"], "root": sRef, "schema": sd, "acc": acc}
}

func TestEvKillReplayPanicBecomesFinding(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evkSessionPcactn(t, b, "x")
	rep := VerifyEvidenceBundle(b, tr)
	found := false
	for _, m := range evkFinds(rep, "shape") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "replay aborted") {
			found = true
		}
	}
	if !found || rep["ok"] != false {
		t.Fatalf("an aborted replay is a failed shape finding: %v", evkFinds(rep, "shape"))
	}
}

func TestEvKillSessionClaimWithoutEvent(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evkSessionPcactn(t, b, []any{map[string]any{"id": "nope"}})
	rep := VerifyEvidenceBundle(b, tr)
	ok := false
	for _, m := range evkFinds(rep, "pcactn.session") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "has no matching accumulator event") {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("a claim with no event is refused: %v", evkFinds(rep, "pcactn.session"))
	}
}

func TestEvKillPrincipalKeysSorted(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	S := evM(b["session_root"])
	orig := evL(S["principals"])
	first := evidStr(evM(orig[0])["key"])
	qs, as := strings.Repeat("Q", 43), strings.Repeat("A", 43)
	S["principals"] = append([]any{map[string]any{"key": qs}, map[string]any{"key": as}}, orig...)
	rep := VerifyEvidenceBundle(b, tr)
	got := evL(evM(rep["summary"])["principal_keys"])
	want := []string{first, as, qs}
	if len(got) != 3 {
		t.Fatalf("principal_keys %v", got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("principal_keys not sorted: %v", got)
		}
	}
}

func TestEvKillMapProblemsJoinedToThree(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	mv := evM(evL(b["maps"])[0])
	mm := evM(evM(mv["map"])["metrics"])
	for k := range mm {
		mm[k] = jsNumber(-7)
	}
	probs := evL(IntentVerifyMap(ixIn(mv["map"]))["problems"])
	if len(probs) < 4 {
		t.Fatalf("need at least 4 problems, got %d", len(probs))
	}
	want := evidStr(probs[0]) + "; " + evidStr(probs[1]) + "; " + evidStr(probs[2])
	rep := VerifyEvidenceBundle(b, tr)
	ok := false
	for _, m := range evkFinds(rep, "map.replay") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "("+want+").") {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("map.replay detail is the first three problems: %v", evkFinds(rep, "map.replay"))
	}
}

func TestEvKillReceiptAgeFromTrust(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/keysets/age 10/undefined")
	tr["acc"] = map[string]any{"max_receipt_age_s": jsNumber(9)}
	rep := VerifyEvidenceBundle(b, tr)
	if !strings.Contains(evkStat(rep, "accumulator.receipts"), "fail") {
		t.Fatalf("a 10 s old receipt exceeds max_receipt_age_s 9: %v", evkFinds(rep, "accumulator.receipts"))
	}
}

func TestEvKillKeySetsBadSignature(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	if got := evkStat(VerifyEvidenceBundle(b, tr), "acc.keysets"); got != "pass" {
		t.Fatalf("base key set: %q", got)
	}
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	acc := evM(b["accumulator"])
	orig := evM(evL(acc["sequencer_keys"])[0])
	bad := evkCopy(orig)
	bad["issued_at"] = jsNumber(evF(orig["issued_at"]) - 1)
	acc["sequencer_keys"] = []any{bad, orig}
	rep := VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "acc.keysets", "keyset#0:1"); m == nil || m["status"] != "fail" {
		t.Fatalf("the altered key set must fail: %v", evkFinds(rep, "acc.keysets"))
	}
	if m := evkOf(rep, "acc.keysets", "keyset#1:1"); m == nil || m["status"] != "pass" {
		t.Fatalf("the genuine key set after it must still pass: %v", evkFinds(rep, "acc.keysets"))
	}
	if len(evkFinds(rep, "acc.keysets")) != 2 {
		t.Fatalf("one finding per key set: %v", evkFinds(rep, "acc.keysets"))
	}
}

func TestEvKillPcactnRoots(t *testing.T) {
	// a one-link chain still has its root
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	p := evM(evL(b["pcactns"])[1])
	p["cap_chain"] = []any{evL(p["cap_chain"])[0]}
	rep := VerifyEvidenceBundle(b, tr)
	for _, m := range evkFinds(rep, "pcactn.verify") {
		if strings.Contains(m["text"].(string), "empty capability chain") {
			t.Fatalf("a one-link chain is not empty: %v", m["text"])
		}
	}
	// the same grant id with another body is not G_0
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	p = evM(evL(b["pcactns"])[0])
	chain := evL(p["cap_chain"])
	cp := evkCopy(evM(chain[0]))
	cp["zz"] = jsNumber(1)
	chain[0] = cp
	rep = VerifyEvidenceBundle(b, tr)
	found := false
	for _, m := range evkFinds(rep, "pcactn.root") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "not G_0 or a verified delta") {
			found = true
		}
	}
	if !found {
		t.Fatalf("a grant that is not byte-equal to G_0 is not its root: %v", evkFinds(rep, "pcactn.root"))
	}
}

func TestEvKillEffects(t *testing.T) {
	// an effect naming no bundled PCActn does not stop the next one
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	b["effects"] = append([]any{map[string]any{"pcactn_digest": "nope"}}, evL(b["effects"])...)
	rep := VerifyEvidenceBundle(b, tr)
	if got := evkStat(rep, "effect.binding"); !strings.Contains(got, "fail") || !strings.Contains(got, "pass") {
		t.Fatalf("effect.binding %q", got)
	}
	// withheld params
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(b["effects"])[0]), "params")
	if got := evkStat(VerifyEvidenceBundle(b, tr), "effect.binding"); got != "unverified" {
		t.Fatalf("withheld params: %q", got)
	}
	// no charged member
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(b["effects"])[0]), "charged")
	if got := evkFinds(VerifyEvidenceBundle(b, tr), "effect.charged"); len(got) != 0 {
		t.Fatalf("no charged member, no finding: %v", got)
	}
	// a charged ref that is not an action.params path
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evM(evL(b["effects"])[0])["charged"])["ref"] = "foo"
	rep = VerifyEvidenceBundle(b, tr)
	m := evkFinds(rep, "effect.charged")
	if len(m) != 1 || m[0]["status"] != "unverified" || !strings.Contains(m[0]["text"].(string), "no numeric foo to compare") {
		t.Fatalf("foo ref: %v", m)
	}
}

func TestEvKillNoJitConsentForReversibleSubject(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	if len(evkFinds(VerifyEvidenceBundle(b, tr), "jit.consent")) != 1 {
		t.Fatal("the irreversible subject carries a consent finding")
	}
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	subj := evM(b["subject"])
	var p map[string]any
	for _, pv := range evL(b["pcactns"]) {
		if d, err := HashCanonical(pv); err == nil && d == subj["pcactn_digest"] {
			p = evM(pv)
		}
	}
	if p == nil {
		t.Fatal("subject pcactn not found")
	}
	evM(p["action"])["reversibility_class"] = "reversible"
	d, err := HashCanonical(p)
	if err != nil {
		t.Fatal(err)
	}
	subj["pcactn_digest"] = d
	if got := evkFinds(VerifyEvidenceBundle(b, tr), "jit.consent"); len(got) != 0 {
		t.Fatalf("a reversible subject needs no JIT consent: %v", got)
	}
}

func TestEvKillAccumulatorArithmetic(t *testing.T) {
	// a contribution that cannot be recomputed: post equal to the running value is only unverified
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(b["effects"])[0]), "params")
	evM(evL(evM(b["accumulator"])["events"])[0])["post"] = jsNumber(0)
	rep := VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "accumulator.arithmetic", "acc:trip_spend#0"); m == nil || m["status"] != "unverified" {
		t.Fatalf("post == pre with params withheld: %v", evkFinds(rep, "accumulator.arithmetic"))
	}
	// running value: counted events advance it, a released one leaves it where it was
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	acc := evM(b["accumulator"])
	e0 := evM(evL(acc["events"])[0])
	e1 := evkCopy(e0)
	e1["post"], e1["status"] = jsNumber(1), "released"
	e2 := evkCopy(e0)
	e2["post"] = jsNumber(155600)
	acc["events"] = []any{e0, e1, e2}
	rep = VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "accumulator.arithmetic", "acc:trip_spend#2"); m == nil || m["status"] != "pass" {
		t.Fatalf("third event: %v", evkFinds(rep, "accumulator.arithmetic"))
	}
	if m := evkOf(rep, "accumulator.arithmetic", "acc:trip_spend#1"); m == nil || m["status"] != "fail" {
		t.Fatalf("released event whose post moved: %v", evkFinds(rep, "accumulator.arithmetic"))
	}
}

func TestEvKillAccumulatorCap(t *testing.T) {
	// the event names no admitting grant: the PCActn's own root decides
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(evM(b["accumulator"])["events"])[0]), "delta")
	rep := VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "accumulator.cap", "acc:trip_spend#0"); m == nil || m["status"] != "pass" || !strings.Contains(m["text"].(string), "cap 80000") {
		t.Fatalf("grant cap: %v", evkFinds(rep, "accumulator.cap"))
	}
	// a declared cap bounds the post
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evL(evM(b["session_root"])["accumulators"])[0])["cap"] = jsNumber(1000)
	rep = VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "accumulator.cap", "acc:trip_spend#0"); m == nil || m["status"] != "fail" || !strings.Contains(m["text"].(string), "cap 1000") {
		t.Fatalf("declared cap: %v", evkFinds(rep, "accumulator.cap"))
	}
	// no domain_max: the grant cap alone
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(evM(b["session_root"])["accumulators"])[0]), "domain_max")
	rep = VerifyEvidenceBundle(b, tr)
	if m := evkOf(rep, "accumulator.cap", "acc:trip_spend#0"); m == nil || m["status"] != "pass" || !strings.Contains(m["text"].(string), "cap 80000") {
		t.Fatalf("no domain_max: %v", evkFinds(rep, "accumulator.cap"))
	}
}

func TestEvKillRevocationMaxAge(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evM(b["session_root"])["revocation"])["max_age_s"] = jsNumber(0)
	if got := evkStat(VerifyEvidenceBundle(b, tr), "revocation.epoch"); got != "fail" {
		t.Fatalf("an epoch 500 ms old exceeds max_age_s 0: %q", got)
	}
}

func TestEvKillOpeningPrincipalIsAttributed(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	q := strings.Repeat("Q", 43)
	evM(evM(b["statement"])["opening"])["principal"] = q
	rep := VerifyEvidenceBundle(b, tr)
	keys := evL(evM(evM(rep["summary"])["attribution"])["keys_to_check"])
	found := false
	for _, k := range keys {
		if k == q {
			found = true
		}
	}
	if !found {
		t.Fatalf("the opening's signer is a key to check: %v", keys)
	}
	b, tr = evkLoad(t, "verifyEvidenceBundle/walkthrough")
	evM(evM(b["statement"])["opening"])["principal"] = jsNumber(5)
	rep = VerifyEvidenceBundle(b, tr)
	keys = evL(evM(evM(rep["summary"])["attribution"])["keys_to_check"])
	if len(keys) != 1 {
		t.Fatalf("a non-string principal is not a key: %v", keys)
	}
}
