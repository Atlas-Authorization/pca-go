package pca

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// Kill tests (lane p6) for evidence_verify.go.

func p6xText(m map[string]any) string {
	if m == nil {
		return "<missing>"
	}
	return m["text"].(string)
}

func TestP6xTsReasonOnlyRenamesAHeadBeforeTheSeparator(t *testing.T) {
	for in, want := range map[string]string{
		"chain":                  "chain",
		"chain: x":               "cap_chain: x",
		"freshness_anchor: y":    "freshness: y",
		"plain: z":               "plain: z",
		"freshness_anchor":       "freshness_anchor",
		"leaf_signature: signature does not verify under the leaf holder key": "leaf_signature: signature does not verify under the leaf holder key / suite",
	} {
		if got := evTsReason(in); got != want {
			t.Errorf("evTsReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestP6xEvSignOfAFraction(t *testing.T) {
	if evSign(0.5) != 1 || evSign(-0.5) != -1 {
		t.Fatalf("evSign(0.5)=%d evSign(-0.5)=%d", evSign(0.5), evSign(-0.5))
	}
}

// Findings equal in code, refs and status are ordered by their text, and an empty-string ref is no ref at all.
func TestP6xEvFinishOrdersByTextAndKeepsEmptyRefTies(t *testing.T) {
	f := &evFindings{}
	f.add("shape", "fail", nil, "b")
	f.add("shape", "fail", nil, "a")
	rep := evFinish(f, "d", evEmptySummary())
	fs := evL(rep["findings"])
	if len(fs) != 2 || !strings.Contains(p6xText(evM(fs[0])), "(a)") {
		t.Fatalf("the text decides the order: %v", fs)
	}
	g := &evFindings{}
	g.add("shape", "pass", []string{""}, nil)
	g.add("shape", "pass", nil, nil)
	fs = evL(evFinish(g, "d", evEmptySummary())["findings"])
	if len(fs) != 2 || len(evL(evM(fs[0])["refs"])) != 1 {
		t.Fatalf("a finding with one empty ref ties with one without refs and keeps its place: %v", fs)
	}
}

func p6xAcc(id string, key any, holder string) map[string]any {
	return map[string]any{"id": id, "agg": "sum", "unit": "u", "sel": map[string]any{"verbs": []any{"v"}}, "win": map[string]any{"kind": "task"},
		"key": key, "holder": map[string]any{"kind": holder}}
}

func p6xCtx(accs, mons []any, history []any, params map[string]any) (map[string]any, map[string]any) {
	S := map[string]any{"accumulators": accs, "monitors": mons}
	ctx := evAccContext(S, history, params, jnum(100), map[string]any{"verbs": map[string]any{}})
	return evM(ctx["state"]), evM(ctx["monitors"])
}

// A grouped accumulator whose key parameter is present has a pre-state.
func TestP6xAccContextGroupedAccumulatorWithItsKeyHasAState(t *testing.T) {
	st, _ := p6xCtx([]any{p6xAcc("g", "action.params.k", "site_local")}, nil, []any{}, map[string]any{"k": "x"})
	got := evM(st["g"])
	if len(st) != 1 || got == nil || got["sum"] != jsNumber(0) {
		t.Fatalf("state: %v", st)
	}
}

// A grouped accumulator whose key parameter is missing has no state, and the accumulators after it still do; sequenced ones never do.
func TestP6xAccContextMissingKeySkipsOnlyThatAccumulator(t *testing.T) {
	st, _ := p6xCtx([]any{p6xAcc("g", "action.params.k", "site_local"), p6xAcc("seq", nil, "sequenced"), p6xAcc("u", nil, "site_local")}, nil, []any{}, map[string]any{})
	if _, has := st["u"]; !has || len(st) != 1 {
		t.Fatalf("state: %v", st)
	}
}

// A monitor's folded state is recorded; one with no state (an unknown kind that saw a counted event) is recorded as null.
func TestP6xAccContextMonitorStates(t *testing.T) {
	mons := []any{map[string]any{"id": "m1", "kind": "never", "status": "committed"}, map[string]any{"id": "m2", "kind": "bogus"}}
	_, ms := p6xCtx(nil, mons, []any{}, map[string]any{})
	if ms["m1"] != "clean" || ms["m2"] != "idle" {
		t.Fatalf("empty history: %v", ms)
	}
	ev := map[string]any{"status": "committed", "verb": "v", "resource": "r", "params": map[string]any{}, "t": jnum(1)}
	_, ms = p6xCtx(nil, mons[1:], []any{ev}, map[string]any{})
	if v, has := ms["m2"]; !has || v != nil {
		t.Fatalf("an unknown kind has no state after a counted event: %#v", ms)
	}
}

// Sequencer key sets are replayed in issue order whatever order the bundle lists them in.
func TestP6xKeySetsReplayedInIssueOrder(t *testing.T) {
	s, _ := ev2SeqSession(t, func(rcpt, other, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 2, IssuedAt: killFixIat - 2_000, Kid: "k2", Key: other}, {Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}}
	})
	rep := s.Verify()
	for _, ref := range []string{"keyset#0:1", "keyset#1:2"} {
		if m := evkOf(rep, "acc.keysets", ref); m == nil || m["status"] != "pass" {
			t.Fatalf("%s: %v", ref, evkFinds(rep, "acc.keysets"))
		}
	}
}

// A key set the session root does not pin is refused and the key sets after it are still replayed.
func TestP6xRefusedKeySetDoesNotStopTheNext(t *testing.T) {
	s, _ := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}}
	})
	s.accum()["sequencer_keys"] = append([]any{map[string]any{"sequencer": jnum(5)}}, s.accum()["sequencer_keys"].([]any)...)
	rep := s.Verify()
	if m := evkOf(rep, "acc.keysets", "keyset#1:1"); m == nil || m["status"] != "pass" {
		t.Fatalf("the good set after the refused one: %v", evkFinds(rep, "acc.keysets"))
	}
}

// An identical duplicate of a key set is no equivocation and is not the one the later conflicting set is compared with.
func TestP6xEquivocationNamesTheFirstSeenSet(t *testing.T) {
	s, _ := ev2SeqSession(t, func(rcpt, other, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 2, IssuedAt: killFixIat - 3_000, Key: rcpt}, {Version: 2, IssuedAt: killFixIat - 3_000, Key: rcpt},
			{Version: 2, IssuedAt: killFixIat - 2_900, Kid: "k3", Key: other}}
	})
	rep := s.Verify()
	eq := evkFinds(rep, "acc.keysets.equivocation")
	if len(eq) != 1 {
		t.Fatalf("equivocation: %v", eq)
	}
	refs := evL(eq[0]["refs"])
	if len(refs) != 2 || refs[0] != "keyset#0:2" || refs[1] != "keyset#2:2" {
		t.Fatalf("refs: %v", refs)
	}
}

// A key set issued exactly at the admission time is the newest one in force: it supersedes the earlier set.
func TestP6xKeySetIssuedAtAdmissionSupersedes(t *testing.T) {
	s, d := ev2SeqSession(t, func(rcpt, other, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}, {Version: 2, IssuedAt: killFixIat, Kid: "k2", Key: other}}
	})
	rep := s.Verify()
	if got := evkStat(rep, "accumulator.receipts"); got != "fail" {
		t.Fatalf("receipt for %s: %q", d, got)
	}
}

// A key set may be issued up to ReceiptSkewMs after the admission time, not a millisecond later.
func TestP6xKeySetSkewBoundary(t *testing.T) {
	for _, c := range []struct {
		after int64
		want  string
	}{{int64(ReceiptSkewMs), "pass"}, {int64(ReceiptSkewMs) + 1, "fail"}} {
		s, _ := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
			return []killKeySpec{{Version: 1, IssuedAt: killFixIat + c.after, Key: rcpt}}
		})
		if got := evkStat(s.Verify(), "accumulator.receipts"); got != c.want {
			t.Fatalf("issued %d ms after admission: %q, want %q", c.after, got, c.want)
		}
	}
}

// The label of a receipt with no (or a null) seq is its index in the bundle.
func TestP6xReceiptWithoutSeqIsLabelledByIndex(t *testing.T) {
	for _, nullSeq := range []bool{false, true} {
		s, _ := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
			return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}}
		})
		r := evM(evL(s.accum()["receipts"])[0])
		if nullSeq {
			r["seq"] = nil
		} else {
			delete(r, "seq")
		}
		rep := s.Verify()
		if len(evkFinds(rep, "accumulator.receipts")) != 1 {
			t.Fatalf("receipts: %v", evkFinds(rep, "accumulator.receipts"))
		}
		if m := evkOf(rep, "accumulator.receipts", "receipt:trip_spend#0"); m == nil {
			t.Fatalf("null=%v: %v", nullSeq, evkFinds(rep, "accumulator.receipts"))
		}
	}
}

// A receipt that expires exactly when the action is admitted had not yet expired.
func TestP6xReceiptExpiringAtAdmissionIsNotExpired(t *testing.T) {
	s := killFixIntentSession(t, killSessSequenced())
	root, err := KeyPairFromSeed(s.F.seqRoot.priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	rcpt := killFixKey("seq-receipt")
	f := s.F
	f.grant = s.G0
	f.params = map[string]any{"offer_id": "OF-1", "total": jnum(38_900), "add_ons": []any{"none"}, "refundable": false}
	f.build()
	f.p["intent_session"] = map[string]any{"session": f.session, "root": f.R, "seq": jnum(0), "schema": f.schemaD, "acc": []any{}}
	f.resign()
	rd, ok := PcactnReservationDigest(deepM(t, f.p))
	if !ok {
		t.Fatal("reservation digest")
	}
	r, err := SignAccReceipt(map[string]any{"v": jnum(1), "kind": "pca-acc-receipt", "session": f.session, "acc": "trip_spend", "seq": jnum(3),
		"pre": jnum(10_000), "delta": jnum(38_900), "post": jnum(48_900), "pcactn_digest": rd, "aud": v2Aud, "issued_at": jnum(v2Now - 5_000),
		"expires_at": jnum(killFixIat), "kid": "k1", "ledger": map[string]any{"index": jnum(7), "head": killFixDigest("ledger-head")}}, rcpt, nil)
	if err != nil {
		t.Fatal(err)
	}
	dg, ok := accReceiptDigest(deep(t, r))
	if !ok {
		t.Fatal("receipt digest")
	}
	f.is()["acc"] = []any{map[string]any{"id": "trip_spend", "post": jnum(48_900), "receipt": dg}}
	f.resign()
	s.accum()["receipts"] = append(s.accum()["receipts"].([]any), r)
	_, d := s.record(deepM(t, f.p), f.params)
	s.Event(d, 48_900, 0, "")
	s.accum()["sequencer_keys"] = killFixKeySets(t, root, killKeySpec{Version: 1, IssuedAt: killFixIat - 10_000, Key: rcpt})
	for _, m := range evkFinds(s.Verify(), "accumulator.receipts") {
		if strings.Contains(p6xText(m), "had expired when the action was admitted") {
			t.Fatalf("expires_at equals the admission time: %v", m)
		}
	}
}

func p6xMaxAcc() killSessOpt {
	return func(f *v2fx) {
		a := tripAcc()
		a["agg"] = "max"
		f.S["accumulators"] = []any{a}
	}
}

// A max accumulator's running value is the largest contribution, not their sum.
func TestP6xMaxAccumulatorArithmetic(t *testing.T) {
	s := killFixIntentSession(t, p6xMaxAcc())
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	_, a2 := s.Act(s.G0, 0, 500, 1_000)
	s.Event(a1, 1_000, 0, "")
	s.Event(a2, 1_000, 0, "")
	rep := s.Verify()
	for _, ref := range []string{"acc:trip_spend#0", "acc:trip_spend#1"} {
		if m := evkOf(rep, "accumulator.arithmetic", ref); m == nil || m["status"] != "pass" {
			t.Fatalf("%s: %v", ref, evkFinds(rep, "accumulator.arithmetic"))
		}
	}
}

// A released event is skipped for the cap check; the committed event after it is still checked.
func TestP6xCapCheckContinuesAfterAReleasedEvent(t *testing.T) {
	s := killFixIntentSession(t)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	_, rel := s.Act(s.G0, 0, 500, 1_500)
	_, a2 := s.Act(s.G0, 0, 2_000, 3_000)
	s.Event(a1, 1_000, 0, "")
	s.Event(rel, 1_000, 0, "released")
	s.Event(a2, 3_000, 0, "")
	rep := s.Verify()
	if m := evkOf(rep, "accumulator.cap", "acc:trip_spend#2"); m == nil || m["status"] != "pass" {
		t.Fatalf("accumulator.cap: %v", evkFinds(rep, "accumulator.cap"))
	}
}

// An epoch issued exactly at the action time is in force at it.
func TestP6xRevocationEpochIssuedAtTheActionTime(t *testing.T) {
	s := killFixIntentSession(t, killSessRevocation(60))
	s.AddEpoch(killFixIat, "kill/x1")
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	rep := s.Verify()
	if len(evkFinds(rep, "revocation.epoch")) != 1 {
		t.Fatalf("revocation.epoch: %v", evkFinds(rep, "revocation.epoch"))
	}
	for _, m := range evkFinds(rep, "revocation.epoch") {
		if strings.Contains(p6xText(m), "every epoch was issued after the action") {
			t.Fatalf("an epoch issued at the action time is not after it: %v", m)
		}
	}
}

// A single epoch is the one in force and is handed to the PCActn's session check.
func TestP6xSingleRevocationEpochVerifiesTheSessionCheck(t *testing.T) {
	s := killFixIntentSession(t, killSessRevocation(60))
	s.AddEpoch(killFixIat-2_000, "kill/x1")
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	ev2Want(t, s.Verify(), a1, "pass")
}

// An action whose effect record withholds its params cannot have its v2 checks run: unverified.
func TestP6xWithheldParamsLeaveTheSessionCheckUnverified(t *testing.T) {
	s := killFixIntentSession(t)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	eff := evL(s.Parts["effects"])
	delete(evM(eff[len(eff)-1]), "params")
	rep := s.Verify()
	m := ev2Sess(rep, a1)
	if m == nil || m["status"] != "unverified" || !strings.Contains(p6xText(m), "the core v2 checks need the plaintext params of the effect record") {
		t.Fatalf("pcactn.session: %v", evkFinds(rep, "pcactn.session"))
	}
}

// A revocation epoch in the bundle of a session root that names no revocation authority is refused.
func TestP6xEpochWithoutARevocationAuthorityFails(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(b["session_root"]), "revocation")
	m := evkFinds(VerifyEvidenceBundle(b, tr), "revocation.epoch")
	if len(m) != 1 || m[0]["status"] != "fail" || !strings.Contains(p6xText(m[0]), "the session root names no revocation authority") {
		t.Fatalf("revocation.epoch: %v", m)
	}
}

// Without max_age_s the default bound (in seconds) applies, converted to milliseconds.
func TestP6xRevocationDefaultMaxAgeIsInSeconds(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evM(b["session_root"])["revocation"]), "max_age_s")
	if got := evkStat(VerifyEvidenceBundle(b, tr), "revocation.epoch"); got != "pass" {
		t.Fatalf("an epoch 500 ms old is within the default bound: %q", got)
	}
}

// A charged ref that is no action.params path names no parameter, even when the params carry a member with the empty name.
func TestP6xChargedRefWithoutAParamsPathBindsNothing(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	e := evM(evL(b["effects"])[0])
	evM(e["params"])[""] = jnum(5)
	evM(e["charged"])["ref"] = "foo"
	m := evkFinds(VerifyEvidenceBundle(b, tr), "effect.charged")
	if len(m) != 1 || m[0]["status"] != "unverified" || !strings.Contains(p6xText(m[0]), "no numeric foo to compare") {
		t.Fatalf("effect.charged: %v", m)
	}
}

// An anchor must name an artifact of this bundle: the schema, a map, or an observation of a verified answer, each by its own digest.
func TestP6xAnchorKinds(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(tr, "anchorGuardian")
	maps, answers := evL(b["maps"]), evL(b["answers"])
	if len(maps) == 0 || len(answers) == 0 {
		t.Fatalf("fixture: %d maps, %d answers", len(maps), len(answers))
	}
	obs, err := WalletAnswerRef(evM(answers[0]))
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]any{"map": evM(maps[0])["commit"], "schema": evM(evM(b["session_root"])["schema"])["digest"], "observation": obs,
		"statement": evM(b["statement"])["commit"]}
	bad := strings.Repeat("A", 43)
	base := evM(evL(b["anchors"])[0])
	anchors := []any{base}
	want := map[string]string{}
	i := int64(100)
	for _, kind := range []string{"map", "schema", "observation", "statement"} {
		for _, isGood := range []bool{true, false} {
			a := evkCopy(base)
			a["kind"], a["index"] = kind, jnum(i)
			ref, w := "anchor:"+kind+":"+string(jnum(i)), "unverified"
			if isGood {
				a["digest"] = good[kind]
			} else {
				a["digest"], w = bad, "fail"
			}
			want[ref] = w
			anchors = append(anchors, a)
			i++
		}
	}
	u := evkCopy(base)
	u["kind"], u["digest"], u["index"] = "bogus", good["map"], jnum(i)
	want["anchor:bogus:"+string(jnum(i))] = "fail"
	b["anchors"] = append(anchors, u)
	rep := VerifyEvidenceBundle(b, tr)
	for ref, w := range want {
		if m := evkOf(rep, "anchor.inclusion", ref); m == nil || m["status"] != w {
			t.Errorf("%s: want %s, got %v", ref, w, m)
		}
	}
}

// The delta chain refuses a delta whose single intent_session caveat is malformed, with that caveat's own error.
func TestP6xDeltaWithMalformedSessionCaveat(t *testing.T) {
	s := killFixIntentSession(t)
	f := s.F
	gc, err := intentGoalCommitV2(f.session, f.mapD, f.salt, f.committed)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{"type": "envelope", "goal_commit": gc, "predicates": []any{}, "caveats": []any{}}
	sc := map[string]any{"type": "intent_session", "session": f.session, "seq": jnum(1)}
	d := deepM(t, mkCap(t, f.principal, f.agent.id, []any{env, sc}, "", nil))
	s.add("deltas", d)
	cv, has := GrantSessionCaveat(d)
	if !has || IntentSessionCaveatError(cv) == "" {
		t.Fatalf("fixture: the caveat must be malformed (%v)", has)
	}
	m := evkOf(s.Verify(), "delta.chain", "D_1")
	if m == nil || m["status"] != "fail" || !strings.Contains(p6xText(m), IntentSessionCaveatError(cv)) {
		t.Fatalf("delta.chain: %v", m)
	}
}

func p6xSetRoot(t *testing.T, s *killSess, caveats func(env map[string]any) []any) {
	t.Helper()
	f := s.F
	gc, err := intentGoalCommitV2(f.session, f.mapD, f.salt, f.committed)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{"type": "envelope", "goal_commit": gc, "predicates": []any{}, "caveats": []any{}}
	g := mkCap(t, f.principal, f.agent.id, caveats(env), "", nil)
	s.G0 = deepM(t, g)
	s.Parts["root_grant"] = deepM(t, g)
}

// A root grant with no intent_session caveat, and one with a malformed caveat, are refused for their own reasons.
func TestP6xRootGrantCaveatErrors(t *testing.T) {
	s := killFixIntentSession(t)
	p6xSetRoot(t, s, func(env map[string]any) []any { return []any{env} })
	m := evkOf(s.Verify(), "root_grant", "G_0")
	if m == nil || m["status"] != "fail" || !strings.Contains(p6xText(m), "no intent_session caveat") {
		t.Fatalf("no caveat: %v", m)
	}
	s = killFixIntentSession(t)
	p6xSetRoot(t, s, func(env map[string]any) []any {
		return []any{env, map[string]any{"type": "intent_session", "session": s.F.session}}
	})
	cv, has := GrantSessionCaveat(s.G0)
	if !has || IntentSessionCaveatError(cv) == "" {
		t.Fatalf("fixture: the caveat must be malformed (%v)", has)
	}
	m = evkOf(s.Verify(), "root_grant", "G_0")
	if m == nil || m["status"] != "fail" || !strings.Contains(p6xText(m), IntentSessionCaveatError(cv)) || strings.Contains(p6xText(m), "no intent_session caveat") {
		t.Fatalf("malformed caveat: %v", m)
	}
}

// A root grant signed by a key the session root does not name is refused for that reason.
func TestP6xRootGrantIssuerNotAPrincipal(t *testing.T) {
	s := killFixIntentSession(t)
	S := s.Parts["session_root"].(map[string]any)
	S["principals"] = []any{map[string]any{"key": killFixKey("not-the-issuer").Public}}
	m := evkOf(s.Verify(), "root_grant", "G_0")
	if m == nil || m["status"] != "fail" || !strings.Contains(p6xText(m), "not signed by a principal of the session") {
		t.Fatalf("root_grant: %v", m)
	}
}

// An opening signed by a key outside the session's principals is refused for that reason.
func TestP6xOpeningSignedByANonPrincipal(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	op := evkCopy(evM(evM(b["statement"])["opening"]))
	delete(op, "principal")
	delete(op, "sig")
	seed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	signed := IntentSignIntent(op, seed)
	evM(b["statement"])["opening"] = signed
	evM(b["statement"])["commit"] = IntentRef(signed)
	m := evkFinds(VerifyEvidenceBundle(b, tr), "statement.opening")
	if len(m) != 1 || m[0]["status"] != "fail" || !strings.Contains(p6xText(m[0]), "signed by a key that is not a principal of the session") {
		t.Fatalf("statement.opening: %v", m)
	}
}

// A device-tier answer whose authenticator the reader does not know is unverified, and the answers after it are still checked.
func TestP6xUnknownAuthenticatorIsUnverified(t *testing.T) {
	s := killFixIntentSession(t)
	dev := killFixDeviceTierAnswer(t, s.F, false)
	s.add("answers", dev.Answer)
	s.add("answers", dev.Answer)
	s.Trust["credentials"] = map[string]any{}
	got := evkFinds(s.Verify(), "answer.device")
	if len(got) != 2 {
		t.Fatalf("answer.device: %v", got)
	}
	for _, m := range got {
		if m["status"] != "unverified" || !strings.Contains(p6xText(m), "unknown authenticator") {
			t.Fatalf("answer.device: %v", got)
		}
	}
}

// A fact with no oracle name is not verified under a key pinned under the empty name.
func TestP6xFactWithoutAnOracleNameHasNoKey(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	b["facts"] = []any{map[string]any{"v": jnum(1)}}
	tr["oracleKeys"] = map[string]any{"": strings.Repeat("A", 43)}
	if got := evkStat(VerifyEvidenceBundle(b, tr), "fact.signature"); got != "unverified" {
		t.Fatalf("fact.signature %q", got)
	}
}

// Judges that are not strings pin nothing, so a verdict by the empty judge name is not verified.
func TestP6xNonStringJudgesPinNothing(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	b["classifier"] = []any{map[string]any{"judge": ""}}
	tr["judges"] = []any{jnum(5)}
	if got := evkStat(VerifyEvidenceBundle(b, tr), "classifier.signature"); got != "unverified" {
		t.Fatalf("classifier.signature %q", got)
	}
}

// A non-object offer set is matched to no site key, even a key with no kid.
func TestP6xNonObjectOfferSetHasNoKey(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	b["offer_sets"] = []any{"not an object"}
	tr["siteKeys"] = append(evL(tr["siteKeys"]), map[string]any{"alg": "ed25519", "pk": strings.Repeat("A", 43)})
	if got := evkStat(VerifyEvidenceBundle(b, tr), "offer_set.signature"); got != "unverified" {
		t.Fatalf("offer_set.signature %q", got)
	}
}

// Label keys come from the ed25519 site keys only, and a null labelKeys pin falls back to them.
func TestP6xLabelKeys(t *testing.T) {
	s := killFixIntentSession(t)
	s.Parts["labels"] = []any{killFixLabelReceipt(t, s.F, s.F.session)}
	s.Trust["labelKeys"] = nil
	if got := evkStat(s.Verify(), "labels.signature"); got != "pass" {
		t.Fatalf("a null labelKeys falls back to the site keys: %q", got)
	}
	s = killFixIntentSession(t)
	s.Parts["labels"] = []any{killFixLabelReceipt(t, s.F, s.F.session)}
	s.Trust["siteKeys"] = []any{map[string]any{"kid": "k1", "alg": "rsa", "pk": s.F.site.id}}
	if got := evkStat(s.Verify(), "labels.signature"); got != "unverified" {
		t.Fatalf("a non-ed25519 site key is no label key: %q", got)
	}
}
