package pca

import (
	"strings"
	"testing"
)

// Kill tests (lane k18) for evidence_verify.go: delta-chain scanning, the accumulator cap, receipt admission, key-set tracking,
// offer-set keys, anchors and PQ pins.

// A delta whose signature is broken does not stop the deltas after it from being checked.
func TestK18xDeltaAfterABrokenSignatureIsStillChecked(t *testing.T) {
	s := killFixIntentSession(t)
	g0 := s.G0["id"].(string)
	s.AddDelta(1, g0, true)
	s.AddDelta(2, g0, false)
	rep := s.Verify()
	if m := evkOf(rep, "delta.signature", "D_1"); m == nil || m["status"] != "fail" {
		t.Fatalf("the corrupted delta must fail: %v", evkFinds(rep, "delta.signature"))
	}
	if m := evkOf(rep, "delta.signature", "D_2"); m == nil || m["status"] != "pass" {
		t.Fatalf("the second delta is still checked: %v", evkFinds(rep, "delta.signature"))
	}
	if m := evkOf(rep, "delta.chain", "D_2"); m == nil || m["status"] != "pass" {
		t.Fatalf("the second delta's chain is still checked: %v", evkFinds(rep, "delta.chain"))
	}
}

// A delta carrying two intent_session caveats has no single one, even though the first of them is well formed.
func TestK18xDeltaWithTwoSessionCaveatsHasNoSingleOne(t *testing.T) {
	s := killFixIntentSession(t)
	f := s.F
	gc, err := intentGoalCommitV2(f.session, f.mapD, f.salt, f.committed)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{"type": "envelope", "goal_commit": gc, "predicates": []any{}, "caveats": []any{}}
	sc := func() map[string]any {
		return map[string]any{"type": "intent_session", "session": f.session, "seq": jnum(1), "root": f.R, "prev": s.G0["id"]}
	}
	s.add("deltas", deepM(t, mkCap(t, f.principal, f.agent.id, []any{env, sc(), sc()}, "", nil)))
	rep := s.Verify()
	if m := evkOf(rep, "delta.signature", "D_1"); m == nil || m["status"] != "pass" {
		t.Fatalf("the delta is validly signed: %v", evkFinds(rep, "delta.signature"))
	}
	m := evkOf(rep, "delta.chain", "D_1")
	if m == nil || m["status"] != "fail" || !strings.Contains(m["text"].(string), "no single intent_session caveat") {
		t.Fatalf("two session caveats: %v", evkFinds(rep, "delta.chain"))
	}
}

// A key set issued after the action but within the skew is the only one there is: it is no tracked state, and it verifies the receipt.
func TestK18xKeySetIssuedWithinSkewAfterAdmissionVerifiesTheReceipt(t *testing.T) {
	s, d := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat + 30_000, Key: rcpt}}
	})
	rep := s.Verify()
	if got := evkStat(rep, "accumulator.receipts"); got != "pass" {
		t.Fatalf("receipt for %s: %q (%v)", d, got, evkFinds(rep, "accumulator.receipts"))
	}
}

// An effect without a frame_violations member has no frame finding.
func TestK18xEffectWithoutFrameViolationsHasNoFrameFinding(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(evM(evL(b["effects"])[0]), "frame_violations")
	if got := evkFinds(VerifyEvidenceBundle(b, tr), "effect.frame"); len(got) != 0 {
		t.Fatalf("no frame_violations, no finding: %v", got)
	}
}

// With no domain_max, no declared cap and a grant that bounds nothing, no cap is stated: unverified, never a cap of zero.
func TestK18xNoCapStatedIsUnverified(t *testing.T) {
	s := killFixIntentSession(t, func(f *v2fx) {
		delete(f.S["accumulators"].([]any)[0].(map[string]any), "domain_max")
	})
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	rep := s.Verify()
	m := evkOf(rep, "accumulator.cap", "acc:trip_spend#0")
	if m == nil || m["status"] != "unverified" || !strings.Contains(m["text"].(string), "no cap stated for this accumulator") {
		t.Fatalf("accumulator.cap: %v", evkFinds(rep, "accumulator.cap"))
	}
}

// A grant whose cap predicate cannot be read aborts the replay with that reason.
func TestK18xUnreadableCapPredicateAbortsTheReplay(t *testing.T) {
	s := killFixIntentSession(t)
	f := s.F
	gc, err := intentGoalCommitV2(f.session, f.mapD, f.salt, f.committed)
	if err != nil {
		t.Fatal(err)
	}
	pred := map[string]any{"verb": "air.book", "where": jnum(5)}
	env := map[string]any{"type": "envelope", "goal_commit": gc, "predicates": []any{pred}, "caveats": []any{}}
	sc := map[string]any{"type": "intent_session", "session": f.session, "seq": jnum(0), "root": f.R}
	g := mkCap(t, f.principal, f.agent.id, []any{env, sc}, "", nil)
	s.G0 = deepM(t, g)
	s.Parts["root_grant"] = deepM(t, g)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	rep := s.Verify()
	found := false
	for _, m := range evkFinds(rep, "shape") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "replay aborted: conds is not iterable") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the replay must abort on the unreadable predicate: %v", evkFinds(rep, "shape"))
	}
}

// A receipt that had expired when the reserved action was admitted is refused for that reason, though its key and age are good.
func TestK18xReceiptExpiredAtAdmissionIsRefused(t *testing.T) {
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
		"expires_at": jnum(v2Now - 4_000), "kid": "k1", "ledger": map[string]any{"index": jnum(7), "head": killFixDigest("ledger-head")}}, rcpt, nil)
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
	rep := s.Verify()
	ms := evkFinds(rep, "accumulator.receipts")
	if len(ms) != 1 || ms[0]["status"] != "fail" || !strings.Contains(ms[0]["text"].(string), "the receipt had expired when the action was admitted") {
		t.Fatalf("accumulator.receipts: %v", ms)
	}
}

// An offer set naming a kid no ed25519 site key carries has no key to verify under, though another ed25519 key is pinned.
func TestK18xOfferSetWithAnUnpinnedKidIsUnverified(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	b["offer_sets"] = []any{map[string]any{"kid": "no-such-kid"}}
	if got := evkStat(VerifyEvidenceBundle(b, tr), "offer_set.signature"); got != "unverified" {
		t.Fatalf("offer_set.signature %q", got)
	}
}

// Without an anchor-log guardian every anchor of the bundle is reported unverified, not only the first.
func TestK18xEveryAnchorIsReportedWithoutAGuardian(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	delete(tr, "anchorGuardian")
	a := evL(b["anchors"])[0]
	b["anchors"] = []any{a, evkCopy(evM(a))}
	n := 0
	for _, m := range evkFinds(VerifyEvidenceBundle(b, tr), "anchor.inclusion") {
		if m["status"] == "unverified" && strings.Contains(m["text"].(string), "no anchor-log guardian key supplied") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want 2 unverified anchors, got %d", n)
	}
}

// A pinned principal whose PQ key the session root binds identically is pinned: the bundle's own principal is the one compared.
func TestK18xPinnedPqKeyMatchesTheSessionRootPrincipal(t *testing.T) {
	b, tr := evkLoad(t, "verifyEvidenceBundle/walkthrough")
	pq := strings.Repeat("P", 43)
	evM(evL(tr["principals"])[0])["pq_pk"] = pq
	evM(evL(evM(b["session_root"])["principals"])[0])["pq_pk"] = pq
	if got := evkStat(VerifyEvidenceBundle(b, tr), "principal.pinned"); got != "pass" {
		t.Fatalf("principal.pinned %q", got)
	}
}
