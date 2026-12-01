package pca

import (
	"strings"
	"testing"
)

// Kill tests for evidence_verify.go on natively signed sessions (kill_fixtures2_test.go): the v2-context region, the key-set
// tracking, the label session check, the post-quantum revocation pin, the device-tier answer.

func ev2Sess(rep map[string]any, d string) map[string]any { return evkOf(rep, "pcactn.session", "pcactn:"+d) }

func ev2Status(m map[string]any) string {
	if m == nil {
		return "missing"
	}
	return m["status"].(string)
}

func ev2Aborted(rep map[string]any) bool {
	for _, m := range evkFinds(rep, "shape") {
		if m["status"] == "fail" && strings.Contains(m["text"].(string), "replay aborted") {
			return true
		}
	}
	return false
}

func ev2Want(t *testing.T, rep map[string]any, d, status string) {
	t.Helper()
	if ev2Aborted(rep) {
		t.Fatalf("the replay aborted: %v", evkFinds(rep, "shape"))
	}
	if got := ev2Status(ev2Sess(rep, d)); got != status {
		t.Fatalf("pcactn.session %s is %q, want %q: %v", d, got, status, evkFinds(rep, "pcactn.session"))
	}
}

// Three actions under G_0 and one under a delta, a duplicated event, a released event, an event with no status, an event for an
// action that is not in the bundle, and two epochs of an append-only chain: every action verifies at its own position.
func TestEvKill2SessionChainPasses(t *testing.T) {
	s := killFixIntentSession(t, killSessRevocation(60))
	d1 := s.AddDelta(1, s.G0["id"].(string), false)
	s.AddEpoch(killFixIat-3_000, "kill/x1", "kill/x2")
	s.AddEpoch(killFixIat-2_000, "kill/x1", "kill/x2", "kill/x3")
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	_, rel := s.Act(s.G0, 0, 500, 1_500)
	_, a2 := s.Act(s.G0, 0, 2_000, 3_000)
	_, a3 := s.Act(d1, 1, 4_000, 7_000)
	s.Event(a1, 1_000, 0, "")
	s.Event(a1, 1_000, 0, "")
	s.Event(rel, 1_500, 0, "released")
	s.Event(a2, 3_000, 0, "committed")
	s.Event(a3, 7_000, 1, "committed")
	ghost := killFixDigest("ghost-action")
	s.Event(ghost, 0, 0, "committed")
	s.add("effects", map[string]any{"pcactn_digest": ghost, "params": map[string]any{"total": jnum(9)}})
	s.SetSubject(a3)
	rep := s.Verify()
	for _, d := range []string{a1, rel, a2, a3} {
		ev2Want(t, rep, d, "pass")
	}
}

// An epoch that drops an id its predecessor revoked is not append-only: the action it is checked against fails.
func TestEvKill2RevocationNotAppendOnly(t *testing.T) {
	s := killFixIntentSession(t, killSessRevocation(60))
	s.AddEpoch(killFixIat-3_000, "kill/x1", "kill/x2")
	s.AddEpoch(killFixIat-2_000, "kill/x1", "kill/x3")
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	rep := s.Verify()
	ev2Want(t, rep, a1, "fail")
	if m := ev2Sess(rep, a1); !strings.Contains(m["text"].(string), "core v2 checks failed: intent_session") {
		t.Fatalf("the session check is what refuses it: %v", m["text"])
	}
}

// A claim whose post differs from the accumulator event is refused for that reason, not for a later one.
func TestEvKill2ClaimPostDiffersFromEvent(t *testing.T) {
	s := killFixIntentSession(t)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 999, 0, "")
	rep := s.Verify()
	ev2Want(t, rep, a1, "fail")
	if m := ev2Sess(rep, a1); !strings.Contains(m["text"].(string), "has no matching accumulator event") {
		t.Fatalf("text: %v", m["text"])
	}
}

// No site keys in the trust: the schema check fails on an empty key list, and only that check.
func TestEvKill2NoSiteKeysIsAnEmptyList(t *testing.T) {
	s := killFixIntentSession(t)
	delete(s.Trust, "siteKeys")
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	rep := s.Verify()
	ev2Want(t, rep, a1, "fail")
	if m := ev2Sess(rep, a1); !strings.Contains(m["text"].(string), "core v2 checks failed: schema)") {
		t.Fatalf("only the schema check fails: %v", m["text"])
	}
}

// A bundle whose accumulator names no receipts reads as an empty receipt list.
func TestEvKill2AbsentReceiptsMember(t *testing.T) {
	s := killFixIntentSession(t)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	delete(s.accum(), "receipts")
	ev2Want(t, s.Verify(), a1, "pass")
}

// Deltas 1 and 2 have broken signatures, delta 3 is valid: the verifier holds two grants but the action is at seq 3. It is
// refused as a verdict, never an out-of-range slice.
func TestEvKill2FewerGrantsThanTheSeq(t *testing.T) {
	s := killFixIntentSession(t)
	g0 := s.G0["id"].(string)
	d1 := s.AddDelta(1, g0, true)
	s.AddDelta(2, d1["id"].(string), true)
	d3 := s.AddDelta(3, g0, false)
	_, a := s.Act(d3, 3, 1_000, 1_000)
	s.Event(a, 1_000, 3, "")
	ev2Want(t, s.Verify(), a, "fail")
}

func ev2SeqSession(t *testing.T, specs func(rcpt, other, third *KeyPair) []killKeySpec) (*killSess, string) {
	t.Helper()
	s := killFixIntentSession(t, killSessSequenced())
	root, err := KeyPairFromSeed(s.F.seqRoot.priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	rcpt, other, third := killFixKey("seq-receipt"), killFixKey("seq-other"), killFixKey("seq-third")
	_, d := s.ActSeq(rcpt)
	s.accum()["sequencer_keys"] = killFixKeySets(t, root, specs(rcpt, other, third)...)
	return s, d
}

func TestEvKill2SequencedControl(t *testing.T) {
	s, d := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}}
	})
	rep := s.Verify()
	ev2Want(t, rep, d, "pass")
	if got := evkStat(rep, "accumulator.receipts"); got != "pass" {
		t.Fatalf("receipt: %q", got)
	}
}

// Version 2 supersedes version 1, and lists another key: the receipt's key is no longer in force.
func TestEvKill2SupersededKeySet(t *testing.T) {
	s, d := ev2SeqSession(t, func(rcpt, other, _ *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}, {Version: 2, IssuedAt: killFixIat - 2_000, Kid: "k2", Key: other}}
	})
	rep := s.Verify()
	ev2Want(t, rep, d, "fail")
	if got := evkStat(rep, "accumulator.receipts"); got != "fail" {
		t.Fatalf("a superseded key set does not verify the receipt: %q", got)
	}
}

// Two different key sets at version 2 are an equivocation: both are refused, and the older version-1 set does not come back.
func TestEvKill2EquivocatedKeySetPoisonsTheRoot(t *testing.T) {
	s, d := ev2SeqSession(t, func(rcpt, other, third *KeyPair) []killKeySpec {
		return []killKeySpec{{Version: 1, IssuedAt: killFixIat - 4_000, Key: rcpt}, {Version: 2, IssuedAt: killFixIat - 3_000, Kid: "k2", Key: other},
			{Version: 2, IssuedAt: killFixIat - 2_900, Kid: "k3", Key: third}}
	})
	rep := s.Verify()
	if got := evkFinds(rep, "acc.keysets.equivocation"); len(got) != 1 || got[0]["status"] != "fail" {
		t.Fatalf("equivocation finding: %v", got)
	}
	ev2Want(t, rep, d, "fail")
	if got := evkStat(rep, "accumulator.receipts"); got != "fail" {
		t.Fatalf("receipt: %q", got)
	}
}

// The key set's age is bounded by trust.acc.max_keyset_age_s * 1000 ms, inclusive: 5000 ms old passes, 5001 ms old does not.
func TestEvKill2KeySetAgeBoundary(t *testing.T) {
	for _, c := range []struct {
		age  int64
		want string
	}{{5_000, "pass"}, {5_001, "fail"}} {
		s, d := ev2SeqSession(t, func(rcpt, _, _ *KeyPair) []killKeySpec {
			return []killKeySpec{{Version: 1, IssuedAt: killFixIat - c.age, Key: rcpt}}
		})
		s.Trust["acc"] = map[string]any{"max_keyset_age_s": jnum(5)}
		rep := s.Verify()
		ev2Want(t, rep, d, c.want)
		if got := evkStat(rep, "accumulator.receipts"); got != c.want {
			t.Fatalf("age %d: receipt %q, want %q", c.age, got, c.want)
		}
	}
}

// A key set whose sequencer is not a string is attributed to no pinned root, even when the session root names a holder whose
// root is the empty string.
func TestEvKill2KeySetWithoutAStringSequencer(t *testing.T) {
	s := killFixIntentSession(t)
	_, a1 := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(a1, 1_000, 0, "")
	S := s.Parts["session_root"].(map[string]any)
	S["accumulators"] = append(S["accumulators"].([]any), map[string]any{"id": "ghost", "agg": "sum", "unit": "usd_cents", "sel": map[string]any{"verbs": []any{"air.book"}},
		"win": map[string]any{"kind": "task"}, "key": nil, "holder": map[string]any{"kind": "sequenced", "uri": "https://seq.example", "root": ""}})
	s.accum()["sequencer_keys"] = []any{map[string]any{"sequencer": jnum(5)}}
	rep := s.Verify()
	got := evkFinds(rep, "acc.keysets")
	if len(got) != 1 || got[0]["status"] != "fail" || !strings.Contains(got[0]["text"].(string), "not signed by a sequencer root the session root pins") {
		t.Fatalf("acc.keysets: %v", got)
	}
}

// A label receipt for another session is refused even though the site key signed it; one for this session passes.
func TestEvKill2LabelReceiptSession(t *testing.T) {
	for _, c := range []struct {
		session string
		want    string
	}{{"", "pass"}, {killFixDigest("another-session"), "fail"}} {
		s := killFixIntentSession(t)
		sess := c.session
		if sess == "" {
			sess = s.F.session
		}
		s.Parts["labels"] = []any{killFixLabelReceipt(t, s.F, sess)}
		if got := evkStat(s.Verify(), "labels.signature"); got != c.want {
			t.Fatalf("session %q: labels.signature %q, want %q", c.session, got, c.want)
		}
	}
}

// A hybrid-signed epoch verifies only under the revocation authority's pinned post-quantum key, which the session root names.
func TestEvKill2PostQuantumRevocationEpoch(t *testing.T) {
	pq := killFixPQ(t)
	s := killFixIntentSession(t, killSessRevocation(60), killSessRevocationPQ(pq))
	s.add("revocation_epochs", killFixRevocationEpochPQ(t, s.F, pq, killFixIat-2_000, "kill/x1"))
	rep := s.Verify()
	for _, c := range []string{"revocation.epoch", "revocation.history"} {
		if got := evkStat(rep, c); got != "pass" {
			t.Fatalf("%s: %q (%v)", c, got, evkFinds(rep, c))
		}
	}
}

// A device-tier yes carries its WebAuthn assertion: a good one passes, a tampered one fails.
func TestEvKill2DeviceTierAnswer(t *testing.T) {
	for _, c := range []struct {
		tamper bool
		want   string
	}{{false, "pass"}, {true, "fail"}} {
		s := killFixIntentSession(t)
		dev := killFixDeviceTierAnswer(t, s.F, c.tamper)
		s.add("answers", dev.Answer)
		s.Trust["credentials"] = dev.Credentials
		rep := s.Verify()
		if got := evkStat(rep, "answer.device"); got != c.want {
			t.Fatalf("tamper %v: answer.device %q, want %q (%v)", c.tamper, got, c.want, evkFinds(rep, "answer.device"))
		}
	}
}
