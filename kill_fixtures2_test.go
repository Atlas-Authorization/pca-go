package pca

// More builders of VALID signed objects for the survivor-kill tests (see kill_fixtures_test.go). They sit on the v2fx fixture
// (intent_v2_fixture_test.go) and the SDK's own producers: SignSequencerKeySet, SignAccReceipt, SignRevocationEpoch,
// SignLabels, WalletSignIntentAnswer, BuildEvidenceBundle. Each has a sanity test at the bottom that runs the SDK's own
// verifier over the output.
//
//   killFixIntentSession(t, opts...) *killSess     a session (S, schema, G_0) plus the parts of an evidence bundle and its trust.
//     opts: killSessRevocation(maxAgeS), killSessRevocationPQ(pq), killSessSequenced()
//     (*killSess): AddDelta, Act, ActSeq, Event, AddEpoch, SetSubject, Verify; Parts / Trust are plain maps to edit.
//   killFixRevocationEpochPQ(t, f, pq, issued, ids...)   a revocation epoch carrying a hybrid ed25519 + ML-DSA-65 signature.
//   killFixKeySets(t, root, specs...) []any        signed key sets: version and issued_at (hence the age) are per spec.
//   killFixLabelReceipt(t, f, session) map         a label receipt signed by the site key for the given session.
//   killFixDeviceTierAnswer(t, f, tamper) *killDevice   a principal-signed device-tier answer with a real WebAuthn assertion.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
)

// killFixIat is the issued-at of every PCActn the v2fx fixture builds.
const killFixIat = v2Now - 1_000

type killSess struct {
	F      *v2fx
	G0     map[string]any
	Parts  map[string]any
	Trust  map[string]any
	Holder string
	t      *testing.T
}

type killSessOpt func(*v2fx)

func killSessRevocation(maxAgeS int64) killSessOpt {
	return func(f *v2fx) {
		f.S["revocation"] = map[string]any{"epoch_uri": "https://atlas.example/rev", "max_age_s": jnum(maxAgeS), "key": f.revAuth.id}
	}
}

// killSessRevocationPQ pins the revocation authority's post-quantum key in the session root (apply after killSessRevocation).
func killSessRevocationPQ(pq *PqKeyPair) killSessOpt {
	return func(f *v2fx) { f.S["revocation"].(map[string]any)["pq_pk"] = pq.Public }
}

// killSessSequenced makes trip_spend a sequenced accumulator rooted at the fixture's sequencer root.
func killSessSequenced() killSessOpt {
	return func(f *v2fx) {
		a := tripAcc()
		a["holder"] = map[string]any{"kind": "sequenced", "uri": "https://atlas.example/seq", "root": f.seqRoot.id}
		f.S["accumulators"] = []any{a}
	}
}

func killFixIntentSession(t *testing.T, opts ...killSessOpt) *killSess {
	t.Helper()
	f := newV2Fx(t)
	for _, o := range opts {
		o(f)
	}
	f.signRoot()
	f.mint(0, "") // G_0 bound to the final root
	holder := "site_local"
	if accs, _ := f.S["accumulators"].([]any); len(accs) > 0 {
		if h, ok := accs[0].(map[string]any)["holder"].(map[string]any); ok {
			if k, ok := h["kind"].(string); ok {
				holder = k
			}
		}
	}
	g0 := deepM(t, f.grant)
	s := &killSess{F: f, G0: g0, Holder: holder, t: t}
	s.Parts = map[string]any{
		"subject": map[string]any{"pcactn_digest": "", "aud": v2Aud, "session": f.session}, "statement": map[string]any{"commit": f.ref},
		"session_root": deepM(t, f.S), "schema": map[string]any{"doc": deepM(t, f.schema)}, "root_grant": g0,
		"maps": []any{}, "answers": []any{}, "canary_labels": []any{},
		"canaries": map[string]any{"asked": jnum(0), "false_yes": jnum(0), "false_no": jnum(0)},
		"deltas":   []any{}, "pcactns": []any{}, "verdicts": []any{},
		"accumulator": map[string]any{"holder": holder, "events": []any{}, "receipts": []any{}, "sequencer_keys": []any{}},
		"effects":     []any{}, "revocation_epochs": []any{}, "anchors": []any{},
	}
	s.Trust = map[string]any{"principals": []any{map[string]any{"key": f.principal.id}},
		"siteKeys": []any{map[string]any{"kid": "k1", "alg": "ed25519", "pk": f.site.id}}}
	return s
}

func (s *killSess) add(key string, v any) { s.Parts[key] = append(s.Parts[key].([]any), v) }

func (s *killSess) accum() map[string]any { return s.Parts["accumulator"].(map[string]any) }

// AddDelta adds a principal-signed delta grant at seq chained to prev; corruptSig breaks its signature (its id is unchanged).
func (s *killSess) AddDelta(seq int64, prev string, corruptSig bool) map[string]any {
	f := s.F
	d := deepM(s.t, f.sessionGrant(f.principal, seq, prev, f.mapD, f.salt))
	if corruptSig {
		sg := d["sig"].(string)
		if sg[0] == 'A' {
			d["sig"] = "B" + sg[1:]
		} else {
			d["sig"] = "A" + sg[1:]
		}
	}
	s.add("deltas", d)
	return d
}

func (s *killSess) record(p, params map[string]any) (map[string]any, string) {
	d, err := HashCanonical(p)
	if err != nil {
		s.t.Fatal(err)
	}
	s.add("pcactns", p)
	s.add("effects", map[string]any{"pcactn_digest": d, "params": deepM(s.t, params), "frame_violations": []any{}})
	s.SetSubject(d)
	return p, d
}

// SetSubject names the bundle's subject action.
func (s *killSess) SetSubject(d string) { s.Parts["subject"].(map[string]any)["pcactn_digest"] = d }

// Act adds a PCActn under grant (G_0 or a delta at seq) that books total and claims the accumulator post; it is the subject.
func (s *killSess) Act(grant map[string]any, seq, total, post int64) (map[string]any, string) {
	f := s.F
	f.grant = grant
	f.params = map[string]any{"offer_id": "OF-1", "total": jnum(total), "add_ons": []any{"none"}, "refundable": false}
	f.build()
	f.p["intent_session"] = map[string]any{"session": f.session, "root": f.R, "seq": jnum(seq), "schema": f.schemaD,
		"acc": []any{map[string]any{"id": "trip_spend", "post": jnum(post)}}}
	f.resign()
	return s.record(deepM(s.t, f.p), f.params)
}

// ActSeq adds a G_0 action (total 38900) whose claim cites a sequencer reservation receipt (pre 10000, post 48900) signed by
// receiptKey under kid k1. The session must be killSessSequenced; key sets are the caller's (killFixKeySets).
func (s *killSess) ActSeq(receiptKey *KeyPair) (map[string]any, string) {
	f := s.F
	f.grant = s.G0
	f.params = map[string]any{"offer_id": "OF-1", "total": jnum(38_900), "add_ons": []any{"none"}, "refundable": false}
	f.build()
	f.p["intent_session"] = map[string]any{"session": f.session, "root": f.R, "seq": jnum(0), "schema": f.schemaD, "acc": []any{}}
	f.resign()
	rd, ok := PcactnReservationDigest(deepM(s.t, f.p))
	if !ok {
		s.t.Fatal("reservation digest")
	}
	r, err := SignAccReceipt(map[string]any{"v": jnum(1), "kind": "pca-acc-receipt", "session": f.session, "acc": "trip_spend", "seq": jnum(3),
		"pre": jnum(10_000), "delta": jnum(38_900), "post": jnum(48_900), "pcactn_digest": rd, "aud": v2Aud, "issued_at": jnum(v2Now),
		"expires_at": jnum(v2Now + 60_000), "kid": "k1", "ledger": map[string]any{"index": jnum(7), "head": killFixDigest("ledger-head")}}, receiptKey, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	dg, ok := accReceiptDigest(deep(s.t, r))
	if !ok {
		s.t.Fatal("receipt digest")
	}
	f.is()["acc"] = []any{map[string]any{"id": "trip_spend", "post": jnum(48_900), "receipt": dg}}
	f.resign()
	s.accum()["receipts"] = append(s.accum()["receipts"].([]any), r)
	p, d := s.record(deepM(s.t, f.p), f.params)
	s.Event(d, 48_900, 0, "")
	return p, d
}

// Event appends an accumulator event for the action digest d (an empty status leaves the member out).
func (s *killSess) Event(d string, post, delta int64, status string) {
	e := map[string]any{"acc": "trip_spend", "post": jnum(post), "pcactn_digest": d, "delta": jnum(delta)}
	if status != "" {
		e["status"] = status
	}
	s.accum()["events"] = append(s.accum()["events"].([]any), e)
}

// AddEpoch adds an Ed25519 revocation epoch of the session's revocation authority over exactly ids, issued at issued.
func (s *killSess) AddEpoch(issued int64, ids ...string) {
	s.add("revocation_epochs", s.F.evidence(s.F.revAuth, newRevSet(s.t, ids...), issued, issued+300_000))
}

// Verify builds the bundle (BuildEvidenceBundle) and runs the verifier over it with the trust.
func (s *killSess) Verify() map[string]any {
	s.t.Helper()
	b, err := BuildEvidenceBundle(deep(s.t, s.Parts))
	if err != nil {
		s.t.Fatalf("BuildEvidenceBundle: %v", err)
	}
	return VerifyEvidenceBundle(b, s.Trust)
}

// ---- post-quantum revocation epoch ------------------------------------------------------------------------------------------

func killFixPQ(t *testing.T) *PqKeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("kill-fixtures/pq"))
	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return pq
}

// killFixRevocationEpochPQ is {epoch, revoked} signed by the revocation authority under the hybrid ed25519 + ML-DSA-65 suite.
func killFixRevocationEpochPQ(t *testing.T, f *v2fx, pq *PqKeyPair, issued int64, ids ...string) map[string]any {
	t.Helper()
	set := newRevSet(t, ids...)
	n := int64(len(set.ids))
	ep, err := SignRevocationEpoch(f.revAuth.priv.Seed(), RevocationEpochBody{InstanceID: "ana", GrantRef: sessionRevocationScope(f.session), Epoch: n, SetSize: n,
		Root: set.root(t), IssuedAt: issued, NotAfter: issued + 300_000}, &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"epoch": ep, "revoked": set.list()}
}

// ---- sequencer key sets ---------------------------------------------------------------------------------------------------

type killKeySpec struct {
	Version, IssuedAt int64
	Kid               string // default k1
	Key               *KeyPair
}

// killFixKeySets signs one key set per spec under the sequencer root; each lists one key (Kid, Key.Public, valid from 0). Two
// specs of one Version with different Kid / Key are an equivocation.
func killFixKeySets(t *testing.T, root *KeyPair, specs ...killKeySpec) []any {
	t.Helper()
	out := make([]any, len(specs))
	for i, sp := range specs {
		kid := sp.Kid
		if kid == "" {
			kid = "k1"
		}
		ks, err := SignSequencerKeySet(map[string]any{"v": jnum(1), "kind": "pca-sequencer-keys", "version": jnum(sp.Version), "issued_at": jnum(sp.IssuedAt),
			"keys": []any{map[string]any{"kid": kid, "pk": sp.Key.Public, "not_before": jnum(0)}}}, root, nil)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = ks
	}
	return out
}

// ---- label receipt --------------------------------------------------------------------------------------------------------

func killFixLabelReceipt(t *testing.T, f *v2fx, session string) map[string]any {
	t.Helper()
	site, err := KeyPairFromSeed(f.site.priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	lab, err := SignLabels(map[string]any{"site": f.schema["site"], "session": session, "response_digest": killFixDigest("label-response"),
		"fields":    map[string]any{"/email": map[string]any{"class": "pii.contact", "value_digest": killFixDigest("label-email")}},
		"issued_at": jnum(v2Now), "kid": "k1"}, site, nil)
	if err != nil {
		t.Fatal(err)
	}
	return lab
}

// ---- device-tier answer ---------------------------------------------------------------------------------------------------

type killDevice struct {
	Answer, Credentials map[string]any
	Challenge           string
	Key                 *KeyPair
}

// killFixDeviceTierAnswer is a principal-signed yes at the device tier whose WebAuthn assertion (an Ed25519 credential, UP+UV,
// sign count 1) is over the question's device challenge. tamper flips a byte of the assertion signature (the answer itself is
// still validly signed). Credentials is the matching trust.credentials.
func killFixDeviceTierAnswer(t *testing.T, f *v2fx, tamper bool) *killDevice {
	t.Helper()
	key := killFixKey("device-credential")
	priv := ed25519.NewKeyFromSeed(key.Seed())
	rendered, action := killFixDigest("device-card"), killFixDigest("device-action")
	chal, err := WalletDeviceChallenge("q_dev", rendered, 1, action)
	if err != nil {
		t.Fatal(err)
	}
	cd := []byte(`{"type":"webauthn.get","challenge":"` + chal + `","origin":"https://rp.example"}`)
	rp := sha256.Sum256([]byte("rp.example"))
	ad := append(append([]byte(nil), rp[:]...), 0x05, 0, 0, 0, 1)
	ch := sha256.Sum256(cd)
	sig := ed25519.Sign(priv, append(append([]byte(nil), ad...), ch[:]...))
	if tamper {
		sig[0] ^= 0xff
	}
	ux := map[string]any{"tier": "device", "rendered_digest": rendered, "canary": false, "action_digest": action,
		"webauthn": map[string]any{"credential_id": "cred-1", "authenticator_data": b64.EncodeToString(ad), "client_data_json": b64.EncodeToString(cd),
			"signature": b64.EncodeToString(sig)}}
	ans, err := WalletSignIntentAnswer(map[string]any{"map_digest": killFixDigest("device-map"), "session": f.session, "question_id": "q_dev", "verb": "air.book",
		"cell": map[string]any{"trip_spend": []any{jsNumber(2), jsNumber(3)}}, "y": jsNumber(1), "source": "elicitation",
		"observed_at": jsNumber(float64(v2Now)), "ux": ux}, f.principal.priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	creds := map[string]any{"cred-1": map[string]any{"publicKey": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": key.Public},
		"rpId": "rp.example", "origins": []any{"https://rp.example"}, "signCount": jnum(0)}}
	return &killDevice{Answer: ans, Credentials: creds, Challenge: chal, Key: key}
}

// ---- sanity: the SDK's own verifiers accept every builder's output ---------------------------------------------------------------

func TestKillFixIntentSessionVerify(t *testing.T) {
	s := killFixIntentSession(t)
	_, d := s.Act(s.G0, 0, 1_000, 1_000)
	s.Event(d, 1_000, 0, "")
	rep := s.Verify()
	for _, c := range []string{"session_root.signature", "root_grant", "pcactn.verify", "pcactn.root", "pcactn.session"} {
		if got := evkStat(rep, c); got != "pass" {
			t.Fatalf("%s: %q (%v)", c, got, evkFinds(rep, c))
		}
	}
}

func TestKillFixSequencedSessionVerify(t *testing.T) {
	s := killFixIntentSession(t, killSessSequenced())
	root, err := KeyPairFromSeed(s.F.seqRoot.priv.Seed())
	if err != nil {
		t.Fatal(err)
	}
	rcpt := killFixKey("seq-receipt")
	_, d := s.ActSeq(rcpt)
	sets := killFixKeySets(t, root, killKeySpec{Version: 1, IssuedAt: killFixIat - 3_000, Key: rcpt}, killKeySpec{Version: 2, IssuedAt: killFixIat - 2_000, Kid: "k2", Key: killFixKey("seq-other")})
	for _, ks := range sets {
		if !VerifySequencerKeySet(ks, root.Public, nil, false) {
			t.Fatalf("key set refused: %v", ks)
		}
	}
	s.accum()["sequencer_keys"] = sets[:1]
	rep := s.Verify()
	if got := evkOf(rep, "pcactn.session", "pcactn:"+d); got == nil || got["status"] != "pass" {
		t.Fatalf("sequenced action refused: %v", evkFinds(rep, "pcactn.session"))
	}
	if got := evkStat(rep, "accumulator.receipts"); got != "pass" {
		t.Fatalf("receipt: %q", got)
	}
}

func TestKillFixRevocationEpochPQVerify(t *testing.T) {
	pq := killFixPQ(t)
	s := killFixIntentSession(t, killSessRevocation(60), killSessRevocationPQ(pq))
	ev := killFixRevocationEpochPQ(t, s.F, pq, killFixIat-2_000, "kill/x1")
	pins := map[string]string{s.F.revAuth.id: pq.Public}
	if v := CheckSessionRevocation(deep(t, ev), s.F.session, s.F.revAuth.id, []any{}, jsNumber(float64(killFixIat)), jsNumber(60_000), nil, false, pins); v["ok"] != true {
		t.Fatalf("PQ epoch refused: %v", v)
	}
	if v := CheckSessionRevocation(deep(t, ev), s.F.session, s.F.revAuth.id, []any{}, jsNumber(float64(killFixIat)), jsNumber(60_000), nil, false, nil); v["ok"] == true {
		t.Fatal("a PQ epoch must not verify without the pinned PQ key")
	}
}

func TestKillFixLabelReceiptVerify(t *testing.T) {
	s := killFixIntentSession(t)
	lab := killFixLabelReceipt(t, s.F, killFixDigest("another-session"))
	keys := []any{map[string]any{"site": s.F.schema["site"], "kid": "k1", "pk": s.F.site.id}}
	if why := VerifyLabels(deep(t, lab), keys); why != "" {
		t.Fatalf("label receipt refused: %s", why)
	}
}

func TestKillFixDeviceTierAnswerVerify(t *testing.T) {
	s := killFixIntentSession(t)
	dev := killFixDeviceTierAnswer(t, s.F, false)
	if v := WalletVerifyIntentAnswer(deep(t, dev.Answer), []string{s.F.principal.id}); v["ok"] != true {
		t.Fatalf("device answer refused: %v", v)
	}
	ux := dev.Answer["ux"].(map[string]any)["webauthn"].(map[string]any)
	dec := func(k string) []byte {
		raw, err := Unb64u(ux[k].(string))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	stored := 0.0
	r := VerifyAssertion(Assertion{AuthenticatorData: dec("authenticator_data"), ClientDataJSON: dec("client_data_json"), Signature: dec("signature"),
		PublicKey: map[string]any{"kty": "OKP", "crv": "Ed25519", "x": dev.Key.Public}},
		WebAuthnExpectations{ExpectedChallenge: dev.Challenge, RPID: "rp.example", Origins: []string{"https://rp.example"}, RequireUV: true, StoredSignCount: &stored})
	if !r.OK {
		t.Fatalf("assertion refused: %s", r.Reason)
	}
}
