package pca

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
)

// Mutation kills for wallet_channel.go (round 6).

func TestP2xChannelNewIDRetriesOnCollision(t *testing.T) {
	n := 0
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Rand = func() (float64, error) {
			n++
			if n <= 10 {
				return 0, nil
			}
			return 0.5, nil
		}
	})
	c.pending["q_"+strings.Repeat("A", 10)] = &walletItem{id: "taken"}
	id, err := c.newID()
	if err != nil || id != "q_"+strings.Repeat("g", 10) {
		t.Fatalf("a taken id is drawn again: %q %v", id, err)
	}
}

func TestP2xChannelNewIDWrapsAFullDraw(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Rand = func() (float64, error) { return 1, nil } })
	id, err := c.newID()
	if err != nil || id != "q_"+strings.Repeat("A", 10) {
		t.Fatalf("a draw of exactly 1 wraps to the first letter: %q %v", id, err)
	}
}

func TestP2xChannelBoxStatsWeightAndEmptyBox(t *testing.T) {
	custom, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Harm = &WalletHarm{Verb: func(*WalletVerb) float64 { return 7 }, Dim: func(*WalletDim, any) float64 { return 1 }}
	})
	vs := custom.o.Omega.Verb("pay")
	st := custom.boxStats(vs, [][]int{{0}})
	if st == nil || math.Abs(st.weight-7.0/3) > 1e-12 {
		t.Fatalf("the weight is mass times harm: %+v", st)
	}
	st = custom.boxStats(vs, [][]int{{}})
	if st == nil || st.weight != 0 || st.meanHarm != 0 {
		t.Fatalf("a box with no cell has no mass and no mean harm: %+v", st)
	}
}

func TestP2xChannelFrictionOfProvenanceAndThresholds(t *testing.T) {
	// a categorical dimension that is not a provenance path is never read as provenance
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Sensitivity = map[string]string{"action.params.mode": "critical"}
	})
	vs := c.o.Omega.Verb("pay")
	if f, err := c.frictionOf(vs, [][]int{{0}}, 1, nil, false); err != nil || f != "tap" {
		t.Fatalf("a plain dimension: %q %v", f, err)
	}
	// a trusted provenance value does not taint a critical question
	tr, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		j := kwcOmegaJSON(true)
		dims := j["verbs"].([]any)[0].(map[string]any)["dims"].([]any)
		dims[1].(map[string]any)["values"] = []any{map[string]any{"kind": "exact", "value": "trusted"}, map[string]any{"kind": "other"}}
		om, err := WalletOmegaFromJSON(j)
		if err != nil {
			t.Fatal(err)
		}
		o.Omega = om
		o.Sensitivity = map[string]string{"recipient": "critical"}
	})
	if f, err := tr.frictionOf(tr.o.Omega.Verb("pay"), [][]int{{0}, {0}}, 1, nil, false); err != nil || f != "tap" {
		t.Fatalf("trusted provenance: %q %v", f, err)
	}
	// supplied thresholds replace the defaults
	th, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Friction = map[string]any{"hTap": jsNumber(0.5), "hDevice": jsNumber(100000)}
	})
	if f, err := th.frictionOf(th.o.Omega.Verb("pay"), [][]int{{0}}, 1, nil, false); err != nil || f != "hold" {
		t.Fatalf("custom thresholds: %q %v", f, err)
	}
	// a failing admission policy returns no tier
	bad, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = kwcBadFatigue() })
	if f, err := bad.frictionOf(bad.o.Omega.Verb("pay"), [][]int{{0}}, 1, nil, true); err == nil || f != "" {
		t.Fatalf("admission error: %q %v", f, err)
	}
}

func TestP2xChannelRenderTypedWithoutATargetFallsToDevice(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	vs := c.o.Omega.Verb("pay")
	coords, err := WalletCoordsOfCell(vs, []int{0})
	if err != nil {
		t.Fatal(err)
	}
	rd, err := c.render("question", "pay", coords, "typed", nil, vs, [][]int{{0}}, "")
	if err != nil || rd == nil || rd.friction != "device" || rd.card["friction"] != "device" {
		t.Fatalf("a typed question with nothing to type is a device question: %+v %v", rd, err)
	}
}

func TestP2xChannelCanaryNeverReusesAUsedCell(t *testing.T) {
	c := kwcCanaryChannel(t, []float64{0, 0}, nil)
	c.canaryUsed[WalletCellKey("pay", []int{1})] = true
	if err := c.maybeCanary(); err != nil {
		t.Fatal(err)
	}
	cs := kwcCanaryItems(c)
	if len(cs) != 1 || cs[0].box[0][0] != 2 {
		t.Fatalf("an already used canary cell is excluded: %v", cs)
	}
}

func TestP2xChannelCanaryIDErrorSurfaces(t *testing.T) {
	boom := errors.New("no entropy")
	n := 0
	c := kwcCanaryChannel(t, nil, func(o *WalletChannelOptions) {
		o.Rand = func() (float64, error) {
			n++
			if n <= 3 {
				return 0, nil
			}
			return 0, boom
		}
	})
	if err := c.maybeCanary(); err == nil {
		t.Fatal("a canary whose id cannot be drawn is an error")
	}
	if len(c.pending) != 0 {
		t.Fatalf("nothing is queued: %d", len(c.pending))
	}
}

func TestP2xChannelReceiveRefusesMismatchedVerbWithoutDigesting(t *testing.T) {
	c, site := kwcChannel(t, nil)
	ir := kwcIR(t, c, site, kwcAction("fast"), 0)
	r, err := c.Receive(ir, map[string]any{"verb": "other"})
	kwcCode(t, r, err, "action_mismatch")
}

func TestP2xChannelReceiveDefaultProjectionErrorSurfaces(t *testing.T) {
	c, site := kwcChannel(t, nil)
	a := kwcAction("fast")
	a["params"] = nil
	r, err := c.Receive(kwcIR(t, c, site, a, 0), a)
	if err == nil || r != nil || err.Error() != "Cannot convert undefined or null to object" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP2xChannelClarifyErrors(t *testing.T) {
	boom := errors.New("lift failed")
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.LiftCandidate = func(any) (any, error) { return nil, boom }
	})
	if r, err := c.Clarify(kwcClarifyBody("slow")); !errors.Is(err, boom) || r != nil {
		t.Fatalf("a failing plan is the clarification's error: %v %v", r, err)
	}

	// the gate reads the noise state again: a model that breaks between the two reads is an error
	f := WalletDefaultFatigue
	calls := 0
	g, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Fatigue = &f
		o.Noise = func() WalletNoiseCounts {
			calls++
			if calls >= 2 {
				f.BetaF = -1
			}
			return WalletNoiseCounts{}
		}
	})
	if r, err := g.Clarify(kwcClarifyBody("slow")); err == nil || r != nil {
		t.Fatalf("a gate error is an error: %v %v", r, err)
	}

	// a card that cannot be rendered for the action is an error
	n := 0
	rc, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.LiftCandidate = func(cand any) (any, error) {
			n++
			if n == 1 {
				return cand, nil
			}
			return map[string]any{"verb": "pay"}, nil
		}
	})
	if r, err := rc.Clarify(kwcClarifyBody("slow")); err == nil || r != nil || err.Error() != "Cannot read properties of undefined" {
		t.Fatalf("a render error is an error: %v %v", r, err)
	}

	// the hourly window refuses time going backwards when the question is counted
	tb, _ := kwcChannel(t, nil)
	if _, err := tb.o.Hourly.TryAdd(2000, 9007199254740991); err != nil {
		t.Fatal(err)
	}
	if r, err := tb.Clarify(kwcClarifyBody("slow")); err == nil || r != nil {
		t.Fatalf("a count error is an error: %v %v", r, err)
	}

	// an error while inserting the canary is the clarification's error
	m := 0
	cc := kwcCanaryChannel(t, nil, func(o *WalletChannelOptions) {
		o.Rand = func() (float64, error) {
			m++
			if m <= 13 {
				return 0, nil
			}
			return 0, boom
		}
	})
	if r, err := cc.Clarify(kwcClarifyBody("fast")); err == nil || r != nil {
		t.Fatalf("a canary error is an error: %v %v", r, err)
	}
}

func TestP2xChannelClarifyUnrenderableCardIsRefused(t *testing.T) {
	n := 0
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.LiftCandidate = func(cand any) (any, error) {
			n++
			if n == 1 {
				return cand, nil
			}
			return map[string]any{"verb": "other", "values": map[string]any{}}, nil
		}
	})
	r, err := c.Clarify(kwcClarifyBody("slow"))
	if err != nil || kwcNum(t, r["status"]) != 200 || r["refused"] != "render_failed" {
		t.Fatalf("%v %v", r, err)
	}
	if _, has := r["questionId"]; has || len(c.pending) != 0 || c.QuestionsAsked() != 0 || len(c.asked) != 0 {
		t.Fatalf("a refused card is not queued, counted or marked asked: %v", r)
	}
}

func TestP2xChannelChallengeBindsTheActionOnlyForAJitIrreversibleItem(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	rd := killFixDigest("rd")
	ad := killFixDigest("action")
	for mask := 0; mask < 8; mask++ {
		jit, irrev, hasDigest := mask&1 != 0, mask&2 != 0, mask&4 != 0
		it := &walletItem{jit: jit, irreversible: irrev, card: map[string]any{"rendered_digest": rd}}
		var bound any
		if hasDigest {
			it.actionDigest = ad
		}
		if jit && irrev && hasDigest {
			bound = ad
		}
		want, err := WalletDeviceChallenge("q1", rd, 1, bound)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.challengeFor(it, "q1"); err != nil || got != want {
			t.Fatalf("jit=%v irreversible=%v digest=%v: %q %v", jit, irrev, hasDigest, got, err)
		}
	}
}

func TestP2xChannelNextScreenHoldQuestionsShare(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	c.pending["a"], c.pending["b"] = kwcItem("a", "hold", 2, 0), kwcItem("b", "hold", 1, 1)
	s := c.NextScreen()
	if s == nil || len(s["questions"].([]any)) != 2 {
		t.Fatalf("two hold questions share a screen: %v", s)
	}
}

func TestP2xChannelPlainYesOnlyDoublesIrreversibleQuestions(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	kwcTypedItem(t, c, "q1", [][]int{{0}})
	if r, err := c.Answer("q1", kwcYesTyped()); err != nil || r["kind"] != "answer" || len(c.pending) != 0 {
		t.Fatalf("a reversible yes needs no second confirmation: %v %v", r, err)
	}
	p, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, p, "q1", [][]int{{0}})
	it.irreversible = true
	it.card["partial"] = []any{map[string]any{"path": "action.params.mode", "kind": "cat", "options": []any{"fast", "slow"}}}
	resp := kwcYesTyped()
	resp["answer"] = "partly"
	resp["partial"] = map[string]any{"path": "action.params.mode", "notFor": []any{"slow"}}
	if r, err := p.Answer("q1", resp); err != nil || r["kind"] != "answer" || len(p.pending) != 0 {
		t.Fatalf("a partial yes is not a plain yes: %v %v", r, err)
	}
}

func TestP2xChannelActionOfNeedsStringMembers(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"verb": "v", "resource": "r", "params": map[string]any{}, "reversibility_class": "reversible"}
	}
	if walletActionOf(good()) == nil {
		t.Fatal("a well formed action")
	}
	for _, k := range []string{"verb", "resource", "reversibility_class"} {
		a := good()
		a[k] = 1.0
		if walletActionOf(a) != nil {
			t.Fatalf("a non-string %s", k)
		}
	}
}

// ---- device evidence ---------------------------------------------------------------------------------------------------------

type p2xDevice struct {
	c    *WalletChannel
	resp map[string]any
}

// p2xDeviceAnswer is a shown device question and a verified-looking assertion of the given counter.
func p2xDeviceAnswer(t *testing.T, counts map[string]float64, counter uint32) *p2xDevice {
	t.Helper()
	seed := sha256.Sum256([]byte("p2x-device"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	b64 := base64.RawURLEncoding
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Device = &WalletDevice{RPID: "shop.example", Origins: []string{"https://shop.example"}, SignCounts: counts,
			Credentials: map[string]any{"cred1": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(pub)}}}
	})
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "device"
	challenge, err := c.challengeFor(it, "q1")
	if err != nil {
		t.Fatal(err)
	}
	cd := []byte(`{"type":"webauthn.get","challenge":"` + challenge + `","origin":"https://shop.example"}`)
	rp := sha256.Sum256([]byte("shop.example"))
	ad := append(append([]byte(nil), rp[:]...), 0x05, byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter))
	ch := sha256.Sum256(cd)
	sig := ed25519.Sign(priv, append(append([]byte(nil), ad...), ch[:]...))
	wa := map[string]any{"credential_id": "cred1", "authenticator_data": b64.EncodeToString(ad),
		"client_data_json": b64.EncodeToString(cd), "signature": b64.EncodeToString(sig)}
	return &p2xDevice{c: c, resp: map[string]any{"answer": "yes", "webauthn": wa}}
}

func TestP2xChannelDeviceSignCounterIsStoredAndChecked(t *testing.T) {
	// a counter that did not increase past the stored one is refused
	d := p2xDeviceAnswer(t, map[string]float64{"cred1": 5}, 3)
	r, err := d.c.Answer("q1", d.resp)
	kwcCode(t, r, err, "tier_evidence")
	if !strings.HasPrefix(r["reason"].(string), "security key: ") {
		t.Fatalf("reason %v", r["reason"])
	}
	if d.c.o.Device.SignCounts["cred1"] != 5 {
		t.Fatalf("a refused assertion leaves the counter: %v", d.c.o.Device.SignCounts)
	}
	// a counter past the stored one is accepted and stored
	counts := map[string]float64{"cred1": 2}
	d = p2xDeviceAnswer(t, counts, 3)
	if r, err := d.c.Answer("q1", d.resp); err != nil || r["ok"] != true {
		t.Fatalf("a good assertion: %v %v", r, err)
	}
	if counts["cred1"] != 3 {
		t.Fatalf("the new counter is stored: %v", counts)
	}
	// without a counter table the assertion still verifies and nothing is stored
	d = p2xDeviceAnswer(t, nil, 3)
	if r, err := d.c.Answer("q1", d.resp); err != nil || r["ok"] != true {
		t.Fatalf("no counter table: %v %v", r, err)
	}
}
