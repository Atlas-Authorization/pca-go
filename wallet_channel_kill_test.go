package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// ---- harness -------------------------------------------------------------------------------------------------------------

func kwcOmegaJSON(withProv bool) map[string]any {
	dims := []any{map[string]any{"path": "action.params.mode", "kind": "cat",
		"values": []any{map[string]any{"kind": "exact", "value": "fast"}, map[string]any{"kind": "exact", "value": "slow"}, map[string]any{"kind": "other"}}}}
	if withProv {
		dims = append(dims, map[string]any{"path": "env.prov.recipient", "kind": "cat",
			"values": []any{map[string]any{"kind": "exact", "value": "web"}, map[string]any{"kind": "other"}}})
	}
	return map[string]any{"verbs": []any{map[string]any{"verb": "pay", "reversibility": "reversible", "weight": 1.0, "dims": dims}}}
}

func kwcOmega(t *testing.T, withProv bool) *WalletOmega {
	t.Helper()
	om, err := WalletOmegaFromJSON(kwcOmegaJSON(withProv))
	if err != nil {
		t.Fatal(err)
	}
	return om
}

// kwcRand yields the scripted values first, then a deterministic walk through [0, 1).
func kwcRand(script ...float64) WalletRand {
	i, n := 0, 0
	return func() (float64, error) {
		if i < len(script) {
			i++
			return script[i-1], nil
		}
		n++
		return float64(n%64) / 64.0, nil
	}
}

func kwcChannel(t *testing.T, mut func(*WalletChannelOptions)) (*WalletChannel, *KeyPair) {
	t.Helper()
	site := killFixKey("wc-site")
	counts := WalletNoiseCounts{}
	win, err := NewWalletSlidingWindow(3600000)
	if err != nil {
		t.Fatal(err)
	}
	o := WalletChannelOptions{
		Omega: kwcOmega(t, false), Session: killFixDigest("session"), MapDigest: func() string { return killFixDigest("map") },
		PrincipalSeed: killFixKey("wc-principal").Seed(),
		Site:          WalletSite{Origin: "https://shop.example", Name: "Shop", Keys: []any{map[string]any{"kid": "site-1", "alg": "ed25519", "pk": site.Public}}},
		View: WalletView{
			P:              func(string, []int) float64 { return 0.5 },
			Vetoed:         func(string, []int) bool { return false },
			OutsideCeiling: func(string, []int) bool { return false },
			Confirmed:      func() []WalletCellRef { return nil },
		},
		Hourly: win, Noise: func() WalletNoiseCounts { return counts }, OnNoise: func(n WalletNoiseCounts) { counts = n },
		Rand: kwcRand(), Now: func() float64 { return 1000 },
	}
	if mut != nil {
		mut(&o)
	}
	return NewWalletChannel(o), site
}

func kwcBadFatigue() *WalletFatigue {
	f := WalletDefaultFatigue
	f.BetaF = -1 // WalletEtaUnderLoad refuses a negative slope
	return &f
}

func kwcAction(mode string) map[string]any {
	return map[string]any{"verb": "pay", "resource": "merchant:m1", "params": map[string]any{"mode": mode}, "reversibility_class": "reversible"}
}

// kwcIR is a site-signed intent_required naming cell idx and the digest of digestAction.
func kwcIR(t *testing.T, c *WalletChannel, site *KeyPair, digestAction map[string]any, idx int) map[string]any {
	t.Helper()
	digest, err := WalletActionDigest(digestAction)
	if err != nil {
		t.Fatal(err)
	}
	coords, err := WalletCoordsOfCell(c.o.Omega.Verb("pay"), []int{idx})
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"v": 1.0, "kind": "pca-intent-required", "session": killFixDigest("session"), "map_digest": killFixDigest("map"),
		"schema": killFixDigest("schema"), "pcactn_digest": killFixDigest("pcactn"), "action_digest": digest,
		"cell": map[string]any{"verb": "pay", "coords": coords}, "reason": "uncertain", "question_id": "q1", "friction": "tap",
		"delivered_to": "wallet", "expires_at": 5000.0}
	signed, err := SignIntentRequired(body, "site-1", site, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func kwcNum(t *testing.T, v any) float64 {
	t.Helper()
	f, ok := jsNum(v)
	if !ok {
		t.Fatalf("not a number: %v", v)
	}
	return f
}

// kwcItem is a pending item of the given friction for the white-box ordering tests.
func kwcItem(id, friction string, weight float64, flat int) *walletItem {
	return &walletItem{id: id, kind: "real", card: map[string]any{"friction": friction}, weight: weight, flat: flat}
}

func kwcTypedItem(t *testing.T, c *WalletChannel, id string, box [][]int) *walletItem {
	t.Helper()
	vs := c.o.Omega.Verb("pay")
	idx := make([]int, len(box))
	for i, ids := range box {
		idx[i] = ids[0]
	}
	coords, err := WalletCoordsOfCell(vs, idx)
	if err != nil {
		t.Fatal(err)
	}
	it := &walletItem{id: id, kind: "real", source: "elicitation", verb: "pay", box: box, coords: coords, vs: vs, shownOn: 1,
		card: map[string]any{"friction": "typed", "rendered_digest": killFixDigest("rd"), "partial": []any{},
			"typed": map[string]any{"path": "action.params.mode", "mode": "last4"}},
		action: map[string]any{"verb": "pay", "values": map[string]any{"action.params.mode": "ABCD1234"}}}
	c.pending[id] = it
	return it
}

func kwcYesTyped() map[string]any { return map[string]any{"answer": "yes", "typed": "1234"} }

func kwcCode(t *testing.T, r map[string]any, err error, want string) {
	t.Helper()
	if err != nil {
		t.Fatalf("want refusal %s, got error %v", want, err)
	}
	if r["ok"] == true || r["code"] != want {
		t.Fatalf("want refusal %s, got %v", want, r)
	}
}

// ---- caps, gate ---------------------------------------------------------------------------------------------------------

func TestKillWalletChannelCapDefaults(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	if c.perSession() != 6 || c.perHour() != 12 {
		t.Fatalf("defaults %v %v", c.perSession(), c.perHour())
	}
	c.sessionQuestions = 5
	if g, err := c.gate(); err != nil || g["ok"] != true {
		t.Fatalf("5 questions: %v %v", g, err)
	}
	c.sessionQuestions = 6
	g, err := c.gate()
	kwcCode(t, g, err, "cap_session")
	if g["reason"] != "at most 6 questions per session" {
		t.Fatalf("reason %v", g["reason"])
	}
	c.sessionQuestions = 0
	for i := 0; i < 11; i++ {
		if _, err := c.o.Hourly.TryAdd(1000, 9007199254740991); err != nil {
			t.Fatal(err)
		}
	}
	if g, err := c.gate(); err != nil || g["ok"] != true {
		t.Fatalf("11 per hour: %v %v", g, err)
	}
	if _, err := c.o.Hourly.TryAdd(1000, 9007199254740991); err != nil {
		t.Fatal(err)
	}
	g, err = c.gate()
	kwcCode(t, g, err, "cap_hour")
	if g["reason"] != "at most 12 questions per hour" {
		t.Fatalf("reason %v", g["reason"])
	}
}

func TestKillWalletChannelStatusTable(t *testing.T) {
	want := map[string]int{"bad_site_signature": 401, "wrong_session": 409, "stale_map": 409, "action_mismatch": 422, "cell_mismatch": 422,
		"not_uncertain": 409, "already_asked": 409, "frozen": 429, "cap_session": 429, "cap_hour": 429, "cell_too_large": 422, "bad_request": 400,
		"render_failed": 422}
	if len(walletStatusOfRefusal) != len(want) {
		t.Fatalf("table size %d", len(walletStatusOfRefusal))
	}
	for k, v := range want {
		if walletStatusOfRefusal[k] != v {
			t.Fatalf("%s: %d want %d", k, walletStatusOfRefusal[k], v)
		}
	}
}

// ---- ordering and screens -----------------------------------------------------------------------------------------------

func TestKillWalletChannelOrdered(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	for _, it := range []*walletItem{kwcItem("a", "tap", 1, 5), kwcItem("b", "tap", 2, 9), kwcItem("c", "hold", 0, 9), kwcItem("e", "tap", 1, 2), kwcItem("d", "tap", 1, 2)} {
		c.pending[it.id] = it
	}
	var got []string
	for _, it := range c.ordered() {
		got = append(got, it.id)
	}
	// friction desc (c), weight desc (b), then flat asc (d,e share flat 2: id asc), then a (flat 5)
	if strings.Join(got, ",") != "c,b,d,e,a" {
		t.Fatalf("order %v", got)
	}
}

func TestKillWalletChannelNextScreenSharing(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	c.pending["a"], c.pending["b"] = kwcItem("a", "tap", 2, 0), kwcItem("b", "tap", 1, 1)
	s := c.NextScreen()
	if s == nil || len(s["questions"].([]any)) != 2 || s["kind"] != "questions" {
		t.Fatalf("two taps share a screen: %v", s)
	}
	c2, _ := kwcChannel(t, nil)
	c2.pending["a"], c2.pending["b"] = kwcItem("a", "typed", 2, 0), kwcItem("b", "tap", 1, 1)
	s = c2.NextScreen()
	if s == nil || len(s["questions"].([]any)) != 1 {
		t.Fatalf("a typed question is alone: %v", s)
	}
}

func TestKillWalletChannelEnqueueFlat(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := &walletItem{id: "x", vs: c.o.Omega.Verb("pay"), box: [][]int{{0, 1, 2}}}
	c.enqueue(it)
	if it.flat != 0 || c.pending["x"] != it {
		t.Fatalf("flat %d", it.flat)
	}
	it2 := &walletItem{id: "y", vs: c.o.Omega.Verb("pay"), box: [][]int{{2, 1}}}
	c.enqueue(it2)
	if it2.flat != 1 {
		t.Fatalf("flat %d", it2.flat)
	}
}

// ---- stats, reversibility, friction -------------------------------------------------------------------------------------

func TestKillWalletChannelBoxStats(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	vs := c.o.Omega.Verb("pay")
	st := c.boxStats(vs, [][]int{{0}})
	if st == nil || math.Abs(st.weight-1.0/3) > 1e-12 || st.meanHarm != 1 {
		t.Fatalf("stats %+v", st)
	}
	custom, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Harm = &WalletHarm{Verb: func(*WalletVerb) float64 { return 7 }, Dim: func(*WalletDim, any) float64 { return 1 }}
	})
	if st := custom.boxStats(vs, [][]int{{0}}); st == nil || st.meanHarm != 7 {
		t.Fatalf("custom harm %+v", st)
	}
	zero := 0.0
	capped, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.MaxBoxCells = &zero })
	if capped.boxStats(vs, [][]int{{0}}) != nil {
		t.Fatal("a box above the cap has no stats")
	}
}

func TestKillWalletChannelReversibility(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	vs := c.o.Omega.Verb("pay")
	if c.reversibilityOf(vs, [][]int{{0}}) != "reversible" {
		t.Fatal("verb default")
	}
	cu, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Reversibility = func(*WalletVerb, [][]int) string { return "irreversible" }
	})
	if cu.reversibilityOf(vs, [][]int{{0}}) != "irreversible" {
		t.Fatal("option")
	}
	coords, err := WalletCoordsOfCell(vs, []int{0})
	if err != nil {
		t.Fatal(err)
	}
	lifted := map[string]any{"verb": "pay", "values": map[string]any{"action.params.mode": "fast"}}
	rd, err := cu.render("question", "pay", coords, "tap", lifted, vs, [][]int{{0}}, "")
	if err != nil || rd == nil {
		t.Fatalf("render: %v", err)
	}
	if s, _ := rd.card["sentence"].(string); !strings.Contains(s, walletRevText["irreversible"]) {
		t.Fatalf("sentence %q", s)
	}
}

func TestKillWalletChannelFrictionOf(t *testing.T) {
	// an empty (non-nil) threshold map means the defaults
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Friction = map[string]any{} })
	vs := c.o.Omega.Verb("pay")
	if f, err := c.frictionOf(vs, [][]int{{0}}, 1, nil, false); err != nil || f != "tap" {
		t.Fatalf("empty thresholds: %q %v", f, err)
	}
	// a critical provenance value from the web taints the question
	cp, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Omega = kwcOmega(t, true)
		o.Sensitivity = map[string]string{"recipient": "critical"}
	})
	if f, err := cp.frictionOf(cp.o.Omega.Verb("pay"), [][]int{{0}, {0}}, 1, nil, false); err != nil || f != "typed" {
		t.Fatalf("tainted: %q %v", f, err)
	}
	// widening a critical identity path on an irreversible cell needs the device; an exact value does not widen
	ci, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.IdentityPaths = []string{"action.params.mode"}
		o.Reversibility = func(*WalletVerb, [][]int) string { return "irreversible" }
	})
	vs = ci.o.Omega.Verb("pay")
	if f, err := ci.frictionOf(vs, [][]int{{0}}, 1, nil, false); err != nil || f != "typed" {
		t.Fatalf("exact identity: %q %v", f, err)
	}
	if f, err := ci.frictionOf(vs, [][]int{{2}}, 1, nil, false); err != nil || f != "device" {
		t.Fatalf("wide identity: %q %v", f, err)
	}
}

// ---- canaries -----------------------------------------------------------------------------------------------------------

func kwcCanaryChannel(t *testing.T, script []float64, mut func(*WalletChannelOptions)) *WalletChannel {
	one := 1.0
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Rho = &one
		o.Rand = kwcRand(script...)
		o.View.Confirmed = func() []WalletCellRef { return []WalletCellRef{{Verb: "pay", Idx: []int{0}}} }
		o.View.OutsideCeiling = func(_ string, idx []int) bool { return idx[0] != 0 }
		if mut != nil {
			mut(o)
		}
	})
	return c
}

func kwcCanaryItems(c *WalletChannel) []*walletItem {
	var out []*walletItem
	for _, it := range c.pending {
		if it.kind == "canary" {
			out = append(out, it)
		}
	}
	return out
}

func TestKillWalletChannelCanaryInserted(t *testing.T) {
	c := kwcCanaryChannel(t, []float64{0, 0}, nil)
	if err := c.maybeCanary(); err != nil {
		t.Fatal(err)
	}
	cs := kwcCanaryItems(c)
	if len(cs) != 1 || c.canaries != 1 || cs[0].box[0][0] != 1 || !c.canaryUsed[WalletCellKey("pay", []int{1})] {
		t.Fatalf("canary %v %d", cs, c.canaries)
	}
}

func TestKillWalletChannelCanaryExcludesPending(t *testing.T) {
	c := kwcCanaryChannel(t, []float64{0, 0}, nil)
	c.pending["real1"] = &walletItem{id: "real1", kind: "real", verb: "pay", box: [][]int{{1}}, card: map[string]any{"friction": "typed"}}
	if err := c.maybeCanary(); err != nil {
		t.Fatal(err)
	}
	cs := kwcCanaryItems(c)
	if len(cs) != 1 || cs[0].box[0][0] != 2 {
		t.Fatalf("the cell a pending question covers is not a canary: %v", cs)
	}
}

func TestKillWalletChannelCanaryLowHarmSession(t *testing.T) {
	// no pending question: the session is low harm, one canary is enough
	c := kwcCanaryChannel(t, []float64{0, 0}, nil)
	c.canaries = 1
	if err := c.maybeCanary(); err != nil || len(kwcCanaryItems(c)) != 0 || c.canaries != 1 {
		t.Fatalf("no second canary: %v", err)
	}
	// a real tap question is still low harm
	c = kwcCanaryChannel(t, []float64{0, 0}, nil)
	c.canaries = 1
	c.pending["r"] = &walletItem{id: "r", kind: "real", verb: "pay", box: [][]int{{2}}, card: map[string]any{"friction": "tap"}}
	if err := c.maybeCanary(); err != nil || len(kwcCanaryItems(c)) != 0 {
		t.Fatalf("tap is low harm: %v", err)
	}
	// a real typed question is not
	c = kwcCanaryChannel(t, []float64{0, 0}, nil)
	c.canaries = 1
	c.pending["r"] = &walletItem{id: "r", kind: "real", verb: "pay", box: [][]int{{2}}, card: map[string]any{"friction": "typed"}}
	if err := c.maybeCanary(); err != nil || len(kwcCanaryItems(c)) != 1 || c.canaries != 2 {
		t.Fatalf("typed is not low harm: %v", err)
	}
}

func TestKillWalletChannelCanaryBoxCap(t *testing.T) {
	zero := 0.0
	c := kwcCanaryChannel(t, []float64{0, 0}, func(o *WalletChannelOptions) { o.MaxBoxCells = &zero })
	if err := c.maybeCanary(); err != nil || len(c.pending) != 0 || c.canaries != 0 {
		t.Fatalf("an oversize canary box asks nothing: %v", err)
	}
}

// ---- receive ------------------------------------------------------------------------------------------------------------

func TestKillWalletChannelReceiveHappy(t *testing.T) {
	c, site := kwcChannel(t, nil)
	ir := kwcIR(t, c, site, kwcAction("fast"), 0)
	r, err := c.Receive(ir, kwcAction("fast"))
	if err != nil || r["ok"] != true || r["questionId"] != "q1" || r["friction"] != "tap" {
		t.Fatalf("receive: %v %v", r, err)
	}
	it := c.pending["q1"]
	if it == nil || it.kind != "real" || it.expiresAt == nil || *it.expiresAt != 5000 || !it.jit || c.QuestionsAsked() != 1 || c.Hourlies() != 1 {
		t.Fatalf("state %+v", it)
	}
	if !c.asked[WalletCellKey("pay", []int{0})] {
		t.Fatal("the cell is marked asked")
	}
}

func (c *WalletChannel) Hourlies() int { return c.o.Hourly.Count(c.o.Now()) }

func TestKillWalletChannelReceiveErrors(t *testing.T) {
	c, site := kwcChannel(t, nil)
	ir := kwcIR(t, c, site, kwcAction("fast"), 0)
	if _, err := c.Receive(ir, "not an object"); err == nil {
		t.Fatal("a non-object action errors")
	}
	noRes := map[string]any{"verb": "pay", "params": map[string]any{"mode": "fast"}, "reversibility_class": "reversible"}
	if _, err := c.Receive(ir, noRes); err == nil {
		t.Fatal("an action without a resource errors")
	}
	cl, site2 := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Lift = func(a any) (any, error) {
			v, _ := WalletActionValues(a)
			return v, errors.New("lift failed")
		}
	})
	if _, err := cl.Receive(kwcIR(t, cl, site2, kwcAction("fast"), 0), kwcAction("fast")); err == nil || err.Error() != "lift failed" {
		t.Fatalf("lift error: %v", err)
	}
	cg, site3 := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = kwcBadFatigue() })
	if r, err := cg.Receive(kwcIR(t, cg, site3, kwcAction("fast"), 0), kwcAction("fast")); err == nil {
		t.Fatalf("a failing noise model errors: %v", r)
	}
	if _, err := cg.Summary(); err == nil {
		t.Fatal("summary errors with the noise model")
	}
}

func TestKillWalletChannelHandlers(t *testing.T) {
	zero := 0.0
	for _, tc := range []struct {
		name   string
		mode   string
		digest string
		mut    func(*WalletChannelOptions)
		status float64
	}{
		{"accepted", "fast", "fast", nil, 202},
		{"action mismatch", "fast", "slow", nil, 422},
		{"cell mismatch", "slow", "slow", nil, 422},
		{"cell too large", "fast", "fast", func(o *WalletChannelOptions) { o.MaxBoxCells = &zero }, 422},
	} {
		c, site := kwcChannel(t, tc.mut)
		ir := kwcIR(t, c, site, kwcAction(tc.digest), 0)
		h := WalletQuestionHandler(func(string) *WalletChannel { return c })
		r, err := h("s", map[string]any{"intent_required": ir, "action": kwcAction(tc.mode)})
		if err != nil || kwcNum(t, r["status"]) != tc.status {
			t.Fatalf("%s: %v %v", tc.name, r, err)
		}
	}
	cg, site := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = kwcBadFatigue() })
	h := WalletQuestionHandler(func(string) *WalletChannel { return cg })
	if _, err := h("s", map[string]any{"intent_required": kwcIR(t, cg, site, kwcAction("fast"), 0), "action": kwcAction("fast")}); err == nil {
		t.Fatal("a receive error passes through the question handler")
	}
	ch := WalletClarifyHandler(func(string) *WalletChannel { return cg })
	if _, err := ch("s", kwcClarifyBody("fast")); err == nil {
		t.Fatal("a clarify error passes through the clarify handler")
	}
}

// ---- clarify ------------------------------------------------------------------------------------------------------------

func kwcClarifyBody(mode string) map[string]any {
	return map[string]any{"reason": "other", "candidates": []any{map[string]any{"verb": "pay",
		"values": map[string]any{"action.resource": "merchant:m1", "action.params.mode": mode}}}}
}

func TestKillWalletChannelClarifyAsks(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	r, err := c.Clarify(kwcClarifyBody("slow"))
	if err != nil || kwcNum(t, r["status"]) != 200 {
		t.Fatalf("clarify: %v %v", r, err)
	}
	qid, _ := r["questionId"].(string)
	it := c.pending[qid]
	if it == nil || it.source != "clarification" || len(it.box) != 1 || it.box[0][0] != 1 {
		t.Fatalf("the asked cell is the candidate's (slow = 1): %+v", it)
	}
	if !c.asked[WalletCellKey("pay", []int{1})] || c.QuestionsAsked() != 1 {
		t.Fatal("asked bookkeeping")
	}
}

func TestKillWalletChannelClarifyErrors(t *testing.T) {
	certain, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Fatigue = kwcBadFatigue()
		o.View.P = func(string, []int) float64 { return 1 }
	})
	if _, err := certain.Clarify(kwcClarifyBody("fast")); err == nil {
		t.Fatal("the noise model error surfaces even when nothing is asked")
	}
	calls := 0
	lc, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.LiftCandidate = func(c any) (any, error) {
			calls++
			if calls >= 2 {
				return nil, errors.New("lift candidate failed")
			}
			return c, nil
		}
	})
	if _, err := lc.Clarify(kwcClarifyBody("slow")); err == nil || err.Error() != "lift candidate failed" {
		t.Fatalf("lift candidate error: %v", err)
	}
	rg, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Rand = func() (float64, error) { return 0, errors.New("no randomness") } })
	rg.canaries = 1 // so only the question id draws randomness
	if r, err := rg.Clarify(kwcClarifyBody("slow")); err == nil {
		t.Fatalf("an id that cannot be drawn is an error: %v", r)
	}
}

// ---- answers ------------------------------------------------------------------------------------------------------------

func TestKillWalletChannelAnswerPartialRefused(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "tap"
	r, err := c.Answer("q1", map[string]any{"answer": "partly", "partial": map[string]any{"path": "no.such.path", "notFor": []any{"x"}}})
	kwcCode(t, r, err, "bad_response")
}

func TestKillWalletChannelKnownYes(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	kwcTypedItem(t, c, "q1", [][]int{{1}})
	r, err := c.Answer("q1", kwcYesTyped())
	if err != nil || r["kind"] != "answer" || len(c.knownYes) != 1 || c.knownYes[0].Verb != "pay" || len(c.knownYes[0].Idx) != 1 || c.knownYes[0].Idx[0] != 1 {
		t.Fatalf("a typed single-cell yes is a known yes: %v %v %v", r, err, c.knownYes)
	}
	// a box of several cells is not
	m, _ := kwcChannel(t, nil)
	kwcTypedItem(t, m, "q1", [][]int{{0, 1}})
	if r, err := m.Answer("q1", kwcYesTyped()); err != nil || r["kind"] != "answer" || len(m.knownYes) != 0 {
		t.Fatalf("multi-cell: %v %v %v", r, err, m.knownYes)
	}
	// a tap yes is not
	tp, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, tp, "q1", [][]int{{0}})
	it.card["friction"] = "tap"
	if r, err := tp.Answer("q1", map[string]any{"answer": "yes"}); err != nil || r["kind"] != "answer" || len(tp.knownYes) != 0 {
		t.Fatalf("tap: %v %v %v", r, err, tp.knownYes)
	}
}

func TestKillWalletChannelTypedEvidence(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	delete(it.card, "typed")
	r, err := c.Answer("q1", kwcYesTyped())
	kwcCode(t, r, err, "tier_evidence")

	c2, _ := kwcChannel(t, nil)
	kwcTypedItem(t, c2, "q1", [][]int{{0}})
	r, err = c2.Answer("q1", map[string]any{"answer": "yes"})
	kwcCode(t, r, err, "tier_evidence")

	// last4: the wrong four, and an unparsable one
	c3, _ := kwcChannel(t, nil)
	kwcTypedItem(t, c3, "q1", [][]int{{0}})
	r, err = c3.Answer("q1", map[string]any{"answer": "yes", "typed": "9999"})
	kwcCode(t, r, err, "typed_mismatch")

	// nothing typable on the card: want and got are both empty, and still a mismatch
	c4, _ := kwcChannel(t, nil)
	it4 := kwcTypedItem(t, c4, "q1", [][]int{{0}})
	it4.action = map[string]any{"verb": "pay", "values": map[string]any{"action.params.mode": "ab"}}
	r, err = c4.Answer("q1", map[string]any{"answer": "yes", "typed": "x"})
	kwcCode(t, r, err, "typed_mismatch")

	// a numeric value typed wrongly
	c5, _ := kwcChannel(t, nil)
	it5 := kwcTypedItem(t, c5, "q1", [][]int{{0}})
	it5.card["typed"] = map[string]any{"path": "action.params.amount"}
	it5.action = map[string]any{"verb": "pay", "values": map[string]any{"action.params.amount": 500.0}}
	r, err = c5.Answer("q1", map[string]any{"answer": "yes", "typed": "999"})
	kwcCode(t, r, err, "typed_mismatch")
	c5b, _ := kwcChannel(t, nil)
	it5b := kwcTypedItem(t, c5b, "q1", [][]int{{0}})
	it5b.card["typed"] = map[string]any{"path": "action.params.amount"}
	it5b.action = map[string]any{"verb": "pay", "values": map[string]any{"action.params.amount": 500.0}}
	if r, err := c5b.Answer("q1", map[string]any{"answer": "yes", "typed": "500"}); err != nil || r["ok"] != true {
		t.Fatalf("the right number: %v %v", r, err)
	}

	// an action without values cannot be checked: an error, not a refusal
	c6, _ := kwcChannel(t, nil)
	it6 := kwcTypedItem(t, c6, "q1", [][]int{{0}})
	it6.action = map[string]any{"verb": "pay"}
	if _, err := c6.Answer("q1", kwcYesTyped()); err == nil {
		t.Fatal("an action without values errors")
	}

	// a money unit without an exponent cannot normalise
	c7, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Units = map[string]any{"action.params.amount": map[string]any{"kind": "money"}}
	})
	it7 := kwcTypedItem(t, c7, "q1", [][]int{{0}})
	it7.card["typed"] = map[string]any{"path": "action.params.amount"}
	it7.action = map[string]any{"verb": "pay", "values": map[string]any{"action.params.amount": 500.0}}
	if _, err := c7.Answer("q1", map[string]any{"answer": "yes", "typed": "5"}); err == nil {
		t.Fatal("a malformed unit errors")
	}
}

func TestKillWalletChannelUnknownTier(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "bogus"
	if _, err := c.Answer("q1", map[string]any{"answer": "yes"}); err == nil {
		t.Fatal("an unknown tier errors")
	}
}

func TestKillWalletChannelDoubleConfirmation(t *testing.T) {
	// the first answer schedules a second one, which confirms two screens later
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.irreversible = true
	r, err := c.Answer("q1", kwcYesTyped())
	if err != nil || r["kind"] != "pending_confirmation" {
		t.Fatalf("first: %v %v", r, err)
	}
	var second *walletItem
	for _, p := range c.pending {
		if p.kind == "confirmation" {
			second = p
		}
	}
	if second == nil || second.notBefore != 3 || second.shownOn != 0 || second.first == nil {
		t.Fatalf("second %+v", second)
	}
	second.shownOn = 3
	r, err = c.Answer(second.id, kwcYesTyped())
	if err != nil || r["kind"] != "confirmed" || len(r["answers"].([]any)) != 2 {
		t.Fatalf("second: %v %v", r, err)
	}

	// one screen apart is not two confirmations
	c2, _ := kwcChannel(t, nil)
	it2 := kwcTypedItem(t, c2, "q1", [][]int{{0}})
	it2.irreversible = true
	if _, err := c2.Answer("q1", kwcYesTyped()); err != nil {
		t.Fatal(err)
	}
	for _, p := range c2.pending {
		if p.kind == "confirmation" {
			p.shownOn = 2
			r, err = c2.Answer(p.id, kwcYesTyped())
		}
	}
	if err != nil || r["kind"] != "pending_confirmation" {
		t.Fatalf("adjacent screens: %v %v", r, err)
	}

	// a confirmation without a first answer never confirms
	c3, _ := kwcChannel(t, nil)
	it3 := kwcTypedItem(t, c3, "q9", [][]int{{0}})
	it3.irreversible, it3.kind, it3.shownOn = true, "confirmation", 3
	ck, _ := canonicalLenient(it3.coords)
	c3.confirmations["pay|"+ck] = []WalletConfirmation{{Screen: 1, Tier: "typed"}}
	r, err = c3.Answer("q9", kwcYesTyped())
	if err != nil || r["kind"] != "pending_confirmation" {
		t.Fatalf("no first answer: %v %v", r, err)
	}
}

func TestKillWalletChannelDoubleConfirmationErrors(t *testing.T) {
	bad := WalletDefaultFatigue
	bad.Delta = 0 // the admission policy refuses a delta outside (0, 1)
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = &bad })
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.irreversible = true
	if _, err := c.Answer("q1", kwcYesTyped()); err == nil {
		t.Fatal("an admission error surfaces")
	}
	r, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Rand = func() (float64, error) { return 0, errors.New("no randomness") } })
	it = kwcTypedItem(t, r, "q1", [][]int{{0}})
	it.irreversible = true
	if res, err := r.Answer("q1", kwcYesTyped()); err == nil {
		t.Fatalf("a second question id that cannot be drawn is an error: %v", res)
	}
}

func TestKillWalletChannelDeviceChallenge(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	if got, err := c.DeviceChallengeFor("missing"); err != nil || got != "" {
		t.Fatalf("unknown: %q %v", got, err)
	}
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"], it.shownOn = "device", 0
	if got, err := c.DeviceChallengeFor("q1"); err != nil || got != "" {
		t.Fatalf("not shown: %q %v", got, err)
	}
	it.shownOn = 1
	if got, err := c.DeviceChallengeFor("q1"); err != nil || got == "" {
		t.Fatalf("shown device question: %q %v", got, err)
	}
	it.card["friction"] = "tap"
	if got, err := c.DeviceChallengeFor("q1"); err != nil || got != "" {
		t.Fatalf("a tap question has no challenge: %q %v", got, err)
	}
}
