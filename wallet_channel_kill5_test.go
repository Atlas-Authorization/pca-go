package pca

import (
	"strings"
	"testing"
)

// k15xNoAdmission is a fatigue model whose noise state computes but whose admission policy is refused (delta outside (0, 1)).
func k15xNoAdmission() *WalletFatigue {
	f := WalletDefaultFatigue
	f.Delta = 0
	return &f
}

func k15xIrreversibleOmega(t *testing.T) *WalletOmega {
	t.Helper()
	j := kwcOmegaJSON(false)
	j["verbs"].([]any)[0].(map[string]any)["reversibility"] = "irreversible"
	om, err := WalletOmegaFromJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	return om
}

func TestWalletChannelK15xRenderSurfacesACardError(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	vs := c.o.Omega.Verb("pay")
	coords, err := WalletCoordsOfCell(vs, []int{0})
	if err != nil {
		t.Fatal(err)
	}
	// an action with no values cannot be read by the card renderer
	r, err := c.render("question", "pay", coords, "tap", map[string]any{"verb": "pay"}, vs, [][]int{{0}}, "")
	if err == nil || r != nil {
		t.Fatalf("the renderer's error is the channel's error: %v %v", r, err)
	}
}

func TestWalletChannelK15xReceiveRefusesAnUnrenderableCard(t *testing.T) {
	c, site := kwcChannel(t, func(o *WalletChannelOptions) {
		j := kwcOmegaJSON(false)
		pay := j["verbs"].([]any)[0].(map[string]any)
		refund := map[string]any{}
		for k, v := range pay {
			refund[k] = v
		}
		refund["verb"] = "refund"
		j["verbs"] = []any{pay, refund}
		om, err := WalletOmegaFromJSON(j)
		if err != nil {
			t.Fatal(err)
		}
		o.Omega = om
		// the lifted outcome lands in the named cell but belongs to another verb: the card renderer refuses it
		o.Lift = func(any) (any, error) {
			return map[string]any{"verb": "refund", "values": map[string]any{"action.params.mode": "slow"}}, nil
		}
	})
	r, err := c.Receive(kwcIR(t, c, site, kwcAction("slow"), 1), kwcAction("slow"))
	kwcCode(t, r, err, "render_failed")
	if len(c.pending) != 0 || c.QuestionsAsked() != 0 {
		t.Fatalf("a refused question is not queued or counted: %d %d", len(c.pending), c.QuestionsAsked())
	}
}

func TestWalletChannelK15xClarifyFailsWithTheAdmissionPolicy(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) {
		o.Omega = k15xIrreversibleOmega(t)
		o.Fatigue = k15xNoAdmission()
	})
	r, err := c.Clarify(kwcClarifyBody("slow"))
	if err == nil || !strings.Contains(err.Error(), "delta must be in (0, 1)") {
		t.Fatalf("an irreversible clarification needs the admission policy: %v %v", r, err)
	}
}

func TestWalletChannelK15xPartialErrorSurfaces(t *testing.T) {
	c, _ := kwcChannel(t, nil)
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "tap"
	it.card["partial"] = []any{map[string]any{"path": "action.params.mode", "kind": "cat", "options": []any{"fast", "slow"}}}
	r, err := c.Answer("q1", map[string]any{"answer": "partly", "partial": map[string]any{"path": "action.params.mode", "notFor": 5.0}})
	if err == nil {
		t.Fatalf("a notFor that is not iterable is an error, not a partial answer: %v", r)
	}
	if c.pending["q1"] == nil {
		t.Fatal("the question stays pending")
	}
}

func TestWalletChannelK15xAdmissionOnlyForAnIrreversiblePlainYes(t *testing.T) {
	// a reversible plain yes never consults the admission policy
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = k15xNoAdmission() })
	it := kwcTypedItem(t, c, "q1", [][]int{{0}})
	it.card["friction"] = "tap"
	r, err := c.Answer("q1", map[string]any{"answer": "yes"})
	if err != nil || r["ok"] != true || r["kind"] != "answer" {
		t.Fatalf("reversible: %v %v", r, err)
	}
	// an irreversible plain yes does, and its failure is the answer's failure
	c2, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = k15xNoAdmission() })
	it2 := kwcTypedItem(t, c2, "q1", [][]int{{0}})
	it2.card["friction"] = "tap"
	it2.irreversible = true
	r, err = c2.Answer("q1", map[string]any{"answer": "yes"})
	if err == nil || !strings.Contains(err.Error(), "delta must be in (0, 1)") {
		t.Fatalf("irreversible: %v %v", r, err)
	}
}

func TestWalletChannelK15xSummaryFailsWithTheNoiseState(t *testing.T) {
	c, _ := kwcChannel(t, func(o *WalletChannelOptions) { o.Fatigue = kwcBadFatigue() })
	if s, err := c.Summary(); err == nil || s != nil {
		t.Fatalf("a refused noise state refuses the summary: %v %v", s, err)
	}
}
