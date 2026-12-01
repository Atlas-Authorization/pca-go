package pca

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// n5yBreakKey makes the key unusable for signing: its scalar is the curve order, which is out of range.
func n5yBreakKey(k *ecdsa.PrivateKey) {
	k.D = new(big.Int).Set(k.Curve.Params().N)
}

func TestN5yGadgetSignFailureIsReturned(t *testing.T) {
	f := newGdFix(t, 0, 2)
	n5yBreakKey(f.keys[0])
	seeds, err, _ := f.run(nil)
	if err == nil || seeds != nil {
		t.Fatalf("%v %v", seeds, err)
	}
}

func TestN5yGadgetSecondSignFailureIsReturned(t *testing.T) {
	f := newGdFix(t, 0, 2)
	seeds, err, _ := f.run(func(rd string, p int, raw any) any {
		if rd == "gd-c" {
			n5yBreakKey(f.keys[0])
		}
		return raw
	})
	if err == nil || seeds != nil {
		t.Fatalf("%v %v", seeds, err)
	}
}

func TestN5yGadgetBadMessagesAreNamed(t *testing.T) {
	junk := map[string]any{"v": "zz", "s": "zz"}
	f := newGdFix(t, 0, 2)
	wrongSig := func(round string) map[string]any {
		m := f.signed(round, 1, strings.Repeat("a", 64))
		return m
	}
	cases := []struct {
		rd   string
		raw  any
		want string
	}{
		{"gd-c", junk, "bad:1:bad gadget commitment"},
		{"gd-c", wrongSig("gd-o"), "bad:1:gadget commitment signature does not verify"},
		{"gd-o", junk, "bad:1:bad gadget seed"},
		{"gd-o", wrongSig("gd-c"), "bad:1:gadget seed signature does not verify"},
	}
	for _, c := range cases {
		seeds, err, _ := f.run(func(rd string, p int, raw any) any {
			if rd == c.rd {
				return c.raw
			}
			return raw
		})
		if err == nil || err.Error() != c.want || seeds != nil {
			t.Errorf("%s: %v %v", c.rd, seeds, err)
		}
	}
}

// A peer that echoes statements party 0 signed differently from what this party holds is caught as an equivocation.
func TestN5yGadgetEchoEquivocation(t *testing.T) {
	other := strings.Repeat("e", 64)
	cases := []struct {
		name, key, round, what string
		stmt                   func(f *gdFix) map[string]any
	}{
		{"commitment", "c", "gd-c", "commitments", func(f *gdFix) map[string]any { return f.signed("gd-c", 0, other) }},
		{"seed", "o", "gd-o", "seeds", func(f *gdFix) map[string]any { return f.signed("gd-o", 0, other) }},
	}
	for _, c := range cases {
		f := newGdFix(t, 1, 3)
		_, err, _ := f.run(func(rd string, p int, raw any) any {
			if rd == "gd-e" && p == 2 {
				raw.([]any)[0].(map[string]any)[c.key] = c.stmt(f)
			}
			return raw
		})
		ab, ok := err.(*MpcNetAbort)
		if !ok || ab.Kind != "equivocation" || ab.Blamed == nil || *ab.Blamed != 0 || ab.Reporter != 1 {
			t.Fatalf("%s: %v", c.name, err)
		}
		if want := "party 0 signed different gadget " + c.what + " for different parties (shown by party 2's echo)"; !strings.HasSuffix(ab.Error(), want) {
			t.Fatalf("%s: %v", c.name, err)
		}
		ev, _ := ab.Evidence.(map[string]any)
		if ev["round"] != c.round || ev["signer"] != 0 {
			t.Fatalf("%s: evidence %v", c.name, ev)
		}
	}
}

func n5yDisclosureExchange(t *testing.T, failRound string, nonce string, timeouts map[string]time.Duration) (map[int][]MpcSlotDisclosure, error) {
	t.Helper()
	const sid, dl = "sess", 100
	good := strings.Repeat("c", 64)
	wire := []any{}
	commit, err := MpcDisclosureCommit(sid, 1, 0, dl, good, wire)
	if err != nil {
		t.Fatal(err)
	}
	ex := func(rd string, mine func(int) any, parse mpcParse, to time.Duration) (map[int]any, error) {
		timeouts[rd] = to
		if rd == failRound {
			return nil, errors.New("net down")
		}
		var raw any
		if rd == "forensic-c" {
			raw = map[string]any{"c": commit, "d": float64(dl)}
		} else {
			raw = map[string]any{"w": wire, "nonce": nonce}
		}
		v, perr := parse(1, raw)
		if perr != nil {
			return nil, perr
		}
		return map[int]any{1: v}, nil
	}
	return mpcExchangeDisclosures(sid, 0, 2, 0, nil, 0, 0, dl, ex, func(p int, s string) error { return errors.New(s) })
}

func TestN5yDisclosureExchangeFaultsAndTimeouts(t *testing.T) {
	good := strings.Repeat("c", 64)
	to := map[string]time.Duration{}
	if _, err := n5yDisclosureExchange(t, "", good, to); err != nil {
		t.Fatal(err)
	}
	for _, rd := range []string{"forensic-c", "forensic-o"} {
		if to[rd] != 100*time.Millisecond {
			t.Errorf("%s timeout %v", rd, to[rd])
		}
	}
	for _, rd := range []string{"forensic-c", "forensic-o"} {
		if out, err := n5yDisclosureExchange(t, rd, good, map[string]time.Duration{}); err == nil || err.Error() != "net down" || out != nil {
			t.Errorf("%s: %v %v", rd, out, err)
		}
	}
	if _, err := n5yDisclosureExchange(t, "", "zz", map[string]time.Duration{}); err == nil || err.Error() != "bad forensic opening" {
		t.Errorf("bad nonce: %v", err)
	}
}
