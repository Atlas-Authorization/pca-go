package pca

import (
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A failed first signing is returned at once, not retried by the later rounds (the key is repaired mid-run, so continuing succeeds).
func TestP8xGadgetFirstSignFailureStopsTheRun(t *testing.T) {
	f := newGdFix(t, 0, 2)
	orig := new(big.Int).Set(f.keys[0].D)
	n5yBreakKey(f.keys[0])
	seeds, err, rounds := f.run(func(rd string, p int, raw any) any {
		f.keys[0].D = orig
		return raw
	})
	if err == nil || seeds != nil {
		t.Fatalf("%v %v", seeds, err)
	}
	if len(rounds) != 0 {
		t.Fatalf("exchanged after a failed signing: %v", rounds)
	}
}

// A signature whose hex has an odd length does not decode, so it is refused even though its even prefix is a valid signature.
func TestP8xGadgetOddLengthSignatureIsRefused(t *testing.T) {
	f := newGdFix(t, 0, 2)
	seeds, err, _ := f.run(func(rd string, p int, raw any) any {
		if rd == "gd-c" {
			m := raw.(map[string]any)
			m["s"] = m["s"].(string) + "0"
		}
		return raw
	})
	if err == nil || err.Error() != "bad:1:gadget commitment signature does not verify" || seeds != nil {
		t.Fatalf("%v %v", seeds, err)
	}
}

// Both echoed statements must be signed by the party they name; one wrongly signed statement alone is a forgery by the echoer.
func TestP8xGadgetEchoNeedsBothStatementsSigned(t *testing.T) {
	cases := map[string]func(f *gdFix) (string, map[string]any){
		"c": func(f *gdFix) (string, map[string]any) {
			return "c", f.signed("gd-o", 0, f.commit(0)["v"].(string))
		},
		"o": func(f *gdFix) (string, map[string]any) {
			return "o", f.signed("gd-c", 0, f.open(0)["v"].(string))
		},
	}
	for name, mk := range cases {
		f := newGdFix(t, 1, 3)
		key, wrong := mk(f)
		_, err, _ := f.run(func(rd string, p int, raw any) any {
			if rd == "gd-e" && p == 2 {
				raw.([]any)[0].(map[string]any)[key] = wrong
			}
			return raw
		})
		if err == nil || err.Error() != "bad:2:gadget echo carries a statement that party 0 did not sign" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// p8xDisclose runs the disclosure exchange against one peer whose forensic-c / forensic-o messages the caller shapes.
func p8xDisclose(t *testing.T, dl int, commitMsg func(commit string) any, nonce string) error {
	t.Helper()
	const sid = "sess"
	good := strings.Repeat("c", 64)
	wire := []any{}
	commit, err := MpcDisclosureCommit(sid, 1, 0, int64(dl), good, wire)
	if err != nil {
		t.Fatal(err)
	}
	ex := func(rd string, mine func(int) any, parse mpcParse, _ time.Duration) (map[int]any, error) {
		var raw any
		if rd == "forensic-c" {
			raw = commitMsg(commit)
		} else {
			raw = map[string]any{"w": wire, "nonce": nonce}
		}
		v, perr := parse(1, raw)
		if perr != nil {
			return nil, perr
		}
		return map[int]any{1: v}, nil
	}
	_, err = mpcExchangeDisclosures(sid, 0, 2, 0, nil, 0, 0, dl, ex, func(p int, s string) error { return errors.New(s) })
	return err
}

func TestP8xDisclosureCommitmentMustBeHex64(t *testing.T) {
	good := strings.Repeat("c", 64)
	for _, c := range []any{"zz", float64(5), nil} {
		err := p8xDisclose(t, 100, func(string) any { return map[string]any{"c": c, "d": float64(100)} }, good)
		if err == nil || err.Error() != "bad forensic commitment" {
			t.Fatalf("%v: %v", c, err)
		}
	}
}

// With an agreed deadline of 0 a peer's deadline that is not a number at all is still refused.
func TestP8xDisclosureDeadlineMustBeANumber(t *testing.T) {
	good := strings.Repeat("c", 64)
	if err := p8xDisclose(t, 0, func(c string) any { return map[string]any{"c": c, "d": float64(0)} }, good); err != nil {
		t.Fatalf("precondition: %v", err)
	}
	for _, d := range []any{"x", nil} {
		err := p8xDisclose(t, 0, func(c string) any { return map[string]any{"c": c, "d": d} }, good)
		if err == nil || err.Error() != "forensic deadline differs from the agreed 0" {
			t.Fatalf("%v: %v", d, err)
		}
	}
}

// An opening whose nonce differs from the committed one is a commitment abort, not an accepted disclosure.
func TestP8xDisclosureOpeningMustMatchCommitment(t *testing.T) {
	err := p8xDisclose(t, 100, func(c string) any { return map[string]any{"c": c, "d": float64(100)} }, strings.Repeat("d", 64))
	if err == nil || !strings.Contains(err.Error(), "party 1 opened a forensic disclosure that does not match its commitment") {
		t.Fatalf("%v", err)
	}
}
