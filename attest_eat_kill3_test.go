package pca

import (
	"strings"
	"testing"
	"time"
)

func TestK16xEatIssueNonceClock(t *testing.T) {
	r, err := EatIssueNonce(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := jsNum(r["issuedAt"]); !ok || f != 0 {
		t.Errorf("a zero clock is used as given: %v", r["issuedAt"])
	}
	if v, _ := r["value"].(string); !strings.HasSuffix(v, ".0") || strings.Count(v, ".") != 1 {
		t.Errorf("value %q", v)
	}
	r, err = EatIssueNonce(36, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := r["value"].(string); !strings.HasSuffix(v, ".10") {
		t.Errorf("a given clock is base36: %q", v)
	}
	before := time.Now().UnixMilli()
	r, err = EatIssueNonce(-1, 0)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().UnixMilli()
	f, ok := jsNum(r["issuedAt"])
	if !ok || int64(f) < before || int64(f) > after {
		t.Fatalf("a negative clock reads the wall clock: %v (%d..%d)", r["issuedAt"], before, after)
	}
	if v, _ := r["value"].(string); !strings.HasSuffix(v, "."+eatBase36(int64(f))) {
		t.Errorf("value %q does not carry the issue time", v)
	}
}

func TestK16xEatVerifyStringAlgorithmsIsASubstringTest(t *testing.T) {
	key := lane1EatKey(7)
	tok := lane1EatTok(t, nil)
	if _, err := EatVerify(tok, key, map[string]any{"algorithms": "ES256"}); err == nil || err.Error() != "EAT invalid: alg EdDSA not in the allowed set" {
		t.Errorf("a string that does not contain the alg: %v", err)
	}
	if _, err := EatVerify(tok, key, map[string]any{"algorithms": "ES256,EdDSA"}); err != nil {
		t.Errorf("a string that contains the alg: %v", err)
	}
}

func TestK16xEatPackTcbZero(t *testing.T) {
	if p := eatPackTcb(float64(0)); p == nil || p.Sign() != 0 {
		t.Errorf("a zero number is a valid TCB version: %v", p)
	}
}
