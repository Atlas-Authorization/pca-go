package pca

import (
	"errors"
	"strings"
	"testing"
)

func acpkReq() map[string]any {
	return map[string]any{"scheme": "exact", "network": "eip155:8453", "amount": "100", "asset": "USDC", "payTo": "0xabc", "maxTimeoutSeconds": 60.0}
}

func acpkHas(p []string, sub string) bool {
	for _, s := range p {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestAcpX402ResourceInfoBounds(t *testing.T) {
	five := []any{"a", "b", "c", "d", "e"}
	if p := AcpResourceInfoProblems(map[string]any{"url": "https://e.co/", "tags": five}); len(p) != 0 {
		t.Errorf("five tags: %v", p)
	}
	if p := AcpResourceInfoProblems(map[string]any{"url": "https://e.co/", "tags": append(five, "f")}); !acpkHas(p, "tags") {
		t.Errorf("six tags: %v", p)
	}
	icon := "https://e.co/" + strings.Repeat("a", 2048-len("https://e.co/"))
	if p := AcpResourceInfoProblems(map[string]any{"url": "https://e.co/", "iconUrl": icon}); len(p) != 0 {
		t.Errorf("icon of 2048: %v", p)
	}
	if p := AcpResourceInfoProblems(map[string]any{"url": "https://e.co/", "iconUrl": icon + "a"}); !acpkHas(p, "iconUrl") {
		t.Errorf("icon of 2049: %v", p)
	}
}

func TestAcpX402RequirementTimeoutOfOne(t *testing.T) {
	q := acpkReq()
	q["maxTimeoutSeconds"] = 1.0
	if p := AcpRequirementV2Problems(q); len(p) != 0 {
		t.Errorf("one second: %v", p)
	}
	q["maxTimeoutSeconds"] = 0.0
	if p := AcpRequirementV2Problems(q); !acpkHas(p, "maxTimeoutSeconds") {
		t.Errorf("zero seconds: %v", p)
	}
}

func TestAcpX402DecodeRequiredHeaderNotJson(t *testing.T) {
	// "nope" in base64
	_, err := AcpDecodePaymentRequiredHeader("bm9wZQ==")
	if err == nil || err.Error() != "x402: PAYMENT-REQUIRED is not JSON" {
		t.Errorf("got %v", err)
	}
}

func TestAcpX402ChallengeV2Amount(t *testing.T) {
	_, err := AcpX402ChallengeV2("https://e.co/", nil)
	if err == nil || err.Error() != "Cannot read properties of null (reading 'amount')" {
		t.Errorf("nil opts: %v", err)
	}
	_, err = AcpX402ChallengeV2("https://e.co/", map[string]any{"amount": 0.0})
	if err == nil || err.Error() != "x402Challenge: amount must be a positive integer in atomic units" {
		t.Errorf("zero amount: %v", err)
	}
}

func TestAcpX402AcceptedMatchesGuards(t *testing.T) {
	bad := map[string]any{"scheme": "exact"}
	if ok, err := AcpX402AcceptedMatches([]any{bad}, bad); ok || err != nil {
		t.Errorf("invalid accepted matched: %v %v", ok, err)
	}
	if ok, err := AcpX402AcceptedMatches("x", bad); ok || err != nil {
		t.Errorf("invalid accepted over a non-list: %v %v", ok, err)
	}
	ok, err := AcpX402AcceptedMatches("x", acpkReq())
	if ok || err == nil || err.Error() != "offered.some is not a function" {
		t.Errorf("non-list offered: %v %v", ok, err)
	}
	if ok, err := AcpX402AcceptedMatches([]any{acpkReq()}, acpkReq()); !ok || err != nil {
		t.Errorf("equal requirement: %v %v", ok, err)
	}
}

func TestAcpX402SettleNeedsAVerdict(t *testing.T) {
	out, err := AcpX402Settle(map[string]any{"token": "t"}, func(any) (map[string]any, error) { return nil, nil }, nil)
	if out != nil || err == nil || err.Error() != "Cannot read properties of undefined (reading 'ok')" {
		t.Errorf("got %v %v", out, err)
	}
	boom := errors.New("boom")
	if _, err := AcpX402Settle(map[string]any{"token": "t"}, func(any) (map[string]any, error) { return nil, boom }, nil); err != boom {
		t.Errorf("verify error: %v", err)
	}
}

func TestAcpX402VerifierErrors(t *testing.T) {
	out, err := AcpX402Verifier(nil)(map[string]any{"token": "t"})
	if out != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'offered')" {
		t.Errorf("nil opts: %v %v", out, err)
	}
	payload := map[string]any{"x402Version": 2.0, "payload": map[string]any{"token": "t"}, "accepted": acpkReq()}
	out, err = AcpX402Verifier(map[string]any{"offered": "x"})(payload)
	if out != nil || err == nil || err.Error() != "offered.some is not a function" {
		t.Errorf("non-list offered: %v %v", out, err)
	}
}

func TestAcpX402SettlementResponseNeedsAnOutcome(t *testing.T) {
	out, err := AcpX402SettlementResponse(nil, "eip155:8453")
	if out != nil || err == nil || err.Error() != "Cannot read properties of null (reading 'settled')" {
		t.Errorf("got %v %v", out, err)
	}
}
