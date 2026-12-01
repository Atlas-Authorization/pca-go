package pca

import "testing"

func TestM1xWalletVerifyKindRefusesBadEncodings(t *testing.T) {
	body := map[string]any{"v": jsNumber(1)}
	kp, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := walletVerifyKind("!!!", "pca.escalation_pricing", body, "AA")
	if ok || err == nil || err.Error() != "bad base64url" {
		t.Fatalf("bad principal: %v %v", ok, err)
	}
	ok, err = walletVerifyKind(kp.Public, "pca.escalation_pricing", body, "!!!")
	if ok || err == nil || err.Error() != "bad base64url" {
		t.Fatalf("bad signature: %v %v", ok, err)
	}
}
