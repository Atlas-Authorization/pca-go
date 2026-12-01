package pca

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestM4xDraft11GeneratesATxnWhenNoneGiven(t *testing.T) {
	a := txnKillArgs()
	a.Profile, a.Scope, a.ReqWl = "draft-11", "s", "w"
	tok, err := ToTransactionToken(a)
	if err != nil {
		t.Fatal(err)
	}
	_, p := txnDecode(tok)
	txn, _ := p["txn"].(string)
	if len(txn) != 36 || txn[14] != '4' {
		t.Fatalf("txn %q is not a generated version-4 UUID", txn)
	}
	a.Txn = "given-txn"
	tok, err = ToTransactionToken(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, p = txnDecode(tok); p["txn"] != "given-txn" {
		t.Fatalf("a given txn is kept: %v", p["txn"])
	}
}

func TestM4xFromTransactionTokenRefusesAReplay(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(txnKillSeed).Public().(ed25519.PublicKey)
	now := 1000.0
	tctx, _ := jsonObject("verb", "v", "resource", "r", "aud", "a")
	tok := txnKillSigned(t, "exp", jsNumber(2000), "sub", "s", "tctx", tctx, "jti", "j-1")
	var gotID string
	var gotExp float64
	o := TxnVerifyOptions{Profile: "legacy", NowSec: &now, SeenTxn: func(id string, exp float64) (bool, error) {
		gotID, gotExp = id, exp
		return true, nil
	}}
	_, err := FromTransactionToken(tok, pub, o)
	if err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("a seen identifier is a replay: %v", err)
	}
	if gotID != "j-1" || gotExp != 2000 {
		t.Fatalf("callback got %q %v", gotID, gotExp)
	}
}
