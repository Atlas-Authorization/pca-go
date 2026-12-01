package blstkit

import (
	"encoding/json"
	"testing"
)

func TestBbsPresentKillSkFromBytes(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		if sk, err := BbsSkFromBytes(make([]byte, n)); err == nil || sk != nil || err.Error() != "bbs: SK must be 32 octets" {
			t.Fatalf("length %d: %v %v", n, sk, err)
		}
	}
	rb := make([]byte, 32)
	BbsR.FillBytes(rb)
	if sk, err := BbsSkFromBytes(rb); err == nil || sk != nil || err.Error() != "bbs: SK out of range" {
		t.Fatalf("SK = r accepted: %v %v", sk, err)
	}
	if _, err := BbsSkFromBytes(make([]byte, 32)); err == nil || err.Error() != "bbs: SK out of range" {
		t.Fatalf("zero SK: %v", err)
	}
	rb[31]--
	if sk, err := BbsSkFromBytes(rb); err != nil || sk.Cmp(BbsR) >= 0 {
		t.Fatalf("SK = r-1 refused: %v", err)
	}
	one := make([]byte, 32)
	one[31] = 1
	if sk, err := BbsSkFromBytes(one); err != nil || sk.Int64() != 1 {
		t.Fatalf("SK = 1 refused: %v", err)
	}
}

func prCred(t *testing.T) map[string]any {
	t.Helper()
	sk, pk := bkKey(t, 9)
	cap := map[string]any{"issuer": "iss-key", "holder": "sub-key", "caveats": []any{map[string]any{"type": "expires", "at": 5}}}
	cred, err := BbsIssueCapabilityCredential(cap, sk, pk, []byte("hdr"))
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func prWith(cred map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for a, b := range cred {
		out[a] = b
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func TestBbsPresentKillMalformed(t *testing.T) {
	cred := prCred(t)
	for _, k := range []string{"issuerPublicKey", "header", "signature"} {
		for name, v := range map[string]any{"missing": nil, "not a string": 5, "not base64url": "!!!"} {
			res, err := BbsPresentCredential(prWith(cred, k, v), []string{"iss"}, nil)
			if res != nil {
				t.Fatalf("%s %s: result returned", k, name)
			}
			bkErr(t, err, "presentCredential: malformed credential")
		}
	}
	for name, v := range map[string]any{"missing": nil, "not a list": "x", "bad entry": []any{"x"}} {
		res, err := BbsPresentCredential(prWith(cred, "attributes", v), []string{"iss"}, nil)
		if res != nil {
			t.Fatalf("attributes %s: result returned", name)
		}
		bkErr(t, err, "presentCredential: malformed credential")
	}
}

func TestBbsPresentKillEncodeError(t *testing.T) {
	cred := prWith(prCred(t), "attributes", []any{map[string]any{"index": json.Number("0"), "name": "a\x00b", "value": "v"}})
	res, err := BbsPresentCredential(cred, nil, nil)
	if res != nil {
		t.Fatal("result returned")
	}
	bkErr(t, err, "attribute name must not contain NUL")
}

func TestBbsPresentKillProofGenError(t *testing.T) {
	cred := prWith(prCred(t), "signature", b64u.EncodeToString([]byte{1, 2, 3}))
	res, err := BbsPresentCredential(cred, []string{"iss"}, nil)
	if err == nil || res != nil {
		t.Fatalf("a bad signature must refuse: %v %v", res, err)
	}
}

func TestBbsPresentKillDisclosesOnlyNamed(t *testing.T) {
	cred := prCred(t)
	res, err := BbsPresentCredential(cred, []string{"sub"}, []byte("ph"))
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := res["disclosed"].([]any)
	if len(shown) != 1 {
		t.Fatalf("disclosed %d attributes, want 1", len(shown))
	}
	if m := shown[0].(map[string]any); m["name"] != "sub" || m["value"] != "sub-key" {
		t.Fatalf("wrong attribute disclosed: %v", m)
	}
	if res["messageCount"] != json.Number("3") {
		t.Fatalf("messageCount = %v", res["messageCount"])
	}
	if !BbsVerifyPresentation(res, nil) {
		t.Fatal("presentation must verify")
	}
}
