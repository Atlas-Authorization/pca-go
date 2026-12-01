package pca

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// n3yIdJagToken signs an HS256 ID-JAG with the given payload.
func n3yIdJagToken(t *testing.T, key []byte, payload map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := enc(map[string]any{"alg": "HS256", "typ": "oauth-id-jag+jwt"}) + "." + enc(payload)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func TestN3yIdJagMissingClientID(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := 1000.0
	jwt := n3yIdJagToken(t, key, map[string]any{"iss": "https://idp.example", "sub": "u", "aud": "https://res.example",
		"iat": 990, "exp": 2000, "jti": "j1", "scope": "read", "act": map[string]any{"sub": "ag"}})
	_, err := VerifyIdJag(jwt, VerifyIdJagOptions{Issuer: "https://idp.example", Audience: "https://res.example", ClientID: "c",
		ConsumeJti: func(string, float64) (bool, error) { return true, nil }, Key: key, Algorithms: []string{"HS256"}, NowSec: &now})
	idjKillErr(t, err, `ID-JAG is missing "client_id"`)
}
