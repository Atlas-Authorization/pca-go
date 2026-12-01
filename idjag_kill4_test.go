package pca

import "testing"

func TestM5xIdJagEmptyJwtRefusedFirst(t *testing.T) {
	_, err := VerifyIdJag("", VerifyIdJagOptions{Issuer: "https://idp.example", Audience: "https://res.example"})
	idjKillErr(t, err, "verifyIdJag: jwt must be a non-empty string")
}
