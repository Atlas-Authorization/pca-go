package pca

import (
	"strings"
	"testing"
)

func TestN3xIdJagSizeLimit(t *testing.T) {
	_, err := VerifyIdJag(strings.Repeat("a", MaxIDJagChars+1), VerifyIdJagOptions{Issuer: "https://i", Audience: "x"})
	idjKillErr(t, err, "verifyIdJag: jwt exceeds the size limit")
	// at the limit the size check passes and a later check speaks
	_, err = VerifyIdJag(strings.Repeat("a", MaxIDJagChars), VerifyIdJagOptions{Audience: "x"})
	idjKillErr(t, err, "verifyIdJag: opts.issuer is required")
}
