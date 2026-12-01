package pca

import "testing"

// The credential marker is read from the text after the scheme's colon: not the colon itself, not past the first character.
func TestL17WbaCredentialsAfterScheme(t *testing.T) {
	for s, want := range map[string]bool{
		"http:@h/":        true,
		"http://u@h/":     true,
		"http:/\\u:p@h/x": true,
		"http://h/p@x":    false,
		"http://h":        false,
		"http://h?a=b@c":  false,
	} {
		u, err := wbaParseURL(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if u.creds != want {
			t.Fatalf("%s: creds=%v want %v", s, u.creds, want)
		}
	}
}
