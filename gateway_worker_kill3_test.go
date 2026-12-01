package pca

import "testing"

func TestN2xGwUrlPartsSchemeAtStartAndNoScheme(t *testing.T) {
	path, authority, _ := gwUrlParts("://h/p")
	if path != "/p" || authority != "h" {
		t.Fatalf("a separator at index 0 is still a scheme separator: %q %q", path, authority)
	}
	path, authority, query := gwUrlParts("/ab/cd?x=1")
	if path != "/ab/cd" || authority != "" || query != "x=1" {
		t.Fatalf("no scheme: %q %q %q", path, authority, query)
	}
}
