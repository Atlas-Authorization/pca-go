package pca

import "testing"

func TestKillFetchVcekFromKdsStatusRange(t *testing.T) {
	for _, c := range []struct {
		status int
		ok     bool
	}{{100, false}, {199, false}, {200, true}, {299, true}, {300, false}, {404, false}} {
		body, err := FetchVcekFromKds([]byte{1}, 0, KdsOptions{Fetch: func(string) (int, []byte, error) { return c.status, []byte("der"), nil }})
		if (err == nil) != c.ok || (c.ok && string(body) != "der") {
			t.Fatalf("status %d: %q %v", c.status, body, err)
		}
	}
}
