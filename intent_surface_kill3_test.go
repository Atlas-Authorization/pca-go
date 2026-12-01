package pca

import (
	"bytes"
	"testing"
)

func TestIntentSurfaceK8xMapTreeAuditPaths(t *testing.T) {
	if _, err := MapTree(nil); err == nil || err.Error() != "mapTree: empty" {
		t.Fatalf("an empty list is refused: %v", err)
	}
	if _, err := MapTree([][]byte{{1}}); err != nil {
		t.Fatalf("one leaf is a tree: %v", err)
	}
	for n := 1; n <= 5; n++ {
		leaves := make([][]byte, n)
		for i := range leaves {
			leaves[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
		}
		tr, err := MapTree(leaves)
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 && len(tr.Path(0)) != 0 {
			t.Fatalf("a single leaf has an empty path: %v", tr.Path(0))
		}
		for i := range leaves {
			path := tr.Path(i)
			if n > 1 && len(path) == 0 {
				t.Fatalf("n=%d i=%d: empty audit path", n, i)
			}
			raw := make([][]byte, len(path))
			for j, p := range path {
				b, err := b64.DecodeString(p)
				if err != nil {
					t.Fatal(err)
				}
				raw[j] = b
			}
			if got := mapRootFromPath(i, n, leaves[i], raw); !bytes.Equal(got, tr.Root) {
				t.Fatalf("n=%d i=%d: the path does not rebuild the root", n, i)
			}
		}
	}
}
