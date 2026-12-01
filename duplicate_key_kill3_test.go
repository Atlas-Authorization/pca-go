package pca

import "testing"

func TestP1xDuplicateKeyStringValueIsNotAKey(t *testing.T) {
	// a string value after a key is a value: it must not be recorded as a key of the same object
	for _, in := range []string{`{"a":"a"}`, `{"a":"b","b":1}`} {
		if k, ok := DuplicateKeyJSON(in); k != "" || ok {
			t.Fatalf("%s: %q %v", in, k, ok)
		}
	}
}

func TestP1xDuplicateKeyTopLevelCommaIsHarmless(t *testing.T) {
	// a comma with no open container must not look at a frame that does not exist
	for _, in := range []string{`1,2`, `"a","a"`} {
		if k, ok := DuplicateKeyJSON(in); k != "" || ok {
			t.Fatalf("%s: %q %v", in, k, ok)
		}
	}
}
