package pca

import "testing"

func TestN3xDuplicateKeyEscapedQuoteInKey(t *testing.T) {
	// the escaped quote is two bytes; a scan that skips three would run past the closing quote
	k, ok := DuplicateKeyJSON(`{"a\"":1,"a\"":2}`)
	if !ok || k != `"a\""` {
		t.Fatalf("%q %v", k, ok)
	}
}

func TestN3xDuplicateKeyUnparsableKeyIsNoAnswer(t *testing.T) {
	if k, ok := DuplicateKeyJSON(`{"\x":1,"\x":2}`); k != "" || ok {
		t.Fatalf("%q %v", k, ok)
	}
}

func TestN3xDuplicateKeyUnbalancedCloserIsHarmless(t *testing.T) {
	for _, in := range []string{"}", "]}", `{"a":1}}`} {
		if k, ok := DuplicateKeyJSON(in); k != "" || ok {
			t.Fatalf("%q: %q %v", in, k, ok)
		}
	}
}

func TestN3xDuplicateKeyClosingLastFrameForgetsItsKeys(t *testing.T) {
	// the only open object closes, so the key after the comma belongs to no object
	if k, ok := DuplicateKeyJSON(`{"a":1},"a":2`); k != "" || ok {
		t.Fatalf("%q %v", k, ok)
	}
}
