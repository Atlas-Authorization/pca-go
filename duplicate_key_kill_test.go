package pca

import "testing"

func TestDuplicateKeyJSONEdges(t *testing.T) {
	// an empty key is scanned from its own closing quote
	if got, dup := DuplicateKeyJSON(`{"":1,"":2}`); !dup || got != `""` {
		t.Errorf("empty key: %q %v", got, dup)
	}
	// text that is not valid JSON has no answer, but scanning it must not run off the end
	if got, dup := DuplicateKeyJSON(`"abc`); dup || got != "" {
		t.Errorf("unterminated string: %q %v", got, dup)
	}
	if got, dup := DuplicateKeyJSON(`{"a":1,"a`); dup || got != "" {
		t.Errorf("unterminated key: %q %v", got, dup)
	}
	// structural characters inside a string value are not structure
	if got, dup := DuplicateKeyJSON(`{"a":"x,y","a":1}`); !dup || got != `"a"` {
		t.Errorf("comma inside a value: %q %v", got, dup)
	}
	if got, dup := DuplicateKeyJSON(`{"a":"{","b":"[","a":1}`); !dup || got != `"a"` {
		t.Errorf("brackets inside a value: %q %v", got, dup)
	}
	if got, dup := DuplicateKeyJSON(`{"a":"}","b":1}`); dup {
		t.Errorf("a closing brace inside a value ends nothing: %q", got)
	}
}
