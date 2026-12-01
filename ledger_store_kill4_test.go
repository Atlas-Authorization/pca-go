package pca

import "testing"

type m2xAltRead struct{ LedgerStore }

func (m2xAltRead) Read(from, to int) ([]string, error) {
	out := make([]string, to-from)
	for i := range out {
		out[i] = "other"
	}
	return out, nil
}

func TestM2xLedgerOpenRequiresAStore(t *testing.T) {
	g, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenStoredLedger(StoredLedgerOptions{Guardian: g, InstanceID: "inst", Principal: "pr"})
	if code, _ := kill3LedCode(err); code != "store_missing" {
		t.Fatalf("got %v", err)
	}
}

func TestM2xLedgerCheckpointRefusesSameLengthDifferentEntries(t *testing.T) {
	l, _ := kill3OpenLedger(t, func(s LedgerStore) LedgerStore { return m2xAltRead{s} }, nil)
	if _, err := l.Append("c1"); err != nil {
		t.Fatal(err)
	}
	_, err := l.Checkpoint()
	if code, _ := kill3LedCode(err); code != "tamper" {
		t.Fatalf("got %v", err)
	}
}
