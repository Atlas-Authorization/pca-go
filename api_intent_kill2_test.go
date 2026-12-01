package pca

import "testing"

func TestL4IntentAssertAskableRefusesNonUncertainCell(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a cell outside the uncertain set must be refused")
		}
	}()
	IntentAssertAskable(map[string]any{"uncertain": []any{}}, map[string]any{"verb": "a.b", "cell": []any{}})
}
