package pca

import "testing"

func TestP7xOntologiesDataRefusesUnreadableJSON(t *testing.T) {
	old := goalOntologiesJSON
	defer func() { goalOntologiesJSON = old }()
	for _, bad := range []string{"[]", "{"} {
		goalOntologiesJSON = []byte(bad)
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q must be refused", bad)
				}
			}()
			goalOntologiesData()
		}()
	}
}
