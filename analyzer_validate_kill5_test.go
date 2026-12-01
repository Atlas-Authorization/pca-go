package pca

import "testing"

func TestP1xAnlEntryKeysNeedsAnObject(t *testing.T) {
	if m, keys := anlEntryKeys(nil); len(m) != 0 || len(keys) != 0 {
		t.Fatalf("a missing object has no entries: %v %v", m, keys)
	}
	for _, bad := range []any{5.0, "x", []any{}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%v: a non-object must throw", bad)
				}
			}()
			anlEntryKeys(bad)
		}()
	}
}

func TestP1xAnlSemanticMoneyNeedsAString(t *testing.T) {
	if !anlSemanticMoney(map[string]any{"semantic": "money.usd"}) || anlSemanticMoney(map[string]any{"semantic": "text"}) || anlSemanticMoney(map[string]any{}) {
		t.Fatal("money. is the prefix that marks a money parameter")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a semantic that is not a string must throw")
		}
	}()
	anlSemanticMoney(map[string]any{"semantic": 5.0})
}

func TestP1xValidateMoneyCeilingNeedsAnUpperBoundOperator(t *testing.T) {
	src := killValSchema(map[string]any{"amount": map[string]any{"type": "integer", "semantic": "money.usd"}})
	policy := func(op string) map[string]any {
		return map[string]any{"predicates": []any{map[string]any{"verb": "pay", "where": []any{killValLeaf("action.params.amount", op, 5.0)}}}}
	}
	for _, op := range []string{"lt", "lte", "eq"} {
		res := anlValidatePolicyAgainstSchema(policy(op), src, nil)
		if fs := killValFindings(res, "unbounded-money"); len(fs) != 0 {
			t.Errorf("%s bounds the amount: %v", op, fs)
		}
	}
	for _, op := range []string{"gt", "gte"} {
		res := anlValidatePolicyAgainstSchema(policy(op), src, nil)
		fs := killValFindings(res, "unbounded-money")
		if len(fs) != 1 || fs[0]["severity"] != "warn" {
			t.Errorf("%s leaves the amount unbounded: %v", op, res["findings"])
		}
	}
}
