package pca

import "testing"

func l13RbDiffClass(t *testing.T, prev, next map[string]any) map[string]any {
	t.Helper()
	res, err := ActionDiffBusinessRules(l7zRbDef(), prev, next)
	if err != nil || res == nil {
		t.Fatalf("diff: %v %v", res, err)
	}
	return res
}

func l13Approval(extra map[string]any) map[string]any {
	a := map[string]any{"above": map[string]any{"USD": "5.00"}}
	for k, v := range extra {
		a[k] = v
	}
	return map[string]any{"approval": a}
}

// an approvers count of null counts as absent (-1), not as a number
func TestL13DiffApproversNullIsAbsent(t *testing.T) {
	res := l13RbDiffClass(t, l13Approval(map[string]any{"approvers": nil}), l13Approval(nil))
	if res["class"] != "equal" {
		t.Errorf("null vs absent approvers: %v", res)
	}
}

// one approver is the same as no count at all
func TestL13DiffOneApproverIsDefault(t *testing.T) {
	res := l13RbDiffClass(t, l13Approval(map[string]any{"approvers": 1.0}), l13Approval(nil))
	if res["class"] != "equal" {
		t.Errorf("one approver vs absent: %v", res)
	}
}

// a scope role that is the string "null" is not an absent role
func TestL13DiffScopeNullStringRole(t *testing.T) {
	prev := map[string]any{"scope": []any{map[string]any{"param": "to", "role": "null", "caller": "c"}}}
	next := map[string]any{"scope": []any{map[string]any{"param": "to", "caller": "c"}}}
	res := l13RbDiffClass(t, prev, next)
	if res["class"] != "incomparable" {
		t.Errorf("scope: %v", res)
	}
}

// a recipient address is covered by its domain's wildcard
func TestL13DiffRecipientAddressCoveredByDomain(t *testing.T) {
	prev := map[string]any{"recipients": map[string]any{"param": "to", "domains": []any{"example.com"}}}
	next := map[string]any{"recipients": map[string]any{"param": "to", "addresses": []any{"alice@example.com"}}}
	res := l13RbDiffClass(t, prev, next)
	if res["class"] != "narrow" {
		t.Errorf("recipients: %v", res)
	}
}

func TestL13RulesReviewMessageMissingKey(t *testing.T) {
	b := map[string]any{"verb": "pay.send", "def_digest": "d", "rules_digest": "r", "reviewer_kid": "k"}
	_, err := ActionRulesReviewMessage(b)
	if err == nil || err.Error() != "the rules review has no ts" {
		t.Errorf("message: %v", err)
	}
	_, err = ActionSignRulesReview(b, make([]byte, 32))
	if err == nil || err.Error() != "the rules review has no ts" {
		t.Errorf("sign: %v", err)
	}
}
