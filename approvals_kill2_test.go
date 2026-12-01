package pca

import (
	"math"
	"reflect"
	"testing"
)

// approvals.go approvalJSStringify: a non-finite or non-numeric value is null, like JSON.stringify.
func TestN1xApprovalStringifyNonFinite(t *testing.T) {
	got := approvalJSStringify([]any{math.NaN(), math.Inf(1), math.Inf(-1), struct{}{}, 1.5, 0.0})
	if got != "[null,null,null,null,1.5,0]" {
		t.Fatalf("%s", got)
	}
}

// approvals.go DescribeGoalLineage: a node's detail follows its label after a dash; without detail the label stands alone.
func TestN1xDescribeGoalLineage(t *testing.T) {
	got := DescribeGoalLineage(GoalLineage{Chain: []LineageNode{{Label: "goal", Detail: "pay rent"}, {Label: "action"}}})
	if want := []string{"goal — pay rent", "action"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}
