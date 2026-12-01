package pca

import "testing"

func k8xBound(n any, extra any) map[string]any {
	return map[string]any{"bid": "b", "agg": "sum", "cap": map[string]any{"u": map[string]any{"k": "count"}, "n": n, "x": extra}}
}

func TestGoalReviewK8xBoundDirectionWhenOnlyAnotherCapMemberDiffers(t *testing.T) {
	if got := goalReviewBoundDir(k8xBound(jnum(3), jnum(1)), k8xBound(jnum(3), jnum(2))); got != "neutral" {
		t.Fatalf("equal caps are neutral: %s", got)
	}
	if got := goalReviewBoundDir(k8xBound(jnum(3), jnum(1)), k8xBound("x", jnum(1))); got != "unknown" {
		t.Fatalf("a cap that is not ordered is unknown: %s", got)
	}
}

func TestGoalReviewK8xCompilerReturningNothingIsAFault(t *testing.T) {
	k := goalReviewStub("")
	k.Compile = func(_, _ any) map[string]any { return nil }
	_, err := anlTry(func() any { return goalReviewDerive(grkSub(), k, nil) })
	if err == nil || err.Error() != "compiler returned nothing" {
		t.Fatalf("%v", err)
	}
}
