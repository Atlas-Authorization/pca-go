package pca

import "testing"

func TestP7xGoalExportedFormsReportCalleePanics(t *testing.T) {
	oldD, oldP, oldR := goalSourceDigestFn, goalParseTemplateJSONFn, goalInterpretRefundFormFn
	defer func() { goalSourceDigestFn, goalParseTemplateJSONFn, goalInterpretRefundFormFn = oldD, oldP, oldR }()
	goalSourceDigestFn = func(any) string { panic("digest boom") }
	goalParseTemplateJSONFn = func(string) any { panic("parse boom") }
	goalInterpretRefundFormFn = func(any, any, string) map[string]any { panic("form boom") }

	if s, err := GoalSourceDigest("x"); err == nil || err.Error() != "digest boom" || s != "" {
		t.Errorf("GoalSourceDigest = %q, %v", s, err)
	}
	if r, err := GoalParseTemplateJSON("{}"); err == nil || err.Error() != "parse boom" || r != nil {
		t.Errorf("GoalParseTemplateJSON = %v, %v", r, err)
	}
	if r, err := GoalInterpretRefundForm(nil, nil, "pr1"); err == nil || err.Error() != "form boom" || r != nil {
		t.Errorf("GoalInterpretRefundForm = %v, %v", r, err)
	}
}
