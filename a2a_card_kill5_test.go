package pca

import (
	"reflect"
	"strings"
	"testing"
)

func p2xExtCard(t *testing.T, hidden []any, envs []any, verbOf func(any) (any, error)) map[string]any {
	t.Helper()
	out, err := A2AExtendedAgentCard(map[string]any{}, map[string]any{"authenticated": true, "hiddenSkills": hidden, "envelopes": envs}, verbOf)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func p2xSkillIDs(t *testing.T, card map[string]any) []string {
	t.Helper()
	sk, _ := card["skills"].([]any)
	ids := []string{}
	for _, s := range sk {
		ids = append(ids, s.(map[string]any)["id"].(string))
	}
	return ids
}

// Numeric verbs and digests have SameValueZero identity: equal numbers match, different numbers do not.
func TestP2xA2aExtendedCardNumericVerbIdentity(t *testing.T) {
	envs := []any{
		map[string]any{"verb": jsNumber(1), "policyDigest": jsNumber(7), "status": "denied"},
		map[string]any{"verb": jsNumber(2), "policyDigest": jsNumber(7), "status": "autonomous"},
	}
	hidden := []any{map[string]any{"id": "s1"}, map[string]any{"id": "s2"}}
	verbOf := func(s any) (any, error) {
		if s.(map[string]any)["id"] == "s1" {
			return jsNumber(1), nil
		}
		return jsNumber(2), nil
	}
	out := p2xExtCard(t, hidden, envs, verbOf)
	if got := p2xSkillIDs(t, out); !reflect.DeepEqual(got, []string{"s2"}) {
		t.Fatalf("skills %v", got)
	}
	sk := out["skills"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(sk["tags"], []any{"pca:autonomous"}) {
		t.Fatalf("tags %v", sk["tags"])
	}
}

// The default verb mapping is the first pca-verb: tag; a tag without the prefix is not a verb.
func TestP2xA2aDefaultVerbSkipsUnprefixedTags(t *testing.T) {
	envs := []any{map[string]any{"verb": "send", "policyDigest": "d", "status": "needs-approval"}}
	hidden := []any{map[string]any{"id": "s", "tags": []any{nil, "other", "pca-verb:send"}}}
	out := p2xExtCard(t, hidden, envs, nil)
	if got := p2xSkillIDs(t, out); !reflect.DeepEqual(got, []string{"s"}) {
		t.Fatalf("skills %v", got)
	}
	sk := out["skills"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(sk["tags"], []any{nil, "other", "pca-verb:send", "pca:needs-approval"}) {
		t.Fatalf("tags %v", sk["tags"])
	}
	// no prefixed tag at all: no verb, nothing revealed
	out = p2xExtCard(t, []any{map[string]any{"id": "s", "tags": []any{"send"}}}, envs, nil)
	if got := p2xSkillIDs(t, out); len(got) != 0 {
		t.Fatalf("skills %v", got)
	}
}

// A supplied verb mapping is used instead of the default.
func TestP2xA2aExtendedCardUsesSuppliedVerbOf(t *testing.T) {
	envs := []any{map[string]any{"verb": "send", "policyDigest": "d", "status": "autonomous"}}
	hidden := []any{map[string]any{"id": "s"}}
	out := p2xExtCard(t, hidden, envs, func(any) (any, error) { return "send", nil })
	if got := p2xSkillIDs(t, out); !reflect.DeepEqual(got, []string{"s"}) {
		t.Fatalf("skills %v", got)
	}
}

func TestP2xA2aExtendedCardIterationErrors(t *testing.T) {
	envs := []any{map[string]any{"verb": "a", "policyDigest": "d", "status": "autonomous"}}
	any1 := func(any) (any, error) { return "a", nil }
	call := func(hidden any) error {
		_, err := A2AExtendedAgentCard(map[string]any{}, map[string]any{"authenticated": true, "hiddenSkills": hidden, "envelopes": envs}, any1)
		return err
	}
	if err := call(jsNumber(5)); err == nil || err.Error() != "object is not iterable" {
		t.Fatalf("non-iterable hiddenSkills: %v", err)
	}
	if err := call([]any{nil}); err == nil || !strings.Contains(err.Error(), "(reading 'tags')") {
		t.Fatalf("null skill: %v", err)
	}
	if err := call([]any{map[string]any{"id": "s", "tags": jsNumber(5)}}); err == nil || err.Error() != "object is not iterable" {
		t.Fatalf("non-iterable tags: %v", err)
	}
}

// With no extensions the extended card still carries an empty (not nil) extensions list.
func TestP2xA2aExtendedCardEmptyExtensionsIsNotNil(t *testing.T) {
	out := p2xExtCard(t, []any{}, []any{}, nil)
	ext, ok := out["capabilities"].(map[string]any)["extensions"].([]any)
	if !ok || ext == nil || len(ext) != 0 {
		t.Fatalf("extensions %#v", out["capabilities"])
	}
}

// A protected header that is not JSON, or not an object, is invalid.
func TestP2xA2aFlattenedVerifyInvalidProtectedHeader(t *testing.T) {
	for _, hdr := range []string{"not json", "[1]", `"s"`} {
		_, err := a2acFlattenedVerify(b64.EncodeToString([]byte(hdr)), "x", "AAAA", func(map[string]any) (*JOSEKey, error) { return nil, nil })
		if err == nil || err.Error() != "JWS Protected Header is invalid" {
			t.Errorf("%q: %v", hdr, err)
		}
	}
}
