package pcasigstore

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

// A request ttl_ms that is a plain float64 (not a json.Number) must issue the same discharge as the corpus reference.
func TestIssueArtifactDischargeFloatTtl(t *testing.T) {
	f, err := os.Open("../testdata/ref-attest-eat.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []eatCorpusCase `json:"cases"`
	}
	if err := json.NewDecoder(zr).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	nonceSum := sha256.Sum256([]byte("eat-oracle-nonce/0"))
	nonce := base64.RawURLEncoding.EncodeToString(nonceSum[:16])
	ran := 0
	for _, c := range corpus.Cases {
		if c.Fn != "issueArtifactDischarge" {
			continue
		}
		in := baseSigDecode(c.Args[0]).(map[string]any)
		req, _ := in["request"].(map[string]any)
		num, isNum := req["ttl_ms"].(json.Number)
		if !isNum {
			continue
		}
		var want map[string]any
		_ = json.Unmarshal(c.Out, &want)
		if want["ok"] != true {
			continue
		}
		fl, _ := num.Float64()
		req["ttl_ms"] = fl
		bundle, _ := json.Marshal(in["bundle"])
		rootsJSON, _ := json.Marshal(in["roots"])
		roots, err := ParseTrustedRoot(rootsJSON)
		if err != nil {
			t.Fatal(err)
		}
		label := in["issuerKey"].(map[string]any)["seed"].(map[string]any)["$seed"].(string)
		seed := sha256.Sum256([]byte("atlas-pca-conformance/" + label))
		kp, err := pca.KeyPairFromSeed(seed[:])
		if err != nil {
			t.Fatal(err)
		}
		now, _ := in["now"].(json.Number).Int64()
		input := ArtifactDischargeInput{Bundle: bundle, Roots: roots, Policy: in["policy"], Request: req, Now: now, Issuer: kp, Nonce: nonce}
		if rt, has := in["runtime"]; has {
			input.RuntimeSet = true
			input.Runtime, _ = rt.(map[string]any)
		}
		if tv, has := in["ttl_ms"]; has {
			n, _ := tv.(json.Number).Int64()
			input.TtlMs = &n
		}
		res, err := IssueArtifactDischarge(input)
		if err != nil || !res.OK {
			t.Fatalf("%s: float ttl_ms: %v %+v", c.Name, err, res)
		}
		got := map[string]any{"ok": true, "discharge": res.Discharge, "facts": res.Facts, "level": res.Level}
		if !reflect.DeepEqual(baseSigJSON(got), baseSigDecode(c.Out)) {
			t.Fatalf("%s: discharge differs with a float ttl_ms", c.Name)
		}
		ran++
	}
	if ran == 0 {
		t.Fatal("no successful corpus case with a numeric ttl_ms")
	}
}
