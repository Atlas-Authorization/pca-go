package pca

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestP8xDocValueHelpers(t *testing.T) {
	if docStr(docUndef) != "undefined" {
		t.Fatalf("docStr(undefined) = %q", docStr(docUndef))
	}
	if docNumber(nil) != 0 || docNumber(true) != 1 || docNumber(false) != 0 {
		t.Fatalf("nil/true/false: %v %v %v", docNumber(nil), docNumber(true), docNumber(false))
	}
	if docNumber("5") != 5 || docNumber([]any{"7"}) != 7 {
		t.Fatalf("string / list: %v %v", docNumber("5"), docNumber([]any{"7"}))
	}
	if _, ok := docFinite(math.Inf(-1)); ok {
		t.Fatal("-Inf is not finite")
	}
	if _, ok := docFinite(math.Inf(1)); ok {
		t.Fatal("+Inf is not finite")
	}
	if got := docAsciiLower("AZaz@["); got != "azaz@[" {
		t.Fatalf("docAsciiLower: %q", got)
	}
}

func TestP8xDocStringifyEmptyList(t *testing.T) {
	if got := docStringify([]any{}, ""); got != "[]" {
		t.Fatalf("got %q", got)
	}
}

func TestP8xDocNumArgRejectsNegativeInfinity(t *testing.T) {
	s := "-Infinity"
	if _, err := docNumArg("--max-skew-ms", &s); err == nil || err.Error() != "--max-skew-ms needs a number" {
		t.Fatalf("err = %v", err)
	}
}

func TestP8xDocHref(t *testing.T) {
	if got, err := docHref("", "https://dep.example"); err != nil || got != "https://dep.example/" {
		t.Fatalf("empty path on a bare host: %q %v", got, err)
	}
	for _, base := range []string{"https:///x", "dep.example", "/x"} {
		if got, err := docHref("/a", base); err == nil || err.Error() != "Invalid URL" || got != "" {
			t.Fatalf("base %q: %q %v", base, got, err)
		}
	}
	if got, err := docHref("%zz", "https://dep.example"); err == nil || err.Error() != "Invalid URL" || got != "" {
		t.Fatalf("bad path: %q %v", got, err)
	}
}

func TestP8xDocURLScheme(t *testing.T) {
	cases := map[string]string{"http://": "", "ftp:///x": "", "http://h.example": "http", "mailto:a@b.example": "mailto", "nope": ""}
	for in, want := range cases {
		if got := docURLScheme(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestP8xDoctorFormatResultsEmptyRemediation(t *testing.T) {
	out := DoctorFormatResults([]map[string]any{{"id": "a", "status": "pass", "detail": "d", "remediation": ""}}, "", false)
	if strings.Contains(out, "fix:") {
		t.Fatalf("an empty remediation prints no fix line: %q", out)
	}
	out = DoctorFormatResults([]map[string]any{{"id": "a", "status": "pass", "detail": "d", "remediation": "r"}}, "", false)
	if !strings.Contains(out, "fix: r") {
		t.Fatalf("remediation line missing: %q", out)
	}
}

func TestP8xDoctorLoadPca(t *testing.T) {
	d := "somewhere"
	p, err := DoctorLoadPca(&d)
	if p != nil || err == nil || !strings.Contains(err.Error(), "cannot probe another deployed copy") {
		t.Fatalf("with a dir: %v %v", p, err)
	}
	p, err = DoctorLoadPca(nil)
	if err != nil || p == nil || p.Version != DoctorSDKVersion {
		t.Fatalf("without a dir: %v %v", p, err)
	}
	got, perr := p.Probe(map[string]any{"type": "max_spend", "usd": jsNumber(100)}, 150)
	if perr != nil || got.(map[string]any)["allowed"] != false {
		t.Fatalf("max_spend 100 must deny 150: %v %v", got, perr)
	}
}

func TestP8xRootCaveatsDefaultLoaderIsTheModule(t *testing.T) {
	r := DoctorCheckRootCaveats(map[string]any{}, nil)
	if !strings.Contains(r["detail"].(string), DoctorSDKVersion) {
		t.Fatalf("%v", r)
	}
}

func TestP8xPqBindingRejectsANonListAllowedSuites(t *testing.T) {
	r, err := DoctorCheckPqBinding(map[string]any{"verifier": map[string]any{"allowedSuites": "abc"}})
	if err == nil || err.Error() != "allowedSuites.filter is not a function" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP8xEnforcementRequireString(t *testing.T) {
	cfg := func(req string) map[string]any { return map[string]any{"verifier": map[string]any{"require": req}} }
	r, err := DoctorCheckEnforcement(cfg("x"))
	if err != nil || r["status"] != "warn" || r["detail"] != "the require list drops default check(s): "+strings.Join(DoctorDefaultRequired, ", ") {
		t.Fatalf("%v %v", r, err)
	}
	r, err = DoctorCheckEnforcement(cfg(DoctorDefaultRequired[0]))
	if err != nil || r["detail"] != "the require list drops default check(s): "+strings.Join(DoctorDefaultRequired[1:], ", ") {
		t.Fatalf("%v %v", r, err)
	}
	_, err = DoctorCheckEnforcement(cfg(strings.Join(DoctorDefaultRequired, " ")))
	if err == nil || err.Error() != "require.join is not a function" {
		t.Fatalf("a string holding every default is still not a list: %v", err)
	}
}

func TestP8xDoctorCheckStore(t *testing.T) {
	cfg := map[string]any{"store": map[string]any{"adapter": "./a.mjs"}}
	r, err := DoctorCheckStore(cfg, DoctorDeps{})
	if err != nil || len(r) != 1 || r[0]["status"] != "fail" || r[0]["id"] != "store.atomicity" {
		t.Fatalf("no loader: %v %v", r, err)
	}
	want := []map[string]any{{"id": "store.marker", "status": "pass"}}
	r, err = DoctorCheckStore(cfg, DoctorDeps{Store: func(any) ([]map[string]any, error) { return want, nil }})
	if err != nil || len(r) != 1 || r[0]["id"] != "store.marker" {
		t.Fatalf("with a loader: %v %v", r, err)
	}
}

type p8xProbeRec struct {
	headers []map[string]string
	timeout []float64
}

// p8xProbeFetch answers each call with the given RateLimit-Remaining (empty string = header absent), recording headers and timeout.
func p8xProbeFetch(rec *p8xProbeRec, rem []string) DoctorFetch {
	return func(u, method string, headers map[string]string, timeoutMs float64) (*DoctorResponse, error) {
		i := len(rec.headers)
		rec.headers = append(rec.headers, headers)
		rec.timeout = append(rec.timeout, timeoutMs)
		h := map[string]string{}
		if rem[i] != "" {
			h["ratelimit-remaining"] = rem[i]
		}
		return &DoctorResponse{Headers: h}, nil
	}
}

func p8xProbe(t *testing.T, rem []string, rand func() float64) (map[string]any, *p8xProbeRec) {
	t.Helper()
	rec := &p8xProbeRec{}
	r, err := DoctorCheckProxyProbe(map[string]any{"url": "https://dep.example"}, p8xProbeFetch(rec, rem), rand)
	if err != nil || len(rec.headers) != 4 {
		t.Fatalf("%v %v calls %d", r, err, len(rec.headers))
	}
	return r, rec
}

func TestP8xProbeForgesOnlyTheThirdRequestWithTheGivenRand(t *testing.T) {
	_, rec := p8xProbe(t, []string{"9", "8", "8", "7"}, func() float64 { return 0.5 })
	want := DoctorForgedHeaders(func() float64 { return 0.5 })
	for i, h := range rec.headers {
		if i == 2 {
			if h["x-forwarded-for"] != want["x-forwarded-for"] || h["forwarded"] != want["forwarded"] || h["x-real-ip"] != want["x-real-ip"] {
				t.Fatalf("forged headers %v want %v", h, want)
			}
		} else if len(h) != 0 {
			t.Fatalf("request %d must be plain, got %v", i, h)
		}
		if rec.timeout[i] != 10000 {
			t.Fatalf("request %d timeout %v", i, rec.timeout[i])
		}
	}
}

func TestP8xProbeDefaultRandGivesTestNetAddresses(t *testing.T) {
	_, rec := p8xProbe(t, []string{"9", "8", "8", "7"}, nil)
	re := regexp.MustCompile(`^(203\.0\.113|198\.51\.100)\.([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$`)
	h := rec.headers[2]
	ips := append(strings.Split(h["x-forwarded-for"], ", "), h["x-real-ip"])
	if len(ips) != 18 {
		t.Fatalf("ips: %d", len(ips))
	}
	for _, ip := range ips {
		if !re.MatchString(ip) {
			t.Fatalf("not a TEST-NET address: %q", ip)
		}
	}
}

func TestP8xProbeUnobservableWhenAnyResponseLacksTheHeader(t *testing.T) {
	for i := 0; i < 4; i++ {
		rem := []string{"9", "8", "8", "7"}
		rem[i] = ""
		r, _ := p8xProbe(t, rem, func() float64 { return 0.5 })
		if r["status"] != "skip" {
			t.Fatalf("header missing on request %d: %v", i, r)
		}
	}
}

func TestP8xProbeNeedsAStrictlyDrainingBucket(t *testing.T) {
	cases := map[string][]string{
		"first two equal":  {"5", "5", "5", "4"},
		"last two equal":   {"5", "4", "4", "4"},
		"first below next": {"4", "5", "5", "3"},
	}
	for name, rem := range cases {
		r, _ := p8xProbe(t, rem, func() float64 { return 0.5 })
		if r["status"] != "warn" || !strings.Contains(r["detail"].(string), "inconclusive") {
			t.Fatalf("%s: %v", name, r)
		}
	}
	r, _ := p8xProbe(t, []string{"5", "4", "4", "3"}, func() float64 { return 0.5 })
	if r["status"] != "pass" {
		t.Fatalf("a draining bucket: %v", r)
	}
}

func TestP8xClockDefaultNowAndDetailScale(t *testing.T) {
	fetch := func(u, method string, headers map[string]string, timeoutMs float64) (*DoctorResponse, error) {
		return &DoctorResponse{Headers: map[string]string{"date": k13xDate}}, nil
	}
	cfg := map[string]any{"url": "https://dep.example", "clock": map[string]any{"referenceUrl": "local"}}
	r := DoctorCheckClock(cfg, fetch, nil)
	if r["status"] != "fail" {
		t.Fatalf("a 1994 Date against the real clock: %v", r)
	}
	r = k13xClock(k13xLocalRef(nil), []float64{k13xDateMs, k13xDateMs + 200000})
	d := r["detail"].(string)
	if !strings.Contains(d, "(+-100.5 s:") || !strings.Contains(d, "fail beyond 60 s, warn above 15 s.") {
		t.Fatalf("detail: %q", d)
	}
}

func TestP8xDoctorMainReadsTheProcessEnvironmentWhenNil(t *testing.T) {
	// Clear every variable DoctorMain reads (t.Setenv registers the restore, Unsetenv removes the runner's value).
	for _, k := range []string{"PCA_DOCTOR_REFERENCE_URL", "PCA_DOCTOR_STORE", "TRUSTED_PROXY_COUNT", "TRUSTED_PROXY_HEADER", "PCA_TRUSTED_PROXY_HOPS", "PCA_ALLOWED_SUITES", "PCA_PQ_PINS", "PCA_ALLOW_UNBOUND_PQ"} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PCA_DOCTOR_URL", "https://env.example")
	var out string
	code := DoctorMain([]string{"--only", "store"}, nil, func(s string) { out += s }, func(s string) { t.Errorf("stderr: %s", s) }, DoctorDeps{})
	if code != 0 || !strings.Contains(out, "pca-doctor: https://env.example") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestP8xDoctorMainLoadsTheConfigFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(`{"url":"https://file.example"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out string
	code := DoctorMain([]string{"--config", p, "--only", "store"}, map[string]string{}, func(s string) { out += s }, func(s string) { t.Errorf("stderr: %s", s) }, DoctorDeps{})
	if code != 0 || !strings.Contains(out, "pca-doctor: https://file.example") {
		t.Fatalf("code %d out %q", code, out)
	}
	var serr string
	code = DoctorMain([]string{"--config", filepath.Join(t.TempDir(), "missing.json")}, map[string]string{}, func(string) {}, func(s string) { serr += s }, DoctorDeps{})
	if code != 2 || serr == "" {
		t.Fatalf("a missing config file is a usage error: %d %q", code, serr)
	}
}
