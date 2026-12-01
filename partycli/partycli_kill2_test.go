package partycli

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pca "github.com/Atlas-Authorization/pca-go"
)

func captureStderr(fn func()) string {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	old := os.Stderr
	os.Stderr = w
	ch := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); ch <- string(b) }()
	fn()
	os.Stderr = old
	w.Close()
	return <-ch
}

func certCN(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.Subject.CommonName
}

func TestKeygenReportsPathsUsesTheCommonNameAndWorldReadableCert(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kg")
	rc := -1
	lines := capture(func() { rc = Main([]string{"p", "keygen", dir, "node-x"}) })
	if rc != 0 || len(lines) != 1 {
		t.Fatalf("status %d lines %v", rc, lines)
	}
	if lines[0].m["keyPath"] != filepath.Join(dir, "key.pem") || lines[0].m["certPath"] != filepath.Join(dir, "cert.pem") {
		t.Fatalf("line %v", lines[0].m)
	}
	if cn := certCN(t, filepath.Join(dir, "cert.pem")); cn != "node-x" {
		t.Fatalf("common name %q", cn)
	}
	ref := filepath.Join(t.TempDir(), "ref")
	if err := os.WriteFile(ref, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	want, _ := os.Stat(ref)
	got, err := os.Stat(filepath.Join(dir, "cert.pem"))
	if err != nil || got.Mode().Perm() != want.Mode().Perm() {
		t.Fatalf("cert mode %v want %v (%v)", got, want, err)
	}
	dir2 := filepath.Join(t.TempDir(), "kg2")
	if rc := Main([]string{"p", "keygen", dir2}); rc != 0 {
		t.Fatal(rc)
	}
	if cn := certCN(t, filepath.Join(dir2, "cert.pem")); cn != "mpc-node" {
		t.Fatalf("default common name %q", cn)
	}
}

func TestKeygenAndUsageSayWhatWentWrongOnStderr(t *testing.T) {
	var rc int
	if s := captureStderr(func() { rc = Main([]string{"p", "keygen"}) }); rc != 2 || !strings.Contains(s, "usage: pca-mpc-party keygen <dir> [cn]") {
		t.Fatalf("status %d stderr %q", rc, s)
	}
	if s := captureStderr(func() { rc = Main([]string{"p"}) }); rc != 2 || !strings.Contains(s, "usage: pca-mpc-party <config.json> | keygen <dir> [cn]") {
		t.Fatalf("status %d stderr %q", rc, s)
	}
	// the key file cannot be written (a directory sits where key.pem goes): status 1, the reason on stderr, nothing on stdout
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "key.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	var lines []capLine
	s := captureStderr(func() { lines = capture(func() { rc = Main([]string{"p", "keygen", dir, "n"}) }) })
	if rc != 1 || s == "" || len(lines) != 0 {
		t.Fatalf("status %d stderr %q stdout %v", rc, s, lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err == nil {
		t.Fatal("cert.pem written after the key write failed")
	}
}

func TestConfigErrorsArePrintedAsALocalAbort(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{missing, bad} {
		rc := -1
		lines := capture(func() { rc = Main([]string{"p", p}) })
		if rc != 3 || len(lines) != 1 {
			t.Fatalf("%s: status %d lines %v", p, rc, lines)
		}
		e, _ := lines[0].m["error"].(map[string]any)
		msg, _ := e["message"].(string)
		if lines[0].m["ok"] != false || e == nil || e["kind"] != "local" || e["blamed"] != nil || msg == "" {
			t.Fatalf("%s: %v", p, lines[0].m)
		}
		if p == missing && !strings.Contains(msg, "missing.json") {
			t.Fatalf("a missing file must report the read error, got %q", msg)
		}
	}
}

func TestFailPrintsTheAbortFields(t *testing.T) {
	cfg := nodeConfig{ID: 4, Role: "party"}
	var rc int
	lines := capture(func() { rc = fail(cfg, os.ErrNotExist, nil) })
	e, _ := lines[0].m["error"].(map[string]any)
	if rc != 3 || len(lines) != 1 || e["kind"] != "local" || e["reporter"] != float64(4) || e["message"] == "" ||
		lines[0].m["role"] != "party" || lines[0].m["id"] != float64(4) || lines[0].m["ok"] != false {
		t.Fatalf("status %d line %v", rc, lines)
	}
	if _, has := lines[0].m["links"]; has {
		t.Fatal("no mesh, no links")
	}
	blamed := 2
	typed := pca.NewMpcNetAbort("duplicate", &blamed, 7, "twice", nil, nil, nil, nil, nil)
	lines = capture(func() { fail(cfg, typed, nil) })
	e, _ = lines[0].m["error"].(map[string]any)
	if e["kind"] != "duplicate" || e["blamed"] != float64(2) || e["reporter"] != float64(7) || !strings.Contains(e["message"].(string), "twice") {
		t.Fatalf("a typed abort keeps its own fields: %v", e)
	}
}

func bindCfg(host string, ids ...int) nodeConfig {
	cfg := nodeConfig{ID: ids[0], ListenHost: host}
	for _, id := range ids[1:] {
		cfg.Nodes = append(cfg.Nodes, struct {
			ID       int    `json:"id"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			CertPath string `json:"certPath"`
		}{ID: id})
	}
	return cfg
}

func withStdin(t *testing.T, content string, closeIt bool) func() {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if closeIt {
		w.Close()
	}
	old := os.Stdin
	os.Stdin = r
	return func() { os.Stdin = old; r.Close(); w.Close() }
}

func TestBindFirstReportsAndAppliesPortsForTheFirstNode(t *testing.T) {
	defer withStdin(t, `{"ports":{"0":1,"1":4321}}`+"\n", false)()
	cfg := bindCfg("127.0.0.1", 0, 0, 1)
	var ln net.Listener
	var err error
	lines := capture(func() { ln, err = bindFirst(&cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	if !addr.IP.IsLoopback() {
		t.Fatalf("bound %v, want the configured loopback host", addr)
	}
	if cfg.Nodes[0].Port != addr.Port || cfg.Nodes[1].Port != 4321 {
		t.Fatalf("ports own=%d peer=%d bound=%d", cfg.Nodes[0].Port, cfg.Nodes[1].Port, addr.Port)
	}
	if len(lines) != 1 || lines[0].m["listening"] != float64(addr.Port) || lines[0].m["id"] != float64(0) {
		t.Fatalf("lines %v", lines)
	}
}

func TestBindFirstDefaultsToAllIPv4Interfaces(t *testing.T) {
	defer withStdin(t, `{"ports":{}}`+"\n", false)()
	cfg := bindCfg("", 0, 0)
	ln, err := bindFirst(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// a "tcp" listener on 0.0.0.0 is dual-stack on Linux, so it reports the unspecified address as "::"
	if ip := ln.Addr().(*net.TCPAddr).IP; !ip.IsUnspecified() {
		t.Fatalf("bound %s", ip)
	}
}

func TestBindFirstRefusals(t *testing.T) {
	cfg := bindCfg("127.0.0.1", 9, 0, 1)
	if ln, err := bindFirst(&cfg); err == nil || ln != nil || !strings.Contains(err.Error(), "not in the node list") {
		t.Fatalf("absent node: %v %v", ln, err)
	}
	defer withStdin(t, `{"ports":{}}`+"\n", false)()
	first := bindCfg("127.0.0.1", 0, 0)
	if ln, err := bindFirst(&first); err != nil { // the single node is index 0 and is found
		t.Fatalf("index 0: %v", err)
	} else {
		ln.Close()
	}
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	busy := bindCfg("127.0.0.1", 0, 0)
	busy.Nodes[0].Port = held.Addr().(*net.TCPAddr).Port
	if ln, err := bindFirst(&busy); err == nil || ln != nil {
		t.Fatalf("a port in use must fail: %v %v", ln, err)
	}
}

func TestBindFirstReleasesThePortOnEveryFailure(t *testing.T) {
	for name, c := range map[string]struct {
		in     string
		closed bool
		msg    string
	}{"closed stdin": {"", true, "stdin closed before the port map arrived"}, "bad json": {"nope\n", false, ""}} {
		restore := withStdin(t, c.in, c.closed)
		cfg := bindCfg("127.0.0.1", 0, 0)
		var ln net.Listener
		var err error
		lines := capture(func() { ln, err = bindFirst(&cfg) })
		restore()
		if err == nil || ln != nil || (c.msg != "" && err.Error() != c.msg) {
			t.Fatalf("%s: %v %v", name, ln, err)
		}
		port := int(lines[0].m["listening"].(float64))
		again, lerr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if lerr != nil {
			t.Fatalf("%s: the port stays held after the failure: %v", name, lerr)
		}
		again.Close()
	}
}

func hookCfg(t *testing.T, extra map[string]any) string {
	t.Helper()
	cfg := map[string]any{"role": "party", "id": 0, "n": 1}
	for k, v := range extra {
		cfg[k] = v
	}
	return writeCfg(t, t.TempDir(), "hook", cfg)
}

func abortMessage(t *testing.T, l capLine) string {
	t.Helper()
	e, _ := l.m["error"].(map[string]any)
	msg, _ := e["message"].(string)
	if l.m["ok"] != false || msg == "" {
		t.Fatalf("not an abort: %v", l.m)
	}
	return msg
}

func TestEveryTestHookIsRefusedUnlessBothSwitchesAreOn(t *testing.T) {
	hooks := []map[string]any{{"behavior": "lie"}, {"frameFault": map[string]any{"kind": "drop"}}, {"dealerFault": map[string]any{"keepCDelta": "1"}}}
	for _, env := range []string{"", "1"} {
		t.Setenv("PCA_MPC_UNSAFE_TEST_HOOKS", env)
		for _, h := range hooks {
			for _, flag := range []bool{false, true} {
				if env == "1" && flag {
					continue // both on: the hook is allowed (covered by the party and dealer runs)
				}
				extra := map[string]any{"unsafeTestHooks": flag}
				for k, v := range h {
					extra[k] = v
				}
				var rc int
				lines := capture(func() { rc = Main([]string{"p", hookCfg(t, extra)}) })
				if rc != 3 || len(lines) != 1 || !strings.Contains(abortMessage(t, lines[0]), "refusing to start") {
					t.Fatalf("env=%q flag=%v hook=%v: status %d lines %v", env, flag, h, rc, lines)
				}
			}
		}
	}
}

func TestRunFailuresBeforeTheMeshExists(t *testing.T) {
	dir := t.TempDir()
	id := makeIdentity(t, dir, "solo")
	node := func(cert string) []map[string]any {
		return []map[string]any{{"id": 0, "host": "127.0.0.1", "port": 0, "certPath": cert}}
	}
	base := func(extra map[string]any) string {
		cfg := map[string]any{"role": "party", "id": 0, "n": 1, "sessionId": "s", "listenHost": "127.0.0.1", "nodes": node(id.cert),
			"keyPath": id.key, "certPath": id.cert, "input": map[string]any{"allow": 1, "t": 2, "rQuant": 3}}
		for k, v := range extra {
			cfg[k] = v
		}
		return writeCfg(t, dir, "c"+strconv.Itoa(len(extra))+strconv.Itoa(int(time.Now().UnixNano()%100000)), cfg)
	}
	cases := map[string]struct {
		extra map[string]any
		want  string
	}{
		"node cert unreadable": {map[string]any{"nodes": node(filepath.Join(dir, "no-such.crt"))}, "no-such.crt"},
		"own key unreadable":   {map[string]any{"keyPath": filepath.Join(dir, "no-such.key")}, "no-such.key"},
		"own cert unreadable":  {map[string]any{"certPath": filepath.Join(dir, "own-missing.crt")}, "own-missing.crt"},
		"bind-first absent":    {map[string]any{"bindFirst": true, "id": 9}, "not in the node list"},
	}
	for name, c := range cases {
		var rc int
		lines := capture(func() { rc = Main([]string{"p", base(c.extra)}) })
		if rc != 3 || len(lines) != 1 || !strings.Contains(abortMessage(t, lines[0]), c.want) {
			t.Fatalf("%s: status %d lines %v", name, rc, lines)
		}
		if _, has := lines[0].m["links"]; has {
			t.Fatalf("%s: no mesh yet, so no links", name)
		}
	}
}

func TestBindFirstRunHoldsItsListenerAndReleasesItOnExit(t *testing.T) {
	dir := t.TempDir()
	id := makeIdentity(t, dir, "solo")
	port := freePort(t)
	cfgPath := writeCfg(t, dir, "bf", map[string]any{"role": "party", "id": 0, "n": 1, "sessionId": "bf", "listenHost": "127.0.0.1", "bindFirst": true,
		"nodes":   []map[string]any{{"id": 0, "host": "127.0.0.1", "port": port, "certPath": id.cert}},
		"keyPath": id.key, "certPath": id.cert, "recvTimeoutMs": 5000, "connectTimeoutMs": 5000,
		"input": map[string]any{"allow": 1, "t": 2, "rQuant": 3}})
	defer withStdin(t, `{"ports":{}}`+"\n", false)()
	rc := -1
	lines := capture(func() { rc = Main([]string{"p", cfgPath}) })
	if rc != 0 || len(lines) != 2 {
		t.Fatalf("status %d lines %v", rc, lines)
	}
	if lines[0].m["listening"] != float64(port) || lines[1].m["ok"] != true || lines[1].m["role"] != "party" {
		t.Fatalf("lines %v", lines)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("the mesh listener is still open after the run: %v", err)
	}
	ln.Close()
}

// A peer that never shows up fails the connect within the configured timeout (not the 30s default) and the abort carries link stats.
func TestConnectTimeoutIsHonouredAndTheAbortCarriesStats(t *testing.T) {
	paths := twoNodeCfgs(t, "party", "party", map[string]any{"connectTimeoutMs": 700, "input": map[string]any{"allow": 1, "t": 2, "rQuant": 3}})
	rc := -1
	start := time.Now()
	lines := capture(func() { rc = Main([]string{"p", paths[1]}) })
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("took %v: the connect timeout was not applied", d)
	}
	if rc != 3 || len(lines) != 1 || lines[0].m["ok"] != false {
		t.Fatalf("status %d lines %v", rc, lines)
	}
	for _, k := range []string{"links", "events", "role", "id"} {
		if _, has := lines[0].m[k]; !has {
			t.Fatalf("abort line lacks %q: %v", k, lines[0].m)
		}
	}
}

// A silent peer trips the configured receive timeout (not the 20s default).
func TestRecvTimeoutIsHonoured(t *testing.T) {
	t.Setenv("PCA_MPC_UNSAFE_TEST_HOOKS", "1")
	in := map[string]any{"allow": 1, "t": 2, "rQuant": 3}
	paths := twoNodeCfgs(t, "party", "party", map[string]any{"recvTimeoutMs": 700, "input": in})
	silent := writeCfgMerge(t, paths[1], map[string]any{"unsafeTestHooks": true, "behavior": map[string]any{"kind": "silent", "round": "prep"}})
	go Main([]string{"p", silent}) // idles for an hour by design
	rc := -1
	start := time.Now()
	lines := capture(func() { rc = Main([]string{"p", paths[0]}) })
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("took %v: the receive timeout was not applied", d)
	}
	if rc != 3 || len(lines) != 1 || lines[0].m["ok"] != false {
		t.Fatalf("status %d lines %v", rc, lines)
	}
}

func writeCfgMerge(t *testing.T, path string, extra map[string]any) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		m[k] = v
	}
	return writeCfg(t, filepath.Dir(path), "merged", m)
}

// ---- trusted dealer: three parties and the dealer (node 3) ----

func dealerCfgs(t *testing.T, dealerExtra map[string]any) []string {
	t.Helper()
	dir := t.TempDir()
	var ids []nodeFiles
	var ports []int
	nodes := []map[string]any{}
	for i := 0; i < 4; i++ {
		ids = append(ids, makeIdentity(t, dir, "d"+strconv.Itoa(i)))
		ports = append(ports, freePort(t))
		nodes = append(nodes, map[string]any{"id": i, "host": "127.0.0.1", "port": ports[i], "certPath": ids[i].cert})
	}
	vecs := []map[string]any{{"allow": 1, "t": 2, "rQuant": 3}, {"allow": 1, "t": 3, "rQuant": 1}, {"allow": 1, "t": 1, "rQuant": 4}}
	var paths []string
	for i := 0; i < 4; i++ {
		cfg := map[string]any{"role": "party", "id": i, "n": 3, "Q": 4, "sessionId": "dealer-sess", "listenHost": "127.0.0.1", "nodes": nodes,
			"keyPath": ids[i].key, "certPath": ids[i].cert, "recvTimeoutMs": 20000, "connectTimeoutMs": 20000,
			"offline": "trusted-dealer", "insecureTrustedDealer": true}
		if i < 3 {
			cfg["input"] = vecs[i]
		} else {
			cfg["role"] = "dealer"
			cfg["dealerSeed"] = "93"
			for k, v := range dealerExtra {
				cfg[k] = v
			}
		}
		paths = append(paths, writeCfg(t, dir, "dc"+strconv.Itoa(i), cfg))
	}
	return paths
}

func TestTrustedDealerRunLinksOnlyThePartiesAndSucceeds(t *testing.T) {
	res, lines := runAll(dealerCfgs(t, nil))
	for i, r := range res {
		if r.rc != 0 {
			t.Fatalf("node %d status %d: %v", i, r.rc, lines)
		}
	}
	d := lineFor(t, lines, "dealer")
	links, _ := d.m["links"].([]any)
	if d.m["ok"] != true || d.m["id"] != float64(3) || len(links) != 3 {
		t.Fatalf("dealer line %v", d.m)
	}
	for _, k := range []string{"connectMs", "events"} {
		if _, has := d.m[k]; !has {
			t.Fatalf("dealer line lacks %q", k)
		}
	}
}

func TestDealerRejectsAMalformedSeedOrFault(t *testing.T) {
	t.Setenv("PCA_MPC_UNSAFE_TEST_HOOKS", "1")
	for name, c := range map[string]struct {
		extra map[string]any
		want  string
	}{
		"seed":    {map[string]any{"dealerSeed": "a1"}, "bad dealerSeed"},
		"keep":    {map[string]any{"unsafeTestHooks": true, "dealerFault": map[string]any{"keepCDelta": "a1"}}, "bad dealerFault.keepCDelta"},
		"partner": {map[string]any{"unsafeTestHooks": true, "dealerFault": map[string]any{"partnerCDelta": []string{"", "a1"}}}, "bad dealerFault.partnerCDelta"},
	} {
		res, lines := runAll(dealerCfgs(t, c.extra))
		if res[3].rc != 3 {
			t.Fatalf("%s: dealer status %d", name, res[3].rc)
		}
		if msg := abortMessage(t, lineFor(t, lines, "dealer")); !strings.Contains(msg, c.want) {
			t.Fatalf("%s: %q", name, msg)
		}
	}
}

func TestLyingDealerAbortsEveryPartyAndIsBlamed(t *testing.T) {
	t.Setenv("PCA_MPC_UNSAFE_TEST_HOOKS", "1")
	res, lines := runAll(dealerCfgs(t, map[string]any{"unsafeTestHooks": true, "dealerFault": map[string]any{"keepCDelta": "19"}}))
	if res[3].rc != 0 {
		t.Fatalf("a lying dealer does not detect itself: status %d", res[3].rc)
	}
	blamed := false
	for i := 0; i < 3; i++ {
		if res[i].rc != 3 {
			t.Fatalf("party %d status %d", i, res[i].rc)
		}
	}
	for _, l := range lines {
		if e, _ := l.m["error"].(map[string]any); e != nil && e["kind"] == "dealer" && e["blamed"] == float64(3) {
			blamed = true
		}
	}
	if !blamed {
		t.Fatalf("no party blamed the dealer: %v", lines)
	}
}

func TestDealerPartnerAndMacFaultsAbortTheParties(t *testing.T) {
	t.Setenv("PCA_MPC_UNSAFE_TEST_HOOKS", "1")
	zero := 0
	for name, f := range map[string]map[string]any{
		"partner delta": {"partnerCDelta": []string{"59"}},
		"mac share":     {"macFaultAtInput": zero},
	} {
		res, _ := runAll(dealerCfgs(t, map[string]any{"unsafeTestHooks": true, "dealerFault": f}))
		for i := 0; i < 3; i++ {
			if res[i].rc != 3 {
				t.Fatalf("%s: party %d status %d", name, i, res[i].rc)
			}
		}
	}
}
