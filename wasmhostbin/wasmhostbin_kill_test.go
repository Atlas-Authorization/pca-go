package wasmhostbin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pca "github.com/Atlas-Authorization/pca-go"
)

func killNoEnv(string) string { return "" }

func killNoLook(string) (string, error) { return "", errors.New("not found") }

func killCacheBase(t *testing.T) string {
	t.Helper()
	c := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", c)
	t.Setenv("HOME", c)
	t.Setenv("LocalAppData", c)
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	return base
}

func killHostName() string {
	if runtime.GOOS == "windows" {
		return "pca-wasmtime-host.exe"
	}
	return "pca-wasmtime-host"
}

func TestKillResolveSingleBytePackagedHostLayout(t *testing.T) {
	base := killCacheBase(t)
	packaged := []byte{7}
	o, err := resolve(pca.ComponentOptions{}, killNoEnv, killNoLook, packaged)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(packaged)
	pin := hex.EncodeToString(sum[:])
	dir := filepath.Join(base, "pca-wasmtime-host", pin)
	if o.ExpectedSHA256 != pin || o.Host != filepath.Join(dir, killHostName()) {
		t.Fatalf("resolved %+v", o)
	}
	got, err := os.ReadFile(o.Host)
	if err != nil || !bytes.Equal(got, packaged) {
		t.Fatalf("host bytes %v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(o.Host)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("host mode %v %v", fi, err)
		}
		di, err := os.Stat(dir)
		if err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v %v", di, err)
		}
	}
}

func TestKillWriteHostCacheHitAndRepair(t *testing.T) {
	killCacheBase(t)
	packaged := []byte("packaged host bytes")
	sum := sha256.Sum256(packaged)
	p, err := writeHost(packaged, sum)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := writeHost(packaged, sum)
	if err != nil || p2 != p {
		t.Fatalf("second %q %v", p2, err)
	}
	after, err := os.Stat(p)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("a matching cached host must not be rewritten: %v", err)
	}
	if err := os.WriteFile(p, []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	p3, err := writeHost(packaged, sum)
	if err != nil || p3 != p {
		t.Fatalf("third %q %v", p3, err)
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, packaged) {
		t.Fatalf("a mismatching cached host must be rewritten: %q %v", got, err)
	}
	ents, err := os.ReadDir(filepath.Dir(p))
	if err != nil || len(ents) != 1 {
		t.Fatalf("stray files in cache dir: %v %v", ents, err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	p4, err := writeHost(packaged, sum)
	if err != nil || p4 != p {
		t.Fatalf("fourth %q %v", p4, err)
	}
	if got, err := os.ReadFile(p4); err != nil || !bytes.Equal(got, packaged) {
		t.Fatalf("a missing cached host must be written: %q %v", got, err)
	}
}

func TestKillWriteHostFallsBackToTempDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("LocalAppData", "")
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	if _, err := os.UserCacheDir(); err == nil {
		t.Skip("a user cache dir is always resolvable here")
	}
	packaged := []byte("fallback host")
	sum := sha256.Sum256(packaged)
	p, err := writeHost(packaged, sum)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(p) || !strings.HasPrefix(p, os.TempDir()) {
		t.Fatalf("expected a path under the temp dir %q, got %q", os.TempDir(), p)
	}
	if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, packaged) {
		t.Fatalf("host bytes %q %v", got, err)
	}
}

func TestKillWriteHostMkdirFailure(t *testing.T) {
	base := killCacheBase(t)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "pca-wasmtime-host"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	packaged := []byte("mkdir failure")
	sum := sha256.Sum256(packaged)
	p, err := writeHost(packaged, sum)
	var pe *fs.PathError
	if p != "" || !errors.As(err, &pe) || pe.Op != "mkdir" {
		t.Fatalf("path %q err %v", p, err)
	}
	o, err := resolve(pca.ComponentOptions{}, killNoEnv, killNoLook, packaged)
	if err == nil || o.Host != "" || o.ExpectedSHA256 != "" {
		t.Fatalf("resolve must surface the write failure and apply no pin: %+v %v", o, err)
	}
}

func TestKillWriteHostRenameFailure(t *testing.T) {
	base := killCacheBase(t)
	packaged := []byte("rename failure")
	sum := sha256.Sum256(packaged)
	dir := filepath.Join(base, "pca-wasmtime-host", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(filepath.Join(dir, killHostName(), "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	p, err := writeHost(packaged, sum)
	const want = "wasmhostbin: cannot write the packaged host to the cache directory"
	if p != "" || err == nil || err.Error() != want {
		t.Fatalf("path %q err %v", p, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 1 || ents[0].Name() != killHostName() {
		t.Fatalf("the temp file must be removed: %v %v", ents, err)
	}
}

func TestKillWriteHostCreateTempFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits do not apply")
	}
	base := killCacheBase(t)
	packaged := []byte("createtemp failure")
	sum := sha256.Sum256(packaged)
	dir := filepath.Join(base, "pca-wasmtime-host", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if f, err := os.CreateTemp(dir, "probe-*"); err == nil {
		f.Close()
		os.Remove(f.Name())
		t.Skip("directory permissions are not enforced for this user")
	}
	p, err := writeHost(packaged, sum)
	if p != "" || err == nil {
		t.Fatalf("path %q err %v", p, err)
	}
}
