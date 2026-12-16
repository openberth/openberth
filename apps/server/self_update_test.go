package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallRelease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	oldKey := releaseSigningPubKey
	releaseSigningPubKey = hex.EncodeToString(pub)
	defer func() { releaseSigningPubKey = oldKey }()

	newBin := bytes.Repeat([]byte("NEW-BINARY"), 1000)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	files := map[string][]byte{
		"/bin":       newBin,
		"/bin.sig":   ed25519.Sign(priv, newBin),
		"/other.sig": ed25519.Sign(otherPriv, newBin),
		"/short.sig": []byte("short"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()

	setup := func(t *testing.T) (string, string) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "berth-server")
		if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
			t.Fatal(err)
		}
		return dir, exe
	}
	unchanged := func(t *testing.T, dir, exe string) {
		t.Helper()
		if b, _ := os.ReadFile(exe); string(b) != "OLD-BINARY" {
			t.Fatalf("binary modified after a failed update: %q", b[:min(len(b), 20)])
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 {
			t.Fatalf("temp files left behind: %v", entries)
		}
	}

	t.Run("valid signature", func(t *testing.T) {
		dir, exe := setup(t)
		if err := installRelease(srv.URL+"/bin", srv.URL+"/bin.sig", exe); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(exe)
		if !bytes.Equal(b, newBin) {
			t.Fatal("binary not replaced")
		}
		if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o755 {
			t.Errorf("mode = %v, want 0755", fi.Mode().Perm())
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("temp files left behind: %v", entries)
		}
	})
	for name, sig := range map[string]string{"wrong key": "/other.sig", "malformed": "/short.sig", "missing": "/nope.sig"} {
		t.Run(name+" signature", func(t *testing.T) {
			dir, exe := setup(t)
			if err := installRelease(srv.URL+"/bin", srv.URL+sig, exe); err == nil {
				t.Fatal("installed with a bad signature")
			}
			unchanged(t, dir, exe)
		})
	}
	t.Run("oversized download", func(t *testing.T) {
		old := maxReleaseBinaryBytes
		maxReleaseBinaryBytes = 100
		defer func() { maxReleaseBinaryBytes = old }()
		dir, exe := setup(t)
		if err := installRelease(srv.URL+"/bin", srv.URL+"/bin.sig", exe); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("oversized download not refused: %v", err)
		}
		unchanged(t, dir, exe)
	})
	t.Run("missing binary", func(t *testing.T) {
		dir, exe := setup(t)
		if err := installRelease(srv.URL+"/nope", srv.URL+"/bin.sig", exe); err == nil {
			t.Fatal("no error for a missing release")
		}
		unchanged(t, dir, exe)
	})
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v1.10.0", "v1.9.0", 1, true},
		{"v1.9.0", "v1.10.0", -1, true},
		{"v1.2.3", "1.2.3", 0, true},
		{"v2.0.0", "v1.99.99", 1, true},
		{"v1.2.3", "v1.2.3-rc.1", 1, true},
		{"v1.2.3-rc.10", "v1.2.3-rc.9", 1, true},
		// semver precedence: alpha < alpha.1 < alpha.beta < beta < beta.2 < beta.11 < rc.1 < release
		{"v1.0.0-alpha", "v1.0.0-alpha.1", -1, true},
		{"v1.0.0-alpha.1", "v1.0.0-alpha.beta", -1, true},
		{"v1.0.0-alpha.beta", "v1.0.0-beta", -1, true},
		{"v1.0.0-beta.2", "v1.0.0-beta.11", -1, true},
		{"v1.0.0-rc.1", "v1.0.0-beta.11", 1, true},
		{"dev", "v1.2.3", 0, false},
		{"abc1234", "v1.2.3", 0, false}, // git describe --always without tags
		// Local `make` builds stamp `git describe` output. Such a build is
		// never refused an update to the release it was built after or a
		// newer one, and once updated it is up to date (no loop).
		{"v1.2.3", "v1.2.3-4-gabc1234", 1, true},
		{"v1.2.4", "v1.2.3-4-gabc1234-dirty", 1, true},
		{"v1.2.2", "v1.2.3-4-gabc1234", -1, true},
	}
	for _, c := range cases {
		got, ok := compareVersions(c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("compareVersions(%q, %q) = (%d, %v), want (%d, %v)", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}
