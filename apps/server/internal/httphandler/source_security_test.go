package httphandler

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"

	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// sourceTree builds a sandbox-like source dir containing a regular file, an
// in-tree symlink, a symlink to a "host" secret, and a FIFO.
func sourceTree(t *testing.T) (src string) {
	t.Helper()
	base := t.TempDir()
	src = filepath.Join(base, "deploys", "d1")
	if err := os.MkdirAll(filepath.Join(src, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src, "index.html"), []byte("<h1>hi</h1>"), 0o644)
	os.WriteFile(filepath.Join(src, "lib", "util.js"), []byte("module.exports=1"), 0o644)
	os.Symlink("lib/util.js", filepath.Join(src, "alias.js"))
	secret := filepath.Join(base, "openberth.db")
	os.WriteFile(secret, []byte("SQLite format 3\x00 sc_plaintext_key"), 0o600)
	os.Symlink(secret, filepath.Join(src, "innocent.txt"))
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src, ".openberth-build.sh"), []byte("#!/bin/sh"), 0o755)
	return src
}

func withTimeout(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("operation blocked (FIFO?)")
	}
}

func TestSourceZipNeverLeavesSourceDir(t *testing.T) {
	src := sourceTree(t)
	rec := httptest.NewRecorder()
	withTimeout(t, func() { writeSourceZip(rec, &store.Deployment{ID: "d1", Name: "x"}, src) })
	if bytes.Contains(rec.Body.Bytes(), []byte("sc_plaintext_key")) {
		t.Fatal("host file leaked into zip")
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		got[f.Name] = string(b)
	}
	want := map[string]string{"index.html": "<h1>hi</h1>", "lib/util.js": "module.exports=1", "alias.js": "module.exports=1"}
	if len(got) != len(want) {
		t.Errorf("zip entries = %v", sortedKeys(got))
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("zip %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestSourceTarGzNeverLeavesSourceDir(t *testing.T) {
	src := sourceTree(t)
	rec := httptest.NewRecorder()
	withTimeout(t, func() { writeSourceTarGz(rec, &store.Deployment{ID: "d1", Name: "x"}, src) })
	gz, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("archive is not well-formed: %v", err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name] = string(b)
	}
	if _, ok := got["innocent.txt"]; ok {
		t.Fatal("escaping symlink included")
	}
	for k, v := range map[string]string{"index.html": "<h1>hi</h1>", "lib/util.js": "module.exports=1", "alias.js": "module.exports=1"} {
		if got[k] != v {
			t.Errorf("tar %s = %q, want %q (entries %v)", k, got[k], v, sortedKeys(got))
		}
	}
}

func TestAdminBackupWalkerSkipsSpecialFiles(t *testing.T) {
	src := sourceTree(t)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	withTimeout(t, func() { addDirToTar(tw, src, "deploys/d1") })
	tw.Close()
	if bytes.Contains(buf.Bytes(), []byte("sc_plaintext_key")) {
		t.Fatal("host file leaked into admin backup")
	}
	tr := tar.NewReader(&buf)
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	sort.Strings(names)
	want := []string{"deploys/d1/.openberth-build.sh", "deploys/d1/index.html", "deploys/d1/lib/", "deploys/d1/lib/util.js"}
	if len(names) != len(want) {
		t.Fatalf("entries = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("entries = %v, want %v", names, want)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
