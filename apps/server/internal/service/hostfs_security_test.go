package service

// Regression tests for host-filesystem safety: tenant code can write into
// sandbox code dirs (bind-mounted rw) and /data (persist dirs). The daemon
// runs as root, so it must never follow a tenant-planted symlink out of
// those trees, read a FIFO, or honour special permission bits.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func plantEscape(t *testing.T, dir, name, target string) {
	t.Helper()
	if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxPushRefusesSymlinkEscape(t *testing.T) {
	e := newTestEnv(t)
	codeDir := e.addDeployment(t, "sbx00000000000000001", "sandbox")
	outside := filepath.Join(e.root, "host-etc")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644)
	plantEscape(t, codeDir, "x", outside) // what `ln -s /etc /app/x` leaves on the host

	_, err := e.svc.SandboxPush(e.user, PushParams{SandboxID: "sbx00000000000000001", Changes: []PushChange{
		{Op: "write", Path: "x/cron.d/pwn", Content: "* * * * * root id\n"},
	}})
	if err == nil {
		t.Fatal("push through escaping symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "cron.d")); !os.IsNotExist(err) {
		t.Fatal("push created files outside the code dir")
	}
	e.svc.SandboxPush(e.user, PushParams{SandboxID: "sbx00000000000000001", Changes: []PushChange{
		{Op: "delete", Path: "x/keep"},
	}})
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("push delete removed a file outside the code dir")
	}

	// Legitimate pushes keep working, including new nested paths and
	// absolute-looking paths (treated as relative, as before).
	res, err := e.svc.SandboxPush(e.user, PushParams{SandboxID: "sbx00000000000000001", Changes: []PushChange{
		{Op: "write", Path: "src/App.jsx", Content: "export default 1"},
		{Op: "write", Path: "/public/a.txt", Content: "a"},
		{Op: "delete", Path: "index.html"},
	}})
	if err != nil {
		t.Fatalf("legit push failed: %v", err)
	}
	if res.Updated != 2 || res.Deleted != 1 {
		t.Errorf("updated=%d deleted=%d", res.Updated, res.Deleted)
	}
	if b, _ := os.ReadFile(filepath.Join(codeDir, "public", "a.txt")); string(b) != "a" {
		t.Errorf("absolute-looking path not written relative to code dir")
	}
	if _, err := os.Stat(filepath.Join(codeDir, "index.html")); !os.IsNotExist(err) {
		t.Errorf("delete did not remove index.html")
	}
	if _, err := e.svc.SandboxPush(e.user, PushParams{SandboxID: "sbx00000000000000001", Changes: []PushChange{
		{Op: "write", Path: "../escape.txt", Content: "x"},
	}}); err == nil {
		t.Error("'..' path accepted")
	}
}

func TestUpdateCodeRefusesSymlinkEscapeAndValidatesFirst(t *testing.T) {
	e := newTestEnv(t)
	codeDir := e.addDeployment(t, "dep00000000000000001", "sandbox")
	outside := filepath.Join(e.root, "host-root")
	os.MkdirAll(outside, 0o755)
	plantEscape(t, codeDir, ".openberth-x", outside) // .openberth* entries survive UpdateCode's cleanup

	if _, err := e.svc.UpdateCode(e.user, CodeUpdateParams{DeployID: "dep00000000000000001", Files: map[string]string{
		"index.html":          "<h1>v2</h1>",
		".openberth-x/pwned2": "owned",
	}}); err == nil {
		t.Fatal("UpdateCode through escaping symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned2")); !os.IsNotExist(err) {
		t.Fatal("UpdateCode wrote outside the code dir")
	}

	// An invalid path must be rejected before the existing tree is cleared.
	os.WriteFile(filepath.Join(codeDir, "index.html"), []byte("<h1>keep</h1>"), 0o644)
	if _, err := e.svc.UpdateCode(e.user, CodeUpdateParams{DeployID: "dep00000000000000001", Files: map[string]string{
		"index.html": "<h1>v3</h1>", "../../evil": "x",
	}}); err == nil {
		t.Fatal("'..' path accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(codeDir, "index.html")); string(b) != "<h1>keep</h1>" {
		t.Errorf("rejected update still cleared/overwrote the tree: %q", b)
	}

	// A normal update replaces the tree and keeps .openberth* entries.
	os.Remove(filepath.Join(codeDir, ".openberth-x"))
	os.WriteFile(filepath.Join(codeDir, ".openberth-build.sh"), []byte("#!/bin/sh"), 0o755)
	os.WriteFile(filepath.Join(codeDir, "old.txt"), []byte("old"), 0o644)
	if _, err := e.svc.UpdateCode(e.user, CodeUpdateParams{DeployID: "dep00000000000000001", Files: map[string]string{
		"index.html": "<h1>v4</h1>", "css/site.css": "body{}",
	}}); err != nil {
		t.Fatalf("legit UpdateCode failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond) // async rebuild goroutine fails fast against the stub
	if _, err := os.Stat(filepath.Join(codeDir, "old.txt")); !os.IsNotExist(err) {
		t.Error("old file not cleared")
	}
	if _, err := os.Stat(filepath.Join(codeDir, ".openberth-build.sh")); err != nil {
		t.Error(".openberth-build.sh not preserved")
	}
	if b, _ := os.ReadFile(filepath.Join(codeDir, "css", "site.css")); string(b) != "body{}" {
		t.Errorf("new nested file content = %q", b)
	}
}

func TestGetSourceNeverReadsOutsideCodeDir(t *testing.T) {
	e := newTestEnv(t)
	codeDir := e.addDeployment(t, "src00000000000000001", "sandbox")
	secret := filepath.Join(e.root, "config.json")
	os.WriteFile(secret, []byte(`{"masterKey":"deadbeef"}`), 0o600)
	plantEscape(t, codeDir, "notes.txt", secret)
	os.WriteFile(filepath.Join(codeDir, "real.js"), []byte("console.log(1)"), 0o644)
	plantEscape(t, codeDir, "alias.js", "real.js") // in-tree symlink: still included
	if err := syscall.Mkfifo(filepath.Join(codeDir, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}

	done := make(chan *SourceResult, 1)
	go func() {
		res, err := e.svc.GetSource(e.user, "src00000000000000001")
		if err != nil {
			t.Error(err)
		}
		done <- res
	}()
	var res *SourceResult
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("GetSource blocked on a FIFO")
	}
	if res == nil {
		return
	}
	for name, content := range res.Files {
		if strings.Contains(content, "deadbeef") {
			t.Fatalf("host file leaked via %s", name)
		}
	}
	if res.Files["real.js"] != "console.log(1)" || res.Files["alias.js"] != "console.log(1)" {
		t.Errorf("expected real.js and in-tree alias.js, got keys %v", keys(res.Files))
	}
	if _, ok := res.Files["pipe"]; ok {
		t.Error("FIFO included")
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func tarGz(t *testing.T, entries ...*tar.Header) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write(bytes.Repeat([]byte("a"), int(h.Size)))
		}
	}
	tw.Close()
	gz.Close()
	return &buf
}

func TestExtractTarballHardening(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "abc")
	os.MkdirAll(dest, 0o755)

	buf := tarGz(t,
		&tar.Header{Name: "ok/file.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "/abs/file.txt", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "../abcdef/escaped", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "suid", Typeflag: tar.TypeReg, Size: 3, Mode: int64(os.ModeSetuid) | 0o755, Format: tar.FormatGNU},
		&tar.Header{Name: "unixsuid", Typeflag: tar.TypeReg, Size: 3, Mode: 0o4755},
		&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		&tar.Header{Name: "script.sh", Typeflag: tar.TypeReg, Size: 3, Mode: 0o755},
	)
	if err := ExtractTarball(buf, dest, 0, 0); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ok/file.txt", "abs/file.txt", "suid", "unixsuid", "script.sh"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err != nil {
			t.Errorf("expected %s to be extracted: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "abcdef")); !os.IsNotExist(err) {
		t.Error("entry escaped into a sibling directory sharing the prefix")
	}
	if _, err := os.Lstat(filepath.Join(dest, "link")); !os.IsNotExist(err) {
		t.Error("symlink entry was extracted")
	}
	for _, p := range []string{"suid", "unixsuid"} {
		fi, _ := os.Stat(filepath.Join(dest, p))
		if fi != nil && fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Errorf("%s kept special bits: %v", p, fi.Mode())
		}
	}
	if fi, _ := os.Stat(filepath.Join(dest, "script.sh")); fi == nil || fi.Mode().Perm()&0o100 == 0 {
		t.Error("executable bit dropped from script.sh")
	}

	// Extracting over a tree that contains a planted escaping symlink must
	// fail rather than write through it.
	outside := filepath.Join(root, "outside")
	os.MkdirAll(outside, 0o755)
	plantEscape(t, dest, "x", outside)
	buf2 := tarGz(t, &tar.Header{Name: "x/pwn", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644})
	if err := ExtractTarball(buf2, dest, 0, 0); err == nil {
		t.Error("extraction through planted symlink succeeded")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwn")); !os.IsNotExist(err) {
		t.Fatal("extraction wrote outside destination")
	}
}

func TestExtractBackupHardening(t *testing.T) {
	staging := filepath.Join(t.TempDir(), "staging") // does not exist yet: ExtractBackup creates it
	buf := tarGz(t,
		&tar.Header{Name: "config.json", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600},
		&tar.Header{Name: "persist/d1/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "persist/d1/data.json", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "/etc/abs", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "../escape", Typeflag: tar.TypeReg, Size: 3, Mode: 0o644},
		&tar.Header{Name: "suid", Typeflag: tar.TypeReg, Size: 3, Mode: 0o4755},
	)
	if err := ExtractBackup(buf, staging, 0, 0); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(staging, "config.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("config.json missing or mode changed: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(staging, "persist", "d1", "data.json")); err != nil {
		t.Error("nested file missing")
	}
	if _, err := os.Stat(filepath.Join(staging, "etc", "abs")); !os.IsNotExist(err) {
		t.Error("absolute path entry extracted (backups skip them)")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(staging), "escape")); !os.IsNotExist(err) {
		t.Error("'..' entry escaped staging dir")
	}
	if fi, _ := os.Stat(filepath.Join(staging, "suid")); fi != nil && fi.Mode()&os.ModeSetuid != 0 {
		t.Error("setuid kept")
	}
}

func TestDeploymentBackupWalkerSkipsSpecialFiles(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "data.json"), []byte(`{"a":1}`), 0o644)
	secret := filepath.Join(t.TempDir(), "shadow")
	os.WriteFile(secret, []byte("root:hash"), 0o600)
	plantEscape(t, src, "evil", secret)
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	done := make(chan struct{})
	go func() { writeDirToTarFiltered(tw, src, "persist", ""); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("backup walker blocked on a FIFO")
	}
	tw.Close()
	if bytes.Contains(buf.Bytes(), []byte("root:hash")) {
		t.Fatal("symlink target content included in backup")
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
	if len(names) != 1 || names[0] != "persist/data.json" {
		t.Errorf("archived entries = %v, want only persist/data.json", names)
	}
}
