package safefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"
)

// setup builds:
//
//	base/code/inner/real.txt        regular file
//	base/code/rel-inroot.txt  ->    inner/real.txt   (stays inside)
//	base/code/abs-escape      ->    base/outside     (absolute, escapes)
//	base/code/rel-escape      ->    ../outside       (relative, escapes)
//	base/code/fifo                  named pipe
//	base/outside/secret.txt
func setup(t *testing.T) (code, outside string) {
	t.Helper()
	base := t.TempDir()
	code = filepath.Join(base, "code")
	outside = filepath.Join(base, "outside")
	must(t, os.MkdirAll(filepath.Join(code, "inner"), 0o755))
	must(t, os.MkdirAll(outside, 0o755))
	must(t, os.WriteFile(filepath.Join(code, "inner", "real.txt"), []byte("in-root"), 0o644))
	must(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("SECRET"), 0o644))
	must(t, os.Symlink("inner/real.txt", filepath.Join(code, "rel-inroot.txt")))
	must(t, os.Symlink(outside, filepath.Join(code, "abs-escape")))
	must(t, os.Symlink("../outside", filepath.Join(code, "rel-escape")))
	must(t, syscall.Mkfifo(filepath.Join(code, "fifo"), 0o644))
	return code, outside
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	must(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func TestLocalPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"a/b.txt", "a/b.txt", true},
		{"/abs/x", "abs/x", true}, // historical: treated as relative to the destination
		{"./a//b/../c", "a/c", true},
		{".", ".", true},
		{"/", ".", true},
		{"", "", false},
		{"..", "", false},
		{"../x", "", false},
		{"a/../../x", "", false},
		{"/../x", "", false},
		{"..foo", "..foo", true}, // a legitimate file name, not a traversal
	}
	for _, c := range cases {
		got, ok := LocalPath(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("LocalPath(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestWriteFileRefusesEscapes(t *testing.T) {
	code, outside := setup(t)
	r := openRoot(t, code)

	for _, rel := range []string{"abs-escape/pwn", "rel-escape/pwn", "abs-escape/cron.d/pwn"} {
		if err := WriteFile(r, rel, []byte("x"), 0o644); err == nil {
			t.Errorf("WriteFile(%q) succeeded, want refusal", rel)
		}
	}
	// A dangling symlink as the final component must not create its target.
	must(t, os.Symlink(filepath.Join(outside, "created.txt"), filepath.Join(code, "dangling")))
	if err := WriteFile(r, "dangling", []byte("x"), 0o644); err == nil {
		t.Error("WriteFile through dangling escaping symlink succeeded")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 1 {
		t.Fatalf("outside dir was modified: %v", entries)
	}

	// Normal writes, including new nested directories, still work.
	must(t, WriteFile(r, "src/app/main.js", []byte("ok"), 0o644))
	if b, _ := os.ReadFile(filepath.Join(code, "src", "app", "main.js")); string(b) != "ok" {
		t.Errorf("nested write content = %q", b)
	}
	// Writing through an in-root symlink still works (follows inside root).
	must(t, WriteFile(r, "rel-inroot.txt", []byte("updated"), 0o644))
	if b, _ := os.ReadFile(filepath.Join(code, "inner", "real.txt")); string(b) != "updated" {
		t.Errorf("in-root symlink write content = %q", b)
	}
}

func TestReplaceFileRemovesPlantedEntries(t *testing.T) {
	code, outside := setup(t)
	r := openRoot(t, code)

	// Planted symlink to an outside file under the generated script name.
	target := filepath.Join(outside, "victim")
	must(t, os.WriteFile(target, []byte("original"), 0o644))
	must(t, os.Symlink(target, filepath.Join(code, ".openberth-build.sh")))
	must(t, ReplaceFile(r, ".openberth-build.sh", []byte("#!/bin/sh\necho ok\n"), 0o755))
	if b, _ := os.ReadFile(target); string(b) != "original" {
		t.Fatalf("outside file was overwritten: %q", b)
	}
	fi, err := os.Lstat(filepath.Join(code, ".openberth-build.sh"))
	must(t, err)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("replaced file mode = %v, want regular executable", fi.Mode())
	}

	// Planted non-empty directory under the generated name.
	must(t, os.MkdirAll(filepath.Join(code, ".openberth-run.sh", "x"), 0o755))
	must(t, ReplaceFile(r, ".openberth-run.sh", []byte("run"), 0o755))
	if b, _ := os.ReadFile(filepath.Join(code, ".openberth-run.sh")); string(b) != "run" {
		t.Errorf("content = %q", b)
	}
}

func TestReadFileLimited(t *testing.T) {
	code, _ := setup(t)
	r := openRoot(t, code)

	if b, err := ReadFileLimited(r, "rel-inroot.txt", 1024); err != nil || string(b) != "in-root" {
		t.Errorf("in-root symlink read = %q, %v", b, err)
	}
	for _, rel := range []string{"abs-escape/secret.txt", "rel-escape/secret.txt"} {
		if b, err := ReadFileLimited(r, rel, 1024); err == nil {
			t.Errorf("read %q leaked %q", rel, b)
		}
	}
	done := make(chan error, 1)
	go func() { _, err := ReadFileLimited(r, "fifo", 1024); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("fifo read err = %v, want ErrNotRegular", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	must(t, os.WriteFile(filepath.Join(code, "big"), make([]byte, 2048), 0o644))
	if _, err := ReadFileLimited(r, "big", 1024); !errors.Is(err, ErrTooLarge) {
		t.Errorf("big file err = %v, want ErrTooLarge", err)
	}
	if !RegularFileExists(r, "inner/real.txt") || !RegularFileExists(r, "rel-inroot.txt") {
		t.Error("RegularFileExists false for in-root files")
	}
	if RegularFileExists(r, "fifo") || RegularFileExists(r, "abs-escape/secret.txt") || RegularFileExists(r, "inner") {
		t.Error("RegularFileExists true for fifo / escaping path / directory")
	}
}

func TestWalkNeverLeavesRoot(t *testing.T) {
	code, _ := setup(t)
	var files []string
	err := Walk(code, func(rel string, d fs.DirEntry, root *os.Root) error {
		if !d.Type().IsRegular() {
			return nil
		}
		f, _, err := OpenRegular(root, rel)
		if err != nil {
			return nil
		}
		f.Close()
		files = append(files, rel)
		return nil
	})
	must(t, err)
	sort.Strings(files)
	if len(files) != 1 || files[0] != filepath.Join("inner", "real.txt") {
		t.Errorf("walk visited regular files %v, want only inner/real.txt", files)
	}
}

// Linux file names need not be UTF-8; io/fs rejects such names, so a walk
// built on Root.FS() would silently drop these directories from backups.
// (macOS/APFS refuses to create them, so the test skips there.)
func TestWalkHandlesNonUTF8Names(t *testing.T) {
	base := t.TempDir()
	bad := filepath.Join(base, "dir\xff")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Skipf("filesystem rejects non-UTF-8 names: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(bad, "inside.txt"), []byte("x"), 0o644))
	var files []string
	must(t, Walk(base, func(rel string, d fs.DirEntry, root *os.Root) error {
		if d.Type().IsRegular() {
			files = append(files, rel)
		}
		return nil
	}))
	if len(files) != 1 || files[0] != filepath.Join("dir\xff", "inside.txt") {
		t.Fatalf("walk saw %q, want the file inside the non-UTF-8 directory", files)
	}
}

func TestWalkSkipDir(t *testing.T) {
	base := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(base, ".openberth", "x"), 0o755))
	must(t, os.WriteFile(filepath.Join(base, ".openberth", "x", "f"), nil, 0o644))
	must(t, os.WriteFile(filepath.Join(base, "keep.txt"), nil, 0o644))
	var seen []string
	must(t, Walk(base, func(rel string, d fs.DirEntry, root *os.Root) error {
		seen = append(seen, rel)
		if d.IsDir() && rel == ".openberth" {
			return fs.SkipDir
		}
		return nil
	}))
	if len(seen) != 2 || seen[0] != ".openberth" || seen[1] != "keep.txt" {
		t.Fatalf("seen = %q", seen)
	}
}
