// Package safefs performs file operations inside directories whose contents
// untrusted tenant code can modify: sandbox code directories (bind-mounted
// read-write into the sandbox container), persistent /data directories, and
// any tree derived from them.
//
// The daemon runs as root, so following a tenant-planted symlink with a plain
// os.WriteFile / os.ReadFile would turn into an arbitrary host file write or
// read. Every helper here goes through os.Root, which resolves symlinks only
// while they stay inside the directory and refuses anything that escapes it
// (absolute targets, "..", dangling links pointing outside). Readers also
// refuse anything that is not a regular file (FIFOs, sockets, devices) and
// open files non-blocking so a planted FIFO cannot hang the caller.
package safefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrNotRegular is returned when a path exists but is not a regular file.
var ErrNotRegular = errors.New("not a regular file")

// ErrTooLarge is returned by ReadFileLimited when the file exceeds the cap.
var ErrTooLarge = errors.New("file too large")

// LocalPath converts a caller- or archive-supplied path into a clean relative
// path that stays inside the directory it will be resolved against.
//
// Leading slashes are stripped: callers have always treated "/a/b" as "a/b"
// relative to the destination (filepath.Join semantics), so that behaviour is
// preserved. Paths that escape via ".." segments, and empty paths, are
// rejected. The returned path may be "." (the directory itself); callers that
// need a file name must reject that themselves.
func LocalPath(p string) (string, bool) {
	if p == "" {
		return "", false
	}
	rel := filepath.Clean(strings.TrimLeft(p, "/"))
	if !filepath.IsLocal(rel) {
		return "", false
	}
	return rel, true
}

// WriteFile creates or truncates rel inside root, creating parent
// directories (0755) as needed. Symlinks that would leave root are refused.
func WriteFile(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return root.WriteFile(rel, data, perm)
}

// ReplaceFile writes a server-generated file at rel inside a directory that
// tenant code may also write to. Whatever currently sits at rel (a planted
// symlink, a FIFO, a directory) is removed first, and the new file is created
// exclusively, so the write can never be redirected elsewhere.
func ReplaceFile(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	if err := root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Most likely a non-empty directory planted under the same name.
		if err2 := root.RemoveAll(rel); err2 != nil {
			return fmt.Errorf("remove existing %s: %w", rel, err)
		}
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// OpenRegular opens rel for reading inside root. It never blocks on FIFOs and
// returns ErrNotRegular for anything other than a regular file. The returned
// FileInfo describes the opened file (fstat), not the path.
func OpenRegular(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|openNonBlock, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, ErrNotRegular
	}
	return f, fi, nil
}

// ReadFileLimited reads a regular file inside root, refusing files larger
// than max bytes (max <= 0 means no cap).
func ReadFileLimited(root *os.Root, rel string, max int64) ([]byte, error) {
	f, fi, err := OpenRegular(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if max <= 0 {
		return io.ReadAll(f)
	}
	if fi.Size() > max {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// RegularFileExists reports whether rel resolves (inside root) to a regular
// file. Symlinks are followed only while they stay inside root.
func RegularFileExists(root *os.Root, rel string) bool {
	fi, err := root.Stat(rel)
	return err == nil && fi.Mode().IsRegular()
}

// maxWalkDepth bounds recursion. Real trees are far shallower; the bound
// only matters if tenant code keeps swapping directories for in-tree
// symlinks while a walk is running.
const maxWalkDepth = 256

// Walk visits every entry below dir (dir itself excluded) in lexical order
// without ever leaving dir. Symlinks are reported but never followed, and
// directories reached through a swapped-in symlink are not descended into.
// visit receives the path relative to dir, the directory entry, and the
// os.Root to open files with (use OpenRegular). Returning fs.SkipDir from
// visit skips a directory. Unreadable entries are skipped, matching the
// lenient behaviour of the filepath.Walk loops this replaces.
//
// It works on os.Root directly rather than through Root.FS(): io/fs only
// accepts UTF-8 path names, and Linux file names need not be UTF-8, so an
// fs.WalkDir walk would silently skip such directories.
func Walk(dir string, visit func(rel string, d fs.DirEntry, root *os.Root) error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	err = walkDir(root, ".", 0, visit)
	if err == fs.SkipDir || err == fs.SkipAll {
		return nil
	}
	return err
}

func walkDir(root *os.Root, rel string, depth int, visit func(string, fs.DirEntry, *os.Root) error) error {
	if depth > maxWalkDepth {
		return nil
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil // vanished, unreadable, or (if swapped for a symlink) outside the root
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil && len(entries) == 0 {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, d := range entries {
		child := d.Name()
		if rel != "." {
			child = filepath.Join(rel, d.Name())
		}
		err := visit(child, d, root)
		if err == fs.SkipDir {
			if d.IsDir() {
				continue
			}
			return nil // SkipDir on a file skips the rest of this directory
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			if err := walkDir(root, child, depth+1, visit); err != nil {
				return err
			}
		}
	}
	return nil
}

// CopyPadded copies exactly n bytes from src to dst. If src ends early (the
// file shrank after it was stat'ed, e.g. a sandbox rewriting it), the rest
// is zero-filled so archive formats that pre-declare sizes (tar) stay
// well-formed. Bytes beyond n are never read.
func CopyPadded(dst io.Writer, src io.Reader, n int64) error {
	copied, err := io.Copy(dst, io.LimitReader(src, n))
	if err != nil {
		return err
	}
	if remaining := n - copied; remaining > 0 {
		_, err = io.CopyN(dst, zeroReader{}, remaining)
	}
	return err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
