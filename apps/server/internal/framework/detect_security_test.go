package framework

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Sandbox code dirs are writable by tenant code. Detection must not follow
// a manifest symlink out of the project dir, must not block on a FIFO, and
// must keep working for ordinary projects (including in-tree symlinks).
func TestDetectionIgnoresHostilePaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "code")
	os.MkdirAll(dir, 0o755)
	outside := filepath.Join(base, "config.json")
	os.WriteFile(outside, []byte(`{"language":"node","start":"node /host-secret"}`), 0o600)
	os.Symlink(outside, filepath.Join(dir, ".berth.json"))
	if err := syscall.Mkfifo(filepath.Join(dir, "package.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>x</h1>"), 0o644)

	done := make(chan *FrameworkInfo, 1)
	go func() { done <- DetectWithOverrides(dir) }()
	select {
	case fw := <-done:
		if fw == nil || fw.Language != "static" {
			t.Fatalf("detected %+v, want static (escaping .berth.json and FIFO package.json ignored)", fw)
		}
		if fw.StartCmd != "" {
			t.Errorf("override from outside file applied: %q", fw.StartCmd)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("detection blocked on a FIFO")
	}
}

func TestDetectionOrdinaryProjects(t *testing.T) {
	node := t.TempDir()
	os.WriteFile(filepath.Join(node, "package.json"), []byte(`{"dependencies":{"vite":"^5"},"engines":{"node":">=22"}}`), 0o644)
	if fw := DetectWithOverrides(node); fw == nil || fw.Framework != "vite" || fw.Image != "node:22-slim" {
		t.Errorf("node project: %+v", fw)
	}

	goProj := t.TempDir()
	os.WriteFile(filepath.Join(goProj, "go.mod"), []byte("module example.com/svc/api\n\ngo 1.23\n"), 0o644)
	if fw := DetectWithOverrides(goProj); fw == nil || fw.Language != "go" || fw.Image != "golang:1.23" {
		t.Errorf("go project: %+v", fw)
	}

	django := t.TempDir()
	os.WriteFile(filepath.Join(django, "manage.py"), []byte(""), 0o644)
	os.WriteFile(filepath.Join(django, "requirements.txt"), []byte("Django\n"), 0o644)
	os.MkdirAll(filepath.Join(django, "mysite"), 0o755)
	os.WriteFile(filepath.Join(django, "mysite", "wsgi.py"), []byte(""), 0o644)
	if fw := DetectWithOverrides(django); fw == nil || fw.Framework != "django" || fw.StartCmd != "gunicorn mysite.wsgi:application --bind 0.0.0.0:$PORT" {
		t.Errorf("django project: %+v", fw)
	}

	// An in-tree symlinked manifest still counts.
	linked := t.TempDir()
	os.MkdirAll(filepath.Join(linked, "web"), 0o755)
	os.WriteFile(filepath.Join(linked, "web", "index.html"), []byte("x"), 0o644)
	os.Symlink("web/index.html", filepath.Join(linked, "index.html"))
	if fw := DetectWithOverrides(linked); fw == nil || fw.Language != "static" {
		t.Errorf("in-tree symlinked index.html: %+v", fw)
	}

	// .berth.json overrides keep working.
	over := t.TempDir()
	os.WriteFile(filepath.Join(over, ".berth.json"), []byte(`{"language":"python","start":"python serve.py"}`), 0o644)
	if fw := DetectWithOverrides(over); fw == nil || fw.Language != "python" || fw.StartCmd != "python serve.py" {
		t.Errorf("override project: %+v", fw)
	}
}
