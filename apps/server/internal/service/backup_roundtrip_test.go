package service

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/AmirSoleimani/openberth/apps/server/internal/datastore"
)

const testPassphrase = "correct horse battery staple"

func TestDeploymentBackupRestoreRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	e.addDeployment(t, "bak00000000000000001", "deploy")
	persist := filepath.Join(e.svc.Cfg.PersistDir, "bak00000000000000001")
	os.MkdirAll(filepath.Join(persist, "uploads"), 0o755)
	os.WriteFile(filepath.Join(persist, "uploads", "photo.txt"), []byte("pixels"), 0o644)
	if _, err := e.svc.DataStore.CreateDocument("bak00000000000000001", "notes", json.RawMessage(`{"n":1}`)); err != nil {
		t.Fatal(err)
	}

	var archive bytes.Buffer
	if err := e.svc.DeploymentBackup("bak00000000000000001", testPassphrase, "test", "admin", &archive); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.DeploymentRestore(bytes.NewReader(archive.Bytes()), testPassphrase, e.user, DeploymentRestoreOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.svc.Cfg.PersistDir, res.ID, "uploads", "photo.txt")); string(b) != "pixels" {
		t.Errorf("persist file not restored: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(e.svc.Cfg.DeploysDir, res.ID, "index.html")); string(b) != "<h1>hi</h1>" {
		t.Errorf("source not restored: %q", b)
	}
	docs, total, err := e.svc.DataStore.ListDocuments(res.ID, "notes", 10, 0)
	if err != nil || total != 1 || string(docs[0].Data) != `{"n":1}` {
		t.Errorf("datastore not restored: %v %d %v", docs, total, err)
	}
}

// Archives written by older releases carry the store at persist/store.db.
// After restore, the store must be migrated out on first use.
func TestRestoreOfLegacyLayoutArchive(t *testing.T) {
	e := newTestEnv(t)
	e.addDeployment(t, "old00000000000000001", "deploy")
	// Recreate the old layout: store inside the persist dir, nothing in datastore/.
	legacy := datastore.NewManager(e.svc.Cfg.PersistDir, e.svc.Cfg.PersistDir)
	if _, err := legacy.CreateDocument("old00000000000000001", "votes", json.RawMessage(`{"v":"a"}`)); err != nil {
		t.Fatal(err)
	}
	legacy.Close()

	var archive bytes.Buffer
	if err := e.svc.DeploymentBackup("old00000000000000001", testPassphrase, "test", "admin", &archive); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.DeploymentRestore(bytes.NewReader(archive.Bytes()), testPassphrase, e.user, DeploymentRestoreOpts{})
	if err != nil {
		t.Fatal(err)
	}
	docs, total, err := e.svc.DataStore.ListDocuments(res.ID, "votes", 10, 0)
	if err != nil || total != 1 || string(docs[0].Data) != `{"v":"a"}` {
		t.Errorf("legacy-layout store not available after restore: %v %d %v", docs, total, err)
	}
}
