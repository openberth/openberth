package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AmirSoleimani/openberth/apps/server/internal/runtime"
	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

func TestResourceOverrideValidation(t *testing.T) {
	e := newTestEnv(t)
	admin := &store.User{ID: "usr_admin", Role: "admin"}
	for _, c := range []struct {
		user        *store.User
		memory, cpu string
		ok          bool
	}{
		{e.user, "", "", true},
		{e.user, "512m", "0.5", true},
		{e.user, "1.5g", "2", true},
		{e.user, "512MB", "1", true},
		{e.user, "2GiB", "", true},
		{e.user, "0", "", false}, // Docker: 0 = unlimited
		{e.user, "", "0", false},
		{e.user, "1m", "", false}, // below Docker's 6m floor
		{e.user, "lots", "", false},
		{e.user, "", "-1", false},
		{e.user, "", "NaN", false},
		{admin, "0", "0", true}, // admins keep the ability to lift limits
	} {
		err := e.svc.validateResourceOverrides(c.user, c.memory, c.cpu)
		if (err == nil) != c.ok {
			t.Errorf("role=%s memory=%q cpus=%q: err=%v, want ok=%v", c.user.Role, c.memory, c.cpu, err, c.ok)
		}
	}
	e.svc.Store.SetSetting("container.max_memory", "1g")
	e.svc.Store.SetSetting("container.max_cpus", "1")
	if err := e.svc.validateResourceOverrides(e.user, "2g", ""); err == nil {
		t.Error("memory above admin ceiling accepted")
	}
	if err := e.svc.validateResourceOverrides(e.user, "", "1.5"); err == nil {
		t.Error("cpus above admin ceiling accepted")
	}
	if err := e.svc.validateResourceOverrides(e.user, "768m", "1"); err != nil {
		t.Errorf("value within ceiling rejected: %v", err)
	}

	// Entry points enforce it before doing any work.
	if _, err := e.svc.DeployCode(e.user, CodeDeployParams{Files: map[string]string{"index.html": "x"}, Memory: "0"}); err == nil {
		t.Error("DeployCode accepted memory=0")
	}
	entries, _ := os.ReadDir(e.svc.Cfg.DeploysDir)
	if len(entries) != 0 {
		t.Error("rejected deploy left files behind")
	}
}

func TestSecretRotationMatchesExactNames(t *testing.T) {
	e := newTestEnv(t)
	for id, names := range map[string][]string{
		"dep00000000000000a01": {"DB_URL"},
		"dep00000000000000a02": {"DB_URL_REPLICA"},
		"dep00000000000000a03": {"OTHER"},
	} {
		e.addDeployment(t, id, "deploy")
		e.svc.Store.UpdateDeploymentSecrets(id, names)
	}
	got := func(name string) []string {
		ds, err := e.svc.Store.GetDeploymentsUsingSecret(name)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, d := range ds {
			ids = append(ids, d.ID)
		}
		return ids
	}
	if ids := got("DB_URL"); len(ids) != 1 || ids[0] != "dep00000000000000a01" {
		t.Errorf("DB_URL matched %v", ids)
	}
	if ids := got("%"); len(ids) != 0 {
		t.Errorf("'%%' matched %v", ids)
	}
	if ids := got("DB_URL_"); len(ids) != 0 {
		t.Errorf("'DB_URL_' matched %v", ids)
	}
}

func TestGlobalSecretOwnershipMovesToAdmin(t *testing.T) {
	e := newTestEnv(t)
	admin := &store.User{ID: "usr_adm", Name: "adm", APIKey: "sc_adm", Role: "admin"}
	e.svc.Store.CreateUser(admin)

	if _, err := e.svc.SecretSet(e.user, "SHARED_TOKEN", "squatter-value", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SecretSet(admin, "SHARED_TOKEN", "real-value", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SecretSet(e.user, "SHARED_TOKEN", "swapped", "", true); err == nil {
		t.Error("original creator could still overwrite the admin-set global secret")
	}
	if err := e.svc.SecretDelete(e.user, "SHARED_TOKEN", true); err == nil {
		t.Error("original creator could still delete the admin-set global secret")
	}
	// A user's own global keeps working for that user.
	if _, err := e.svc.SecretSet(e.user, "MINE", "v1", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SecretSet(e.user, "MINE", "v2", "", true); err != nil {
		t.Errorf("creator can no longer update their own global: %v", err)
	}
}

// capturingRuntime records the options of the last Deploy call.
type capturingRuntime struct {
	stubRuntime
	mu   sync.Mutex
	last *runtime.DeployOpts
}

func (c *capturingRuntime) Deploy(o runtime.DeployOpts) (*runtime.Result, error) {
	c.mu.Lock()
	c.last = &o
	c.mu.Unlock()
	return nil, os.ErrInvalid
}

func TestPromoteUsesOwnersSecrets(t *testing.T) {
	e := newTestEnv(t)
	rt := &capturingRuntime{}
	e.svc.Runtime = rt
	admin := &store.User{ID: "usr_adm", Name: "adm", APIKey: "sc_adm", Role: "admin"}
	e.svc.Store.CreateUser(admin)
	e.svc.SecretSet(e.user, "API_TOKEN", "owner-value", "", false)
	e.svc.SecretSet(admin, "API_TOKEN", "admin-value", "", false)

	e.addDeployment(t, "sbx00000000000000b01", "sandbox")
	if _, err := e.svc.PromoteSandbox(admin, PromoteParams{SandboxID: "sbx00000000000000b01", Secrets: []string{"API_TOKEN"}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		rt.mu.Lock()
		last := rt.last
		rt.mu.Unlock()
		if last != nil {
			if v := last.UserEnv["API_TOKEN"]; v != "owner-value" {
				t.Errorf("promoted container got API_TOKEN=%q, want the owner's value", v)
			}
			if last.UserID != e.user.ID {
				t.Errorf("build caches keyed to %q, want owner %q", last.UserID, e.user.ID)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("deploy never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRestoreSanitizesManifestSubdomain(t *testing.T) {
	e := newTestEnv(t)
	e.addDeployment(t, "rst00000000000000c01", "deploy")
	var archive bytes.Buffer
	if err := e.svc.DeploymentBackup("rst00000000000000c01", testPassphrase, "test", "admin", &archive); err != nil {
		t.Fatal(err)
	}
	// Re-pack the archive with a hostile manifest subdomain.
	plain, _, err := UnwrapBackup(bytes.NewReader(archive.Bytes()), testPassphrase, DeploymentBackupMagic)
	if err != nil {
		t.Fatal(err)
	}
	staged := t.TempDir()
	if err := ExtractBackup(plain, staged, 0, 0); err != nil {
		t.Fatal(err)
	}
	var m DeploymentManifest
	b, _ := os.ReadFile(filepath.Join(staged, "manifest.json"))
	json.Unmarshal(b, &m)
	m.OriginalSubdomain = "../../../../etc/caddy/evil\n}"
	b, _ = json.Marshal(m)
	os.WriteFile(filepath.Join(staged, "manifest.json"), b, 0o644)
	var repacked bytes.Buffer
	if err := writeTestArchive(&repacked, staged); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.DeploymentRestore(bytes.NewReader(repacked.Bytes()), testPassphrase, e.user, DeploymentRestoreOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(res.Subdomain, "./\n}") || res.Subdomain == "" {
		t.Errorf("restored subdomain = %q", res.Subdomain)
	}
}

func TestSessionsAndTokensAtRest(t *testing.T) {
	e := newTestEnv(t)
	st := e.svc.Store
	st.CreateSession("ses_current", e.user.ID, "2999-01-01 00:00:00")
	st.CreateSession("ses_other", e.user.ID, "2999-01-01 00:00:00")
	if u, _ := st.GetUserBySession("ses_current"); u == nil {
		t.Fatal("session lookup broken")
	}
	db, _ := os.ReadFile(filepath.Join(e.root, "openberth.db"))
	wal, _ := os.ReadFile(filepath.Join(e.root, "openberth.db-wal"))
	if bytes.Contains(append(db, wal...), []byte("ses_current")) {
		t.Error("plaintext session token persisted")
	}
	st.DeleteUserSessionsExcept(e.user.ID, "ses_current")
	if u, _ := st.GetUserBySession("ses_current"); u == nil {
		t.Error("current session revoked")
	}
	if u, _ := st.GetUserBySession("ses_other"); u != nil {
		t.Error("other session survived revocation")
	}
}

// writeTestArchive re-wraps a staged directory as an encrypted deployment
// backup, the way DeploymentBackup does.
func writeTestArchive(out *bytes.Buffer, dir string) error {
	wrapped, err := WrapBackup(out, testPassphrase, DeploymentBackupMagic, BackupAAD{Timestamp: "t", AdminUser: "admin", Version: "test"})
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(wrapped)
	tw := tar.NewWriter(gz)
	writeDirToTarFiltered(tw, dir, "", "")
	tw.Close()
	gz.Close()
	return wrapped.Close()
}
