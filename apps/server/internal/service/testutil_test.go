package service

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AmirSoleimani/openberth/apps/server/internal/config"
	"github.com/AmirSoleimani/openberth/apps/server/internal/datastore"
	"github.com/AmirSoleimani/openberth/apps/server/internal/proxy"
	"github.com/AmirSoleimani/openberth/apps/server/internal/runtime"
	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// stubRuntime satisfies runtime.Runtime without touching Docker. Build and
// start calls fail fast so async goroutines spawned by service methods end
// quickly; Exec/Status report success so sandbox flows proceed.
type stubRuntime struct{}

func (stubRuntime) Deploy(runtime.DeployOpts) (*runtime.Result, error)         { return nil, io.EOF }
func (stubRuntime) Rebuild(runtime.DeployOpts) (*runtime.Result, error)        { return nil, io.EOF }
func (stubRuntime) RestartRuntime(runtime.DeployOpts) (*runtime.Result, error) { return nil, io.EOF }
func (stubRuntime) StartSandbox(runtime.SandboxOpts) (*runtime.Result, error)  { return nil, io.EOF }
func (stubRuntime) Destroy(string) error                                       { return nil }
func (stubRuntime) Status(string) runtime.Status                               { return runtime.StatusRunning }
func (stubRuntime) Restart(string) bool                                        { return true }
func (stubRuntime) Port(string) int                                            { return 0 }
func (stubRuntime) Exec(string, string, time.Duration) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, nil
}
func (stubRuntime) Logs(string, int) string                      { return "" }
func (stubRuntime) LogStream(string, int) (io.ReadCloser, error) { return nil, io.EOF }
func (stubRuntime) Stats(string) (runtime.LiveStats, error)      { return runtime.LiveStats{}, nil }
func (stubRuntime) Capabilities() runtime.Capabilities {
	return runtime.Capabilities{Sandbox: true, Exec: true}
}

type testEnv struct {
	svc  *Service
	user *store.User
	root string // temp DATA_DIR
}

// newTestEnv builds a Service backed by a real SQLite store in a temp dir.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	st, err := store.NewStore(filepath.Join(root, "openberth.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	cfg := &config.Config{
		Domain:              "example.test",
		DataDir:             root,
		DeploysDir:          filepath.Join(root, "deploys"),
		PersistDir:          filepath.Join(root, "persist"),
		MasterKey:           "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		Container:           config.ContainerDefaults{Memory: "512m", CPUs: "0.5", PIDLimit: 256},
		CaddySitesDir:       filepath.Join(root, "sites"),
		ProxySiteConfigMode: 0o600,
	}
	for _, d := range []string{cfg.DeploysDir, cfg.PersistDir, cfg.CaddySitesDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	u := &store.User{ID: "usr_owner", Name: "owner", APIKey: "sc_owner", Role: "user", MaxDeployments: 10, DefaultTTLHours: 72}
	if err := st.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	cfg.DatastoreDir = filepath.Join(root, "datastore")
	ds := datastore.NewManager(cfg.PersistDir, cfg.DatastoreDir)
	t.Cleanup(ds.Close)
	return &testEnv{
		svc:  &Service{Cfg: cfg, Store: st, Runtime: stubRuntime{}, Proxy: proxy.NewProxyManager(cfg), DataStore: ds},
		user: u,
		root: root,
	}
}

// addDeployment inserts a running deployment row and creates its code dir
// with a minimal static site.
func (e *testEnv) addDeployment(t *testing.T, id, mode string) string {
	t.Helper()
	if err := e.svc.Store.CreateDeployment(&store.Deployment{
		ID: id, UserID: e.user.ID, Name: id, Subdomain: id, Status: "running", Mode: mode, EnvJSON: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	codeDir := filepath.Join(e.svc.Cfg.DeploysDir, id)
	if err := os.MkdirAll(codeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codeDir, "index.html"), []byte("<h1>hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	return codeDir
}
