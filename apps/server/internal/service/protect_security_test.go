package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectRejectsUnsafeCredentials(t *testing.T) {
	e := newTestEnv(t)
	e.addDeployment(t, "pro00000000000000001", "deploy")
	bad := []ProtectParams{
		{Mode: "basic_auth", Username: "alice\n}\nfile_server", Password: "pw"},
		{Mode: "basic_auth", Username: "a b", Password: "pw"},
		{Mode: "basic_auth", Username: "a:b", Password: "pw"},
		{Mode: "api_key", ApiKey: "k\nhandle /x { file_server }"},
		{Mode: "api_key", ApiKey: "*"},
		{Mode: "api_key", ApiKey: "{env.HOME}"},
	}
	for _, p := range bad {
		p.DeployID = "pro00000000000000001"
		if _, err := e.svc.ProtectDeployment(e.user, p); err == nil {
			t.Errorf("accepted unsafe protect params %+v", p)
		}
	}
	if _, err := os.Stat(filepath.Join(e.svc.Cfg.CaddySitesDir, "pro00000000000000001.caddy")); !os.IsNotExist(err) {
		t.Error("site config written for rejected params")
	}

	// Valid params still work, including a generated key.
	res, err := e.svc.ProtectDeployment(e.user, ProtectParams{DeployID: "pro00000000000000001", Mode: "api_key"})
	if err != nil || !strings.HasPrefix(res.ApiKey, "sk_") {
		t.Fatalf("generated key protect failed: %v %+v", err, res)
	}
	if _, err := e.svc.ProtectDeployment(e.user, ProtectParams{DeployID: "pro00000000000000001", Mode: "basic_auth", Username: "user@corp.example", Password: "s3cret"}); err != nil {
		t.Fatalf("valid basic_auth rejected: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(e.svc.Cfg.CaddySitesDir, "pro00000000000000001.caddy"))
	if !strings.Contains(string(b), `"user@corp.example"`) {
		t.Errorf("basic_auth config missing quoted username:\n%s", b)
	}
}
