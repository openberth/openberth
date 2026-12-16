package service

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/AmirSoleimani/openberth/apps/server/internal/runtime"
	"github.com/AmirSoleimani/openberth/apps/server/internal/framework"
	"github.com/AmirSoleimani/openberth/apps/server/internal/safefs"
	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// Extraction caps used when the caller does not specify its own.
// Individually bounded sizes protect against decompression bombs; the
// cumulative byte cap protects against many-file disk-fill attacks;
// the entry-count cap protects against inode exhaustion.
const (
	DefaultMaxTarFileBytes int64 = 100 << 20 // per single entry
	DefaultMaxTarBytes     int64 = 2 << 30   // cumulative across all entries
	DefaultMaxTarEntries   int   = 50_000    // total regular+directory entries
)

// ExtractTarball extracts a gzipped tar archive into destDir.
// maxBytes and maxEntries set cumulative caps; 0 for either means use
// DefaultMaxTarBytes / DefaultMaxTarEntries. Individual files are always
// capped to DefaultMaxTarFileBytes.
//
// destDir may already contain files (tarball updates extract over the
// existing tree, and a sandbox container can write into it), so every
// filesystem operation goes through os.Root: a symlink sitting in destDir
// can never redirect a write outside it. Only regular files and
// directories are extracted, and special permission bits (setuid, setgid,
// sticky) are dropped.
func ExtractTarball(file io.Reader, destDir string, maxBytes int64, maxEntries int) error {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxTarBytes
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxTarEntries
	}

	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer root.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	var entries int
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}

		entries++
		if entries > maxEntries {
			return fmt.Errorf("tar: archive exceeds entry cap (%d > %d)", entries, maxEntries)
		}

		// Security: prevent path traversal. Leading slashes are treated as
		// relative to destDir (as before); ".." escapes are skipped.
		rel, ok := safefs.LocalPath(hdr.Name)
		if !ok {
			log.Printf("[tar] Blocked path traversal attempt: %s", hdr.Name)
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			root.MkdirAll(rel, 0755)
		case tar.TypeReg:
			// Refuse before opening the file so a crafted archive can't fill disk
			// one entry at a time by summing just-under-per-file-cap entries.
			if totalBytes+hdr.Size > maxBytes {
				return fmt.Errorf("tar: archive exceeds cumulative byte cap (%d > %d)", totalBytes+hdr.Size, maxBytes)
			}

			if dir := filepath.Dir(rel); dir != "." {
				root.MkdirAll(dir, 0755)
			}
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, DefaultMaxTarFileBytes))
			if err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			totalBytes += n
			if totalBytes > maxBytes {
				return fmt.Errorf("tar: archive exceeds cumulative byte cap (%d > %d)", totalBytes, maxBytes)
			}
		default:
			// Reject symlinks, hard links, and device files
			log.Printf("[tar] Skipping non-regular entry type=%d: %s", hdr.Typeflag, hdr.Name)
			continue
		}
	}
	return nil
}

// Per-file cap for backup entries — backups may legitimately contain a
// multi-GB SQLite DB, so the per-entry cap is larger than for deploy tarballs.
const DefaultMaxBackupFileBytes int64 = 10 << 30 // 10 GiB per entry

// ExtractBackup extracts a tar.gz backup into the data directory.
// Validates paths to prevent path traversal. Applies the same
// cumulative/entry caps as ExtractTarball unless the caller overrides.
// Like ExtractTarball, all writes go through os.Root and special
// permission bits are dropped.
func ExtractBackup(file io.Reader, dataDir string, maxBytes int64, maxEntries int) error {
	if maxBytes <= 0 {
		// Backups are larger than deploy tarballs; use a roomier default.
		maxBytes = 50 << 30 // 50 GiB
	}
	if maxEntries <= 0 {
		maxEntries = 1_000_000
	}

	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return err
	}
	defer root.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	var entries int

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}

		entries++
		if entries > maxEntries {
			return fmt.Errorf("tar: backup exceeds entry cap (%d > %d)", entries, maxEntries)
		}

		// Security: validate path. Absolute paths and ".." escapes are skipped.
		if filepath.IsAbs(filepath.Clean(hdr.Name)) {
			continue
		}
		clean, ok := safefs.LocalPath(hdr.Name)
		if !ok {
			continue // skip path traversal attempts
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			root.MkdirAll(clean, 0755)
		case tar.TypeReg:
			if totalBytes+hdr.Size > maxBytes {
				return fmt.Errorf("tar: backup exceeds cumulative byte cap (%d > %d)", totalBytes+hdr.Size, maxBytes)
			}
			if dir := filepath.Dir(clean); dir != "." {
				root.MkdirAll(dir, 0755)
			}
			f, err := root.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode).Perm())
			if err != nil {
				return fmt.Errorf("create file %s: %w", clean, err)
			}
			n, err := io.Copy(f, io.LimitReader(tr, DefaultMaxBackupFileBytes))
			if err != nil {
				f.Close()
				return fmt.Errorf("write file %s: %w", clean, err)
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("write file %s: %w", clean, err)
			}
			totalBytes += n
			if totalBytes > maxBytes {
				return fmt.Errorf("tar: backup exceeds cumulative byte cap (%d > %d)", totalBytes, maxBytes)
			}
		}
	}
	return nil
}

// DeployTarball handles a tarball-based deployment.
func (svc *Service) DeployTarball(user *store.User, p TarballDeployParams) (*DeployResult, error) {
	if err := svc.checkDeployLimit(user.ID, user.MaxDeployments); err != nil {
		return nil, err
	}
	if err := svc.validateResourceOverrides(user, p.Memory, p.CPUs); err != nil {
		return nil, err
	}

	id, name, subdomain, err := svc.generateDeployIdentity(p.Name, "app-", "")
	if err != nil {
		return nil, err
	}

	codeDir := filepath.Join(svc.Cfg.DeploysDir, id)
	os.MkdirAll(codeDir, 0755)

	if err := ExtractTarball(p.File, codeDir, svc.Cfg.MaxTarballBytes, svc.Cfg.MaxTarballEntries); err != nil {
		os.RemoveAll(codeDir)
		return nil, ErrBadRequest("Failed to extract tarball: " + err.Error())
	}

	fw, err := detectFrameworkOrFail(codeDir)
	if err != nil {
		return nil, err
	}

	ttlHours := ParseTTL(p.TTL, user.DefaultTTLHours)
	userEnv := ensureEnv(p.EnvVars)
	buildEnvVars, envVars, err := svc.mergeEnvAndSecrets(user.ID, userEnv, p.Secrets)
	if err != nil {
		return nil, err
	}
	port := resolvePort(p.Port, fw.Port)
	expiresAt := computeExpiry(ttlHours)
	resolvedQuota := svc.ResolveNetworkQuota(p.NetworkQuota)

	svc.Store.CreateDeployment(&store.Deployment{
		ID:           id,
		UserID:       user.ID,
		Name:         name,
		Title:        p.Title,
		Description:  p.Description,
		Subdomain:    subdomain,
		Framework:    fw.Framework,
		Status:       "building",
		TTLHours:     ttlHours,
		EnvJSON:      marshalEnv(userEnv),
		ExpiresAt:    expiresAt,
		NetworkQuota: resolvedQuota,
		Memory:       p.Memory,
		CPUs:         p.CPUs,
	})
	svc.Store.UpdateDeploymentSecrets(id, p.Secrets)

	aci, err := svc.setupAccessControl(id, codeDir, subdomain, p.ProtectMode, p.ProtectUsername, p.ProtectPassword, p.ProtectApiKey, p.ProtectUsers)
	if err != nil {
		return nil, err
	}

	svc.buildAndStart(buildStartParams{
		ID: id, UserID: user.ID, UserName: user.Name,
		CodeDir: codeDir, Subdomain: subdomain,
		Memory: p.Memory, CPUs: p.CPUs, NetworkQuota: resolvedQuota,
		LogPrefix: "deploy", FW: fwInfo(fw), Port: port,
		BuildEnvVars: buildEnvVars, EnvVars: envVars, AC: aci,
	})

	var accessMode, apiKey string
	if aci != nil {
		accessMode = aci.Mode
		apiKey = aci.ResultKey
	}
	return &DeployResult{
		ID: id, Name: name, Title: p.Title, Description: p.Description,
		Subdomain: subdomain, Framework: fw.Framework, Language: fw.Language,
		Status: "building", URL: svc.deployURL(subdomain),
		ExpiresAt: expiresAt, AccessMode: accessMode, ApiKey: apiKey,
	}, nil
}

// UpdateTarball handles a tarball-based update.
func (svc *Service) UpdateTarball(user *store.User, p TarballUpdateParams) (*UpdateResult, error) {
	deploy, err := svc.updateOwnerGuard(p.DeployID, user)
	if err != nil {
		return nil, err
	}
	if err := svc.validateResourceOverrides(user, p.Memory, p.CPUs); err != nil {
		return nil, err
	}

	codeDir := filepath.Join(svc.Cfg.DeploysDir, deploy.ID)
	if err := ExtractTarball(p.File, codeDir, svc.Cfg.MaxTarballBytes, svc.Cfg.MaxTarballEntries); err != nil {
		return nil, ErrBadRequest("Failed to extract: " + err.Error())
	}

	// Update stored secrets if provided
	if len(p.Secrets) > 0 {
		svc.Store.UpdateDeploymentSecrets(deploy.ID, p.Secrets)
		deploy.SecretsJSON = marshalSecrets(p.Secrets)
	}

	return svc.detectAndRebuild(deploy, user.Name, p.EnvVars, p.Port, p.Memory, p.CPUs, p.NetworkQuota, "update")
}

// RebuildAll rebuilds all non-destroyed deployments from source code on disk.
// Used after backup restore when containers don't survive.
func (svc *Service) RebuildAll() int {
	deploys, err := svc.Store.ListDeployments("")
	if err != nil {
		log.Printf("[restore] Failed to list deployments: %v", err)
		return 0
	}

	rebuilding := 0
	for _, d := range deploys {
		if d.Status == "destroyed" {
			continue
		}
		if svc.RebuildOne(d.ID, "restore") {
			rebuilding++
		}
	}
	return rebuilding
}

// RebuildOne synchronously prepares one deployment for rebuild and spawns
// the build/start in a goroutine, returning true when rebuild is in
// flight. logTag prefixes log lines (e.g. "restore", "deploy-restore")
// so the same code path is recognisable in the operator's log.
//
// Returns false (without erroring) when the source tree is missing or
// the framework can't be detected — both terminal states get marked
// "failed" in the deployments row.
func (svc *Service) RebuildOne(deployID, logTag string) bool {
	d, _ := svc.Store.GetDeployment(deployID)
	if d == nil {
		log.Printf("[%s] No deployment row for %s", logTag, deployID)
		return false
	}

	codeDir := filepath.Join(svc.Cfg.DeploysDir, d.ID)
	if _, err := os.Stat(codeDir); os.IsNotExist(err) {
		log.Printf("[%s] No source for %s, marking as failed", logTag, d.Subdomain)
		svc.Store.UpdateDeploymentStatus(d.ID, "failed")
		return false
	}

	fw := framework.DetectWithOverrides(codeDir)
	if fw == nil {
		log.Printf("[%s] Cannot detect framework for %s, marking as failed", logTag, d.Subdomain)
		svc.Store.UpdateDeploymentStatus(d.ID, "failed")
		return false
	}

	userEnv := map[string]string{}
	if d.EnvJSON != "" && d.EnvJSON != "{}" {
		json.Unmarshal([]byte(d.EnvJSON), &userEnv)
	}

	svc.Runtime.Destroy(d.ID)
	svc.Store.UpdateDeploymentStatus(d.ID, "building")

	go func(deploy store.Deployment, fw *framework.FrameworkInfo, env map[string]string) {
		ac := AccessControlFromDeployment(&deploy)
		result, err := svc.Runtime.Deploy(runtime.DeployOpts{
			ID:           deploy.ID,
			UserID:       deploy.UserID,
			CodeDir:      filepath.Join(svc.Cfg.DeploysDir, deploy.ID),
			Framework:    fw.Framework,
			Language:     fw.Language,
			Port:         fw.Port,
			Image:        fw.Image,
			RunImage:     fw.RunImage,
			BuildCmd:     fw.BuildCmd,
			StartCmd:     fw.StartCmd,
			InstallCmd:   fw.InstallCmd,
			CacheDir:     fw.CacheDir,
			FrameworkEnv: fw.Env,
			UserEnv:      env,
			NetworkQuota: deploy.NetworkQuota,
			Memory:       deploy.Memory,
			CPUs:         deploy.CPUs,
		})
		if err != nil {
			log.Printf("[%s] Rebuild failed for %s: %v", logTag, deploy.Subdomain, err)
			svc.Store.UpdateDeploymentStatus(deploy.ID, "failed")
			return
		}
		svc.Store.UpdateDeploymentRunning(deploy.ID, result.InstanceID, result.Endpoint.Port)
		svc.Proxy.AddRoute(deploy.Subdomain, result.Endpoint.Port, ac)
		log.Printf("[%s] Rebuilt %s on port %d", logTag, deploy.Subdomain, result.Endpoint.Port)
	}(*d, fw, userEnv)

	return true
}
