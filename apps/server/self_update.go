package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const githubRepo = "AmirSoleimani/openberth"

// releaseSigningPubKey is the ed25519 public key that signs release
// artifacts. Hex-encoded (64 chars = 32 bytes). The release CI signs
// each binary with the matching private key (stored as a GitHub Actions
// secret — see docs/signing.md) and publishes <artifact>.sig alongside.
//
// Rotation procedure: generate a new keypair, replace this constant,
// update the secret, ship a release signed with the new key, announce
// the rotation. Clients that already trust the old key need to upgrade
// to a binary carrying the new one before the private key is retired.
var releaseSigningPubKey = "ffd5a9dc2b0e8b4390bc98a0d0b99f4c325871f6ce7ed13514d01e9f0af0a362"

func selfUpdate(args []string) {
	checkOnly := false
	allowDowngrade := false
	targetVersion := ""

	for i, a := range args {
		switch a {
		case "--check":
			checkOnly = true
		case "--allow-downgrade":
			allowDowngrade = true
		case "--version":
			if i+1 < len(args) {
				targetVersion = args[i+1]
			}
		}
	}

	fmt.Printf("Current version: %s\n", version)

	if targetVersion == "" {
		// Fetch latest release from GitHub API
		latest, err := fetchLatestVersion()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to check for updates: %v\n", err)
			os.Exit(1)
		}
		targetVersion = latest
	}

	fmt.Printf("Latest version:  %s\n", targetVersion)

	// Normalize for comparison (strip 'v' prefix)
	current := strings.TrimPrefix(version, "v")
	target := strings.TrimPrefix(targetVersion, "v")

	if current == target {
		fmt.Println("Already up to date.")
		return
	}

	// Refuse to go backwards unless asked to: every old release is validly
	// signed, so without this check anyone able to point "latest" (or a
	// tag) at an older build could roll a server back to a version with
	// known vulnerabilities.
	if cmp, ok := compareVersions(target, current); ok && cmp < 0 && !allowDowngrade {
		if checkOnly {
			fmt.Println("This build is newer than the selected release; nothing to update.")
			return
		}
		fmt.Fprintf(os.Stderr, "Refusing to downgrade from %s to %s. Re-run with --allow-downgrade if this is intended.\n", version, targetVersion)
		os.Exit(1)
	}

	if checkOnly {
		fmt.Printf("\nUpdate available: %s → %s\n", version, targetVersion)
		fmt.Println("Run 'sudo berth-server update' to install.")
		return
	}

	// Check we can write to our own binary
	exePath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot determine binary path: %v\n", err)
		os.Exit(1)
	}

	// Download new binary
	arch := runtime.GOARCH
	filename := fmt.Sprintf("berth-server-linux-%s", arch)
	url := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", githubRepo, targetVersion, filename)
	sigURL := url + ".sig"

	fmt.Printf("Downloading %s...\n", filename)

	if err := installRelease(url, sigURL, exePath); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Updated to %s\n", targetVersion)

	// Restart systemd service if running under it
	if isSystemdService() {
		fmt.Println("Restarting openberth service...")
		if err := exec.Command("systemctl", "restart", "openberth").Run(); err != nil {
			fmt.Printf("Warning: could not restart service: %v\n", err)
			fmt.Println("Restart manually: sudo systemctl restart openberth")
		} else {
			fmt.Println("Service restarted")
		}
	}
}

func fetchLatestVersion() (string, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", githubRepo)
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub API returned %d", resp.StatusCode)
	}

	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", err
	}

	if release.TagName == "" {
		return "", fmt.Errorf("no releases found")
	}

	return release.TagName, nil
}

func isSystemdService() bool {
	// Check if we're running under systemd by looking for INVOCATION_ID env
	// or checking if the openberth service exists
	if os.Getenv("INVOCATION_ID") != "" {
		return true
	}
	err := exec.Command("systemctl", "is-active", "--quiet", "openberth").Run()
	return err == nil
}

// maxReleaseBinaryBytes bounds how much a release download may occupy in
// memory (release binaries are a few tens of MB). A variable so tests can
// lower it.
var maxReleaseBinaryBytes int64 = 512 << 20

// installRelease downloads the binary and its signature into memory
// (bounded), verifies the signature over exactly those bytes, then writes
// the same bytes to a new file next to exePath and atomically renames it
// into place. Nothing on disk is read back after verification, so there is
// no window to swap the file, and staging on the binary's own filesystem
// keeps the rename atomic. On any error exePath is left untouched.
func installRelease(binURL, sigURL, exePath string) error {
	bin, err := downloadBytes(binURL, maxReleaseBinaryBytes)
	if err != nil {
		return fmt.Errorf("download failed: %w (check version tag exists)", err)
	}
	fmt.Printf("Downloaded %.1f MB\n", float64(len(bin))/1024/1024)

	// The release process publishes a .sig file alongside each binary (raw
	// 64-byte Ed25519 signature over the file bytes). Without a configured
	// public key or a matching signature, refuse to proceed — self-update
	// runs as root and a swapped binary grants host-wide RCE.
	sig, err := downloadBytes(sigURL, 1024)
	if err != nil {
		return fmt.Errorf("failed to download signature (%s): %w", sigURL, err)
	}
	if err := verifyReleaseSignatureBytes(bin, sig); err != nil {
		return fmt.Errorf("signature verification failed: %w; refusing to install unverified binary (see docs/signing.md)", err)
	}
	fmt.Println("Signature verified.")

	if err := replaceExecutable(exePath, bin); err != nil {
		return fmt.Errorf("failed to install binary (try with sudo): %w", err)
	}
	return nil
}

// downloadBytes fetches url into memory, failing if it exceeds max bytes.
func downloadBytes(url string, max int64) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("download larger than %d bytes", max)
	}
	return data, nil
}

// replaceExecutable atomically replaces exePath with data: write to a new
// exclusive temp file in the same directory, fsync, chmod 0755, rename.
func replaceExecutable(exePath string, data []byte) error {
	dir := filepath.Dir(exePath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(exePath)+".new-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		return err
	}
	return os.Rename(tmpPath, exePath)
}

// compareVersions compares two release versions of the form
// [v]MAJOR.MINOR.PATCH[-pre]. It reports ok=false when either is not such a
// version (e.g. a "dev" build), in which case no ordering is enforced.
// Pre-release suffixes sort before the plain release.
func compareVersions(a, b string) (int, bool) {
	pa, prea, okA := parseVersion(a)
	pb, preb, okB := parseVersion(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case prea == preb:
		return 0, true
	case prea == "":
		return 1, true
	case preb == "":
		return -1, true
	}
	return comparePrerelease(prea, preb), true
}

// comparePrerelease orders dot-separated pre-release identifiers as semver
// does: numeric identifiers numerically, others lexically, numeric before
// alphanumeric, and a shorter list first when all shared ones are equal.
func comparePrerelease(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		switch {
		case errA == nil && errB == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case errA == nil:
			return -1
		case errB == nil:
			return 1
		case pa[i] != pb[i]:
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

func parseVersion(v string) ([3]int, string, bool) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	pre := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		pre = v[i+1:]
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, "", false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, "", false
		}
		out[i] = n
	}
	return out, pre, true
}

// verifyReleaseSignatureBytes checks that sig is a valid Ed25519 signature
// over bin, signed by releaseSigningPubKey.
func verifyReleaseSignatureBytes(bin, sig []byte) error {
	if releaseSigningPubKey == "" {
		return errors.New("release signing public key is not configured in this build; this binary cannot verify updates (see docs/signing.md)")
	}
	pub, err := hex.DecodeString(releaseSigningPubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("malformed release signing public key (want %d-byte hex)", ed25519.PublicKeySize)
	}
	sig = stripTrailingNewline(sig)
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("signature wrong size (got %d, want %d)", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), bin, sig) {
		return errors.New("ed25519 verification failed (tampered binary or wrong key)")
	}
	return nil
}

func stripTrailingNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
