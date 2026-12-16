package framework

import (
	"io/fs"
	"os"

	"github.com/AmirSoleimani/openberth/apps/server/internal/safefs"
)

// maxProjectFileBytes caps how much of a project manifest (package.json,
// go.mod, requirements.txt, .berth.json, ...) detection will read. Real
// manifests are a few KB; the cap stops a sandbox that points a manifest at
// something huge from exhausting server memory.
const maxProjectFileBytes = 8 << 20

// readProjectFile reads a regular file inside projectDir. Sandbox code
// directories are writable by tenant code, so symlinks that leave projectDir
// are refused and non-regular files (FIFOs, devices) are never read.
func readProjectFile(projectDir, name string) ([]byte, error) {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return safefs.ReadFileLimited(root, name, maxProjectFileBytes)
}

// projectFileExists reports whether name is a regular file inside projectDir.
func projectFileExists(projectDir, name string) bool {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return false
	}
	defer root.Close()
	return safefs.RegularFileExists(root, name)
}

// ProjectFileExists is the exported form of projectFileExists for callers in
// other packages (e.g. install-command detection in the service layer).
func ProjectFileExists(projectDir, name string) bool {
	return projectFileExists(projectDir, name)
}

// projectSubdirs lists the names of directories directly inside projectDir.
func projectSubdirs(projectDir string) []string {
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs
}
