package datastore

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/xid"
	_ "modernc.org/sqlite"

	"github.com/AmirSoleimani/openberth/apps/server/internal/safefs"
)

const (
	maxDocSize          = 100 * 1024 // 100 KB
	maxDocsPerCollection = 10_000
	maxCollections       = 100
	maxDBSize            = 50 * 1024 * 1024 // 50 MB
)

type Document struct {
	ID         string          `json:"id"`
	Collection string          `json:"collection"`
	Data       json.RawMessage `json:"data"`
	CreatedAt  string          `json:"createdAt"`
	UpdatedAt  string          `json:"updatedAt"`
}

type CollectionInfo struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Manager owns the per-deployment document stores behind the /_data API.
//
// Each store lives at <storeDir>/<deploymentID>/store.db, a directory only
// the daemon can write. Earlier releases kept it at
// <persistDir>/<deploymentID>/store.db — inside the deployment's /data bind
// mount — where tenant code could replace it (or its -wal/-shm files) with a
// symlink and make the root daemon open another tenant's store or create
// files anywhere on the host. Legacy stores are copied over on first use
// (see migrateLegacy); the legacy file itself is left untouched.
type Manager struct {
	persistDir string // legacy location, read once for migration
	storeDir   string // current location
	mu         sync.Mutex
	dbs        map[string]*sql.DB
}

// NewManager returns a Manager storing databases under storeDir and
// migrating legacy databases from persistDir on first access.
func NewManager(persistDir, storeDir string) *Manager {
	return &Manager{
		persistDir: persistDir,
		storeDir:   storeDir,
		dbs:        make(map[string]*sql.DB),
	}
}

// maxLegacyStoreBytes bounds how much the one-time migration copies from a
// legacy store file (the API itself caps stores at maxDBSize).
const maxLegacyStoreBytes = 1 << 30

// validDeploymentID rejects IDs that could escape the store directory.
// Deployment IDs are xids; this is a defensive check, not a format check.
func validDeploymentID(id string) bool {
	return id != "" && filepath.IsLocal(id) && !strings.ContainsAny(id, `/\`)
}

// StoreDir returns the directory holding the store for deploymentID.
func (m *Manager) StoreDir(deploymentID string) string {
	return filepath.Join(m.storeDir, deploymentID)
}

func (m *Manager) dbPath(deploymentID string) string {
	return filepath.Join(m.storeDir, deploymentID, "store.db")
}

func (m *Manager) getDB(deploymentID string) (*sql.DB, error) {
	if !validDeploymentID(deploymentID) {
		return nil, fmt.Errorf("invalid deployment id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if db, ok := m.dbs[deploymentID]; ok {
		return db, nil
	}

	dir := m.StoreDir(deploymentID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	if err := m.migrateLegacy(deploymentID, dir); err != nil {
		return nil, fmt.Errorf("migrate legacy store: %w", err)
	}

	dbPath := filepath.Join(dir, "store.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS documents (
			id TEXT PRIMARY KEY,
			collection TEXT NOT NULL,
			data JSON NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);
		CREATE INDEX IF NOT EXISTS idx_collection ON documents(collection, created_at);
	`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	m.dbs[deploymentID] = db
	return db, nil
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, db := range m.dbs {
		db.Close()
	}
	m.dbs = make(map[string]*sql.DB)
}

// CloseAll closes all cached database connections, flushing WAL data.
// After this call, connections will be lazily reopened on next access.
// Use before backup to ensure WAL data is flushed to main files.
func (m *Manager) CloseAll() {
	m.Close()
}

// DeleteDB closes and removes the store for deploymentID. The legacy copy
// (if any) lives in the persist dir, which the caller removes as a whole.
func (m *Manager) DeleteDB(deploymentID string) error {
	if !validDeploymentID(deploymentID) {
		return fmt.Errorf("invalid deployment id")
	}
	m.mu.Lock()
	if db, ok := m.dbs[deploymentID]; ok {
		db.Close()
		delete(m.dbs, deploymentID)
	}
	m.mu.Unlock()

	return os.RemoveAll(m.StoreDir(deploymentID))
}

// migrateLegacy copies a pre-relocation store (<persistDir>/<id>/store.db and
// its WAL) into dir, once, before the store is first opened. The legacy
// directory is tenant-writable, so files are opened through os.Root, must be
// regular files, and are copied rather than opened in place; anything else
// (a planted symlink or FIFO) is ignored. The legacy file is never modified
// or deleted.
func (m *Manager) migrateLegacy(deploymentID, dir string) error {
	newPath := filepath.Join(dir, "store.db")
	if _, err := os.Lstat(newPath); err == nil {
		return nil // already migrated, or created by this release
	}
	root, err := os.OpenRoot(filepath.Join(m.persistDir, deploymentID))
	if err != nil {
		return nil // no persist dir: nothing to migrate
	}
	defer root.Close()
	fi, err := root.Lstat("store.db")
	if err != nil {
		return nil // no legacy store
	}
	if !fi.Mode().IsRegular() {
		log.Printf("[datastore] %s: ignoring legacy store.db that is not a regular file (%s)", deploymentID, fi.Mode().Type())
		return nil
	}

	// The WAL may hold committed transactions that were never checkpointed,
	// so copy it alongside the main file. It is placed first: store.db is
	// the "migrated" marker, so it must be the last file to appear.
	if wfi, err := root.Lstat("store.db-wal"); err == nil && wfi.Mode().IsRegular() {
		if err := copyLegacyFile(root, "store.db-wal", newPath+"-wal"); err != nil {
			os.Remove(newPath + "-wal")
			return err
		}
	}
	if err := copyLegacyFile(root, "store.db", newPath); err != nil {
		os.Remove(newPath + "-wal")
		return err
	}
	log.Printf("[datastore] %s: migrated /_data store out of the persist dir", deploymentID)
	return nil
}

// copyLegacyFile copies a regular file from the tenant-writable legacy dir
// to dst via a temp file and an atomic rename.
func copyLegacyFile(root *os.Root, name, dst string) error {
	src, info, err := safefs.OpenRegular(root, name)
	if err != nil {
		return err
	}
	defer src.Close()
	if info.Size() > maxLegacyStoreBytes {
		return fmt.Errorf("%s is too large to migrate (%d bytes)", name, info.Size())
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".migrate-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, io.LimitReader(src, maxLegacyStoreBytes)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func (m *Manager) checkDBSize(deploymentID string) error {
	if !validDeploymentID(deploymentID) {
		return fmt.Errorf("invalid deployment id")
	}
	dbPath := m.dbPath(deploymentID)
	info, err := os.Stat(dbPath)
	if err != nil {
		return nil // file doesn't exist yet, that's fine
	}
	if info.Size() > maxDBSize {
		return fmt.Errorf("database size limit exceeded (max %d MB)", maxDBSize/(1024*1024))
	}
	return nil
}

func (m *Manager) ListCollections(deployID string) ([]CollectionInfo, error) {
	db, err := m.getDB(deployID)
	if err != nil {
		return nil, err
	}

	rows, err := db.Query("SELECT collection, COUNT(*) FROM documents GROUP BY collection ORDER BY collection")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var collections []CollectionInfo
	for rows.Next() {
		var c CollectionInfo
		if err := rows.Scan(&c.Name, &c.Count); err != nil {
			return nil, err
		}
		collections = append(collections, c)
	}
	return collections, nil
}

func (m *Manager) CreateDocument(deployID, collection string, data json.RawMessage) (*Document, error) {
	if len(data) > maxDocSize {
		return nil, fmt.Errorf("document too large (max %d KB)", maxDocSize/1024)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid JSON data")
	}
	if err := m.checkDBSize(deployID); err != nil {
		return nil, err
	}

	db, err := m.getDB(deployID)
	if err != nil {
		return nil, err
	}

	// Check collection count limit
	var collCount int
	db.QueryRow("SELECT COUNT(DISTINCT collection) FROM documents").Scan(&collCount)

	// Check if this is a new collection
	var existsInCollection int
	db.QueryRow("SELECT COUNT(*) FROM documents WHERE collection = ? LIMIT 1", collection).Scan(&existsInCollection)
	if existsInCollection == 0 && collCount >= maxCollections {
		return nil, fmt.Errorf("collection limit exceeded (max %d)", maxCollections)
	}

	// Check docs per collection limit
	var docCount int
	db.QueryRow("SELECT COUNT(*) FROM documents WHERE collection = ?", collection).Scan(&docCount)
	if docCount >= maxDocsPerCollection {
		return nil, fmt.Errorf("document limit per collection exceeded (max %d)", maxDocsPerCollection)
	}

	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	doc := &Document{
		ID:         xid.New().String(),
		Collection: collection,
		Data:       data,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	_, err = db.Exec(
		"INSERT INTO documents (id, collection, data, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		doc.ID, doc.Collection, string(doc.Data), doc.CreatedAt, doc.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	return doc, nil
}

func (m *Manager) ListDocuments(deployID, collection string, limit, offset int) ([]Document, int, error) {
	db, err := m.getDB(deployID)
	if err != nil {
		return nil, 0, err
	}

	var total int
	db.QueryRow("SELECT COUNT(*) FROM documents WHERE collection = ?", collection).Scan(&total)

	if limit <= 0 || limit > 100 {
		limit = 100
	}

	rows, err := db.Query(
		"SELECT id, collection, data, created_at, updated_at FROM documents WHERE collection = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
		collection, limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var docs []Document
	for rows.Next() {
		var d Document
		var data string
		if err := rows.Scan(&d.ID, &d.Collection, &data, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, 0, err
		}
		d.Data = json.RawMessage(data)
		docs = append(docs, d)
	}
	return docs, total, nil
}

func (m *Manager) GetDocument(deployID, collection, docID string) (*Document, error) {
	db, err := m.getDB(deployID)
	if err != nil {
		return nil, err
	}

	var d Document
	var data string
	err = db.QueryRow(
		"SELECT id, collection, data, created_at, updated_at FROM documents WHERE id = ? AND collection = ?",
		docID, collection,
	).Scan(&d.ID, &d.Collection, &data, &d.CreatedAt, &d.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.Data = json.RawMessage(data)
	return &d, nil
}

func (m *Manager) UpdateDocument(deployID, collection, docID string, data json.RawMessage) (*Document, error) {
	if len(data) > maxDocSize {
		return nil, fmt.Errorf("document too large (max %d KB)", maxDocSize/1024)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid JSON data")
	}

	db, err := m.getDB(deployID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	res, err := db.Exec(
		"UPDATE documents SET data = ?, updated_at = ? WHERE id = ? AND collection = ?",
		string(data), now, docID, collection,
	)
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, nil
	}

	return m.GetDocument(deployID, collection, docID)
}

func (m *Manager) DeleteDocument(deployID, collection, docID string) error {
	db, err := m.getDB(deployID)
	if err != nil {
		return err
	}

	res, err := db.Exec("DELETE FROM documents WHERE id = ? AND collection = ?", docID, collection)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("not found")
	}
	return nil
}

func (m *Manager) DeleteCollection(deployID, collection string) (int64, error) {
	db, err := m.getDB(deployID)
	if err != nil {
		return 0, err
	}

	res, err := db.Exec("DELETE FROM documents WHERE collection = ?", collection)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
