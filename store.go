package cloudnet

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Register the SQLite database/sql driver.
)

// ErrNotFound indicates that no stored record matches the requested identity.
var ErrNotFound = errors.New("cloudnet: record not found")

// ErrConflict indicates that the reviewed state differs from the current state.
var ErrConflict = errors.New("cloudnet: conflicting record")

// Store is a single-host SQLite repository. Network calls never run inside its transactions.
type Store struct {
	db        *sql.DB
	locks     string
	temporary bool
}

const schema = `
CREATE TABLE IF NOT EXISTS snapshots (
 seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, at INTEGER NOT NULL, digest TEXT NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS snapshots_at ON snapshots(at, seq);
CREATE TABLE IF NOT EXISTS snapshot_assignment_cutoffs (
 snapshot_seq INTEGER PRIMARY KEY REFERENCES snapshots(seq), max_assignment_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_observations (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, resource_key TEXT NOT NULL,
 observed_at INTEGER NOT NULL, status TEXT NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS runtime_observations_time ON runtime_observations(observed_at DESC,id);
CREATE TABLE IF NOT EXISTS observations (
 ref TEXT NOT NULL, snapshot_seq INTEGER NOT NULL REFERENCES snapshots(seq), data BLOB NOT NULL,
 PRIMARY KEY(ref,snapshot_seq)
);
CREATE TABLE IF NOT EXISTS coverage (
 provider TEXT NOT NULL, cloud_partition TEXT NOT NULL DEFAULT '', account TEXT NOT NULL, project TEXT NOT NULL DEFAULT '', region TEXT NOT NULL, zone TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, snapshot_seq INTEGER NOT NULL REFERENCES snapshots(seq),
 status TEXT NOT NULL, PRIMARY KEY(provider,cloud_partition,account,project,region,zone,kind,snapshot_seq)
);
CREATE TABLE IF NOT EXISTS assignments (
 seq INTEGER PRIMARY KEY, ref TEXT NOT NULL, at INTEGER NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS assignments_at ON assignments(ref,at,seq);
CREATE TABLE IF NOT EXISTS plans (id TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS restored_plans (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS restored_workflows (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS workflows (id TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS workflow_runs (workflow_id TEXT PRIMARY KEY REFERENCES workflows(id), data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, plan_id TEXT UNIQUE NOT NULL REFERENCES plans(id), data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS resource_locks (ref TEXT PRIMARY KEY, receipt_id TEXT NOT NULL REFERENCES receipts(id));
CREATE TABLE IF NOT EXISTS receipt_events (seq INTEGER PRIMARY KEY, receipt_id TEXT NOT NULL REFERENCES receipts(id), data BLOB NOT NULL);
`

// Open creates or opens a local SQLite inventory and migrates supported schemas atomically.
func Open(path string) (*Store, error) {
	return openStore(context.Background(), path)
}

func openStore(ctx context.Context, path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("cloudnet: empty database path")
	}
	s := &Store{}
	// A private temporary database exercises identical WAL, locking, and backup semantics.
	if path == ":memory:" {
		dir, err := os.MkdirTemp("", "cloudnet-state-*")
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "state.db")
		s.temporary = true
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s.locks = abs + ".locks"
	ok := false
	defer func() {
		if !ok {
			if s.db != nil {
				_ = s.db.Close()
			}
			if s.temporary {
				_ = os.RemoveAll(filepath.Dir(abs))
			}
		}
	}()
	if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.locks, 0700); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	for _, v := range []string{"busy_timeout(5000)", "foreign_keys(ON)", "synchronous(FULL)"} {
		q.Add("_pragma", v)
	}
	q.Set("_txlock", "immediate")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	s.db = db
	db.SetMaxOpenConns(4)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := migrateDatabase(ctx, db); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// Close releases the database and removes any temporary state created by Open.
func (s *Store) Close() error {
	err := s.db.Close()
	if s.temporary {
		err = errors.Join(err, os.RemoveAll(filepath.Dir(s.locks)))
	}
	return err
}

func digestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func decodeDocument(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(out)
}

func validScope(ref ResourceRef) bool {
	hasOwner := strings.TrimSpace(ref.Account) != "" || ref.Provider != "aliyun" && strings.TrimSpace(ref.Project) != ""
	return strings.TrimSpace(ref.Provider) != "" && hasOwner && strings.TrimSpace(ref.Kind) != ""
}

func requireRef(ref ResourceRef) error {
	if !validScope(ref) || strings.TrimSpace(ref.ID) == "" {
		return errors.New("cloudnet: resource requires provider, account or project, kind and ID")
	}
	return nil
}

func found(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func coverageProvider(c Coverage) string { return cmp.Or(c.Provider, "aliyun") }

func canonicalSnapshot(s Snapshot) (Snapshot, error) {
	if s.At.IsZero() {
		return s, errors.New("cloudnet: snapshot observation timestamp is required")
	}
	s.At = s.At.UTC()
	resources := map[ResourceRef][]byte{}
	for _, r := range s.Resources {
		if err := requireRef(r.Ref); err != nil {
			return s, err
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return s, err
		}
		if prior, ok := resources[r.Ref]; ok && !bytes.Equal(prior, raw) {
			return s, fmt.Errorf("%w: different observations for %s", ErrConflict, r.Ref.ID)
		}
		resources[r.Ref] = raw
	}
	s.Resources = slices.Clone(s.Resources)
	slices.SortFunc(s.Resources, func(a, b Resource) int { return strings.Compare(a.Ref.Key(), b.Ref.Key()) })
	s.Resources = slices.CompactFunc(s.Resources, func(a, b Resource) bool { return a.Ref == b.Ref })
	if len(s.Resources) == 0 {
		s.Resources = []Resource{}
	}
	for _, edge := range s.Relations {
		if err := requireRef(edge.From); err != nil {
			return s, err
		}
		if err := requireRef(edge.To); err != nil {
			return s, err
		}
		if strings.TrimSpace(edge.Kind) == "" {
			return s, errors.New("cloudnet: relationship kind is required")
		}
	}
	s.Relations = slices.Clone(s.Relations)
	slices.SortFunc(s.Relations, func(a, b Relation) int {
		return cmp.Or(strings.Compare(a.From.Key(), b.From.Key()), strings.Compare(a.To.Key(), b.To.Key()), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Source, b.Source))
	})
	s.Relations = slices.Compact(s.Relations)
	if len(s.Relations) == 0 {
		s.Relations = []Relation{}
	}
	s.Coverage = slices.Clone(s.Coverage)
	for i, c := range s.Coverage {
		ref := c.resourceScope()
		if !validScope(ref) || strings.TrimSpace(c.Status) == "" {
			return s, errors.New("cloudnet: coverage requires a provider, account or project, kind and status")
		}
		s.Coverage[i].Provider = coverageProvider(c)
	}
	scope := func(a, b Coverage) int {
		return strings.Compare(a.resourceScope().Key(), b.resourceScope().Key())
	}
	slices.SortFunc(s.Coverage, scope)
	for i := 1; i < len(s.Coverage); i++ {
		a, b := s.Coverage[i-1], s.Coverage[i]
		if scope(a, b) == 0 && a != b {
			return s, fmt.Errorf("%w: conflicting coverage for %s", ErrConflict, b.Kind)
		}
	}
	s.Coverage = slices.Compact(s.Coverage)
	if len(s.Coverage) == 0 {
		s.Coverage = []Coverage{}
	}
	return s, nil
}

// SaveSnapshot atomically publishes a batch. Reusing an ID requires identical evidence.
func (s *Store) SaveSnapshot(ctx context.Context, snap Snapshot) (snapshotID string, retErr error) {
	snap, err := canonicalSnapshot(snap)
	if err != nil {
		return "", err
	}
	id := snap.ID
	snap.ID = ""
	b, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	if err := validatePublicSnapshot(b); err != nil {
		return "", err
	}
	digest := digestBytes(b)
	if id == "" {
		id = digest
	}
	snap.ID = id
	b, err = json.Marshal(snap)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer rollback(tx, &retErr)
	exists, err := storedSnapshot(ctx, tx, id, digest)
	if err != nil {
		return "", err
	}
	if exists {
		return id, nil
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO snapshots(id,at,digest,data) VALUES(?,?,?,?)", id, snap.At.UnixNano(), digest, b)
	if err != nil {
		return "", err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO snapshot_assignment_cutoffs SELECT ?, COALESCE(MAX(seq),0) FROM assignments`, seq); err != nil {
		return "", err
	}
	if err := indexInventory(ctx, tx, seq, snap); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// Snapshot loads a fixed inventory batch, or the latest batch when id is empty.
func (s *Store) Snapshot(ctx context.Context, id string) (Snapshot, error) {
	var b []byte
	var err error
	if id == "" {
		err = s.db.QueryRowContext(ctx, "SELECT data FROM snapshots ORDER BY at DESC,seq DESC LIMIT 1").Scan(&b)
	} else {
		err = s.db.QueryRowContext(ctx, "SELECT data FROM snapshots WHERE id=?", id).Scan(&b)
	}
	if err != nil {
		return Snapshot{}, found(err)
	}
	var snap Snapshot
	err = decodeDocument(b, &snap)
	return snap, err
}

// SnapshotInfo identifies a batch without loading its resources.
type SnapshotInfo struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

// ListSnapshots lists published inventory batches in reverse observation order.
func (s *Store) ListSnapshots(ctx context.Context) ([]SnapshotInfo, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,at FROM snapshots ORDER BY at DESC,seq DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SnapshotInfo{}
	for rows.Next() {
		var item SnapshotInfo
		var at int64
		if err := rows.Scan(&item.ID, &at); err != nil {
			return nil, err
		}
		item.At = time.Unix(0, at).UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func migrateDatabase(ctx context.Context, db *sql.DB) (retErr error) {
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx, &retErr)
	var version int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 5 {
		return fmt.Errorf("cloudnet: database schema %d is newer than supported schema 5", version)
	}
	if version == 1 || version == 2 {
		if _, err = tx.ExecContext(ctx, "ALTER TABLE coverage RENAME TO old_coverage"); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	if version == 1 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO coverage(provider, account,region,kind,snapshot_seq,status) SELECT 'aliyun',account,region,kind,snapshot_seq,status FROM old_coverage; DROP TABLE old_coverage`); err != nil {
			return err
		}
	}
	if version == 2 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO coverage(provider,account,region,kind,snapshot_seq,status) SELECT provider,account,region,kind,snapshot_seq,status FROM old_coverage; DROP TABLE old_coverage`); err != nil {
			return err
		}
	}
	// Older databases did not track a registration watermark. Preserve their
	// observable history at upgrade and fence all subsequent assignments.
	if version < 5 {
		if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO snapshot_assignment_cutoffs SELECT seq,(SELECT COALESCE(MAX(seq),0) FROM assignments) FROM snapshots`); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "PRAGMA user_version=5"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return nil
}

// An explicit commit ends the transaction before this deferred cleanup.
func rollback(tx *sql.Tx, result *error) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		*result = errors.Join(*result, err)
	}
}

func storedSnapshot(ctx context.Context, tx *sql.Tx, id, digest string) (bool, error) {
	var prior string
	err := tx.QueryRowContext(ctx, "SELECT digest FROM snapshots WHERE id=?", id).Scan(&prior)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	case prior == digest:
		return true, nil
	default:
		return true, checkLegacyDigest(ctx, tx, id, digest)
	}
}

// Older snapshots stored collection order and implicit Aliyun coverage scopes.
func checkLegacyDigest(ctx context.Context, tx *sql.Tx, id, digest string) error {
	var oldData []byte
	if err := tx.QueryRowContext(ctx, "SELECT data FROM snapshots WHERE id=?", id).Scan(&oldData); err != nil {
		return err
	}
	var old Snapshot
	if err := decodeDocument(oldData, &old); err != nil {
		return err
	}
	old, err := canonicalSnapshot(old)
	if err != nil {
		return err
	}
	old.ID = ""
	canonical, err := json.Marshal(old)
	if err != nil {
		return err
	}
	if digestBytes(canonical) != digest {
		return fmt.Errorf("%w: snapshot ID already has different evidence", ErrConflict)
	}
	return nil
}

func indexInventory(ctx context.Context, tx *sql.Tx, seq int64, snap Snapshot) error {
	for _, r := range snap.Resources {
		if err := requireRef(r.Ref); err != nil {
			return err
		}
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO observations(ref,snapshot_seq,data) VALUES(?,?,?)", r.Ref.Key(), seq, data); err != nil {
			return fmt.Errorf("index resource %s: %w", r.Ref.ID, err)
		}
	}
	for _, c := range snap.Coverage {
		switch c.Status {
		case "complete", "partial", "denied", "failed", "unsupported", "not_enabled":
		default:
			return fmt.Errorf("cloudnet: invalid coverage status %q", c.Status)
		}
		if (c.Account == "" && (coverageProvider(c) == "aliyun" || c.Project == "")) || c.Kind == "" {
			return errors.New("cloudnet: coverage requires account or project and kind")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO coverage(provider,cloud_partition,account,project,region,zone,kind,snapshot_seq,status) VALUES(?,?,?,?,?,?,?,?,?)", coverageProvider(c), c.Partition, c.Account, c.Project, c.Region, c.Zone, c.Kind, seq, c.Status); err != nil {
			return err
		}
	}
	return nil
}
