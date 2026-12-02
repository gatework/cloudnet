package cloudnet

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// Backup creates a new consistent SQLite file. Historical plans in the copy
// remain reviewable; resubmission requires a fresh plan and live preflight.
func (s *Store) Backup(ctx context.Context, dest string) error { return copyState(ctx, s.db, dest) }

// Restore copies a backup to a new path and invalidates any carried approvals.
// It leaves existing destinations untouched. Pending receipts can be verified.
func Restore(ctx context.Context, backup, dest string) error {
	abs, err := filepath.Abs(backup)
	if err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	return copyState(ctx, db, dest)
}

func copyState(ctx context.Context, src *sql.DB, dest string) error {
	if dest == "" {
		return errors.New("cloudnet: backup destination required")
	}
	var n int
	if err := src.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('snapshots','plans','receipts')").Scan(&n); err != nil {
		return err
	}
	if n != 3 {
		return errors.New("cloudnet: source is not a cloudnet database")
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".cloudnet-backup-*.db")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := src.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
		return err
	}
	replica, err := openStore(ctx, tmp)
	if err != nil {
		return err
	}
	defer os.RemoveAll(replica.locks)
	_, stampErr := replica.db.ExecContext(ctx, `INSERT OR IGNORE INTO restored_plans SELECT id FROM plans;
INSERT OR IGNORE INTO restored_workflows SELECT id FROM workflows`)
	if err := errors.Join(stampErr, replica.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp, dest); err != nil {
		return err
	}
	return nil
}
