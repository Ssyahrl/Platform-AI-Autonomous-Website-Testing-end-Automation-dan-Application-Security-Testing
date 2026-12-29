package evidence

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// DefaultRetentionDays enforces the ADR-006 30-day evidence retention policy.
const DefaultRetentionDays = 30

// RetentionReport summarizes one 30-day evidence retention sweep run.
type RetentionReport struct {
	CutoffUTC    string   `json:"cutoff_utc"`
	ScannedRows  int      `json:"scanned_rows"`
	DeletedFiles int      `json:"deleted_files"`
	SkippedFiles int      `json:"skipped_files"`
	Errors       []string `json:"errors,omitempty"`
}

// SweepExpiredEvidence identifies evidence rows older than retentionDays (default 30),
// verifies symlink-free confinement inside storageDir via O_NOFOLLOW/Lstat, removes the
// underlying blob file on disk, and returns an audit summary without mutating audit_logs directly.
func SweepExpiredEvidence(
	ctx context.Context,
	db *sql.DB,
	storageDir string,
	retentionDays int,
	now time.Time,
) (RetentionReport, error) {
	if retentionDays <= 0 {
		retentionDays = DefaultRetentionDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	rep := RetentionReport{
		CutoffUTC: cutoff.Format(time.RFC3339),
	}
	if db == nil {
		return rep, fmt.Errorf("evidence retention: nil db")
	}
	absRoot, err := filepath.Abs(strings.TrimSpace(storageDir))
	if err != nil {
		return rep, fmt.Errorf("evidence retention: invalid storageDir: %w", err)
	}

	rows, err := db.QueryContext(ctx, `
		SELECT id::text, storage_path
		FROM evidence
		WHERE created_at < $1
		ORDER BY created_at ASC
		LIMIT 500`, cutoff)
	if err != nil {
		return rep, fmt.Errorf("evidence retention query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	type rowItem struct {
		id   string
		path string
	}
	items := []rowItem{}
	for rows.Next() {
		var it rowItem
		if err := rows.Scan(&it.id, &it.path); err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			continue
		}
		items = append(items, it)
	}
	rep.ScannedRows = len(items)

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return rep, nil
		}
		return rep, fmt.Errorf("evidence retention open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	for _, it := range items {
		rel := filepath.Clean(strings.TrimSpace(it.path))
		if !permanentBlobPathRegex.MatchString(filepath.ToSlash(rel)) {
			rep.SkippedFiles++
			continue
		}
		fi, lErr := root.Lstat(rel)
		if lErr != nil {
			if os.IsNotExist(lErr) {
				rep.SkippedFiles++
				continue
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("lstat %s: %v", it.id, lErr))
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			rep.SkippedFiles++
			continue
		}
		// Reject hardlinks to avoid unlinking unrelated files.
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			rep.SkippedFiles++
			continue
		}
		if rmErr := root.Remove(rel); rmErr != nil && !os.IsNotExist(rmErr) {
			rep.Errors = append(rep.Errors, fmt.Sprintf("remove %s: %v", it.id, rmErr))
			continue
		}
		rep.DeletedFiles++
	}
	return rep, nil
}
