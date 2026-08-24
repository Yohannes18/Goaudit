package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/yohannes18/goaudit/internal/findings"
)

// Store wraps the SQLite connection and owns all DB operations.
type Store struct {
	db *sql.DB
}

// NewStore opens (or creates) the SQLite database at the given path
// and runs schema migrations. Caller must defer store.Close().
func NewStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("migrating db: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// migrate creates the schema if it doesn't exist yet.
// Adding columns in the future: add a new ALTER TABLE block here,
// guarded by a "column already exists" check — never drop and recreate.
func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS scan_runs (
			id          TEXT PRIMARY KEY,
			target      TEXT NOT NULL,
			profile     TEXT NOT NULL DEFAULT '',
			status      TEXT NOT NULL DEFAULT 'queued',
			modules     TEXT NOT NULL DEFAULT '[]',
			findings    TEXT NOT NULL DEFAULT '[]',
			started_at  DATETIME,
			finished_at DATETIME,
			created_at  DATETIME NOT NULL DEFAULT (datetime('now'))
		);
	`)
	return err
}

// SaveRun persists a new ScanRun row at scan start with status "running".
// Per section 4.1 and the job-state-machine pattern: write first, update
// later — so history shows crashed/killed runs, not just successful ones.
func (s *Store) SaveRun(id, target, profile, status string, modules []string, started time.Time) error {
	modulesJSON, err := json.Marshal(modules)
	if err != nil {
		return fmt.Errorf("marshaling modules: %w", err)
	}
	_, err = s.db.Exec(`
		INSERT INTO scan_runs (id, target, profile, status, modules, findings, started_at)
		VALUES (?, ?, ?, ?, ?, '[]', ?)`,
		id, target, profile, status,
		string(modulesJSON),
		started.UTC().Format(time.RFC3339),
	)
	return err
}

// UpdateRun updates an existing row's status, findings, and finish time.
// Called after the scan completes (or errors).
func (s *Store) UpdateRun(id, status string, f []findings.Finding, finished time.Time) error {
	findingsJSON, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("marshaling findings: %w", err)
	}
	_, err = s.db.Exec(`
		UPDATE scan_runs
		SET status = ?, findings = ?, finished_at = ?
		WHERE id = ?`,
		status,
		string(findingsJSON),
		finished.UTC().Format(time.RFC3339),
		id,
	)
	return err
}

// ScanRecord is the flat struct ListRuns and GetRun return —
// separate from engine.ScanRun so the DB layer has no import
// dependency on the engine package.
type ScanRecord struct {
	ID         string
	Target     string
	Profile    string
	Status     string
	Modules    []string
	Findings   []findings.Finding
	StartedAt  time.Time
	FinishedAt time.Time
	CreatedAt  time.Time
}

// ListRuns returns all scan runs, newest first, with findings omitted
// (use GetRun for full detail). Keeps the history list fast even with
// many stored scans.
func (s *Store) ListRuns() ([]ScanRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, target, profile, status, modules, started_at, finished_at, created_at
		FROM scan_runs ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []ScanRecord
	for rows.Next() {
		var r ScanRecord
		var modulesJSON string
		var startedAt, finishedAt, createdAt sql.NullString

		if err := rows.Scan(&r.ID, &r.Target, &r.Profile, &r.Status,
			&modulesJSON, &startedAt, &finishedAt, &createdAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(modulesJSON), &r.Modules)
		r.StartedAt = parseTime(startedAt.String)
		r.FinishedAt = parseTime(finishedAt.String)
		r.CreatedAt = parseTime(createdAt.String)
		records = append(records, r)
	}
	return records, rows.Err()
}

// GetRun returns a single scan run by ID, including full findings.
func (s *Store) GetRun(id string) (*ScanRecord, error) {
	row := s.db.QueryRow(`
		SELECT id, target, profile, status, modules, findings, started_at, finished_at, created_at
		FROM scan_runs WHERE id = ?`, id)

	var r ScanRecord
	var modulesJSON, findingsJSON string
	var startedAt, finishedAt, createdAt sql.NullString

	err := row.Scan(&r.ID, &r.Target, &r.Profile, &r.Status,
		&modulesJSON, &findingsJSON,
		&startedAt, &finishedAt, &createdAt)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("scan run %q not found", id)
	}
	if err != nil {
		return nil, err
	}

	_ = json.Unmarshal([]byte(modulesJSON), &r.Modules)
	_ = json.Unmarshal([]byte(findingsJSON), &r.Findings)
	r.StartedAt = parseTime(startedAt.String)
	r.FinishedAt = parseTime(finishedAt.String)
	r.CreatedAt = parseTime(createdAt.String)
	return &r, nil
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}