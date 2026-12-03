package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/config"

	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	*sql.DB
}

func Init() (*DB, error) {
	farmDir, err := config.FarmDir()
	if err != nil {
		return nil, err
	}

	return Open(filepath.Join(farmDir, "farm.db"))
}

// Open открывает (или создаёт) базу данных по указанному пути.
func Open(dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return nil, fmt.Errorf("creating farm dir: %w", err)
	}

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}

	db.SetMaxOpenConns(1)

	if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		return nil, fmt.Errorf("enabling WAL: %w", err)
	}

	if err := createTables(db); err != nil {
		return nil, err
	}

	return &DB{db}, nil
}

func createTables(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS flags (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		flag_text TEXT UNIQUE NOT NULL,
		status TEXT NOT NULL DEFAULT 'NEW',
		source_script TEXT NOT NULL,
		target_ip TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		duplicate_count INTEGER DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_flags_status ON flags(status);

	CREATE TABLE IF NOT EXISTS script_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		script_path TEXT NOT NULL,
		target_ip TEXT NOT NULL,
		pid INTEGER,
		started_at DATETIME NOT NULL,
		finished_at DATETIME,
		exit_status TEXT NOT NULL DEFAULT 'RUNNING',
		output TEXT,
		flags_not_found INTEGER DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_script_runs_path ON script_runs(script_path);
	`

	_, err := db.Exec(schema)
	if err != nil {
		return err
	}

	return addDuplicateCountColumn(db)
}

// addDuplicateCountColumn добавляет duplicate_count в базы, созданные ранними версиями.
func addDuplicateCountColumn(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(flags)")
	if err != nil {
		return fmt.Errorf("reading flags columns: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
			return fmt.Errorf("reading flags columns: %w", err)
		}
		if name == "duplicate_count" {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading flags columns: %w", err)
	}

	_, err = db.Exec("ALTER TABLE flags ADD COLUMN duplicate_count INTEGER DEFAULT 0")
	return err
}

func (db *DB) AddFlag(flagText, sourceScript, targetIP string) (bool, error) {
	// Проверка на существование и вставка идут одним выражением, чтобы одинаковые флаги,
	// найденные параллельно запущенными скриптами, не вставились дважды
	now := time.Now()
	res, err := db.Exec(
		"INSERT OR IGNORE INTO flags (flag_text, status, source_script, target_ip, created_at, updated_at, duplicate_count) VALUES (?, 'NEW', ?, ?, ?, ?, 0)",
		flagText, sourceScript, targetIP, now, now,
	)
	if err != nil {
		return false, err
	}

	inserted, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if inserted > 0 {
		// Новый флаг
		return false, nil
	}

	// Флаг уже существует - инкрементируем счетчик дубликатов
	_, err = db.Exec(
		"UPDATE flags SET duplicate_count = duplicate_count + 1, updated_at = ? WHERE flag_text = ?",
		now, flagText,
	)
	return true, err
}

// GetFlagsWithStatus возвращает флаги скрипта с одним из указанных статусов.
func (db *DB) GetFlagsWithStatus(scriptPath string, statuses ...string) ([]string, error) {
	if len(statuses) == 0 {
		return nil, nil
	}

	placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(statuses)), ", ")
	args := make([]any, 0, len(statuses)+1)
	args = append(args, scriptPath)
	for _, status := range statuses {
		args = append(args, status)
	}

	rows, err := db.Query(
		"SELECT flag_text FROM flags WHERE source_script = ? AND status IN ("+placeholders+")",
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var flags []string
	for rows.Next() {
		var flag string
		if err := rows.Scan(&flag); err != nil {
			return nil, err
		}
		flags = append(flags, flag)
	}

	return flags, rows.Err()
}

// CountValidFlags возвращает, сколько флагов скрипта принято checksystem.
func (db *DB) CountValidFlags(scriptPath string) (int, error) {
	var count int
	err := db.QueryRow(
		"SELECT COUNT(*) FROM flags WHERE source_script = ? AND status = 'VALID'",
		scriptPath,
	).Scan(&count)
	return count, err
}

func (db *DB) UpdateFlagStatus(flagText, status string) error {
	_, err := db.Exec(
		"UPDATE flags SET status = ?, updated_at = ? WHERE flag_text = ?",
		status, time.Now(), flagText,
	)
	return err
}

func (db *DB) CreateScriptRun(scriptPath, targetIP string, pid int) (int64, error) {
	res, err := db.Exec(
		"INSERT INTO script_runs (script_path, target_ip, pid, started_at, exit_status) VALUES (?, ?, ?, ?, 'RUNNING')",
		scriptPath, targetIP, pid, time.Now(),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (db *DB) FinishScriptRun(id int64, exitStatus, output string, flagsNotFound int) error {
	_, err := db.Exec(
		"UPDATE script_runs SET finished_at = ?, exit_status = ?, output = ?, flags_not_found = ? WHERE id = ?",
		time.Now(), exitStatus, output, flagsNotFound, id,
	)
	return err
}

type ScriptRun struct {
	ID            int64
	ScriptPath    string
	TargetIP      string
	PID           sql.NullInt64
	StartedAt     time.Time
	FinishedAt    sql.NullTime
	ExitStatus    string
	Output        sql.NullString
	FlagsNotFound int
}

func (db *DB) GetRecentLogs(scriptPath string, limit int) ([]ScriptRun, error) {
	rows, err := db.Query(
		"SELECT id, script_path, target_ip, pid, started_at, finished_at, exit_status, output, flags_not_found FROM script_runs WHERE script_path = ? ORDER BY started_at DESC LIMIT ?",
		scriptPath, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []ScriptRun
	for rows.Next() {
		var r ScriptRun
		if err := rows.Scan(&r.ID, &r.ScriptPath, &r.TargetIP, &r.PID, &r.StartedAt, &r.FinishedAt, &r.ExitStatus, &r.Output, &r.FlagsNotFound); err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}

	return runs, rows.Err()
}

type FlagStats struct {
	Total     int
	Valid     int
	Invalid   int
	Sent      int
	New       int
	Duplicate int
}

func (db *DB) GetFlagStats(scriptPath string) (FlagStats, error) {
	var stats FlagStats

	// Получаем количество уникальных флагов
	err := db.QueryRow(
		"SELECT COUNT(*) FROM flags WHERE source_script = ?",
		scriptPath,
	).Scan(&stats.Total)
	if err != nil {
		return stats, err
	}

	// Получаем общее количество дубликатов
	err = db.QueryRow(
		"SELECT COALESCE(SUM(duplicate_count), 0) FROM flags WHERE source_script = ?",
		scriptPath,
	).Scan(&stats.Duplicate)
	if err != nil {
		return stats, err
	}

	rows, err := db.Query(
		"SELECT status, COUNT(*) FROM flags WHERE source_script = ? GROUP BY status",
		scriptPath,
	)
	if err != nil {
		return stats, err
	}
	defer rows.Close()

	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return stats, err
		}
		switch status {
		case "VALID":
			stats.Valid = count
		case "INVALID":
			stats.Invalid = count
		case "SENT":
			stats.Sent = count
		case "NEW":
			stats.New = count
		}
	}

	return stats, rows.Err()
}

type IPStats struct {
	IP         string
	TotalFlags int
	ValidFlags int
}

func (db *DB) GetPerIPStats(scriptPath string) ([]IPStats, error) {
	rows, err := db.Query(`
		SELECT target_ip, COUNT(*) as total, SUM(CASE WHEN status = 'VALID' THEN 1 ELSE 0 END) as valid
		FROM flags
		WHERE source_script = ?
		GROUP BY target_ip
		ORDER BY valid DESC, total DESC
	`, scriptPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stats []IPStats
	for rows.Next() {
		var s IPStats
		if err := rows.Scan(&s.IP, &s.TotalFlags, &s.ValidFlags); err != nil {
			return nil, err
		}
		stats = append(stats, s)
	}

	return stats, rows.Err()
}

func (db *DB) GetFirstRunTime(scriptPath string) (time.Time, error) {
	var t time.Time
	var timeStr string
	err := db.QueryRow(
		"SELECT MIN(started_at) FROM script_runs WHERE script_path = ?",
		scriptPath,
	).Scan(&timeStr)
	if err != nil {
		return t, err
	}
	timeStr = strings.Replace(timeStr, " ", "T", 1)
	t, err = time.Parse(time.RFC3339Nano, timeStr)
	return t, err
}

func (db *DB) GetLastValidFlagTime(scriptPath string) (sql.NullTime, error) {
	var t sql.NullTime
	var timeStr sql.NullString
	err := db.QueryRow(
		"SELECT MAX(updated_at) FROM flags WHERE source_script = ? AND status = 'VALID'",
		scriptPath,
	).Scan(&timeStr)
	if err != nil {
		return t, err
	}
	if timeStr.Valid {
		fixedTimeStr := strings.Replace(timeStr.String, " ", "T", 1)
		parsedTime, err := time.Parse(time.RFC3339Nano, fixedTimeStr)
		if err != nil {
			return t, err
		}
		t.Valid = true
		t.Time = parsedTime
	}
	return t, nil
}

type ScriptInfo struct {
	Path          string
	TotalRuns     int
	LastRun       sql.NullTime
	TotalFlags    int
	LastValidFlag sql.NullTime
}

func (db *DB) GetAllScripts() ([]ScriptInfo, error) {
	rows, err := db.Query(`
		SELECT 
			sr.script_path,
			COUNT(DISTINCT sr.id) as total_runs,
			MAX(sr.started_at) as last_run,
			COUNT(DISTINCT f.id) as total_flags,
			MAX(CASE WHEN f.status = 'VALID' THEN f.updated_at END) as last_valid_flag
		FROM script_runs sr
		LEFT JOIN flags f ON f.source_script = sr.script_path
		GROUP BY sr.script_path
		ORDER BY MAX(sr.started_at) DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var scripts []ScriptInfo
	for rows.Next() {
		var s ScriptInfo
		var lastRunStr sql.NullString
		var lastValidFlagStr sql.NullString
		if err := rows.Scan(&s.Path, &s.TotalRuns, &lastRunStr, &s.TotalFlags, &lastValidFlagStr); err != nil {
			return nil, err
		}

		if lastRunStr.Valid {
			fixedTimeStr := strings.Replace(lastRunStr.String, " ", "T", 1)
			parsedTime, err := time.Parse(time.RFC3339Nano, fixedTimeStr)
			if err == nil {
				s.LastRun.Valid = true
				s.LastRun.Time = parsedTime
			}
		}

		if lastValidFlagStr.Valid {
			fixedTimeStr := strings.Replace(lastValidFlagStr.String, " ", "T", 1)
			parsedTime, err := time.Parse(time.RFC3339Nano, fixedTimeStr)
			if err == nil {
				s.LastValidFlag.Valid = true
				s.LastValidFlag.Time = parsedTime
			}
		}

		scripts = append(scripts, s)
	}

	return scripts, rows.Err()
}
