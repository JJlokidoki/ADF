package database

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()

	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAddFlag(t *testing.T) {
	db := openTestDB(t)

	isDuplicate, err := db.AddFlag("FLAG{a}", "exp.py", "10.0.0.1")
	if err != nil || isDuplicate {
		t.Fatalf("first AddFlag() = %v, %v; want false, nil", isDuplicate, err)
	}

	for i := 1; i <= 2; i++ {
		isDuplicate, err = db.AddFlag("FLAG{a}", "exp.py", "10.0.0.2")
		if err != nil || !isDuplicate {
			t.Fatalf("repeat AddFlag() = %v, %v; want true, nil", isDuplicate, err)
		}
	}

	var duplicates int
	if err := db.QueryRow("SELECT duplicate_count FROM flags WHERE flag_text = 'FLAG{a}'").Scan(&duplicates); err != nil {
		t.Fatalf("querying duplicate_count: %v", err)
	}
	if duplicates != 2 {
		t.Errorf("duplicate_count = %d, want 2", duplicates)
	}
}

func TestAddFlagConcurrent(t *testing.T) {
	db := openTestDB(t)

	// Один и тот же флаг, найденный параллельно, должен попасть в базу один раз
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := db.AddFlag("FLAG{same}", "exp.py", "10.0.0.1"); err != nil {
				t.Errorf("AddFlag() error = %v", err)
			}
		}()
	}
	wg.Wait()

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM flags WHERE flag_text = 'FLAG{same}'").Scan(&count); err != nil {
		t.Fatalf("counting flags: %v", err)
	}
	if count != 1 {
		t.Errorf("flags inserted = %d, want 1", count)
	}
}

func TestGetFlagsWithStatus(t *testing.T) {
	db := openTestDB(t)

	add := func(flag, script, status string) {
		t.Helper()
		if _, err := db.AddFlag(flag, script, "10.0.0.1"); err != nil {
			t.Fatalf("AddFlag(%q) error = %v", flag, err)
		}
		if status != "NEW" {
			if err := db.UpdateFlagStatus(flag, status); err != nil {
				t.Fatalf("UpdateFlagStatus(%q, %q) error = %v", flag, status, err)
			}
		}
	}

	add("FLAG{new}", "exp.py", "NEW")
	add("FLAG{error}", "exp.py", "ERROR")
	add("FLAG{sent}", "exp.py", "SENT")
	add("FLAG{valid}", "exp.py", "VALID")
	add("FLAG{invalid}", "exp.py", "INVALID")
	// Неотправленный флаг другого скрипта в выборку не попадает
	add("FLAG{other}", "other.py", "ERROR")

	tests := []struct {
		name     string
		statuses []string
		want     []string
	}{
		// На старте подбираются новые флаги и оставшиеся с прошлых запусков
		{"startup picks new and failed", []string{"NEW", "ERROR"}, []string{"FLAG{error}", "FLAG{new}"}},
		// В следующих раундах runner повторно ставит в очередь только новые
		{"later rounds pick only new", []string{"NEW"}, []string{"FLAG{new}"}},
		{"single status", []string{"VALID"}, []string{"FLAG{valid}"}},
		{"no statuses", nil, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := db.GetFlagsWithStatus("exp.py", tt.statuses...)
			if err != nil {
				t.Fatalf("GetFlagsWithStatus() error = %v", err)
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("GetFlagsWithStatus(%v) = %v, want %v", tt.statuses, got, tt.want)
			}
		})
	}
}

func TestCountValidFlagsPerTarget(t *testing.T) {
	db := openTestDB(t)

	add := func(flag, script, target, status string) {
		t.Helper()
		if _, err := db.AddFlag(flag, script, target); err != nil {
			t.Fatalf("AddFlag(%q) error = %v", flag, err)
		}
		if err := db.UpdateFlagStatus(flag, status); err != nil {
			t.Fatalf("UpdateFlagStatus(%q, %q) error = %v", flag, status, err)
		}
	}

	// На одной цели два принятых флага, на другой - отклонённый и ожидающий
	add("FLAG{a}", "exp.py", "10.0.0.1", "VALID")
	add("FLAG{b}", "exp.py", "10.0.0.1", "VALID")
	add("FLAG{c}", "exp.py", "10.0.0.2", "INVALID")
	add("FLAG{d}", "exp.py", "10.0.0.2", "SENT")
	// Принятые флаги другого скрипта не считаются
	add("FLAG{other}", "other.py", "10.0.0.1", "VALID")

	counts, err := db.CountValidFlagsPerTarget("exp.py")
	if err != nil {
		t.Fatalf("CountValidFlagsPerTarget() error = %v", err)
	}
	want := map[string]int{"10.0.0.1": 2}
	if !reflect.DeepEqual(counts, want) {
		t.Errorf("CountValidFlagsPerTarget() = %v, want %v", counts, want)
	}

	counts, err = db.CountValidFlagsPerTarget("missing.py")
	if err != nil {
		t.Fatalf("CountValidFlagsPerTarget() error = %v", err)
	}
	if len(counts) != 0 {
		t.Errorf("CountValidFlagsPerTarget() without flags = %v, want empty", counts)
	}
}

func TestGetFirstRunTime(t *testing.T) {
	db := openTestDB(t)

	// Скрипт без запусков отличим от ошибки чтения базы
	if _, err := db.GetFirstRunTime("never-ran.py"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("GetFirstRunTime() without runs = %v, want sql.ErrNoRows", err)
	}

	started := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, target := range []string{"10.0.0.2", "10.0.0.1"} {
		started = started.Add(time.Minute)
		if _, err := db.Exec("INSERT INTO script_runs (script_path, target_ip, started_at) VALUES (?, ?, ?)", "exp.py", target, started); err != nil {
			t.Fatalf("inserting script run: %v", err)
		}
	}

	got, err := db.GetFirstRunTime("exp.py")
	if err != nil {
		t.Fatalf("GetFirstRunTime() error = %v", err)
	}
	if want := time.Date(2026, 12, 3, 12, 1, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("GetFirstRunTime() = %v, want %v", got, want)
	}
}

func TestDuplicateKeepsStatusTime(t *testing.T) {
	db := openTestDB(t)

	if _, err := db.AddFlag("FLAG{a}", "exp.py", "10.0.0.1"); err != nil {
		t.Fatalf("AddFlag() error = %v", err)
	}
	if err := db.UpdateFlagStatus("FLAG{a}", "VALID"); err != nil {
		t.Fatalf("UpdateFlagStatus() error = %v", err)
	}
	// Время приёма в прошлом: повторная находка того же флага не должно его обновлять
	accepted := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if _, err := db.Exec("UPDATE flags SET updated_at = ? WHERE flag_text = 'FLAG{a}'", accepted); err != nil {
		t.Fatalf("setting updated_at: %v", err)
	}
	if isDuplicate, err := db.AddFlag("FLAG{a}", "exp.py", "10.0.0.2"); err != nil || !isDuplicate {
		t.Fatalf("repeat AddFlag() = %v, %v; want true, nil", isDuplicate, err)
	}

	last, err := db.GetLastValidFlagTime("exp.py")
	if err != nil {
		t.Fatalf("GetLastValidFlagTime() error = %v", err)
	}
	if !last.Valid || !last.Time.Equal(accepted) {
		t.Errorf("last valid flag time = %v (valid %t), want %v", last.Time, last.Valid, accepted)
	}
}

func TestGetPerTargetStats(t *testing.T) {
	db := openTestDB(t)

	addRun := func(script, target, status string) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO script_runs (script_path, target_ip, started_at, exit_status) VALUES (?, ?, ?, ?)", script, target, time.Now(), status); err != nil {
			t.Fatalf("inserting script run: %v", err)
		}
	}
	addFlag := func(flag, script, target, status string) {
		t.Helper()
		if _, err := db.AddFlag(flag, script, target); err != nil {
			t.Fatalf("AddFlag(%q) error = %v", flag, err)
		}
		if err := db.UpdateFlagStatus(flag, status); err != nil {
			t.Fatalf("UpdateFlagStatus(%q, %q) error = %v", flag, status, err)
		}
	}

	// Рабочая цель, пропатченная (падает каждый раунд) и цель без флагов;
	// цель другого скрипта в статистику не попадает
	addRun("exp.py", "10.0.0.1", "COMPLETED")
	addRun("exp.py", "10.0.0.1", "TIMEOUT")
	addFlag("FLAG{a}", "exp.py", "10.0.0.1", "VALID")
	addFlag("FLAG{b}", "exp.py", "10.0.0.1", "INVALID")
	for i := 0; i < 3; i++ {
		addRun("exp.py", "10.0.0.2", "CRASHED")
	}
	addRun("exp.py", "10.0.0.3", "COMPLETED")
	addRun("other.py", "10.0.0.9", "COMPLETED")
	addFlag("FLAG{other}", "other.py", "10.0.0.9", "VALID")

	got, err := db.GetPerTargetStats("exp.py")
	if err != nil {
		t.Fatalf("GetPerTargetStats() error = %v", err)
	}
	want := []TargetStats{
		{Target: "10.0.0.1", Runs: 2, TimedOut: 1, TotalFlags: 2, ValidFlags: 1},
		{Target: "10.0.0.2", Runs: 3, Crashed: 3},
		{Target: "10.0.0.3", Runs: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("GetPerTargetStats() = %+v, want %+v", got, want)
	}
}

func TestOpenMigratesOldSchema(t *testing.T) {
	// База ранней версии без колонки duplicate_count должна мигрировать, а не падать
	dbPath := filepath.Join(t.TempDir(), "old.db")

	old, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if _, err := old.Exec("DROP TABLE flags; CREATE TABLE flags (id INTEGER PRIMARY KEY AUTOINCREMENT, flag_text TEXT UNIQUE NOT NULL, status TEXT NOT NULL DEFAULT 'NEW', source_script TEXT NOT NULL, target_ip TEXT NOT NULL, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)"); err != nil {
		t.Fatalf("creating old schema: %v", err)
	}
	old.Close()

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() after migration error = %v", err)
	}
	if isDuplicate, err := db.AddFlag("FLAG{a}", "exp.py", "10.0.0.1"); err != nil || isDuplicate {
		t.Errorf("AddFlag() on migrated db = %v, %v; want false, nil", isDuplicate, err)
	}
}
