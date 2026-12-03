package database

import (
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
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

func TestCountValidFlags(t *testing.T) {
	db := openTestDB(t)

	add := func(flag, script, status string) {
		t.Helper()
		if _, err := db.AddFlag(flag, script, "10.0.0.1"); err != nil {
			t.Fatalf("AddFlag(%q) error = %v", flag, err)
		}
		if err := db.UpdateFlagStatus(flag, status); err != nil {
			t.Fatalf("UpdateFlagStatus(%q, %q) error = %v", flag, status, err)
		}
	}

	add("FLAG{valid}", "exp.py", "VALID")
	add("FLAG{sent}", "exp.py", "SENT")
	add("FLAG{rejected}", "exp.py", "INVALID")
	// Принятые флаги другого скрипта не считаются
	add("FLAG{other}", "other.py", "VALID")

	tests := []struct {
		script string
		want   int
	}{
		{"exp.py", 1},
		{"other.py", 1},
		{"missing.py", 0},
	}

	for _, tt := range tests {
		got, err := db.CountValidFlags(tt.script)
		if err != nil {
			t.Fatalf("CountValidFlags(%q) error = %v", tt.script, err)
		}
		if got != tt.want {
			t.Errorf("CountValidFlags(%q) = %d, want %d", tt.script, got, tt.want)
		}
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
