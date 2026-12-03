//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// processGone сообщает, завершился ли процесс. Зомби считается завершившимся:
// его мог не успеть подобрать init.
func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}

	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		// Нет /proc: считаем, что процесс ещё есть
		return false
	}
	// Состояние процесса идёт сразу после имени в скобках
	rest := string(stat[strings.LastIndex(string(stat), ")")+1:])
	return strings.HasPrefix(strings.TrimSpace(rest), "Z")
}

func TestExecuteScriptKillsChildProcesses(t *testing.T) {
	// При таймауте должен завершаться не только скрипт, но и порождённые им процессы
	db := openTestDB(t)
	script := writeScript(t, `sleep 30 & child=$!; echo "CHILD=$child"; sleep 30`)

	r := New(db, script, []string{"10.0.0.1"}, time.Second, 1, 0, testFlagRegex, make(chan string, 10), 0)

	if err := r.executeScript(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("executeScript() error = %v", err)
	}

	runs, err := db.GetRecentLogs(script, 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("GetRecentLogs() = %d runs, %v", len(runs), err)
	}
	if runs[0].ExitStatus != "TIMEOUT" {
		t.Errorf("exit status = %q, want TIMEOUT", runs[0].ExitStatus)
	}

	var pid int
	for _, line := range strings.Split(runs[0].Output.String, "\n") {
		if _, err := fmt.Sscanf(line, "CHILD=%d", &pid); err == nil {
			break
		}
	}
	if pid == 0 {
		t.Fatalf("script output does not contain the child pid: %q", runs[0].Output.String)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("child process %d is still running after the script was killed", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestExecuteScriptPipesHeldByChild(t *testing.T) {
	// Скрипт завершился, но дочерний процесс держит трубы: ожидание должно быть ограничено
	oldDelay := waitDelay
	waitDelay = 200 * time.Millisecond
	t.Cleanup(func() { waitDelay = oldDelay })

	db := openTestDB(t)
	script := writeScript(t, `sleep 3 & echo "done"; exit 0`)

	r := New(db, script, []string{"10.0.0.1"}, 30*time.Second, 1, 0, testFlagRegex, make(chan string, 10), 0)

	start := time.Now()
	if err := r.executeScript(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("executeScript() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("executeScript() took %s, want under %s", elapsed, 2*time.Second)
	}

	runs, err := db.GetRecentLogs(script, 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("GetRecentLogs() = %d runs, %v", len(runs), err)
	}
	if runs[0].ExitStatus != "COMPLETED" {
		t.Errorf("exit status = %q, want COMPLETED", runs[0].ExitStatus)
	}
	if !strings.Contains(runs[0].Output.String, "done") {
		t.Errorf("saved output = %q, want it to contain \"done\"", runs[0].Output.String)
	}
}
