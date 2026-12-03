package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJlokidoki/ADF/config"
	"github.com/JJlokidoki/ADF/database"
	"github.com/JJlokidoki/ADF/submitter"
)

var testFlagRegex = regexp.MustCompile(`FLAG\{[^}]+\}`)

func openTestDB(t *testing.T) *database.DB {
	t.Helper()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("opening db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// writeScript создаёт bash-скрипт с указанным телом.
func writeScript(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "exp.sh")
	if err := os.WriteFile(path, []byte("#!/bin/bash\n"+body+"\n"), 0755); err != nil {
		t.Fatalf("writing script: %v", err)
	}
	return path
}

func TestOutputScanner(t *testing.T) {
	// Строка длиннее лимита bufio.Scanner (64 КБ) не должна обрезать вывод
	pad := strings.Repeat("x", 200*1024)
	var lines []string
	var flags []string
	s := NewOutputScanner(testFlagRegex, func(line string, found []string) {
		lines = append(lines, line)
		flags = append(flags, found...)
	})

	output := "  FLAG{one} " + pad + " FLAG{two}  \n\nplain text\r\nFLAG{three}"
	// Данные приходят кусками, как из канала
	for i := 0; i < len(output); i += 7 {
		end := i + 7
		if end > len(output) {
			end = len(output)
		}
		if n, err := s.Write([]byte(output[i:end])); err != nil || n != end-i {
			t.Fatalf("Write() = %d, %v", n, err)
		}
	}
	s.Flush()

	wantFlags := []string{"FLAG{one}", "FLAG{two}", "FLAG{three}"}
	if !reflect.DeepEqual(flags, wantFlags) {
		t.Errorf("flags = %v, want %v", flags, wantFlags)
	}

	// Строки обрезаются по краям, пустые пропускаются
	firstLen := 0
	if len(lines) > 0 {
		firstLen = len(lines[0])
	}
	if len(lines) != 3 || lines[0] != "FLAG{one} "+pad+" FLAG{two}" || lines[1] != "plain text" || lines[2] != "FLAG{three}" {
		t.Errorf("lines = %d lines (first is %d bytes), want 3 trimmed lines", len(lines), firstLen)
	}
	if got := s.LinesNoFlags(); got != 1 {
		t.Errorf("LinesNoFlags() = %d, want 1", got)
	}
	if !strings.Contains(s.Output(), pad) || !strings.HasSuffix(s.Output(), "FLAG{three}\n") {
		t.Error("Output() lost data")
	}
}

func TestBuildCommand(t *testing.T) {
	tests := []struct {
		script string
		want   []string
	}{
		{"exp.py", []string{"python3", "exp.py", "10.0.0.1"}},
		{"exp.sh", []string{"bash", "exp.sh", "10.0.0.1"}},
		// Прочие файлы запускаются напрямую
		{"./exploit", []string{"./exploit", "10.0.0.1"}},
	}

	for _, tt := range tests {
		cmd := BuildCommand(context.Background(), tt.script, "10.0.0.1")
		if !reflect.DeepEqual(cmd.Args, tt.want) {
			t.Errorf("BuildCommand(%q) args = %v, want %v", tt.script, cmd.Args, tt.want)
		}
		if cmd.WaitDelay != waitDelay {
			t.Errorf("BuildCommand(%q) WaitDelay = %s, want %s", tt.script, cmd.WaitDelay, waitDelay)
		}
	}
}

func TestExecuteScriptDeliversFlags(t *testing.T) {
	db := openTestDB(t)
	// Флаги извлекаются только из stdout, stderr только сохраняется
	script := writeScript(t, `echo "connecting"; echo "stderr FLAG{ignored}" >&2; echo "FLAG{$1}"`)

	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 0)

	if err := r.executeScript(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("executeScript() error = %v", err)
	}

	select {
	case flag := <-flagChan:
		if flag != "FLAG{10.0.0.1}" {
			t.Errorf("sent flag = %q, want FLAG{10.0.0.1}", flag)
		}
	default:
		t.Fatal("flag was not sent to the channel")
	}

	// Запись о запуске сохранена вместе с выводом stdout и stderr
	runs, err := db.GetRecentLogs(script, 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("GetRecentLogs() = %d runs, %v", len(runs), err)
	}
	run := runs[0]
	if run.ExitStatus != "COMPLETED" {
		t.Errorf("exit status = %q, want COMPLETED", run.ExitStatus)
	}
	output := run.Output.String
	if !strings.Contains(output, "connecting") || !strings.Contains(output, "stderr FLAG{ignored}") || !strings.Contains(output, "FLAG{10.0.0.1}") {
		t.Errorf("saved output = %q, want stdout and stderr", output)
	}
	if run.FlagsNotFound != 1 {
		t.Errorf("FlagsNotFound = %d, want 1 (\"connecting\")", run.FlagsNotFound)
	}

	// Повторный запуск: флаг уже известен и повторно не отправляется
	if err := r.executeScript(context.Background(), "10.0.0.1"); err != nil {
		t.Fatalf("second executeScript() error = %v", err)
	}
	select {
	case flag := <-flagChan:
		t.Errorf("duplicate flag %q was sent again", flag)
	default:
	}

	stats, err := db.GetFlagStats(script)
	if err != nil {
		t.Fatalf("GetFlagStats() error = %v", err)
	}
	if stats.Total != 1 || stats.Duplicate != 1 {
		t.Errorf("stats = %+v, want Total 1 and Duplicate 1", stats)
	}
}

func TestExecuteScriptDoesNotBlockOnFullChannel(t *testing.T) {
	// Раньше отправка флага в переполненный канал приводила к вечному ожиданию
	db := openTestDB(t)
	script := writeScript(t, `for i in 1 2 3; do echo "FLAG{$i}"; sleep 0.05; done`)

	flagChan := make(chan string) // без буфера и без читателя
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 0)

	done := make(chan error, 1)
	go func() { done <- r.executeScript(context.Background(), "10.0.0.1") }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("executeScript() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("executeScript() hung on a full flag channel")
	}

	// Не отправленные флаги остаются новыми и уйдут в следующем раунде
	unsent, err := db.GetFlagsWithStatus(script, "NEW")
	if err != nil {
		t.Fatalf("GetUnsentFlags() error = %v", err)
	}
	want := []string{"FLAG{1}", "FLAG{2}", "FLAG{3}"}
	if !reflect.DeepEqual(unsent, want) {
		t.Errorf("GetUnsentFlags() = %v, want %v", unsent, want)
	}
}

// startRun запускает раунды в фоне и возвращает канал завершения.
func startRun(r *Runner) (stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("Run() did not return after cancel")
		}
	}
}

// collectFlags читает count флагов из канала.
func collectFlags(t *testing.T, flagChan <-chan string, count int) []string {
	t.Helper()

	var got []string
	for len(got) < count {
		select {
		case flag := <-flagChan:
			got = append(got, flag)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for flags, got %v", got)
		}
	}
	return got
}

func TestRunResendsUnsentFlags(t *testing.T) {
	db := openTestDB(t)
	script := writeScript(t, `echo "FLAG{fresh}"`)

	// Флаг, который раньше не удалось отправить
	if _, err := db.AddFlag("FLAG{stuck}", script, "10.0.0.1"); err != nil {
		t.Fatalf("AddFlag() error = %v", err)
	}
	if err := db.UpdateFlagStatus("FLAG{stuck}", "ERROR"); err != nil {
		t.Fatalf("UpdateFlagStatus() error = %v", err)
	}

	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, time.Hour, testFlagRegex, flagChan, 0)

	stop := startRun(r)
	defer func() {
		if err := stop(); !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	}()

	// Сначала повтор не отправленного флага, потом флаг нового раунда
	got := collectFlags(t, flagChan, 2)
	want := []string{"FLAG{stuck}", "FLAG{fresh}"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("flags = %v, want %v", got, want)
	}
}

func TestRunDoesNotDuplicateBackloggedFlags(t *testing.T) {
	// Пока submitter не разобрал канал, повторная отправка не должна добавлять дубликаты
	db := openTestDB(t)
	script := writeScript(t, `echo "FLAG{fresh}"`)

	if _, err := db.AddFlag("FLAG{stuck}", script, "10.0.0.1"); err != nil {
		t.Fatalf("AddFlag() error = %v", err)
	}
	if err := db.UpdateFlagStatus("FLAG{stuck}", "ERROR"); err != nil {
		t.Fatalf("UpdateFlagStatus() error = %v", err)
	}

	flagChan := make(chan string, 10)
	flagChan <- "FLAG{inflight}"
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, time.Hour, testFlagRegex, flagChan, 0)

	stop := startRun(r)
	defer func() {
		if err := stop(); !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	}()

	// Читать канал можно только после того, как раунд начался (запись о запуске
	// появляется уже после решения о повторной отправке), иначе мы сами освободим канал
	deadline := time.Now().Add(5 * time.Second)
	for {
		runs, err := db.GetRecentLogs(script, 1)
		if err != nil {
			t.Fatalf("GetRecentLogs() error = %v", err)
		}
		if len(runs) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("round did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	got := collectFlags(t, flagChan, 2)
	want := []string{"FLAG{inflight}", "FLAG{fresh}"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("flags = %v, want %v (FLAG{stuck} must not be duplicated)", got, want)
	}
}

func TestStopRoundsFor(t *testing.T) {
	tests := []struct {
		alertRounds int
		want        int
	}{
		{5, 8},
		{2, 3},
		{4, 6},
		{1, 2},
		{3, 5},
		{6, 9},
	}

	for _, tt := range tests {
		if got := stopRoundsFor(tt.alertRounds); got != tt.want {
			t.Errorf("stopRoundsFor(%d) = %d, want %d", tt.alertRounds, got, tt.want)
		}
	}
}

// captureLogs подменяет стандартный логгер на пишущий в буфер.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// waitForRuns ждёт появления по меньшей мере count записей о запусках скрипта.
func waitForRuns(t *testing.T, db *database.DB, script string, count int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		runs, err := db.GetRecentLogs(script, count)
		if err != nil {
			t.Fatalf("GetRecentLogs() error = %v", err)
		}
		if len(runs) >= count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d runs, got %d", count, len(runs))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeChecksystem имитирует checksystem: в конце раунда забирает все отправленные
// флаги и помечает их статусом status.
func fakeChecksystem(db *database.DB, flagChan <-chan string, status string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		for {
			select {
			case flag := <-flagChan:
				if err := db.UpdateFlagStatus(flag, status); err != nil {
					return err
				}
			default:
				return nil
			}
		}
	}
}

func TestRunStopsScriptWithoutAcceptedFlags(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	script := writeScript(t, `echo "nothing useful"`)

	// Порог 3 раунда: предупреждения на 3-м и 4-м, остановка после 5-го
	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 3)

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}
	if !errors.Is(err, ErrIneffective) {
		t.Errorf("Run() error = %v, want it to match ErrIneffective", err)
	}
	if ineffective.Rounds != 5 {
		t.Errorf("Rounds = %d, want 5", ineffective.Rounds)
	}
	if ineffective.Target != "10.0.0.1" {
		t.Errorf("Target = %q, want the only target", ineffective.Target)
	}

	// Скрипт останавливается сразу после раунда остановки
	if runs, err := db.GetRecentLogs(script, 100); err != nil || len(runs) != 5 {
		t.Errorf("script was run %d rounds (%v), want 5", len(runs), err)
	}

	// Предупреждение выдаётся в каждом раунде от порога до остановки
	if got := strings.Count(logs.String(), "target brings no accepted flags"); got != 2 {
		t.Errorf("alerts = %d, want 2; log:\n%s", got, logs.String())
	}
	// Строка называет и скрипт, и цель
	if line := firstLineWith(logs.String(), "target brings no accepted flags"); !strings.Contains(line, "script=exp.sh") || !strings.Contains(line, "target=10.0.0.1") {
		t.Errorf("alert line lacks the script or the target: %q", line)
	}
}

// firstLineWith возвращает первую строку лога, содержащую sub.
func firstLineWith(log, sub string) string {
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, sub) {
			return line
		}
	}
	return ""
}

// runsForTarget считает записи о запусках скрипта по одной цели.
func runsForTarget(t *testing.T, db *database.DB, script, target string) int {
	t.Helper()

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM script_runs WHERE script_path = ? AND target_ip = ?", script, target).Scan(&count); err != nil {
		t.Fatalf("counting runs: %v", err)
	}
	return count
}

// waitForStatus ждёт отчёт о раунде, удовлетворяющий условию, и возвращает его.
func waitForStatus(t *testing.T, reports <-chan RoundStatus, met func(RoundStatus) bool) RoundStatus {
	t.Helper()

	deadline := time.After(5 * time.Second)
	for {
		select {
		case status := <-reports:
			if met(status) {
				return status
			}
		case <-deadline:
			t.Fatal("no round status met the condition")
		}
	}
}

func TestRunStopsOnlyDeadTarget(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	// Флаг приносит только первая цель, вторая мертва с первого раунда
	script := writeScript(t, `if [ "$1" = "10.0.0.1" ]; then echo "FLAG{$(date +%s%N)-$$}"; fi`)

	flagChan := make(chan string, 10)
	reports := make(chan RoundStatus, 64)
	// Порог 2 раунда, отключение после 3-го
	r := New(db, script, []string{"10.0.0.1", "10.0.0.2"}, 10*time.Second, 2, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(fakeChecksystem(db, flagChan, "VALID")).
		WithRoundStatus(func(status RoundStatus) {
			select {
			case reports <- status:
			default:
			}
		})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	// Мёртвая цель отключается после третьего раунда, живая продолжает работать
	stopped := waitForStatus(t, reports, func(status RoundStatus) bool { return len(status.StoppedTargets) == 1 })
	if stopped.Round != 3 || stopped.StoppedTargets[0] != "10.0.0.2" || stopped.ActiveTargets != 1 {
		t.Errorf("status = %+v, want round 3 with only 10.0.0.2 stopped", stopped)
	}

	// Два раунда спустя запуски по мёртвой цели не повторяются, по живой идут
	waitForRuns(t, db, script, 8)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if dead := runsForTarget(t, db, script, "10.0.0.2"); dead != 3 {
		t.Errorf("dead target was run %d times, want 3", dead)
	}
	if alive := runsForTarget(t, db, script, "10.0.0.1"); alive < 5 {
		t.Errorf("alive target was run %d times, want at least 5", alive)
	}
	if got := strings.Count(logs.String(), "target stopped by the effectiveness control"); got != 1 {
		t.Errorf("stops = %d, want 1; log:\n%s", got, logs.String())
	}
	if line := firstLineWith(logs.String(), "target stopped by the effectiveness control"); !strings.Contains(line, "script=exp.sh") || !strings.Contains(line, "target=10.0.0.2") {
		t.Errorf("stop line lacks the script or the target: %q", line)
	}
}

func TestRunStopsWhenLastTargetStops(t *testing.T) {
	db := openTestDB(t)
	dir := t.TempDir()
	// Первая цель мертва с первого раунда; вторая приносит флаг два раунда и замолкает
	script := writeScript(t, `case "$1" in 10.0.0.1) exit 0;; esac`+"\n"+
		`n=$(( $(cat "`+dir+`/$1.cnt" 2>/dev/null || echo 0) + 1 ))`+"\n"+
		`echo $n > "`+dir+`/$1.cnt"`+"\n"+
		`[ "$n" -le 2 ] && echo "FLAG{$1-$n}"`)

	var reports []RoundStatus
	flagChan := make(chan string, 10)
	// Порог 2 раунда, отключение после 3-го
	r := New(db, script, []string{"10.0.0.1", "10.0.0.2"}, 10*time.Second, 2, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(fakeChecksystem(db, flagChan, "VALID")).
		WithRoundStatus(func(status RoundStatus) { reports = append(reports, status) })

	err := r.Run(context.Background())

	// Цели отключаются в разных раундах: первая после 3-го, вторая после 5-го.
	// Скрипт останавливается с отключением последней
	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}
	if ineffective.Target != "10.0.0.2" || ineffective.Rounds != 3 {
		t.Errorf("IneffectiveError = %+v, want target 10.0.0.2 after 3 rounds", ineffective)
	}
	if len(reports) != 5 {
		t.Fatalf("reports = %d, want 5; %+v", len(reports), reports)
	}
	if len(reports[2].StoppedTargets) != 1 || reports[2].StoppedTargets[0] != "10.0.0.1" || reports[2].ActiveTargets != 1 {
		t.Errorf("report 3 = %+v, want only 10.0.0.1 stopped", reports[2])
	}
	if last := reports[4]; last.ActiveTargets != 0 || len(last.StoppedTargets) != 2 || last.RoundsWithoutFlags != 3 {
		t.Errorf("report 5 = %+v, want both targets stopped", last)
	}
	if dead := runsForTarget(t, db, script, "10.0.0.1"); dead != 3 {
		t.Errorf("first target was run %d times, want 3", dead)
	}
	if late := runsForTarget(t, db, script, "10.0.0.2"); late != 5 {
		t.Errorf("second target was run %d times, want 5", late)
	}
}

func TestRunDuplicatesDoNotResetCounter(t *testing.T) {
	db := openTestDB(t)
	captureLogs(t)
	// Один и тот же флаг каждый раунд: принятым он становится только в первом раунде,
	// дальше идут дубликаты
	script := writeScript(t, `echo "FLAG{same}"`)

	// Порог 2 раунда, остановка после 3-го
	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(fakeChecksystem(db, flagChan, "VALID"))

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}

	// Раунд 1 с принятым флагом сбрасывает счётчик, раунды 2-4 дают только дубликаты:
	// остановка на 4-м раунде, а не на 3-м
	if ineffective.Rounds != 3 {
		t.Errorf("Rounds = %d, want 3", ineffective.Rounds)
	}
	if runs, err := db.GetRecentLogs(script, 100); err != nil || len(runs) != 4 {
		t.Errorf("script was run %d rounds (%v), want 4", len(runs), err)
	}
}

func TestRunRejectedFlagsDoNotResetCounter(t *testing.T) {
	db := openTestDB(t)
	captureLogs(t)
	// Каждый раунд скрипт находит новый флаг, но checksystem их отклоняет
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)

	// Порог 2 раунда, остановка после 3-го
	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(fakeChecksystem(db, flagChan, "INVALID"))

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}
	if ineffective.Rounds != 3 {
		t.Errorf("Rounds = %d, want 3", ineffective.Rounds)
	}

	// Новые, но не принятые флаги приравниваются к отсутствию флагов
	if runs, err := db.GetRecentLogs(script, 100); err != nil || len(runs) != 3 {
		t.Errorf("script was run %d rounds (%v), want 3", len(runs), err)
	}
	if stats, err := db.GetFlagStats(script); err != nil || stats.Invalid != 3 || stats.Valid != 0 {
		t.Errorf("stats = %+v (%v), want 3 invalid and 0 valid", stats, err)
	}
}

func TestRunKeepsRunningWhileFlagsAccepted(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)

	// Самый чувствительный порог: предупреждение после 1 раунда, остановка после 2-го
	flagChan := make(chan string, 10)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 1).
		WithRoundFlush(fakeChecksystem(db, flagChan, "VALID"))

	// Раунды идут без остановки, пока не отменят контекст
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	waitForRuns(t, db, script, 6)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if strings.Contains(logs.String(), "target brings no accepted flags") {
		t.Errorf("an alert was issued while flags were being accepted; log:\n%s", logs.String())
	}
	// Флаг раунда, прерванного отменой, остаётся неотправленным - его не учитываем
	if stats, err := db.GetFlagStats(script); err != nil || stats.Valid < 5 || stats.Invalid != 0 {
		t.Errorf("stats = %+v (%v), want at least 5 valid flags and none invalid", stats, err)
	}
}

func TestRunCounterStartsOverOnNewLaunch(t *testing.T) {
	db := openTestDB(t)
	script := writeScript(t, `echo "nothing useful"`)

	// Порог 3 раунда, остановка после 5-го. Раунды с интервалом, чтобы первый запуск
	// можно было прервать после второго раунда
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 200*time.Millisecond, testFlagRegex, make(chan string, 10), 3)

	// Первый запуск прерывают после двух бесполезных раундов
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	waitForRuns(t, db, script, 2)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("first Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first Run() did not return after cancel")
	}
	before, err := db.GetRecentLogs(script, 100)
	if err != nil {
		t.Fatalf("GetRecentLogs() error = %v", err)
	}

	// Новый запуск считает раунды заново: остановка через 5 раундов, а не через 3
	err = r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("second Run() error = %v, want *IneffectiveError", err)
	}
	if after, err := db.GetRecentLogs(script, 100); err != nil || len(after)-len(before) != 5 {
		t.Errorf("second launch was run %d rounds (%v), want 5", len(after)-len(before), err)
	}
}

func TestRunReportsRoundStatus(t *testing.T) {
	db := openTestDB(t)
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)
	flagChan := make(chan string, 10)

	var reports []RoundStatus
	// Флаги отклоняются, счётчик бесполезных раундов растёт: порог 2, остановка после 3-го
	r := New(db, script, []string{"10.0.0.1", "10.0.0.2"}, 10*time.Second, 2, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(fakeChecksystem(db, flagChan, "INVALID")).
		WithRoundStatus(func(status RoundStatus) { reports = append(reports, status) })

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}

	// Отчёт приходит после каждого раунда, включая раунд остановки
	if len(reports) != 3 {
		t.Fatalf("reports = %d, want 3 (one per round)", len(reports))
	}
	for i, report := range reports {
		if report.Round != i+1 || report.Targets != 2 || report.AlertAfter != 2 || report.StopAfter != 3 {
			t.Errorf("report %d = %+v", i+1, report)
		}
		if report.RoundsWithoutFlags != i+1 || report.UpdatedAt.IsZero() {
			t.Errorf("report %d = %+v, want the counter %d and a timestamp", i+1, report, i+1)
		}
		// Обе цели бесполезны одинаково и отключаются в одном раунде
		wantStopped := 0
		if i == 2 {
			wantStopped = 2
		}
		if report.ActiveTargets != 2-wantStopped || len(report.StoppedTargets) != wantStopped {
			t.Errorf("report %d = %+v, want %d targets stopped", i+1, report, wantStopped)
		}
	}
}

func TestRunReportsDisabledMonitoring(t *testing.T) {
	db := openTestDB(t)
	script := writeScript(t, `echo "nothing"`)

	// Отчёты читаются из канала: запись о запуске появляется в начале раунда,
	// до отчёта, и ждать её - гонка
	reports := make(chan RoundStatus, 16)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, make(chan string, 1), 0).
		WithRoundStatus(func(status RoundStatus) {
			select {
			case reports <- status:
			default:
			}
		})

	// Контроль выключен: раунды идут до отмены, пороги в отчёте нулевые
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	var first RoundStatus
	for i := 0; i < 2; i++ {
		select {
		case report := <-reports:
			if i == 0 {
				first = report
			}
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("Run() did not report two rounds")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if first.Round != 1 || first.AlertAfter != 0 || first.StopAfter != 0 {
		t.Errorf("first report = %+v, want round 1 with zero thresholds", first)
	}
}

func TestFlushRoundRetriesUntilAnswered(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	r := New(db, "exp.sh", nil, time.Second, 1, 0, testFlagRegex, make(chan string), 1)

	calls := 0
	r.WithRoundFlush(func(ctx context.Context) error {
		calls++
		if calls <= 3 {
			return errors.New("no answer")
		}
		return nil
	})

	if err := r.flushRound(context.Background()); err != nil {
		t.Fatalf("flushRound() error = %v", err)
	}
	if calls != 4 {
		t.Errorf("flush attempts = %d, want 4 (the first and 3 retries)", calls)
	}
	if got := strings.Count(logs.String(), "sending the flags of the round again"); got != 3 {
		t.Errorf("retry warnings = %d, want 3; log:\n%s", got, logs.String())
	}
	if strings.Contains(logs.String(), "count as not accepted") {
		t.Error("the round was given up although the answer came")
	}
}

func TestFlushRoundGivesUpAfterRetries(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	r := New(db, "exp.sh", nil, time.Second, 1, 0, testFlagRegex, make(chan string), 1)

	// Каждая попытка получает свой запас времени
	var budgets []time.Duration
	r.WithRoundFlush(func(ctx context.Context) error {
		deadline, _ := ctx.Deadline()
		budgets = append(budgets, time.Until(deadline))
		return errors.New("no answer")
	})

	if err := r.flushRound(context.Background()); err != nil {
		t.Fatalf("flushRound() error = %v, want nil: an unanswered round is not a failure to run", err)
	}
	if len(budgets) != 4 {
		t.Fatalf("flush attempts = %d, want 4 (the first and 3 retries)", len(budgets))
	}
	for i, budget := range budgets {
		if budget > flushWait || budget < flushWait-time.Second {
			t.Errorf("attempt %d time budget = %s, want about %s", i+1, budget, flushWait)
		}
	}
	if got := strings.Count(logs.String(), "sending the flags of the round again"); got != 3 {
		t.Errorf("retry warnings = %d, want 3; log:\n%s", got, logs.String())
	}
	if got := strings.Count(logs.String(), "count as not accepted"); got != 1 {
		t.Errorf("give-up warnings = %d, want 1; log:\n%s", got, logs.String())
	}
}

func TestRunStopsWhenChecksystemNeverAnswers(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)

	// Порог 1 раунд, остановка после 2-го
	calls := 0
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, make(chan string, 10), 1).
		WithRoundFlush(func(ctx context.Context) error {
			calls++
			return errors.New("no answer")
		})

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}
	if ineffective.Rounds != 2 {
		t.Errorf("Rounds = %d, want 2", ineffective.Rounds)
	}
	// Каждый раунд - четыре попытки отправки
	if calls != 8 {
		t.Errorf("flush attempts = %d, want 8", calls)
	}

	// Раунд начисляется в счётчик один раз - после всех попыток, а не за каждую попытку
	if got := strings.Count(logs.String(), "no flags accepted in the round"); got != 2 {
		t.Errorf("rounds charged = %d, want 2 (one per round); log:\n%s", got, logs.String())
	}
	if got := strings.Count(logs.String(), "count as not accepted"); got != 2 {
		t.Errorf("give-up warnings = %d, want 2; log:\n%s", got, logs.String())
	}
}

func TestRunDoesNotChargeRoundWhenAnAttemptAnswers(t *testing.T) {
	// Если checksystem ответил хотя бы на одну из попыток раунда, раунд не начисляется
	db := openTestDB(t)
	logs := captureLogs(t)
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)
	flagChan := make(chan string, 10)

	accept := fakeChecksystem(db, flagChan, "VALID")
	calls := 0
	// Самый чувствительный порог: одно начисление - уже предупреждение
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 1).
		WithRoundFlush(func(ctx context.Context) error {
			calls++
			if calls%4 != 0 {
				// Первые три попытки каждого раунда остаются без ответа
				return errors.New("no answer")
			}
			return accept(ctx)
		})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	waitForRuns(t, db, script, 5)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if strings.Contains(logs.String(), "no flags accepted in the round") {
		t.Errorf("a round was charged although an attempt was answered; log:\n%s", logs.String())
	}
	if calls < 16 {
		t.Errorf("flush attempts = %d, want at least 16 (four per round)", calls)
	}
}

func TestRunDoesNotRefetchFailedFlagsAfterStartup(t *testing.T) {
	// Неудачные отправки повторяет submitter: runner не должен ставить их в очередь
	// повторно в начале раунда, иначе флаги шли бы в checksystem дважды
	db := openTestDB(t)
	script := writeScript(t, `echo "FLAG{$(date +%s%N)-$$}"`)
	flagChan := make(chan string, 10)

	var received []string
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, flagChan, 2).
		WithRoundFlush(func(ctx context.Context) error {
			for {
				select {
				case flag := <-flagChan:
					received = append(received, flag)
					if err := db.UpdateFlagStatus(flag, "ERROR"); err != nil {
						t.Errorf("UpdateFlagStatus() error = %v", err)
					}
				default:
					return errors.New("no answer")
				}
			}
		})

	err := r.Run(context.Background())

	var ineffective *IneffectiveError
	if !errors.As(err, &ineffective) {
		t.Fatalf("Run() error = %v, want *IneffectiveError", err)
	}
	if ineffective.Rounds != 3 {
		t.Errorf("Rounds = %d, want 3", ineffective.Rounds)
	}
	if len(received) != 3 {
		t.Errorf("flags passed through the channel = %v, want exactly one per round", received)
	}
}

func TestFlushRoundAgainstHangingChecksystem(t *testing.T) {
	// Настоящий submitter и сервер, который не отвечает на первый запрос дольше
	// отведённого времени
	oldWait := flushWait
	flushWait = 100 * time.Millisecond
	t.Cleanup(func() { flushWait = oldWait })

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(300 * time.Millisecond)
			return
		}
		fmt.Fprint(w, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	}))
	t.Cleanup(server.Close)

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parsing server url: %v", err)
	}
	port, err := strconv.Atoi(serverURL.Port())
	if err != nil {
		t.Fatalf("parsing server port: %v", err)
	}
	cfg := &config.Config{
		Submitter: config.SubmitterConfig{
			Host:         serverURL.Hostname(),
			Port:         port,
			Path:         "/flags",
			Method:       "PUT",
			BatchSize:    50,
			BatchTimeout: time.Hour,
		},
		Statuses: config.StatusesConfig{Accepted: []string{"accepted"}},
	}

	db := openTestDB(t)
	if _, err := db.AddFlag("FLAG{a}", "exp.sh", "10.0.0.1"); err != nil {
		t.Fatalf("AddFlag() error = %v", err)
	}
	flagChan := make(chan string, 1)
	s := submitter.New(db, cfg, flagChan)

	submitterCtx, stopSubmitter := context.WithCancel(context.Background())
	submitterDone := make(chan error, 1)
	go func() { submitterDone <- s.Run(submitterCtx) }()
	t.Cleanup(func() {
		stopSubmitter()
		<-submitterDone
	})

	flagChan <- "FLAG{a}"
	r := New(db, "exp.sh", nil, time.Second, 1, 0, testFlagRegex, flagChan, 1).WithRoundFlush(s.Flush)

	if err := r.flushRound(context.Background()); err != nil {
		t.Fatalf("flushRound() error = %v", err)
	}

	// Первая попытка не дождалась ответа, повторная - отправила флаг и получила вердикт
	if got := calls.Load(); got != 2 {
		t.Errorf("requests to the checksystem = %d, want 2", got)
	}
	if got := flagStatusIn(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status = %q, want VALID", got)
	}
}

// flagStatusIn ждёт, пока флаг получит окончательный статус, и возвращает его.
func flagStatusIn(t *testing.T, db *database.DB, flag string) string {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var status string
		if err := db.QueryRow("SELECT status FROM flags WHERE flag_text = ?", flag).Scan(&status); err != nil {
			t.Fatalf("querying flag status: %v", err)
		}
		if status != "NEW" && status != "SENT" {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("flag %q status did not settle", flag)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunEffectivenessMonitoringDisabled(t *testing.T) {
	db := openTestDB(t)
	logs := captureLogs(t)
	script := writeScript(t, `echo "nothing useful"`)
	r := New(db, script, []string{"10.0.0.1"}, 10*time.Second, 1, 0, testFlagRegex, make(chan string, 10), 0)

	// Раунды идут без остановки, пока не отменят контекст
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	waitForRuns(t, db, script, 5)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if strings.Contains(logs.String(), "target brings no accepted flags") {
		t.Error("an alert was issued while monitoring is disabled")
	}
}
