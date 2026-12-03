//go:build unix

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/JJlokidoki/ADF/database"
)

// fakeFarm создаёт исполняемую заглушку farm run с той же сигнатурой:
// run <script> --status-file <file>. Заглушка ловит SIGINT и завершается с кодом 0.
func fakeFarm(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "farm")
	script := "#!/bin/bash\n" +
		"status=\"$4\"\n" +
		"trap 'echo stopped; exit 0' INT\n" +
		body + "\n"
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatalf("writing fake farm: %v", err)
	}
	return path
}

// fakeRounds имитирует раунды фермы: пишет статус и строку вывода каждый тик.
const fakeRounds = `for i in $(seq 1 400); do
  echo "{\"round\":$i,\"targets\":3,\"active_targets\":3,\"rounds_without_flags\":0,\"alert_after\":5,\"stop_after\":8,\"updated_at\":\"2026-01-01T00:00:00Z\"}" > "$status"
  echo "starting round round=$i"
  sleep 0.05
done
`

// fakeIneffective имитирует остановку неэффективного скрипта: код возврата 3.
const fakeIneffective = `echo '{"round":8,"targets":3,"active_targets":0,"rounds_without_flags":8,"stopped_targets":["10.0.0.1","10.0.0.2","10.0.0.3"],"alert_after":5,"stop_after":8,"updated_at":"2026-01-01T00:00:00Z"}' > "$status"
echo "SCRIPT STOPPED"
exit 3
`

// killProcesses завершает процессы заглушек и дожидается их смерти: иначе они
// дописывают файлы в каталог, который тест уже удаляет.
func killProcesses(t *testing.T, pids ...int) {
	t.Helper()

	for _, pid := range pids {
		_ = killProcess(pid)
	}
	waitFor(t, "the fake processes to die", func() bool {
		for _, pid := range pids {
			if syscall.Kill(pid, 0) == nil && !isZombie(pid) {
				return false
			}
		}
		return true
	})
}

// isZombie сообщает, завершился ли процесс и ожидает ли освобождения его pid.
func isZombie(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// Состояние идёт после имени процесса в скобках
	stat := string(data)
	if i := strings.LastIndex(stat, ")"); i >= 0 {
		stat = stat[i+1:]
	}
	return strings.HasPrefix(strings.TrimSpace(stat), "Z")
}

// processState описывает состояние процесса для сообщений об ошибках.
func processState(pid int) string {
	stat, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	return fmt.Sprintf("stat=%q cmdline=%q", strings.TrimSpace(string(stat)), strings.ReplaceAll(string(cmdline), "\x00", " "))
}

// testSecret - секрет, который тестовые клиенты передают серверу.
const testSecret = "0123456789abcdef0123456789abcdef"

// harness разворачивает надзирателя и обработчик API поверх временного каталога.
type harness struct {
	srv     *Server
	sup     *Supervisor
	scripts string
}

func newHarness(t *testing.T, binary string) *harness {
	t.Helper()

	root := t.TempDir()
	db, err := database.Open(filepath.Join(root, "farm.db"))
	if err != nil {
		t.Fatalf("opening db: %v", err)
	}
	scripts := filepath.Join(root, "scripts")
	sup, err := NewSupervisor(scripts, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}

	h := &harness{srv: New(sup, db, testSecret), sup: sup, scripts: scripts}
	t.Cleanup(func() {
		// Заглушки не должны переживать тест, а надзиратель - дописывать meta.json
		// в каталог, который тест уже удаляет
		var pids []int
		for _, info := range sup.List() {
			pids = append(pids, info.PID)
		}
		killProcesses(t, pids...)
		sup.waitReapers()
		db.Close()
	})
	return h
}

// call выполняет запрос к API от имени клиента clientIP с верным секретом.
func (h *harness) call(t *testing.T, method, path, clientIP string, body *bytes.Buffer, contentType string) (int, []byte) {
	t.Helper()
	return h.callWithSecret(t, testSecret, method, path, clientIP, body, contentType)
}

// callWithSecret выполняет запрос с указанным секретом; пустой - без заголовка.
func (h *harness) callWithSecret(t *testing.T, secret, method, path, clientIP string, body *bytes.Buffer, contentType string) (int, []byte) {
	t.Helper()

	var reader *bytes.Buffer
	if body == nil {
		reader = &bytes.Buffer{}
	} else {
		reader = body
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = clientIP + ":40000"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if secret != "" {
		req.Header.Set(SecretHeader, secret)
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (h *harness) upload(t *testing.T, clientIP, name, content string) (Script, int) {
	t.Helper()

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("script", name)
	if err != nil {
		t.Fatalf("CreateFormFile() error = %v", err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatalf("writing form: %v", err)
	}
	if err := form.WriteField("mode", "0755"); err != nil {
		t.Fatalf("WriteField() error = %v", err)
	}
	form.Close()

	code, data := h.call(t, http.MethodPost, "/scripts", clientIP, &body, form.FormDataContentType())
	var sc Script
	if code == http.StatusCreated {
		if err := json.Unmarshal(data, &sc); err != nil {
			t.Fatalf("parsing upload response: %v", err)
		}
	}
	return sc, code
}

func (h *harness) list(t *testing.T, clientIP string, mine bool) []Script {
	t.Helper()

	path := "/scripts"
	if mine {
		path += "?mine=1"
	}
	code, data := h.call(t, http.MethodGet, path, clientIP, nil, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, code, data)
	}
	var scripts []Script
	if err := json.Unmarshal(data, &scripts); err != nil {
		t.Fatalf("parsing list response: %v", err)
	}
	return scripts
}

func (h *harness) stop(t *testing.T, id string) (Script, int) {
	t.Helper()

	code, data := h.call(t, http.MethodPost, "/scripts/"+id+"/stop", "10.0.0.1", nil, "")
	var sc Script
	if code == http.StatusOK {
		if err := json.Unmarshal(data, &sc); err != nil {
			t.Fatalf("parsing stop response: %v", err)
		}
	}
	return sc, code
}

func (h *harness) logs(t *testing.T, id, query string) LogChunk {
	t.Helper()

	path := "/scripts/" + id + "/logs"
	if query != "" {
		path += "?" + query
	}
	code, data := h.call(t, http.MethodGet, path, "10.0.0.1", nil, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, code, data)
	}
	var chunk LogChunk
	if err := json.Unmarshal(data, &chunk); err != nil {
		t.Fatalf("parsing logs response: %v", err)
	}
	return chunk
}

// waitFor ждёт выполнения условия не дольше 5 секунд.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUploadRecordsClientAndRuns(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeRounds))

	sc, code := h.upload(t, "10.0.0.5", "x.sh", "#!/bin/bash\necho hi\n")
	if code != http.StatusCreated {
		t.Fatalf("POST /scripts = %d, want 201", code)
	}
	if sc.Client != "10.0.0.5" || sc.Name != "x.sh" || sc.Status != StatusRunning {
		t.Errorf("uploaded script = %+v", sc)
	}

	// Файл сохранён внутри каталога скрипта и с правами клиента
	info, err := h.sup.Get(sc.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if !strings.HasPrefix(info.Path, h.scripts+string(filepath.Separator)) {
		t.Errorf("script saved outside the scripts dir: %s", info.Path)
	}
	stat, err := os.Stat(info.Path)
	if err != nil {
		t.Fatalf("stat() error = %v", err)
	}
	if fs.FileMode(stat.Mode().Perm())&0100 == 0 {
		t.Errorf("script mode = %v, want executable", stat.Mode().Perm())
	}

	// Раунды и состояние видны почти сразу
	waitFor(t, "the first round", func() bool {
		info, _ := h.sup.Get(sc.ID)
		return info.Round.Round >= 1
	})
	got, err := h.sup.Get(sc.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if got.Round.Targets != 3 || got.Round.ActiveTargets != 3 || got.Round.AlertAfter != 5 || got.Round.StopAfter != 8 {
		t.Errorf("round status = %+v", got.Round)
	}
	if len(got.Round.StoppedTargets) != 0 {
		t.Errorf("stopped targets = %v, want none while every target earns flags", got.Round.StoppedTargets)
	}

	// Скрипт виден только своему клиенту, если не запрошены все
	if scripts := h.list(t, "10.0.0.5", true); len(scripts) != 1 || scripts[0].ID != sc.ID {
		t.Errorf("own scripts = %+v, want the uploaded one", scripts)
	}
	if scripts := h.list(t, "10.0.0.6", true); len(scripts) != 0 {
		t.Errorf("other client's own scripts = %+v, want none", scripts)
	}
	if scripts := h.list(t, "10.0.0.6", false); len(scripts) != 1 {
		t.Errorf("all scripts = %+v, want one", scripts)
	}

	// Вывод процесса попадает в логи
	chunk := h.logs(t, sc.ID, "")
	joined := strings.Join(chunk.Lines, "\n")
	if !strings.Contains(joined, "starting round round=1") {
		t.Errorf("log tail = %q, want round lines", joined)
	}

	// Остановка дожидается завершения процесса
	stopped, code := h.stop(t, sc.ID)
	if code != http.StatusOK || stopped.Status != StatusStopped {
		t.Fatalf("POST stop = %d %+v, want 200 stopped", code, stopped)
	}
	if processAlive(info.PID, info.Path) {
		t.Error("script process is still running after stop")
	}
}

func TestUploadKeepsOnlyFileName(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeIneffective))

	// Путь в имени не должен вывести файл за пределы каталога скриптов
	sc, code := h.upload(t, "10.0.0.5", "../../evil.sh", "x")
	if code != http.StatusCreated {
		t.Fatalf("POST /scripts = %d, want 201", code)
	}
	if sc.Name != "evil.sh" {
		t.Errorf("name = %q, want evil.sh", sc.Name)
	}

	// Без файла скрипта запрос отклоняется
	code, data := h.call(t, http.MethodPost, "/scripts", "10.0.0.5", nil, "")
	if code != http.StatusBadRequest {
		t.Errorf("POST without script = %d (%s), want 400", code, data)
	}
}

func TestIneffectiveExitStatus(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeIneffective))

	sc, _ := h.upload(t, "10.0.0.5", "bad.sh", "x")
	waitFor(t, "ineffective status", func() bool {
		info, _ := h.sup.Get(sc.ID)
		return info.Status == StatusIneffective
	})
}

// spawnOrphan запускает процесс, неотличимый от оставшегося после перезапуска
// сервера: своя группа процессов, вывод в файл и meta.json с его pid.
func spawnOrphan(t *testing.T, scriptsDir, binary, id, name string) meta {
	t.Helper()

	dir := filepath.Join(scriptsDir, id)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	path := filepath.Join(dir, name)
	writeFile(t, path, "x")

	log, err := os.OpenFile(filepath.Join(dir, outputLogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		t.Fatalf("OpenFile() error = %v", err)
	}
	defer log.Close()

	cmd := exec.Command(binary, "run", path, statusFileArg, filepath.Join(dir, statusFileName))
	cmd.Dir = dir
	cmd.Stdout = log
	cmd.Stderr = log
	setOwnProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { killProcesses(t, cmd.Process.Pid) })
	// Забираем статус процесса, чтобы он не остался зомби
	go cmd.Wait()

	m := meta{ID: id, Name: name, Client: "10.0.0.9", Path: path, PID: cmd.Process.Pid, StartedAt: time.Now()}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	writeFile(t, filepath.Join(dir, metaFileName), string(data))
	return m
}

func TestAdoptRunningScriptOnRestart(t *testing.T) {
	binary := fakeFarm(t, fakeRounds)
	dir := filepath.Join(t.TempDir(), "scripts")
	m := spawnOrphan(t, dir, binary, "1913f5e4", "x.sh")

	// Новый сервер видит процесс живым
	sup, err := NewSupervisor(dir, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	infos := sup.List()
	if len(infos) != 1 || infos[0].ID != m.ID || infos[0].Status != StatusRunning || infos[0].Client != "10.0.0.9" {
		t.Fatalf("adopted scripts = %+v, want the running one from 10.0.0.9", infos)
	}

	// Усыновлённый процесс можно остановить
	stopped, err := sup.Stop(m.ID)
	if err != nil || stopped.Status != StatusStopped {
		t.Fatalf("Stop() = %+v, %v, want stopped", stopped, err)
	}
	if processAlive(m.PID, m.Path) {
		t.Errorf("adopted process is still running after stop: %s", processState(m.PID))
	}

	// Следующий сервер узнаёт об остановке из meta.json
	next, err := NewSupervisor(dir, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	if infos := next.List(); len(infos) != 1 || infos[0].Status != StatusStopped {
		t.Errorf("scripts after stop = %+v, want stopped", infos)
	}
}

func TestDoesNotAdoptReusedPID(t *testing.T) {
	// pid существует, но принадлежит уже другому процессу
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		_ = other.Process.Kill()
		_ = other.Wait()
	})
	waitFor(t, "the other process to start", func() bool {
		data, err := os.ReadFile("/proc/" + strconv.Itoa(other.Process.Pid) + "/cmdline")
		return err == nil && len(data) > 0
	})

	dir := filepath.Join(t.TempDir(), "scripts")
	m := meta{ID: "1913f5e4", Name: "x.sh", Client: "10.0.0.9", Path: "/nonexistent/x.sh", PID: other.Process.Pid, StartedAt: time.Now()}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	writeFile(t, filepath.Join(dir, m.ID, metaFileName), string(data))

	sup, err := NewSupervisor(dir, "unused")
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	if infos := sup.List(); len(infos) != 1 || infos[0].Status == StatusRunning {
		t.Errorf("scripts = %+v, want not running for a reused pid", infos)
	}
	// Остановка такого скрипта не должна трогать чужой процесс
	stopped, err := sup.Stop(m.ID)
	if err != nil || stopped.Status != StatusStopped {
		t.Fatalf("Stop() = %+v, %v, want stopped", stopped, err)
	}
	if err := syscall.Kill(other.Process.Pid, 0); err != nil {
		t.Errorf("the unrelated process was affected: %v", err)
	}
}

func TestStatusOfDeadScriptAfterRestart(t *testing.T) {
	binary := fakeFarm(t, fakeIneffective)
	dir := filepath.Join(t.TempDir(), "scripts")

	// Процесс завершился, пока сервер не работал: код возврата записан в meta
	first, err := NewSupervisor(dir, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	info, err := first.Start("10.0.0.9", "bad.sh", []byte("x"), 0755)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	waitFor(t, "the script to exit", func() bool {
		got, _ := first.Get(info.ID)
		return got.Status == StatusIneffective
	})

	second, err := NewSupervisor(dir, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	if infos := second.List(); len(infos) != 1 || infos[0].Status != StatusIneffective {
		t.Errorf("scripts = %+v, want ineffective by exit code", infos)
	}

	// Кода возврата нет (сервер не был родителем): судим по последнему статусу раунда
	writeFile(t, filepath.Join(dir, "aaaa1111", "meta.json"), `{"id":"aaaa1111","name":"y.sh","client":"10.0.0.7","path":"/nonexistent/y.sh","pid":99999999,"started_at":"2026-01-01T00:00:00Z","stop_requested":true}`)
	writeFile(t, filepath.Join(dir, "bbbb2222", "meta.json"), `{"id":"bbbb2222","name":"z.sh","client":"10.0.0.7","path":"/nonexistent/z.sh","pid":99999999,"started_at":"2026-01-01T00:00:00Z"}`)
	writeFile(t, filepath.Join(dir, "bbbb2222", "status.json"), `{"round":8,"rounds_without_flags":8,"stop_after":8}`)
	writeFile(t, filepath.Join(dir, "cccc3333", "meta.json"), `{"id":"cccc3333","name":"w.sh","client":"10.0.0.7","path":"/nonexistent/w.sh","pid":99999999,"started_at":"2026-01-01T00:00:00Z"}`)

	// Контроль эффективности отключил все цели: раундов без флагов ровно порог
	writeFile(t, filepath.Join(dir, "dddd4444", "meta.json"), `{"id":"dddd4444","name":"v.sh","client":"10.0.0.7","path":"/nonexistent/v.sh","pid":99999999,"started_at":"2026-01-01T00:00:00Z"}`)
	writeFile(t, filepath.Join(dir, "dddd4444", "status.json"), `{"round":5,"targets":2,"active_targets":0,"stopped_targets":["10.0.0.1","10.0.0.2"],"rounds_without_flags":3,"stop_after":3}`)
	// Отключена только часть целей: скрипт не остановлен контролем, его убили снаружи
	writeFile(t, filepath.Join(dir, "eeee5555", "meta.json"), `{"id":"eeee5555","name":"u.sh","client":"10.0.0.7","path":"/nonexistent/u.sh","pid":99999999,"started_at":"2026-01-01T00:00:00Z"}`)
	writeFile(t, filepath.Join(dir, "eeee5555", "status.json"), `{"round":4,"targets":2,"active_targets":1,"stopped_targets":["10.0.0.1"],"rounds_without_flags":0,"stop_after":3}`)

	third, err := NewSupervisor(dir, binary)
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	statuses := map[string]string{}
	for _, info := range third.List() {
		statuses[info.ID] = info.Status
	}
	want := map[string]string{
		"aaaa1111": StatusStopped, "bbbb2222": StatusIneffective, "cccc3333": StatusStopped,
		"dddd4444": StatusIneffective, "eeee5555": StatusStopped,
	}
	for id, status := range want {
		if statuses[id] != status {
			t.Errorf("script %s status = %q, want %q", id, statuses[id], status)
		}
	}
}

func TestStopUnknownScript(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeRounds))

	if _, code := h.stop(t, "deadbeef"); code != http.StatusNotFound {
		t.Errorf("POST stop of unknown id = %d, want 404", code)
	}
	if _, data := h.call(t, http.MethodGet, "/scripts/deadbeef", "10.0.0.1", nil, ""); !bytes.Contains(data, []byte("not found")) {
		t.Errorf("GET unknown id = %s, want not found", data)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func TestReadLog(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		chunk, err := readLog(filepath.Join(t.TempDir(), "none.log"), 0, 10)
		if err != nil || len(chunk.Lines) != 0 || chunk.NextOffset != 0 {
			t.Errorf("readLog() = %+v, %v, want empty", chunk, err)
		}
	})

	t.Run("tail skips incomplete last line", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "out.log")
		writeFile(t, path, "one\ntwo\nthree\npar")

		chunk, err := readLog(path, 0, 2)
		if err != nil {
			t.Fatalf("readLog() error = %v", err)
		}
		if strings.Join(chunk.Lines, "|") != "two|three" {
			t.Errorf("lines = %v, want [two three]", chunk.Lines)
		}
		if chunk.NextOffset != int64(len("one\ntwo\nthree\n")) {
			t.Errorf("next offset = %d, want %d", chunk.NextOffset, len("one\ntwo\nthree\n"))
		}
	})

	t.Run("follow from offset", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "out.log")
		writeFile(t, path, "one\ntwo\nthree\npar")

		chunk, err := readLog(path, int64(len("one\n")), 0)
		if err != nil {
			t.Fatalf("readLog() error = %v", err)
		}
		if strings.Join(chunk.Lines, "|") != "two|three" {
			t.Errorf("lines = %v, want [two three]", chunk.Lines)
		}

		// Файл дописали - клиент получает только новое
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("OpenFile() error = %v", err)
		}
		f.WriteString("tial\nfour\n")
		f.Close()

		chunk, err = readLog(path, chunk.NextOffset, 0)
		if err != nil {
			t.Fatalf("readLog() error = %v", err)
		}
		if strings.Join(chunk.Lines, "|") != "partial|four" {
			t.Errorf("lines = %v, want [partial four]", chunk.Lines)
		}
	})

	t.Run("tail drops line cut at the start", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "out.log")
		// Строки длиннее половины хвоста: начало чтения разрежет первую из них
		line := strings.Repeat("x", 200) + "\n"
		writeFile(t, path, strings.Repeat(line, 10))

		chunk, err := readLog(path, 0, 1000)
		if err != nil {
			t.Fatalf("readLog() error = %v", err)
		}
		for _, l := range chunk.Lines {
			if l != strings.Repeat("x", 200) {
				t.Errorf("got a truncated line of %d bytes", len(l))
				break
			}
		}
		if len(chunk.Lines) < 5 {
			t.Errorf("lines = %d, want the whole file", len(chunk.Lines))
		}
	})
}

func TestClientIP(t *testing.T) {
	tests := []struct{ remote, want string }{
		{"10.0.0.5:40000", "10.0.0.5"},
		{"[::1]:5000", "::1"},
		{"10.0.0.5", "10.0.0.5"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		r.RemoteAddr = tt.remote
		if got := clientIP(r); got != tt.want {
			t.Errorf("clientIP(%q) = %q, want %q", tt.remote, got, tt.want)
		}
	}
}

func TestListOrdersNewestFirst(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeIneffective))

	first, _ := h.upload(t, "10.0.0.5", "a.sh", "x")
	// Гарантируем разное время запуска
	time.Sleep(5 * time.Millisecond)
	second, _ := h.upload(t, "10.0.0.5", "b.sh", "x")

	scripts := h.list(t, "10.0.0.5", true)
	if len(scripts) != 2 || scripts[0].ID != second.ID || scripts[1].ID != first.ID {
		t.Errorf("order = %s, %s; want newest first (%s, %s)", scripts[0].ID, scripts[1].ID, second.ID, first.ID)
	}
}

func TestHealth(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeRounds))
	if code, _ := h.call(t, http.MethodGet, "/healthz", "10.0.0.1", nil, ""); code != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200", code)
	}
	if code, _ := h.call(t, http.MethodGet, "/nope", "10.0.0.1", nil, ""); code != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", code)
	}
	if code, _ := h.call(t, http.MethodDelete, "/scripts", "10.0.0.1", nil, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /scripts = %d, want 405", code)
	}
}

func TestSecretRequired(t *testing.T) {
	h := newHarness(t, fakeFarm(t, fakeRounds))

	// Без секрета и с чужим секретом сервер отказывает во всём, кроме healthz
	requests := []struct{ method, path string }{
		{http.MethodGet, "/scripts"},
		{http.MethodGet, "/scripts?mine=1"},
		{http.MethodGet, "/scripts/aaaa1111"},
		{http.MethodGet, "/scripts/aaaa1111/logs"},
		{http.MethodPost, "/scripts"},
		{http.MethodPost, "/scripts/aaaa1111/stop"},
	}
	for _, secret := range []string{"", "wrong"} {
		for _, r := range requests {
			code, data := h.callWithSecret(t, secret, r.method, r.path, "10.0.0.5", nil, "")
			if code != http.StatusUnauthorized || !bytes.Contains(data, []byte(SecretHeader)) {
				t.Errorf("%s %s with secret %q = %d %s, want 401 naming the header", r.method, r.path, secret, code, data)
			}
		}
		if code, _ := h.callWithSecret(t, secret, http.MethodGet, "/healthz", "10.0.0.5", nil, ""); code != http.StatusOK {
			t.Errorf("GET /healthz with secret %q = %d, want 200: healthz stays open", secret, code)
		}
	}

	// Ничего не было запущено
	if scripts := h.sup.List(); len(scripts) != 0 {
		t.Errorf("scripts = %+v, want none", scripts)
	}

	// С верным секретом запросы проходят
	if code, _ := h.call(t, http.MethodGet, "/scripts", "10.0.0.5", nil, ""); code != http.StatusOK {
		t.Errorf("GET /scripts with the right secret = %d, want 200", code)
	}
}

func TestServerWithoutSecretRejectsEverything(t *testing.T) {
	root := t.TempDir()
	db, err := database.Open(filepath.Join(root, "farm.db"))
	if err != nil {
		t.Fatalf("opening db: %v", err)
	}
	defer db.Close()
	sup, err := NewSupervisor(filepath.Join(root, "scripts"), "unused")
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}

	// Сервер без секрета не должен принимать запросы с пустым заголовком
	srv := New(sup, db, "")
	req := httptest.NewRequest(http.MethodGet, "/scripts", nil)
	req.Header.Set(SecretHeader, "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET /scripts without a server secret = %d, want 401", rec.Code)
	}
}

func TestLoadOrCreateSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), SecretFile)
	hexSecret := regexp.MustCompile(`^[0-9a-f]{32}$`)

	// Первая попытка читает несуществующий файл и создаёт секрет
	secret, created, err := LoadOrCreateSecret(path, false)
	if err != nil || !created || !hexSecret.MatchString(secret) {
		t.Fatalf("LoadOrCreateSecret() = %q, %v, %v, want a new 32-hex secret", secret, created, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != secret+"\n" {
		t.Errorf("file content = %q, want the secret", data)
	}
	if stat, _ := os.Stat(path); stat.Mode().Perm() != 0600 {
		t.Errorf("file mode = %v, want 0600: the secret gives control over the farm", stat.Mode().Perm())
	}

	// Следующий запуск использует тот же секрет
	again, created, err := LoadOrCreateSecret(path, false)
	if err != nil || created || again != secret {
		t.Errorf("second LoadOrCreateSecret() = %q, %v, %v, want the saved secret", again, created, err)
	}

	// Замена создаёт новый секрет и перезаписывает файл
	rotated, created, err := LoadOrCreateSecret(path, true)
	if err != nil || !created || rotated == secret {
		t.Errorf("LoadOrCreateSecret(rotate) = %q, %v, %v, want a different new secret", rotated, created, err)
	}
	if data, _ := os.ReadFile(path); string(data) != rotated+"\n" {
		t.Errorf("file content after rotate = %q, want the new secret", data)
	}

	// Пустой файл не оставляет сервер без секрета
	writeFile(t, path, "\n")
	if fresh, created, err := LoadOrCreateSecret(path, false); err != nil || !created || !hexSecret.MatchString(fresh) {
		t.Errorf("LoadOrCreateSecret(empty file) = %q, %v, %v, want a new secret", fresh, created, err)
	}

	// Файл с чужими правами закрывается от остальных пользователей
	writeFile(t, path, " abc \n")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	loaded, created, err := LoadOrCreateSecret(path, false)
	if err != nil || created || loaded != "abc" {
		t.Errorf("LoadOrCreateSecret(loose file) = %q, %v, %v, want the saved secret trimmed", loaded, created, err)
	}
	if stat, _ := os.Stat(path); stat.Mode().Perm() != 0600 {
		t.Errorf("file mode = %v, want 0600", stat.Mode().Perm())
	}
}
