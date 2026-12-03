package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/JJlokidoki/ADF/runner"
)

// ExitCodeIneffective - код возврата, с которым farm run завершает скрипт,
// переставший приносить принятые флаги.
const ExitCodeIneffective = 3

// Статусы скрипта.
const (
	StatusRunning     = "running"
	StatusStopping    = "stopping"
	StatusStopped     = "stopped"
	StatusIneffective = "ineffective"
	StatusCrashed     = "crashed"
)

const (
	// stopTimeout - сколько скрипту даётся на корректную остановку по SIGINT
	stopTimeout = 10 * time.Second
	killTimeout = 2 * time.Second
	// maxNameLen ограничивает длину имени файла скрипта
	maxNameLen = 100

	metaFileName   = "meta.json"
	statusFileName = "status.json"
	outputLogName  = "output.log"
	statusFileArg  = "--status-file"
)

// ErrNotFound возвращается для неизвестного id скрипта.
var ErrNotFound = errors.New("script not found")

// meta хранится в meta.json каталога скрипта и переживает перезапуск сервера.
type meta struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Client        string    `json:"client"`
	Path          string    `json:"path"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at"`
	ExitCode      *int      `json:"exit_code,omitempty"`
	StopRequested bool      `json:"stop_requested,omitempty"`
}

// Info - состояние скрипта по данным надзирателя, без статистики флагов.
type Info struct {
	meta
	Status string
	Round  runner.RoundStatus
}

// script - один загруженный скрипт и его процесс.
type script struct {
	meta meta
	dir  string
	log  *os.File // дескриптор output.log, закрывается после завершения процесса

	mu       sync.Mutex
	child    *exec.Cmd // nil, если процесс усыновлён после перезапуска сервера
	exited   bool
	exitCode *int // nil, если код возврата неизвестен
	exitedCh chan struct{}
}

// Supervisor запускает загруженные скрипты отдельными процессами farm run
// и следит за ними. Скрипты переживают перезапуск сервера.
type Supervisor struct {
	dir    string
	binary string

	mu      sync.Mutex
	scripts map[string]*script
	// reapers учитывает горутины, дожидающиеся завершения процессов скриптов
	reapers sync.WaitGroup
}

// NewSupervisor создаёт надзирателя и подхватывает скрипты, запущенные прошлым
// экземпляром сервера: живые процессы остаются running, остальные получают статус
// по записанному коду возврата или последнему статусу раунда.
func NewSupervisor(dir, binary string) (*Supervisor, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("creating scripts dir: %w", err)
	}

	s := &Supervisor{dir: dir, binary: binary, scripts: make(map[string]*script)}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading scripts dir: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		sc, err := loadScript(filepath.Join(dir, entry.Name()))
		if err != nil {
			slog.Warn("skipping script dir", "dir", entry.Name(), "error", err)
			continue
		}
		s.scripts[sc.meta.ID] = sc
		if sc.running() {
			slog.Info("adopted running script", "id", sc.meta.ID, "name", sc.meta.Name, "pid", sc.meta.PID)
		}
	}
	return s, nil
}

func loadScript(dir string) (*script, error) {
	data, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		return nil, err
	}
	var m meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", metaFileName, err)
	}
	if m.ID == "" || m.PID == 0 || m.Path == "" {
		return nil, errors.New("incomplete meta")
	}
	return &script{meta: m, dir: dir, exitCode: m.ExitCode}, nil
}

// Start сохраняет скрипт и запускает его отдельным процессом farm run.
func (s *Supervisor) Start(clientIP, name string, content []byte, mode fs.FileMode) (Info, error) {
	name, err := cleanName(name)
	if err != nil {
		return Info{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := newID()
	if err != nil {
		return Info{}, err
	}
	dir := filepath.Join(s.dir, id)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return Info{}, fmt.Errorf("creating script dir: %w", err)
	}

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, mode.Perm()|0600); err != nil {
		return Info{}, fmt.Errorf("saving script: %w", err)
	}

	// Вывод процесса пишется сразу в файл: так скрипт переживает перезапуск сервера
	log, err := os.OpenFile(filepath.Join(dir, outputLogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return Info{}, fmt.Errorf("creating output log: %w", err)
	}

	cmd := exec.Command(s.binary, "run", path, statusFileArg, filepath.Join(dir, statusFileName))
	cmd.Dir = dir
	cmd.Stdout = log
	cmd.Stderr = log
	setOwnProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		log.Close()
		return Info{}, fmt.Errorf("starting script: %w", err)
	}

	sc := &script{
		meta: meta{
			ID:        id,
			Name:      name,
			Client:    clientIP,
			Path:      path,
			PID:       cmd.Process.Pid,
			StartedAt: time.Now(),
		},
		dir:      dir,
		log:      log,
		child:    cmd,
		exitedCh: make(chan struct{}),
	}
	if err := sc.saveMetaLocked(); err != nil {
		slog.Error("failed to save script meta", "id", id, "error", err)
	}
	s.scripts[id] = sc

	slog.Info("script started", "id", id, "name", name, "client", clientIP, "pid", sc.meta.PID)

	s.reapers.Add(1)
	go sc.wait(&s.reapers)

	return sc.info(), nil
}

// waitReapers дожидается, пока все запущенные надзирателем процессы завершатся
// и их коды возврата будут записаны.
func (s *Supervisor) waitReapers() {
	s.reapers.Wait()
}

// wait дожидается завершения процесса и запоминает код возврата.
func (sc *script) wait(reapers *sync.WaitGroup) {
	defer reapers.Done()

	code := -1
	if err := sc.child.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			slog.Error("waiting for script process", "id", sc.meta.ID, "error", err)
		}
	} else {
		code = 0
	}

	sc.log.Close()

	sc.mu.Lock()
	sc.exited = true
	sc.exitCode = &code
	sc.meta.ExitCode = &code
	if err := sc.saveMetaLocked(); err != nil {
		slog.Error("failed to save script meta", "id", sc.meta.ID, "error", err)
	}
	sc.mu.Unlock()
	close(sc.exitedCh)

	slog.Info("script exited", "id", sc.meta.ID, "name", sc.meta.Name, "exit_code", code)
}

// running сообщает, работает ли процесс скрипта.
func (sc *script) running() bool {
	sc.mu.Lock()
	child, exited := sc.child, sc.exited
	sc.mu.Unlock()

	if child != nil {
		return !exited
	}
	// Усыновлённый процесс сверяем по командной строке
	return processAlive(sc.meta.PID, sc.meta.Path)
}

// status определяет статус скрипта по процессу, коду возврата и последнему раунду.
func (sc *script) status() string {
	running := sc.running()

	sc.mu.Lock()
	defer sc.mu.Unlock()

	switch {
	case running && sc.meta.StopRequested:
		return StatusStopping
	case running:
		return StatusRunning
	case sc.meta.StopRequested:
		return StatusStopped
	}

	if sc.exitCode != nil {
		switch *sc.exitCode {
		case ExitCodeIneffective:
			return StatusIneffective
		case 0:
			return StatusStopped
		default:
			return StatusCrashed
		}
	}

	// Код возврата неизвестен (процесс усыновлён после перезапуска сервера):
	// судим по последнему статусу раунда
	if st := sc.readStatus(); st.StopAfter > 0 && st.RoundsWithoutFlags >= st.StopAfter {
		return StatusIneffective
	}
	return StatusStopped
}

func (sc *script) info() Info {
	return Info{
		meta:   sc.snapshotMeta(),
		Status: sc.status(),
		Round:  sc.readStatus(),
	}
}

// snapshotMeta возвращает копию meta под блокировкой.
func (sc *script) snapshotMeta() meta {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.meta
}

// readStatus читает последний статус раунда, записанный процессом скрипта.
func (sc *script) readStatus() runner.RoundStatus {
	var st runner.RoundStatus
	data, err := os.ReadFile(filepath.Join(sc.dir, statusFileName))
	if err != nil {
		return st
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return runner.RoundStatus{}
	}
	return st
}

// saveMetaLocked записывает meta.json атомарно. Вызывать под sc.mu.
func (sc *script) saveMetaLocked() error {
	data, err := json.Marshal(sc.meta)
	if err != nil {
		return err
	}
	tmp := filepath.Join(sc.dir, metaFileName+".tmp")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(sc.dir, metaFileName))
}

// get возвращает скрипт по id.
func (s *Supervisor) get(id string) (*script, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scripts[id]
	if !ok {
		return nil, ErrNotFound
	}
	return sc, nil
}

// List возвращает все скрипты, свежие впереди.
func (s *Supervisor) List() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	infos := make([]Info, 0, len(s.scripts))
	for _, sc := range s.scripts {
		infos = append(infos, sc.info())
	}
	sortInfos(infos)
	return infos
}

// Get возвращает состояние скрипта.
func (s *Supervisor) Get(id string) (Info, error) {
	sc, err := s.get(id)
	if err != nil {
		return Info{}, err
	}
	return sc.info(), nil
}

// LogPath возвращает путь к файлу вывода скрипта.
func (s *Supervisor) LogPath(id string) (string, error) {
	sc, err := s.get(id)
	if err != nil {
		return "", err
	}
	return filepath.Join(sc.dir, outputLogName), nil
}

// Stop корректно останавливает скрипт: SIGINT, при необходимости SIGKILL.
// Дожидается завершения процесса и возвращает итоговое состояние.
func (s *Supervisor) Stop(id string) (Info, error) {
	sc, err := s.get(id)
	if err != nil {
		return Info{}, err
	}

	sc.mu.Lock()
	if !sc.meta.StopRequested {
		sc.meta.StopRequested = true
		if err := sc.saveMetaLocked(); err != nil {
			slog.Error("failed to save script meta", "id", id, "error", err)
		}
	}
	pid := sc.meta.PID
	name := sc.meta.Name
	sc.mu.Unlock()

	if !sc.running() {
		return sc.info(), nil
	}

	slog.Info("stopping script", "id", id, "name", name, "pid", pid)
	if err := interruptProcess(pid); err != nil {
		slog.Warn("failed to interrupt script", "id", id, "pid", pid, "error", err)
	}

	if !sc.waitExit(stopTimeout) {
		slog.Warn("script did not stop in time, killing", "id", id, "pid", pid)
		_ = killProcess(pid)
		sc.waitExit(killTimeout)
	}

	return sc.info(), nil
}

// waitExit ждёт завершения процесса не дольше d.
func (sc *script) waitExit(d time.Duration) bool {
	sc.mu.Lock()
	child := sc.child
	sc.mu.Unlock()

	if child != nil {
		select {
		case <-sc.exitedCh:
			return true
		case <-time.After(d):
			return false
		}
	}

	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !processAlive(sc.meta.PID, sc.meta.Path) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// sortInfos упорядочивает скрипты по времени запуска, свежие впереди.
func sortInfos(infos []Info) {
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].StartedAt.After(infos[j].StartedAt)
	})
}

// cleanName оставляет от имени скрипта только имя файла и проверяет его.
func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("script name is required")
	}
	// Имя может прийти с путём клиента; Windows использует обратный слэш
	name = filepath.Base(filepath.FromSlash(strings.ReplaceAll(name, "\\", "/")))
	if name == "." || name == ".." || name == "/" || len(name) > maxNameLen {
		return "", fmt.Errorf("invalid script name")
	}
	return name, nil
}

// newID возвращает случайный идентификатор скрипта.
func newID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating id: %w", err)
	}
	return hex.EncodeToString(b), nil
}
