package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/database"
)

// maxScriptSize ограничивает размер загружаемого файла скрипта.
const maxScriptSize = 16 << 20

// fileModeField - поле формы с правами на файл скрипта, восьмеричное число.
const fileModeField = "mode"

// SecretHeader - заголовок, в котором клиенты передают секрет сервера.
const SecretHeader = "X-Farm-Secret"

// Script - состояние скрипта, которое сервер отдаёт клиентам.
type Script struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Client             string    `json:"client"`
	Status             string    `json:"status"`
	StartedAt          time.Time `json:"started_at"`
	Round              int       `json:"round"`
	Targets            int       `json:"targets"`
	ActiveTargets      int       `json:"active_targets"`
	RoundsWithoutFlags int       `json:"rounds_without_flags"`
	// StoppedTargets - цели, которые отключил контроль эффективности
	StoppedTargets  []string           `json:"stopped_targets,omitempty"`
	AlertAfter      int                `json:"alert_after"`
	StopAfter       int                `json:"stop_after"`
	Flags           database.FlagStats `json:"flags"`
	LastValidFlagAt *time.Time         `json:"last_valid_flag_at,omitempty"`
}

// Server - HTTP API фермы для удалённых клиентов. Все запросы, кроме /healthz,
// должны содержать секрет сервера в заголовке SecretHeader.
type Server struct {
	sup    *Supervisor
	db     *database.DB
	secret string
}

func New(sup *Supervisor, db *database.DB, secret string) *Server {
	return &Server{sup: sup, db: db, secret: secret}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// healthz остаётся открытым: по нему проверяют доступность фермы
	if r.URL.Path != "/healthz" && !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "invalid or missing %s header", SecretHeader)
		return
	}

	path := r.URL.Path
	switch {
	case path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case path == "/scripts" && r.Method == http.MethodPost:
		s.handleUpload(w, r)
	case path == "/scripts" && r.Method == http.MethodGet:
		s.handleList(w, r)
	case path == "/scripts" || path == "/healthz":
		writeError(w, http.StatusMethodNotAllowed, "method %s is not allowed", r.Method)
	case strings.HasPrefix(path, "/scripts/"):
		s.handleScript(w, r, strings.TrimPrefix(path, "/scripts/"))
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

// handleScript маршрутизирует запросы к отдельному скрипту.
func (s *Server) handleScript(w http.ResponseWriter, r *http.Request, rest string) {
	id, action, _ := strings.Cut(rest, "/")
	if id == "" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		info, err := s.sup.Get(id)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.build(info))

	case action == "logs" && r.Method == http.MethodGet:
		s.handleLogs(w, r, id)

	case action == "stop" && r.Method == http.MethodPost:
		info, err := s.sup.Stop(id)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, s.build(info))

	default:
		writeError(w, http.StatusMethodNotAllowed, "method %s is not allowed", r.Method)
	}
}

// handleUpload принимает файл скрипта и запускает его.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	// Сам скрипт плюс запас на прочие поля формы
	r.Body = http.MaxBytesReader(w, r.Body, maxScriptSize+64<<10)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form: %v", err)
		return
	}

	file, header, err := r.FormFile("script")
	if err != nil {
		writeError(w, http.StatusBadRequest, `field "script" with the script file is required`)
		return
	}
	defer file.Close()

	content, err := io.ReadAll(io.LimitReader(file, maxScriptSize+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "reading script: %v", err)
		return
	}
	if len(content) > maxScriptSize {
		writeError(w, http.StatusRequestEntityTooLarge, "script must be smaller than %d bytes", maxScriptSize)
		return
	}

	name := r.FormValue("name")
	if name == "" {
		name = header.Filename
	}
	mode := fs.FileMode(0644)
	if v, err := strconv.ParseUint(r.FormValue(fileModeField), 8, 32); err == nil {
		mode = fs.FileMode(v)
	}

	info, err := s.sup.Start(clientIP(r), name, content, mode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "%v", err)
		return
	}
	writeJSON(w, http.StatusCreated, s.build(info))
}

// handleList отдаёт скрипты; с mine=1 - только загруженные с адреса этого запроса.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	mine := r.URL.Query().Get("mine") == "1"
	ip := clientIP(r)

	infos := s.sup.List()
	scripts := make([]Script, 0, len(infos))
	for _, info := range infos {
		if mine && info.Client != ip {
			continue
		}
		scripts = append(scripts, s.build(info))
	}
	writeJSON(w, http.StatusOK, scripts)
}

// handleLogs отдаёт вывод скрипта: с offset - новые строки, без него - хвост.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, id string) {
	path, err := s.sup.LogPath(id)
	if err != nil {
		writeErr(w, err)
		return
	}

	query := r.URL.Query()
	offset, _ := strconv.ParseInt(query.Get("offset"), 10, 64)
	lines, _ := strconv.Atoi(query.Get("lines"))

	chunk, err := readLog(path, offset, lines)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reading log: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, chunk)
}

// build собирает состояние скрипта: данные надзирателя и статистику флагов
// из общей базы, которую ведёт процесс самого скрипта.
func (s *Server) build(info Info) Script {
	sc := Script{
		ID:                 info.ID,
		Name:               info.Name,
		Client:             info.Client,
		Status:             info.Status,
		StartedAt:          info.StartedAt,
		Round:              info.Round.Round,
		Targets:            info.Round.Targets,
		ActiveTargets:      info.Round.ActiveTargets,
		RoundsWithoutFlags: info.Round.RoundsWithoutFlags,
		StoppedTargets:     info.Round.StoppedTargets,
		AlertAfter:         info.Round.AlertAfter,
		StopAfter:          info.Round.StopAfter,
	}

	stats, err := s.db.GetFlagStats(info.Path)
	if err != nil {
		slog.Error("failed to get flag stats", "id", info.ID, "error", err)
	} else {
		sc.Flags = stats
	}

	last, err := s.db.GetLastValidFlagTime(info.Path)
	if err != nil {
		slog.Error("failed to get last valid flag time", "id", info.ID, "error", err)
	} else if last.Valid {
		at := last.Time
		sc.LastValidFlagAt = &at
	}

	return sc
}

// authorized проверяет секрет клиента в заголовке. Сравнение не зависит от
// времени, чтобы по скорости ответа нельзя было подобрать секрет по байтам.
// Сервер без секрета не принимает ничего.
func (s *Server) authorized(r *http.Request) bool {
	if s.secret == "" {
		return false
	}
	got := r.Header.Get(SecretHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.secret)) == 1
}

// clientIP возвращает адрес клиента без порта.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, format string, args ...any) {
	writeJSON(w, status, map[string]string{"error": fmt.Sprintf(format, args...)})
}

// writeErr переводит ошибку надзирателя в код ответа.
func writeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "%v", err)
		return
	}
	writeError(w, http.StatusInternalServerError, "%v", err)
}
