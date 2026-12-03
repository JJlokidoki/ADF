package submitter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJlokidoki/ADF/config"
	"github.com/JJlokidoki/ADF/database"
)

// fastRetries убирает паузы между повторами, чтобы тесты не ждали секунды.
func fastRetries(t *testing.T) {
	t.Helper()

	oldRetries, oldBase, oldMax := maxRetries, retryBaseDelay, retryMaxDelay
	maxRetries, retryBaseDelay, retryMaxDelay = 3, time.Millisecond, time.Millisecond
	t.Cleanup(func() { maxRetries, retryBaseDelay, retryMaxDelay = oldRetries, oldBase, oldMax })
}

// configForServer возвращает конфиг, отправляющий флаги на тестовый сервер.
func configForServer(t *testing.T, serverURL string) *config.Config {
	t.Helper()

	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatalf("parsing server url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parsing server port: %v", err)
	}

	return &config.Config{
		Submitter: config.SubmitterConfig{
			Host:         u.Hostname(),
			Port:         port,
			Path:         "/flags",
			Method:       "PUT",
			TokenHeader:  "X-Team-Token",
			Token:        "secret",
			BatchSize:    50,
			BatchTimeout: time.Hour,
		},
		Statuses: config.StatusesConfig{
			Queued:   []string{"queued", "pending", "timeout"},
			Accepted: []string{"Flag accepted!", "accepted", "correct"},
			Rejected: []string{"Flag is your own", "invalid", "incorrect", "denied", "too old", "expired"},
		},
	}
}

func TestContainsPattern(t *testing.T) {
	tests := []struct {
		msg     string
		pattern string
		want    bool
	}{
		{"Flag accepted! Earned 12.5 points!", "accepted", true},
		{"Flag accepted! Earned 12.5 points!", "Flag accepted!", true},
		{"[ABC=] Flag is your own", "Flag is your own", true},
		{"Flag is invalid.", "invalid", true},
		// Шаблон не должен срабатывать внутри другого слова
		{"Incorrect flag", "correct", false},
		{"flag is UNACCEPTED", "accepted", false},
		{"correctly stolen", "correct", false},
		{"Flag is incorrect", "incorrect", true},
		// Пустой шаблон не матчится на всё подряд
		{"anything", "", false},
	}

	for _, tt := range tests {
		got := containsPattern(strings.ToLower(tt.msg), strings.ToLower(tt.pattern))
		if got != tt.want {
			t.Errorf("containsPattern(%q, %q) = %v, want %v", tt.msg, tt.pattern, got, tt.want)
		}
	}
}

func TestDetermineStatus(t *testing.T) {
	cfg := configForServer(t, "http://127.0.0.1:1")

	tests := []struct {
		msg  string
		want string
	}{
		{"Flag accepted! Earned 12.5 points!", "VALID"},
		{"CORRECT", "VALID"},
		{"[ABC=] Flag is your own", "INVALID"},
		{"Flag is expired", "INVALID"},
		{"Incorrect flag", "INVALID"},
		{"Queued for validation", "SENT"},
		{"Something the config does not know about", "UNKNOWN"},
	}

	for _, tt := range tests {
		if got := DetermineStatus(cfg, tt.msg); got != tt.want {
			t.Errorf("DetermineStatus(%q) = %q, want %q", tt.msg, got, tt.want)
		}
	}
}

func TestDetermineStatusWholeWordOnly(t *testing.T) {
	// Даже если в rejected нет "incorrect", "correct" не должен принимать флаг
	cfg := configForServer(t, "http://127.0.0.1:1")
	cfg.Statuses.Rejected = []string{"invalid", "denied"}

	if got := DetermineStatus(cfg, "Incorrect flag"); got != "UNKNOWN" {
		t.Errorf("DetermineStatus(\"Incorrect flag\") = %q, want UNKNOWN", got)
	}
}

// recordingServer отвечает на запросы статусами statuses по очереди
// (последний повторяется) и запоминает входящие запросы.
type recordedRequest struct {
	method      string
	path        string
	contentType string
	token       string
	body        []byte
}

func recordingServer(t *testing.T, statuses []int, response string) (*httptest.Server, func() []recordedRequest) {
	t.Helper()

	var mu sync.Mutex
	var requests []recordedRequest

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		index := len(requests)
		requests = append(requests, recordedRequest{
			method:      r.Method,
			path:        r.URL.Path,
			contentType: r.Header.Get("Content-Type"),
			token:       r.Header.Get("X-Team-Token"),
			body:        body,
		})
		mu.Unlock()

		if index >= len(statuses) {
			index = len(statuses) - 1
		}
		w.WriteHeader(statuses[index])
		if response != "" {
			fmt.Fprint(w, response)
			return
		}

		// Без заданного ответа checksystem принимает все флаги запроса
		var flags []string
		_ = json.Unmarshal(body, &flags)
		resp := make([]map[string]string, 0, len(flags))
		for _, flag := range flags {
			resp = append(resp, map[string]string{"flag": flag, "msg": "Flag accepted!"})
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)

	return server, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func TestSubmitFlagsRetriesTransientFailures(t *testing.T) {
	fastRetries(t)
	server, requests := recordingServer(t, []int{503, 429, 200}, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	cfg := configForServer(t, server.URL)

	responses, err := SubmitFlags(context.Background(), &http.Client{}, cfg, []string{"FLAG{a}"})
	if err != nil {
		t.Fatalf("SubmitFlags() error = %v", err)
	}
	if len(responses) != 1 || responses[0].Msg != "Flag accepted!" {
		t.Errorf("SubmitFlags() responses = %+v", responses)
	}

	got := requests()
	if len(got) != 3 {
		t.Fatalf("requests = %d, want 3", len(got))
	}
	// Каждый запрос должен быть полноценным
	var sent []string
	for _, req := range got {
		if req.method != "PUT" || req.path != "/flags" {
			t.Errorf("request = %s %s, want PUT /flags", req.method, req.path)
		}
		if req.contentType != "application/json" || req.token != "secret" {
			t.Errorf("headers = %q / %q, want application/json / secret", req.contentType, req.token)
		}
		sent = append(sent, string(req.body))
	}
	for i, body := range sent {
		if body != `["FLAG{a}"]` {
			t.Errorf("request %d body = %q", i, body)
		}
	}
}

func TestSubmitFlagsNonRetryable(t *testing.T) {
	fastRetries(t)
	server, requests := recordingServer(t, []int{401}, `{"error": "bad token"}`)
	cfg := configForServer(t, server.URL)

	_, err := SubmitFlags(context.Background(), &http.Client{}, cfg, []string{"FLAG{a}"})
	if err == nil {
		t.Fatal("SubmitFlags() with 401 = nil error, want error")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("error = %q, want it to mention status 401", err)
	}
	// 4xx не повторяем: токен не починится сам
	if got := len(requests()); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
}

func TestSubmitFlagsGivesUpAfterMaxRetries(t *testing.T) {
	fastRetries(t)
	server, requests := recordingServer(t, []int{503}, `Service Unavailable`)
	cfg := configForServer(t, server.URL)

	_, err := SubmitFlags(context.Background(), &http.Client{}, cfg, []string{"FLAG{a}"})
	if err == nil {
		t.Fatal("SubmitFlags() with permanent 503 = nil error, want error")
	}
	if got := len(requests()); got != maxRetries+1 {
		t.Errorf("requests = %d, want %d", got, maxRetries+1)
	}
}

func TestSubmitFlagsInvalidResponseIsNotRetried(t *testing.T) {
	fastRetries(t)
	// 200 с HTML вместо JSON: повторять бессмысленно
	server, requests := recordingServer(t, []int{200}, `<html>oops</html>`)
	cfg := configForServer(t, server.URL)

	_, err := SubmitFlags(context.Background(), &http.Client{}, cfg, []string{"FLAG{a}"})
	if err == nil {
		t.Fatal("SubmitFlags() with non-JSON 200 = nil error, want error")
	}
	if got := len(requests()); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
}

func TestSubmitFlagsStopsOnContextCancel(t *testing.T) {
	fastRetries(t)
	server, _ := recordingServer(t, []int{503}, `Service Unavailable`)
	cfg := configForServer(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := SubmitFlags(ctx, &http.Client{}, cfg, []string{"FLAG{a}"})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("SubmitFlags() with cancelled context error = %v, want context.Canceled", err)
	}
}

func openSubmitterDB(t *testing.T) *database.DB {
	t.Helper()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("opening db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func flagStatus(t *testing.T, db *database.DB, flag string) string {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var status string
		err := db.QueryRow("SELECT status FROM flags WHERE flag_text = ?", flag).Scan(&status)
		if err == nil && status != "NEW" && status != "SENT" {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("flag %q status did not settle, last = %q (%v)", flag, status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func addFlag(t *testing.T, db *database.DB, flag string) {
	t.Helper()

	if _, err := db.AddFlag(flag, "exp.py", "10.0.0.1"); err != nil {
		t.Fatalf("AddFlag() error = %v", err)
	}
}

func TestSubmitterRunUpdatesStatus(t *testing.T) {
	fastRetries(t)
	server, _ := recordingServer(t, []int{200}, `[{"flag":"FLAG{a}","msg":"Flag accepted! Earned 12.5 points!"}]`)
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 1

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")

	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)

	flagChan <- "FLAG{a}"

	if got := flagStatus(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status = %q, want VALID", got)
	}
}

func TestSubmitterRunKeepsFailedFlagsForRetry(t *testing.T) {
	fastRetries(t)
	// Раньше флаги при сбое получали ERROR и больше никогда не отправлялись
	server, _ := recordingServer(t, []int{401}, `{"error": "bad token"}`)
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 1

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")

	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)

	flagChan <- "FLAG{a}"

	if got := flagStatus(t, db, "FLAG{a}"); got != "ERROR" {
		t.Errorf("flag status = %q, want ERROR", got)
	}

	// Флаг со статусом ERROR останется в базе до повторной отправки
	unsent, err := db.GetFlagsWithStatus("exp.py", "NEW", "ERROR")
	if err != nil {
		t.Fatalf("GetUnsentFlags() error = %v", err)
	}
	if len(unsent) != 1 || unsent[0] != "FLAG{a}" {
		t.Errorf("GetUnsentFlags() = %v, want [FLAG{a}]", unsent)
	}
}

func TestSubmitterRunFlushesBatchOnShutdown(t *testing.T) {
	server, requests := recordingServer(t, []int{200}, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	cfg := configForServer(t, server.URL)
	// Батч не заполняется и не истекает: остаётся только отправка при завершении
	cfg.Submitter.BatchSize = 50
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")

	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	flagChan <- "FLAG{a}"
	// Даём submitter принять флаг в батч
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}

	if got := len(requests()); got != 1 {
		t.Errorf("requests = %d, want 1 (last batch must be flushed)", got)
	}
	if got := flagStatus(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status = %q, want VALID", got)
	}
}

func TestSubmitterFlushSubmitsBatchImmediately(t *testing.T) {
	server, requests := recordingServer(t, []int{200}, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	cfg := configForServer(t, server.URL)
	// Батч не заполняется и не истекает сам: уходит только по Flush
	cfg.Submitter.BatchSize = 50
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")

	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)

	// Флаг и запрос на отправку приходят почти одновременно: флаг должен попасть в батч
	flagChan <- "FLAG{a}"
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := s.Flush(flushCtx); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	// После Flush вердикт checksystem уже записан в базу
	if got := flagStatus(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status = %q, want VALID", got)
	}
	got := requests()
	if len(got) != 1 || string(got[0].body) != `["FLAG{a}"]` {
		t.Errorf("requests = %+v, want one with FLAG{a}", got)
	}
}

func TestSubmitterFlushWaitsForVerdict(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		fmt.Fprint(w, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	}))
	t.Cleanup(server.Close)
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 50
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")

	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)

	flagChan <- "FLAG{a}"
	flushDone := make(chan error, 1)
	go func() {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer flushCancel()
		flushDone <- s.Flush(flushCtx)
	}()

	// Пока checksystem не ответил, Flush не завершается
	select {
	case err := <-flushDone:
		t.Fatalf("Flush() returned before the checksystem answered: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-flushDone:
		if err != nil {
			t.Errorf("Flush() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Flush() did not return after the checksystem answered")
	}
	if got := flagStatus(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status = %q, want VALID", got)
	}
}

func TestSubmitterFlushEmptyBatch(t *testing.T) {
	server, requests := recordingServer(t, []int{200}, `[]`)
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 50
	cfg.Submitter.BatchTimeout = time.Hour

	s := New(openSubmitterDB(t), cfg, make(chan string, 1))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(cancel)

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := s.Flush(flushCtx); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if got := len(requests()); got != 0 {
		t.Errorf("requests = %d, want 0 for an empty batch", got)
	}
}

// startSubmitter запускает submitter в фоне и останавливает его по завершении теста.
func startSubmitter(t *testing.T, s *Submitter) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Submitter.Run() did not return after cancel")
		}
	})
}

// everyRequestContains проверяет, что тело каждого запроса равно want.
func everyRequestContains(t *testing.T, requests []recordedRequest, want ...string) {
	t.Helper()

	if len(requests) != len(want) {
		t.Fatalf("requests = %d, want %d", len(requests), len(want))
	}
	for i, req := range requests {
		if string(req.body) != want[i] {
			t.Errorf("request %d body = %s, want %s", i+1, req.body, want[i])
		}
	}
}

func TestSubmitterFlushResendsUndeliveredFlags(t *testing.T) {
	fastRetries(t)
	// Одна отправка с повторами - это четыре запроса; все они отклоняются,
	// а на пятый checksystem отвечает
	server, requests := recordingServer(t, []int{503, 503, 503, 503, 200}, `[{"flag":"FLAG{a}","msg":"Flag accepted!"}]`)
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 50
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	addFlag(t, db, "FLAG{a}")
	flagChan := make(chan string, 1)
	s := New(db, cfg, flagChan)
	startSubmitter(t, s)

	flagChan <- "FLAG{a}"
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()

	// Первая отправка не удалась
	if err := s.Flush(flushCtx); err == nil {
		t.Fatal("Flush() = nil error while the checksystem fails, want error")
	}
	if got := flagStatus(t, db, "FLAG{a}"); got != "ERROR" {
		t.Errorf("flag status after failed flush = %q, want ERROR", got)
	}

	// Новых флагов в канале нет, но повторная отправка снова отправляет тот же флаг
	if err := s.Flush(flushCtx); err != nil {
		t.Fatalf("second Flush() error = %v", err)
	}
	if got := flagStatus(t, db, "FLAG{a}"); got != "VALID" {
		t.Errorf("flag status after retried flush = %q, want VALID", got)
	}

	everyRequestContains(t, requests(), `["FLAG{a}"]`, `["FLAG{a}"]`, `["FLAG{a}"]`, `["FLAG{a}"]`, `["FLAG{a}"]`)
}

// waitForRequests ждёт, пока checksystem получит count запросов.
func waitForRequests(t *testing.T, requests func() []recordedRequest, count int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for len(requests()) < count {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d requests, got %d", count, len(requests()))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSubmitterSendsUndeliveredWithNextBatch(t *testing.T) {
	fastRetries(t)
	server, requests := recordingServer(t, []int{503, 503, 503, 503, 200, 200}, "")
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 2
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	for _, flag := range []string{"FLAG{a}", "FLAG{b}", "FLAG{c}"} {
		addFlag(t, db, flag)
	}
	flagChan := make(chan string, 3)
	s := New(db, cfg, flagChan)
	startSubmitter(t, s)

	// Батч из двух флагов заполняется и отправляется, но checksystem недоступен
	flagChan <- "FLAG{a}"
	flagChan <- "FLAG{b}"
	waitForRequests(t, requests, 4)

	// Новый флаг уходит вместе с двумя не дошедшими: часть a, b и часть c
	flagChan <- "FLAG{c}"
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := s.Flush(flushCtx); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	everyRequestContains(t, requests(),
		`["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`,
		`["FLAG{a}","FLAG{b}"]`, `["FLAG{c}"]`)
	for _, flag := range []string{"FLAG{a}", "FLAG{b}", "FLAG{c}"} {
		if got := flagStatus(t, db, flag); got != "VALID" {
			t.Errorf("flag %s status = %q, want VALID", flag, got)
		}
	}
}

func TestSubmitterSendsUndeliveredInParts(t *testing.T) {
	fastRetries(t)
	// Части: четыре неудачных запроса за первые два флага, затем успешная отправка
	// четырёх флагов двумя частями по batch_size
	server, requests := recordingServer(t, []int{503, 503, 503, 503, 200, 200}, "")
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 2
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	for _, flag := range []string{"FLAG{a}", "FLAG{b}", "FLAG{c}", "FLAG{d}"} {
		addFlag(t, db, flag)
	}
	flagChan := make(chan string, 4)
	s := New(db, cfg, flagChan)
	startSubmitter(t, s)

	flagChan <- "FLAG{a}"
	flagChan <- "FLAG{b}"
	waitForRequests(t, requests, 4)

	flagChan <- "FLAG{c}"
	flagChan <- "FLAG{d}"
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer flushCancel()
	if err := s.Flush(flushCtx); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}

	everyRequestContains(t, requests(),
		`["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`,
		`["FLAG{a}","FLAG{b}"]`, `["FLAG{c}","FLAG{d}"]`)
}

func TestSubmitterStopsSendingPartsAfterFailure(t *testing.T) {
	fastRetries(t)
	// Запросы: первые четыре - неудачная отправка a, b; затем a, b принимаются,
	// c, d - четыре неудачи; затем c, d и e, f принимаются
	server, requests := recordingServer(t, []int{503, 503, 503, 503, 200, 503, 503, 503, 503, 200, 200}, "")
	cfg := configForServer(t, server.URL)
	cfg.Submitter.BatchSize = 2
	cfg.Submitter.BatchTimeout = time.Hour

	db := openSubmitterDB(t)
	flags := []string{"FLAG{a}", "FLAG{b}", "FLAG{c}", "FLAG{d}", "FLAG{e}", "FLAG{f}"}
	for _, flag := range flags {
		addFlag(t, db, flag)
	}
	flagChan := make(chan string, len(flags))
	s := New(db, cfg, flagChan)
	startSubmitter(t, s)

	// a, b не доставляются
	flagChan <- "FLAG{a}"
	flagChan <- "FLAG{b}"
	waitForRequests(t, requests, 4)

	// a, b принимаются первой частью, вторая часть с c, d отклоняется
	flagChan <- "FLAG{c}"
	flagChan <- "FLAG{d}"
	waitForRequests(t, requests, 9)

	// Не доставленные c, d уходят повторно вместе с e, f
	flagChan <- "FLAG{e}"
	flagChan <- "FLAG{f}"
	waitForRequests(t, requests, 11)

	everyRequestContains(t, requests(),
		`["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`, `["FLAG{a}","FLAG{b}"]`,
		`["FLAG{a}","FLAG{b}"]`,
		`["FLAG{c}","FLAG{d}"]`, `["FLAG{c}","FLAG{d}"]`, `["FLAG{c}","FLAG{d}"]`, `["FLAG{c}","FLAG{d}"]`,
		`["FLAG{c}","FLAG{d}"]`, `["FLAG{e}","FLAG{f}"]`)

	// Успешно отправленные части повторно не отправлялись, а в конце приняты все флаги
	deadline := time.Now().Add(5 * time.Second)
	for {
		pending := 0
		for _, flag := range flags {
			var status string
			if err := db.QueryRow("SELECT status FROM flags WHERE flag_text = ?", flag).Scan(&status); err != nil {
				t.Fatalf("querying status of %s: %v", flag, err)
			}
			if status != "VALID" {
				pending++
			}
		}
		if pending == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d flags are still not valid", pending)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
