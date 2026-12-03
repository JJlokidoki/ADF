package submitter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/config"
	"github.com/JJlokidoki/ADF/database"
)

// RequestTimeout ограничивает один HTTP-запрос к checksystem.
const RequestTimeout = 10 * time.Second

// Повторы при временных сбоях (checksystem недоступен, 429, 5xx).
// Переменные, а не константы, чтобы тесты могли их ускорить.
var (
	maxRetries     = 3
	retryBaseDelay = 2 * time.Second
	retryMaxDelay  = 8 * time.Second
)

// flushTimeout ограничивает отправку последнего батча при завершении работы.
const flushTimeout = 3 * time.Second

// maxResponseSize ограничивает размер читаемого ответа checksystem.
const maxResponseSize = 1 << 20

type FlagResponse struct {
	Flag string `json:"flag"`
	Msg  string `json:"msg"`
}

type Submitter struct {
	db        *database.DB
	cfg       *config.Config
	flagChan  <-chan string
	client    *http.Client
	flushChan chan flushRequest
	script    string // имя скрипта для строк лога
}

// flushRequest просит Run немедленно отправить накопленный батч;
// результат отправки приходит в reply.
type flushRequest struct {
	ctx   context.Context
	reply chan error
}

func New(db *database.DB, cfg *config.Config, flagChan <-chan string) *Submitter {
	return &Submitter{
		db:        db,
		cfg:       cfg,
		flagChan:  flagChan,
		client:    &http.Client{Timeout: RequestTimeout},
		flushChan: make(chan flushRequest),
	}
}

// WithScript задаёт имя скрипта, которое submitter добавляет в свои строки лога.
func (s *Submitter) WithScript(name string) *Submitter {
	s.script = name
	return s
}

// log возвращает логгер с именем скрипта, если оно задано.
func (s *Submitter) log() *slog.Logger {
	if s.script == "" {
		return slog.Default()
	}
	return slog.Default().With("script", s.script)
}

func (s *Submitter) batchSize() int {
	if size := s.cfg.Submitter.BatchSize; size > 0 {
		return size
	}
	return 1
}

func (s *Submitter) batchTimeout() time.Duration {
	if d := s.cfg.Submitter.BatchTimeout; d > 0 {
		return d
	}
	return 5 * time.Second
}

// Flush просит немедленно отправить накопленный батч вместе с флагами, которые
// не удалось отправить раньше, и ждёт ответа checksystem. Ошибка означает, что
// ответ за время жизни ctx не получен: флаги будут отправлены повторно при
// следующем Flush или вместе со следующим батчем.
func (s *Submitter) Flush(ctx context.Context) error {
	req := flushRequest{ctx: ctx, reply: make(chan error, 1)}
	select {
	case s.flushChan <- req:
	case <-ctx.Done():
		return ctx.Err()
	}

	select {
	case err := <-req.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Submitter) Run(ctx context.Context) error {
	batchSize := s.batchSize()
	batchTimeout := s.batchTimeout()

	var batch []string
	// Флаги, которые не удалось отправить: уходят повторно вместе со следующим батчем
	var unsent []string
	// submit отправляет флаги вместе с не дошедшими в прошлый раз и запоминает
	// те, что снова не доставлены, до следующей попытки
	submit := func(ctx context.Context, flags []string) error {
		flags = append(unsent, flags...)
		unsent = nil

		var err error
		unsent, err = s.submitBatch(ctx, flags)
		return err
	}

	timer := time.NewTimer(batchTimeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			// Флаги, которые скрипты успели найти, собираем и отправляем
			s.drainFlags(&batch)
			if len(batch) > 0 {
				// Контекст фермы уже отменён, поэтому для последнего батча создаём отдельный
				flushCtx, cancel := context.WithTimeout(context.Background(), flushTimeout)
				submit(flushCtx, batch)
				cancel()
			}
			return ctx.Err()

		case flag := <-s.flagChan:
			batch = append(batch, flag)
			// Отмечаем сразу при получении, чтобы раунд не отправил флаг повторно как не отправленный
			s.setStatus(flag, "SENT")
			if len(batch) >= batchSize {
				submit(ctx, batch)
				batch = nil
				resetTimer(timer, batchTimeout)
			}

		case <-timer.C:
			if len(batch) > 0 {
				submit(ctx, batch)
				batch = nil
			}
			resetTimer(timer, batchTimeout)

		case req := <-s.flushChan:
			// Сначала забираем из канала всё, что скрипты уже нашли, иначе флаг,
			// отправленный вперегонки с запросом, выпал бы из батча
			s.drainFlags(&batch)
			// Отправка ограничена временем того, кто ждёт ответ, а не временем жизни фермы
			req.reply <- submit(req.ctx, batch)
			batch = nil
			resetTimer(timer, batchTimeout)
		}
	}
}

// drainFlags переносит в батч все флаги, которые уже ждут в канале.
func (s *Submitter) drainFlags(batch *[]string) {
	for {
		select {
		case flag := <-s.flagChan:
			*batch = append(*batch, flag)
			s.setStatus(flag, "SENT")
		default:
			return
		}
	}
}

// resetTimer заново запускает таймер, отбрасывая необработанное срабатывание.
func resetTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// submitBatch отправляет флаги частями не больше batch_size. Если какая-то часть
// не доставлена, следующие части не отправляются. Возвращает флаги, которые
// доставить не удалось, с ошибкой последней попытки.
func (s *Submitter) submitBatch(ctx context.Context, flags []string) ([]string, error) {
	batchSize := s.batchSize()
	for len(flags) > batchSize {
		notSent, err := s.submitChunk(ctx, flags[:batchSize])
		if err != nil {
			rest := flags[batchSize:]
			s.markNotSent(rest)
			return append(notSent, rest...), err
		}
		flags = flags[batchSize:]
	}
	return s.submitChunk(ctx, flags)
}

// markNotSent помечает флаги ошибкой отправки, чтобы они ушли повторно.
func (s *Submitter) markNotSent(flags []string) {
	for _, flag := range flags {
		s.setStatus(flag, "ERROR")
	}
}

// submitChunk отправляет флаги одним запросом и записывает вердикты checksystem.
// Если отправка не удалась, возвращает те же флаги как не доставленные.
func (s *Submitter) submitChunk(ctx context.Context, flags []string) ([]string, error) {
	if len(flags) == 0 {
		return nil, nil
	}

	responses, err := submitFlags(ctx, s.client, s.cfg, flags, s.log())
	if err != nil {
		s.log().Error("failed to submit flags", "error", err, "batch_size", len(flags))
		s.markNotSent(flags)
		return flags, err
	}

	// Создаем карту для статусов и сообщений
	type FlagInfo struct {
		Status string
		Msg    string
	}
	flagInfoMap := make(map[string]FlagInfo)
	for _, resp := range responses {
		flagInfoMap[resp.Flag] = FlagInfo{
			Status: DetermineStatus(s.cfg, resp.Msg),
			Msg:    resp.Msg,
		}
	}

	validCount := 0
	invalidCount := 0
	queuedCount := 0

	// ANSI цветовые коды
	const (
		colorReset  = "\033[0m"
		colorRed    = "\033[31m"
		colorGreen  = "\033[32m"
		colorYellow = "\033[33m"
		colorGray   = "\033[90m"
	)

	for _, flag := range flags {
		info, ok := flagInfoMap[flag]
		if !ok {
			info = FlagInfo{Status: "SENT", Msg: ""}
		}

		// Форматируем сообщение сервера
		formattedMsg := s.formatServerMessage(info.Msg)

		// Нераспознанное сообщение считаем отправленным, чтобы не слать флаг повторно
		status := info.Status
		if status == "UNKNOWN" {
			s.log().Warn("unrecognized checksystem message, add it to [statuses]", "flag", flag, "msg", info.Msg)
			status = "SENT"
		}

		switch status {
		case "VALID":
			validCount++
			fmt.Printf("%s✅ %s [ACCEPTED]%s\n", colorGreen, flag, colorReset)
		case "INVALID":
			invalidCount++
			fmt.Printf("%s❌ %s [REJECTED]%s\n", colorRed, flag, colorReset)
		default:
			queuedCount++
			fmt.Printf("%s⏳ %s [QUEUED]%s\n", colorYellow, flag, colorReset)
		}
		if formattedMsg != "" {
			fmt.Printf("%s   %s%s\n", colorGray, formattedMsg, colorReset)
		}

		s.setStatus(flag, status)
	}

	s.log().Info("flags submitted", "total", len(flags), "valid", validCount, "invalid", invalidCount, "queued", queuedCount)
	return nil, nil
}

// setStatus обновляет статус флага в базе.
func (s *Submitter) setStatus(flag, status string) {
	if err := s.db.UpdateFlagStatus(flag, status); err != nil {
		s.log().Error("failed to update flag status", "flag", flag, "status", status, "error", err)
	}
}

// SubmitFlags отправляет пакет флагов в checksystem одним запросом, повторяя его
// при временных сбоях: checksystem недоступен, 429 или 5xx.
func SubmitFlags(ctx context.Context, client *http.Client, cfg *config.Config, flags []string) ([]FlagResponse, error) {
	return submitFlags(ctx, client, cfg, flags, slog.Default())
}

func submitFlags(ctx context.Context, client *http.Client, cfg *config.Config, flags []string, log *slog.Logger) ([]FlagResponse, error) {
	payload, err := json.Marshal(flags)
	if err != nil {
		return nil, fmt.Errorf("marshaling flags: %w", err)
	}
	url := fmt.Sprintf("http://%s:%d%s", cfg.Submitter.Host, cfg.Submitter.Port, cfg.Submitter.Path)

	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			if err := sleepContext(ctx, retryDelay(attempt)); err != nil {
				return nil, err
			}
		}

		responses, retryable, err := sendRequest(ctx, client, cfg, url, payload)
		if err == nil {
			return responses, nil
		}
		if !retryable || attempt >= maxRetries {
			return nil, err
		}
		log.Warn("flag submission failed, retrying", "retry", attempt+1, "of", maxRetries, "error", err)
	}
}

// sendRequest выполняет один запрос. retryable сообщает, имеет ли смысл повторить его.
func sendRequest(ctx context.Context, client *http.Client, cfg *config.Config, url string, payload []byte) (responses []FlagResponse, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, cfg.Submitter.Method, url, bytes.NewReader(payload))
	if err != nil {
		return nil, false, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if cfg.Submitter.TokenHeader != "" && cfg.Submitter.Token != "" {
		req.Header.Set(cfg.Submitter.TokenHeader, cfg.Submitter.Token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, true, fmt.Errorf("reading response: %w", err)
	}

	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, true, fmt.Errorf("rate limit exceeded (429)")
	case resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("checksystem returned status %d", resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, false, fmt.Errorf("checksystem returned status %d: %s", resp.StatusCode, responseSnippet(body))
	}

	if err := json.Unmarshal(body, &responses); err != nil {
		return nil, false, fmt.Errorf("parsing response JSON: %w: %s", err, responseSnippet(body))
	}
	return responses, false, nil
}

// responseSnippet возвращает начало ответа в одну строку для сообщений об ошибках.
func responseSnippet(body []byte) string {
	const maxLen = 200
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > maxLen {
		snippet = snippet[:maxLen] + "..."
	}
	return strings.ReplaceAll(snippet, "\n", " ")
}

// retryDelay возвращает паузу перед попыткой attempt (начиная с 1): 2s, 4s, 8s...
func retryDelay(attempt int) time.Duration {
	delay := retryBaseDelay * time.Duration(1<<(attempt-1))
	if delay > retryMaxDelay {
		return retryMaxDelay
	}
	return delay
}

// sleepContext ждёт d, но прерывается при отмене контекста.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DetermineStatus определяет статус флага по сообщению checksystem:
// VALID, INVALID, SENT (в очереди) или UNKNOWN, если сообщение не распознано.
func DetermineStatus(cfg *config.Config, msg string) string {
	msgLower := strings.ToLower(msg)

	// Проверяем accepted статусы
	for _, pattern := range cfg.Statuses.Accepted {
		if containsPattern(msgLower, strings.ToLower(pattern)) {
			return "VALID"
		}
	}

	// Проверяем rejected статусы
	for _, pattern := range cfg.Statuses.Rejected {
		if containsPattern(msgLower, strings.ToLower(pattern)) {
			return "INVALID"
		}
	}

	// Проверяем queued статусы
	for _, pattern := range cfg.Statuses.Queued {
		if containsPattern(msgLower, strings.ToLower(pattern)) {
			return "SENT"
		}
	}

	return "UNKNOWN"
}

// containsPattern ищет pattern в msg как подстроку, но не внутри другого слова:
// шаблон "correct" не должен срабатывать на "incorrect".
func containsPattern(msg, pattern string) bool {
	if pattern == "" {
		return false
	}

	startIsWord := isWordByte(pattern, 0)
	endIsWord := isWordByte(pattern, len(pattern)-1)

	for from := 0; from+len(pattern) <= len(msg); {
		i := strings.Index(msg[from:], pattern)
		if i < 0 {
			return false
		}
		i += from

		// Перед началом и после конца шаблона не должно быть буквы или цифры,
		// если сам шаблон начинается или заканчивается ими
		if (!startIsWord || !isWordByte(msg, i-1)) && (!endIsWord || !isWordByte(msg, i+len(pattern))) {
			return true
		}
		from = i + 1
	}
	return false
}

// isWordByte сообщает, является ли байт s[idx] буквой, цифрой или подчёркиванием.
func isWordByte(s string, idx int) bool {
	if idx < 0 || idx >= len(s) {
		return false
	}
	b := s[idx]
	return b == '_' || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9')
}

func (s *Submitter) formatServerMessage(msg string) string {
	if msg == "" {
		return ""
	}

	// Пробуем распарсить как JSON
	var jsonData interface{}
	if err := json.Unmarshal([]byte(msg), &jsonData); err == nil {
		// Это JSON, форматируем с отступами
		formatted, err := json.MarshalIndent(jsonData, "   ", "  ")
		if err == nil {
			// Заменяем переносы строк на переносы с отступом
			return strings.ReplaceAll(string(formatted), "\n", "\n   ")
		}
	}

	// Если не JSON, возвращаем как есть
	return msg
}
