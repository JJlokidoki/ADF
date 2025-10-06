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

type FlagResponse struct {
	Flag string `json:"flag"`
	Msg  string `json:"msg"`
}

type Submitter struct {
	db       *database.DB
	cfg      *config.Config
	flagChan <-chan string
	client   *http.Client
}

func New(db *database.DB, cfg *config.Config, flagChan <-chan string) *Submitter {
	return &Submitter{
		db:       db,
		cfg:      cfg,
		flagChan: flagChan,
		client:   &http.Client{},
	}
}

func (s *Submitter) Run(ctx context.Context) error {
	batchSize := s.cfg.Submitter.BatchSize
	if batchSize <= 0 {
		batchSize = 1
	}

	batchTimeout := s.cfg.Submitter.BatchTimeout
	if batchTimeout <= 0 {
		batchTimeout = 5 * time.Second
	}

	var batch []string
	timer := time.NewTimer(batchTimeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			if len(batch) > 0 {
				s.submitBatch(batch)
			}
			return ctx.Err()

		case flag := <-s.flagChan:
			batch = append(batch, flag)
			if len(batch) >= batchSize {
				s.submitBatch(batch)
				batch = nil
				timer.Reset(batchTimeout)
			}

		case <-timer.C:
			if len(batch) > 0 {
				s.submitBatch(batch)
				batch = nil
			}
			timer.Reset(batchTimeout)
		}
	}
}

func (s *Submitter) submitBatch(flags []string) {
	if len(flags) == 0 {
		return
	}

	url := fmt.Sprintf("http://%s:%d%s", s.cfg.Submitter.Host, s.cfg.Submitter.Port, s.cfg.Submitter.Path)

	payload, err := json.Marshal(flags)
	if err != nil {
		slog.Error("failed to marshal flags", "error", err)
		for _, flag := range flags {
			s.db.UpdateFlagStatus(flag, "ERROR")
		}
		return
	}

	req, err := http.NewRequest(s.cfg.Submitter.Method, url, bytes.NewBuffer(payload))
	if err != nil {
		slog.Error("failed to create request", "error", err)
		for _, flag := range flags {
			s.db.UpdateFlagStatus(flag, "ERROR")
		}
		return
	}

	req.Header.Set("Content-Type", "application/json")
	if s.cfg.Submitter.TokenHeader != "" && s.cfg.Submitter.Token != "" {
		req.Header.Set(s.cfg.Submitter.TokenHeader, s.cfg.Submitter.Token)
	}

	for _, flag := range flags {
		if err := s.db.UpdateFlagStatus(flag, "SENT"); err != nil {
			slog.Error("failed to update flag status to SENT", "error", err)
		}
	}

	var body []byte
	var responses []FlagResponse
	retryCount := 0

	for {
		resp, err := s.client.Do(req)
		if err != nil {
			slog.Error("failed to send request", "error", err, "batch_size", len(flags))
			for _, flag := range flags {
				s.db.UpdateFlagStatus(flag, "ERROR")
			}
			return
		}

		body, err = io.ReadAll(resp.Body)
		resp.Body.Close()

		if err != nil {
			slog.Error("failed to read response", "error", err)
			return
		}

		// Если получили 429, ждем 2 секунды и повторяем
		if resp.StatusCode == 429 {
			retryCount++
			slog.Warn("rate limit exceeded, retrying", "retry", retryCount, "wait", "2s")
			time.Sleep(2 * time.Second)

			// Создаем новый запрос (старый уже использован)
			req, err = http.NewRequest(s.cfg.Submitter.Method, url, bytes.NewBuffer(payload))
			if err != nil {
				slog.Error("failed to create retry request", "error", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			if s.cfg.Submitter.TokenHeader != "" && s.cfg.Submitter.Token != "" {
				req.Header.Set(s.cfg.Submitter.TokenHeader, s.cfg.Submitter.Token)
			}
			continue
		}

		// Если статус не 429, выходим из цикла
		break
	}

	if err := json.Unmarshal(body, &responses); err != nil {
		slog.Error("failed to parse response JSON", "error", err, "body", string(body))
		for _, flag := range flags {
			s.db.UpdateFlagStatus(flag, "ERROR")
		}
		return
	}

	// Создаем карту для статусов и сообщений
	type FlagInfo struct {
		Status string
		Msg    string
	}
	flagInfoMap := make(map[string]FlagInfo)
	for _, resp := range responses {
		status := s.determineStatus(resp.Msg)
		flagInfoMap[resp.Flag] = FlagInfo{
			Status: status,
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

		if info.Status == "VALID" {
			validCount++
			fmt.Printf("%s✅ %s [ACCEPTED]%s\n", colorGreen, flag, colorReset)
			if formattedMsg != "" {
				fmt.Printf("%s   %s%s\n", colorGray, formattedMsg, colorReset)
			}
		} else if info.Status == "INVALID" {
			invalidCount++
			fmt.Printf("%s❌ %s [REJECTED]%s\n", colorRed, flag, colorReset)
			if formattedMsg != "" {
				fmt.Printf("%s   %s%s\n", colorGray, formattedMsg, colorReset)
			}
		} else if info.Status == "SENT" {
			queuedCount++
			fmt.Printf("%s⏳ %s [QUEUED]%s\n", colorYellow, flag, colorReset)
			if formattedMsg != "" {
				fmt.Printf("%s   %s%s\n", colorGray, formattedMsg, colorReset)
			}
		}

		if err := s.db.UpdateFlagStatus(flag, info.Status); err != nil {
			slog.Error("failed to update flag status", "error", err)
		}
	}

	slog.Info("flags submitted", "total", len(flags), "valid", validCount, "invalid", invalidCount, "queued", queuedCount)
}

func (s *Submitter) determineStatus(msg string) string {
	msgLower := strings.ToLower(msg)

	// Проверяем accepted статусы
	for _, pattern := range s.cfg.Statuses.Accepted {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "VALID"
		}
	}

	// Проверяем rejected статусы
	for _, pattern := range s.cfg.Statuses.Rejected {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "INVALID"
		}
	}

	// Проверяем queued статусы
	for _, pattern := range s.cfg.Statuses.Queued {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "SENT"
		}
	}

	return "SENT"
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
