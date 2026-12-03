package server

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
)

const (
	defaultLogLines = 50
	maxLogLines     = 1000
	// tailBytes - сколько байтов читается с конца файла, чтобы отдать хвост
	tailBytes = 256 << 10
	// chunkBytes - сколько байтов отдаётся за один запрос при чтении с offset
	chunkBytes = 1 << 20
)

// LogChunk - порция строк из вывода скрипта.
type LogChunk struct {
	Lines      []string `json:"lines"`
	NextOffset int64    `json:"next_offset"`
}

// readLog читает вывод скрипта. При offset > 0 возвращает строки начиная с offset
// (для слежения за выводом), иначе - последние lines строк файла.
// Неполная последняя строка не отдаётся: клиент получит её позже целиком.
func readLog(path string, offset int64, lines int) (LogChunk, error) {
	if lines <= 0 || lines > maxLogLines {
		lines = defaultLogLines
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return LogChunk{Lines: []string{}}, nil
		}
		return LogChunk{}, err
	}
	defer f.Close()

	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return LogChunk{}, err
	}
	if offset < 0 {
		offset = 0
	}

	start, limit := offset, int64(chunkBytes)
	if offset == 0 {
		// Хвост файла
		start, limit = size-tailBytes, int64(tailBytes)
		if start < 0 {
			start = 0
		}
	}
	if start > size {
		start = size
	}
	if size-start < limit {
		limit = size - start
	}

	buf := make([]byte, limit)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return LogChunk{}, err
	}
	buf = buf[:n]

	complete := []byte(nil)
	switch i := bytes.LastIndexByte(buf, '\n'); {
	case i >= 0:
		complete = buf[:i+1]
	case offset > 0 && n == chunkBytes:
		// Строка длиннее одного запроса: отдаём как есть, иначе клиент застрянет
		complete = buf
	}
	next := start + int64(len(complete))

	// Первая строка хвоста может быть обрезана началом чтения
	if offset == 0 && start > 0 {
		if i := bytes.IndexByte(complete, '\n'); i >= 0 {
			complete = complete[i+1:]
		} else {
			complete = nil
		}
	}

	result := []string{}
	if text := strings.TrimSuffix(string(complete), "\n"); text != "" {
		result = strings.Split(text, "\n")
		if len(result) > lines {
			result = result[len(result)-lines:]
		}
	}

	return LogChunk{Lines: result, NextOffset: next}, nil
}
