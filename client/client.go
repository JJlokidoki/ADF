package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/server"
)

// RequestTimeout ограничивает один запрос к серверу фермы.
const RequestTimeout = 15 * time.Second

// StopTimeout больше: сервер дожидается завершения останавливаемого скрипта.
const StopTimeout = 30 * time.Second

// maxResponseSize ограничивает размер читаемого ответа.
const maxResponseSize = 8 << 20

// Client обращается к серверу фермы, передавая его секрет с каждым запросом.
type Client struct {
	base   string
	secret string
	client *http.Client
}

// New создаёт клиента для сервера по адресу вида http://host:port.
func New(base, secret string) (*Client, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid farm server address %q, expected http://host:port", base)
	}
	return &Client{base: base, secret: secret, client: &http.Client{Timeout: RequestTimeout}}, nil
}

// Address возвращает адрес сервера.
func (c *Client) Address() string {
	return c.base
}

// Upload отправляет файл скрипта на сервер и запускает его.
func (c *Client) Upload(scriptPath string) (*server.Script, error) {
	file, err := os.Open(scriptPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if stat.IsDir() {
		return nil, fmt.Errorf("%s is a directory", scriptPath)
	}

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("script", filepath.Base(scriptPath))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(part, file); err != nil {
		return nil, fmt.Errorf("reading %s: %w", scriptPath, err)
	}
	// Права на файл нужны серверу: исполняемый скрипт должен остаться исполняемым
	if err := form.WriteField("mode", strconv.FormatUint(uint64(stat.Mode().Perm()), 8)); err != nil {
		return nil, err
	}
	if err := form.Close(); err != nil {
		return nil, err
	}

	var sc server.Script
	err = c.do(http.MethodPost, "/scripts", &body, form.FormDataContentType(), http.StatusCreated, &sc)
	if err != nil {
		return nil, err
	}
	return &sc, nil
}

// List возвращает скрипты сервера; с mine - только загруженные с адреса этого клиента.
func (c *Client) List(mine bool) ([]server.Script, error) {
	path := "/scripts"
	if mine {
		path += "?mine=1"
	}

	var scripts []server.Script
	if err := c.do(http.MethodGet, path, nil, "", http.StatusOK, &scripts); err != nil {
		return nil, err
	}
	return scripts, nil
}

// Get возвращает состояние скрипта.
func (c *Client) Get(id string) (*server.Script, error) {
	var sc server.Script
	if err := c.do(http.MethodGet, "/scripts/"+id, nil, "", http.StatusOK, &sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

// Stop корректно останавливает скрипт и дожидается его завершения.
func (c *Client) Stop(id string) (*server.Script, error) {
	var sc server.Script
	if err := c.doWithTimeout(StopTimeout, http.MethodPost, "/scripts/"+id+"/stop", nil, "", http.StatusOK, &sc); err != nil {
		return nil, err
	}
	return &sc, nil
}

// Logs возвращает вывод скрипта: при offset > 0 - новые строки с этого места,
// иначе - последние lines строк.
func (c *Client) Logs(id string, offset int64, lines int) (server.LogChunk, error) {
	path := fmt.Sprintf("/scripts/%s/logs?lines=%d", id, lines)
	if offset > 0 {
		path += fmt.Sprintf("&offset=%d", offset)
	}

	var chunk server.LogChunk
	if err := c.do(http.MethodGet, path, nil, "", http.StatusOK, &chunk); err != nil {
		return server.LogChunk{}, err
	}
	return chunk, nil
}

func (c *Client) do(method, path string, body io.Reader, contentType string, wantStatus int, out any) error {
	return c.doWithTimeout(0, method, path, body, contentType, wantStatus, out)
}

// doWithTimeout выполняет запрос с таймаутом timeout (0 - стандартный) и разбирает
// JSON ответа. Ответ с другим кодом превращается в APIError.
func (c *Client) doWithTimeout(timeout time.Duration, method, path string, body io.Reader, contentType string, wantStatus int, out any) error {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set(server.SecretHeader, c.secret)

	httpClient := *c.client
	if timeout > 0 {
		httpClient.Timeout = timeout
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("farm server is unavailable: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("reading farm server response: %w", err)
	}
	if resp.StatusCode != wantStatus {
		return decodeError(resp.StatusCode, data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("parsing farm server response: %w", err)
	}
	return nil
}

// decodeError превращает ответ сервера об ошибке в APIError.
func decodeError(status int, data []byte) error {
	if status == http.StatusUnauthorized {
		return &APIError{StatusCode: status, Message: "secret rejected, check [client] secret or --secret"}
	}
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &payload); err == nil && payload.Error != "" {
		return &APIError{StatusCode: status, Message: payload.Error}
	}
	return &APIError{StatusCode: status, Message: strings.TrimSpace(string(data))}
}

// APIError - ошибка, возвращённая сервером фермы.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("farm server: %s (HTTP %d)", e.Message, e.StatusCode)
}

// IsNotFound сообщает, что сервер не знает такого скрипта.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}
