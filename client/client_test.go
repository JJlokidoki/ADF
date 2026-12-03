//go:build unix

package client_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JJlokidoki/ADF/client"
	"github.com/JJlokidoki/ADF/database"
	"github.com/JJlokidoki/ADF/server"
)

// fakeRounds имитирует раунды фермы: пишет статус и строку вывода каждый тик.
const fakeRounds = `for i in $(seq 1 400); do
  echo "{\"round\":$i,\"targets\":3,\"active_targets\":3,\"rounds_without_flags\":0,\"alert_after\":5,\"stop_after\":8,\"updated_at\":\"2026-01-01T00:00:00Z\"}" > "$status"
  echo "starting round round=$i"
  sleep 0.05
done
`

// writeFakeFarm создаёт заглушку farm run с сигнатурой run <script> --status-file <file>.
func writeFakeFarm(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "farm")
	script := "#!/bin/bash\nstatus=\"$4\"\ntrap 'exit 0' INT\n" + fakeRounds
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatalf("writing fake farm: %v", err)
	}
	return path
}

// testSecret - секрет тестового сервера фермы.
const testSecret = "0123456789abcdef0123456789abcdef"

// newTestServer разворачивает сервер фермы с заглушкой farm и возвращает его адрес.
func newTestServer(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	db, err := database.Open(filepath.Join(root, "farm.db"))
	if err != nil {
		t.Fatalf("opening db: %v", err)
	}
	sup, err := server.NewSupervisor(filepath.Join(root, "scripts"), writeFakeFarm(t))
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	t.Cleanup(func() {
		for _, info := range sup.List() {
			if info.Status == server.StatusRunning || info.Status == server.StatusStopping {
				if _, err := sup.Stop(info.ID); err != nil {
					t.Errorf("Stop() error = %v", err)
				}
			}
		}
		db.Close()
	})

	// Клиент и сервер в одном тесте соединяются через 127.0.0.1
	httpSrv := httptest.NewServer(server.New(sup, db, testSecret))
	t.Cleanup(httpSrv.Close)
	return httpSrv.URL
}

func TestClientRoundTrip(t *testing.T) {
	srv := newTestServer(t)

	c, err := client.New(srv+"/", testSecret)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if c.Address() != srv {
		t.Errorf("Address() = %q, want %q", c.Address(), srv)
	}

	script := filepath.Join(t.TempDir(), "exploit.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatalf("writing script: %v", err)
	}

	// Загрузка запускает скрипт и сразу возвращается
	sc, err := c.Upload(script)
	if err != nil {
		t.Fatalf("Upload() error = %v", err)
	}
	if sc.ID == "" || sc.Name != "exploit.sh" || sc.Client != "127.0.0.1" || sc.Status != server.StatusRunning {
		t.Errorf("Upload() = %+v", sc)
	}

	// Свои скрипты - загруженные с того же адреса
	mine, err := c.List(true)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(mine) != 1 || mine[0].ID != sc.ID {
		t.Errorf("List(mine) = %+v, want the uploaded script", mine)
	}

	// Раунды появляются в статистике
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := c.Get(sc.ID)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if got.Round >= 1 {
			if got.Targets != 3 || got.ActiveTargets != 3 || got.AlertAfter != 5 {
				t.Errorf("Get() = %+v, want targets and alert threshold", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no rounds reported: %+v", got)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Хвост вывода, затем только новые строки
	chunk, err := c.Logs(sc.ID, 0, 10)
	if err != nil {
		t.Fatalf("Logs() error = %v", err)
	}
	if len(chunk.Lines) == 0 || !strings.Contains(chunk.Lines[0], "starting round") {
		t.Errorf("Logs() tail = %q", chunk.Lines)
	}
	time.Sleep(120 * time.Millisecond)
	next, err := c.Logs(sc.ID, chunk.NextOffset, 0)
	if err != nil {
		t.Fatalf("Logs() error = %v", err)
	}
	if len(next.Lines) == 0 {
		t.Error("Logs() from offset returned nothing new")
	}
	for _, line := range next.Lines {
		if line == chunk.Lines[0] {
			t.Errorf("Logs() from offset repeated an old line: %q", line)
		}
	}

	stopped, err := c.Stop(sc.ID)
	if err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
	if stopped.Status != server.StatusStopped {
		t.Errorf("Stop() status = %q, want stopped", stopped.Status)
	}

	// Незнакомый id превращается в понятную ошибку
	if _, err := c.Get("deadbeef"); !client.IsNotFound(err) {
		t.Errorf("Get(unknown) error = %v, want not found", err)
	}
}

func TestWrongSecret(t *testing.T) {
	srv := newTestServer(t)

	// Чужой или отсутствующий секрет сервер отвергает, и клиент объясняет причину
	for _, secret := range []string{"wrong", ""} {
		c, err := client.New(srv, secret)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.List(false)
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
			t.Errorf("List() with secret %q error = %v, want HTTP 401", secret, err)
			continue
		}
		if !strings.Contains(err.Error(), "secret") {
			t.Errorf("List() with secret %q error = %v, want it to mention the secret", secret, err)
		}
	}
}

func TestNewRejectsBadAddress(t *testing.T) {
	for _, addr := range []string{"", "10.0.0.1:8081", "ftp://host", "http://"} {
		if _, err := client.New(addr, "x"); err == nil {
			t.Errorf("New(%q) = nil error, want error", addr)
		}
	}
	c, err := client.New(" http://farm.example:8081 ", "x")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if c.Address() != "http://farm.example:8081" {
		t.Errorf("Address() = %q, want without spaces", c.Address())
	}
}

func TestUnavailableServer(t *testing.T) {
	// Порт, на котором никто не слушает
	c, err := client.New("http://127.0.0.1:1", "x")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	_, err = c.List(false)
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Errorf("List() error = %v, want an unavailable server error", err)
	}
}
