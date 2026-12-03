package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SecretFile - имя файла с секретом сервера в каталоге фермы.
const SecretFile = "server_secret"

// LoadOrCreateSecret возвращает секрет сервера из файла path. Новый секрет
// генерируется, если файла нет, он пуст или требуется замена (rotate).
func LoadOrCreateSecret(path string, rotate bool) (secret string, created bool, err error) {
	if !rotate {
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			if secret := strings.TrimSpace(string(data)); secret != "" {
				// Файл мог быть создан с другими правами, а он даёт доступ к управлению фермой
				_ = os.Chmod(path, 0600)
				return secret, false, nil
			}
		case !errors.Is(err, os.ErrNotExist):
			return "", false, fmt.Errorf("reading %s: %w", path, err)
		}
	}

	secret, err = GenerateSecret()
	if err != nil {
		return "", false, err
	}
	if err := os.WriteFile(path, []byte(secret+"\n"), 0600); err != nil {
		return "", false, fmt.Errorf("writing %s: %w", path, err)
	}
	return secret, true, nil
}

// GenerateSecret возвращает случайный секрет: 16 байт в шестнадцатеричном виде.
func GenerateSecret() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}
