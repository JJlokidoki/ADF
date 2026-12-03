package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Submitter SubmitterConfig
	Statuses  StatusesConfig
	Runner    RunnerConfig
	Targets   TargetsConfig
	Server    ServerConfig
	Client    ClientConfig
}

type SubmitterConfig struct {
	Host         string        `toml:"host"`
	Port         int           `toml:"port"`
	Path         string        `toml:"path"`
	Method       string        `toml:"method"`
	TokenHeader  string        `toml:"token_header"`
	Token        string        `toml:"token"`
	BatchSize    int           `toml:"batch_size"`
	BatchTimeout time.Duration `toml:"batch_timeout"`
	RoundTime    int           `toml:"round_time"`
}

type StatusesConfig struct {
	Queued   []string `toml:"queued"`
	Accepted []string `toml:"accepted"`
	Rejected []string `toml:"rejected"`
}

// DefaultAlertRounds - сколько раундов подряд без новых флагов считается
// неэффективностью скрипта, если alert_rounds не задан в конфиге.
const DefaultAlertRounds = 5

type RunnerConfig struct {
	ScriptTimeout          string `toml:"script_timeout"`
	MaxConcurrentPerScript int    `toml:"max_concurrent_per_script"`
	FlagRegex              string `toml:"flag_regex"`
	AlertRounds            int    `toml:"alert_rounds"`
}

type TargetsConfig struct {
	IPRanges        []string `toml:"ip_ranges"`
	DomainRanges    []string `toml:"domain_ranges"`
	TeamsCount      int      `toml:"teams_count"`
	IPRangeTemplate string   `toml:"ip_range_template"`
	ExcludeTargets  []string `toml:"exclude_targets"`
}

type ServerConfig struct {
	Listen string `toml:"listen"`
}

type ClientConfig struct {
	Server string `toml:"server"`
	Secret string `toml:"secret"`
}

// DefaultListen - адрес, на котором `farm server` принимает команды, если
// [server] listen не задан в конфиге.
const DefaultListen = "0.0.0.0:8081"

const defaultConfig = `[submitter]
host = "10.10.10.1"
port = 8080
path = "/flags"
method = "POST"
token_header = "X-Team-Token"
token = "your-team-token-here"
batch_size = 50
batch_timeout = "5s"
round_time = 60

[statuses]
queued = ["queued", "pending", "timeout"]
accepted = ["accepted", "correct"]
rejected = ["invalid", "incorrect", "denied", "too old", "expired"]

[runner]
script_timeout = "30s"
max_concurrent_per_script = 10
flag_regex = "FLAG\\{[^}]+\\}"
# Контроль эффективности ведётся по каждой цели отдельно. Цель, которая
# alert_rounds раундов подряд не приносит принятых checksystem флагов, вызывает
# предупреждение, а после ceil(alert_rounds * 1.5) раундов отключается: скрипт
# против неё больше не запускается. Когда отключены все цели, скрипт
# останавливается. Дубликаты и отклонённые флаги приравниваются к отсутствию.
# 0 выключает.
alert_rounds = 5

[targets]
# Укажите цели одним из трёх вариантов. Если задано несколько,
# используется вариант с наименьшим номером.
#
# Вариант 1: Автоматическая генерация из шаблона
# teams_count = 15
# ip_range_template = "10.10.*.1"

# Вариант 2: Прямое указание IP (массив)
# ip_ranges = ["10.10.1.1", "10.10.2.1", "10.10.3.1"]

# Вариант 3: Домены
# domain_ranges = ["team1.example.com", "team2.example.com"]

# Цели, которые не нужно атаковать (например, адрес своей команды)
# exclude_targets = ["10.10.5.1"]

[server]
# Адрес, на котором farm server принимает скрипты от клиентов
listen = "0.0.0.0:8081"

[client]
# Адрес удалённой фермы для флага -r (--remote)
# server = "http://10.10.10.1:8081"
# Секрет удалённой фермы: печатается при запуске farm server и хранится
# на сервере в файле server_secret
# secret = "0123456789abcdef0123456789abcdef"
`

// FarmDir возвращает каталог фермы с настройками, базой и скриптами (~/.farm).
func FarmDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("getting home dir: %w", err)
	}
	return filepath.Join(homeDir, ".farm"), nil
}

func Load() (*Config, error) {
	farmDir, err := FarmDir()
	if err != nil {
		return nil, err
	}

	configPath := filepath.Join(farmDir, "config.toml")

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := os.MkdirAll(farmDir, 0755); err != nil {
			return nil, fmt.Errorf("creating .farm directory: %w", err)
		}

		// В конфиге лежит токен команды, поэтому файл доступен только владельцу
		if err := os.WriteFile(configPath, []byte(defaultConfig), 0600); err != nil {
			return nil, fmt.Errorf("creating default config: %w", err)
		}

		fmt.Printf("Created default config at %s\nPlease edit it with your settings.\n", configPath)
	}

	var cfg Config
	md, err := toml.DecodeFile(configPath, &cfg)
	if err != nil {
		return nil, fmt.Errorf("decoding config: %w", err)
	}
	applyDefaults(&cfg, md)

	return &cfg, nil
}

// applyDefaults заполняет значения, которых нет в конфиге, значениями по умолчанию.
func applyDefaults(cfg *Config, md toml.MetaData) {
	if !md.IsDefined("runner", "alert_rounds") {
		cfg.Runner.AlertRounds = DefaultAlertRounds
	}
	if !md.IsDefined("server", "listen") {
		cfg.Server.Listen = DefaultListen
	}
}

func (c *Config) ParseTargets() ([]string, error) {
	var targets []string
	var used string

	switch {
	// Приоритет 1: ip_range_template + teams_count
	case c.Targets.IPRangeTemplate != "" && c.Targets.TeamsCount > 0:
		generated, err := c.generateIPsFromTemplate()
		if err != nil {
			return nil, err
		}
		targets, used = generated, "ip_range_template"

	// Приоритет 2: ip_ranges (только отдельные IP, без диапазонов)
	case len(c.Targets.IPRanges) > 0:
		targets, used = c.Targets.IPRanges, "ip_ranges"

	// Приоритет 3: domain_ranges
	case len(c.Targets.DomainRanges) > 0:
		targets, used = c.Targets.DomainRanges, "domain_ranges"

	default:
		return nil, fmt.Errorf("no targets specified: use ip_range_template+teams_count, ip_ranges, or domain_ranges")
	}

	if ignored := c.ignoredTargetSources(used); len(ignored) > 0 {
		slog.Warn("several target sources are configured, only one is used", "used", used, "ignored", strings.Join(ignored, ", "))
	}

	targets = filterTargets(targets, c.Targets.ExcludeTargets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("all targets are excluded by exclude_targets")
	}

	return targets, nil
}

// ignoredTargetSources возвращает источники целей, которые заданы в конфиге,
// но не используются из-за более высокого приоритета источника used.
func (c *Config) ignoredTargetSources(used string) []string {
	sources := []struct {
		name       string
		configured bool
	}{
		{"ip_range_template", c.Targets.IPRangeTemplate != "" && c.Targets.TeamsCount > 0},
		{"ip_ranges", len(c.Targets.IPRanges) > 0},
		{"domain_ranges", len(c.Targets.DomainRanges) > 0},
	}

	var ignored []string
	for _, source := range sources {
		if source.configured && source.name != used {
			ignored = append(ignored, source.name)
		}
	}
	return ignored
}

// filterTargets убирает из списка цели, перечисленные в exclude_targets
// (например, адрес своей команды).
func filterTargets(targets, exclude []string) []string {
	if len(exclude) == 0 {
		return targets
	}

	excluded := make(map[string]bool, len(exclude))
	for _, target := range exclude {
		excluded[strings.TrimSpace(target)] = true
	}

	filtered := make([]string, 0, len(targets))
	for _, target := range targets {
		if !excluded[target] {
			filtered = append(filtered, target)
		}
	}

	if excludedCount := len(targets) - len(filtered); excludedCount > 0 {
		slog.Info("targets excluded", "count", excludedCount)
	}

	return filtered
}

func (c *Config) generateIPsFromTemplate() ([]string, error) {
	template := c.Targets.IPRangeTemplate

	// Проверяем наличие * в шаблоне
	if !strings.Contains(template, "*") {
		return nil, fmt.Errorf("ip_range_template must contain * as placeholder")
	}

	var ips []string
	for i := 1; i <= c.Targets.TeamsCount; i++ {
		ip := strings.Replace(template, "*", fmt.Sprintf("%d", i), 1)
		ips = append(ips, ip)
	}

	return ips, nil
}
