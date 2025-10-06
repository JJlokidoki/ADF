package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Submitter SubmitterConfig
	Statuses  StatusesConfig
	Runner    RunnerConfig
	Targets   TargetsConfig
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

type RunnerConfig struct {
	ScriptTimeout          string `toml:"script_timeout"`
	MaxConcurrentPerScript int    `toml:"max_concurrent_per_script"`
	FlagRegex              string `toml:"flag_regex"`
}

type TargetsConfig struct {
	IPRanges        []string `toml:"ip_ranges"`
	DomainRanges    []string `toml:"domain_ranges"`
	TeamsCount      int      `toml:"teams_count"`
	IPRangeTemplate string   `toml:"ip_range_template"`
}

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
rejected = ["invalid", "denied", "too old", "expired"]

[runner]
script_timeout = "30s"
max_concurrent_per_script = 10
flag_regex = "FLAG\\{[^}]+\\}"

[targets]
# Вариант 1: Автоматическая генерация из шаблона
teams_count = 15
ip_range_template = "10.10.*.1"

# Вариант 2: Прямое указание IP (массив)
# ip_ranges = ["10.10.1.1", "10.10.2.1", "10.10.3.1"]

# Вариант 3: Домены
# domain_ranges = ["team1.example.com", "team2.example.com"]
`

func Load() (*Config, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("getting home dir: %w", err)
	}

	farmDir := filepath.Join(homeDir, ".farm")
	configPath := filepath.Join(farmDir, "config.toml")

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := os.MkdirAll(farmDir, 0755); err != nil {
			return nil, fmt.Errorf("creating .farm directory: %w", err)
		}

		if err := os.WriteFile(configPath, []byte(defaultConfig), 0644); err != nil {
			return nil, fmt.Errorf("creating default config: %w", err)
		}

		fmt.Printf("Created default config at %s\nPlease edit it with your settings.\n", configPath)
	}

	var cfg Config
	if _, err := toml.DecodeFile(configPath, &cfg); err != nil {
		return nil, fmt.Errorf("decoding config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) ParseTargets() ([]string, error) {
	// Приоритет 1: ip_range_template + teams_count
	if c.Targets.IPRangeTemplate != "" && c.Targets.TeamsCount > 0 {
		return c.generateIPsFromTemplate()
	}

	// Приоритет 2: ip_ranges (теперь только массив IP, без диапазонов)
	if len(c.Targets.IPRanges) > 0 {
		return c.Targets.IPRanges, nil
	}

	// Приоритет 3: domain_ranges
	if len(c.Targets.DomainRanges) > 0 {
		return c.Targets.DomainRanges, nil
	}

	return nil, fmt.Errorf("no targets specified: use ip_range_template+teams_count, ip_ranges, or domain_ranges")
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

func parseIPRange(r string) ([]string, error) {
	parts := strings.Split(r, "-")
	if len(parts) != 2 {
		return []string{r}, nil
	}

	startIP := strings.TrimSpace(parts[0])
	endIP := strings.TrimSpace(parts[1])

	startParts := strings.Split(startIP, ".")
	endParts := strings.Split(endIP, ".")

	if len(startParts) != 4 || len(endParts) != 4 {
		return nil, fmt.Errorf("invalid IP range: %s", r)
	}

	startLast, err := strconv.Atoi(startParts[3])
	if err != nil {
		return nil, fmt.Errorf("invalid start IP: %s", startIP)
	}

	endLast, err := strconv.Atoi(endParts[3])
	if err != nil {
		return nil, fmt.Errorf("invalid end IP: %s", endIP)
	}

	var ips []string
	prefix := strings.Join(startParts[:3], ".")
	for i := startLast; i <= endLast; i++ {
		ips = append(ips, fmt.Sprintf("%s.%d", prefix, i))
	}

	return ips, nil
}
