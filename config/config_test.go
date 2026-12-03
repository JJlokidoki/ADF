package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestParseTargetsPriority(t *testing.T) {
	tests := []struct {
		name    string
		targets TargetsConfig
		want    []string
	}{
		{
			name:    "template has priority over ip_ranges",
			targets: TargetsConfig{TeamsCount: 3, IPRangeTemplate: "10.10.*.1", IPRanges: []string{"1.1.1.1"}},
			want:    []string{"10.10.1.1", "10.10.2.1", "10.10.3.1"},
		},
		{
			name:    "ip_ranges has priority over domain_ranges",
			targets: TargetsConfig{IPRanges: []string{"1.1.1.1", "2.2.2.2"}, DomainRanges: []string{"team.example.com"}},
			want:    []string{"1.1.1.1", "2.2.2.2"},
		},
		{
			name:    "domain_ranges",
			targets: TargetsConfig{DomainRanges: []string{"team.example.com"}},
			want:    []string{"team.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{Targets: tt.targets}
			got, err := cfg.ParseTargets()
			if err != nil {
				t.Fatalf("ParseTargets() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseTargets() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseTargetsNoTargets(t *testing.T) {
	cfg := &Config{}
	if _, err := cfg.ParseTargets(); err == nil {
		t.Error("ParseTargets() without targets = nil error, want error")
	}
}

func TestParseTargetsExclude(t *testing.T) {
	cfg := &Config{Targets: TargetsConfig{
		TeamsCount:      3,
		IPRangeTemplate: "10.10.*.1",
		ExcludeTargets:  []string{"10.10.2.1"},
	}}

	got, err := cfg.ParseTargets()
	if err != nil {
		t.Fatalf("ParseTargets() error = %v", err)
	}
	want := []string{"10.10.1.1", "10.10.3.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseTargets() = %v, want %v", got, want)
	}

	// Исключение не должно менять сам список ip_ranges из конфига
	ips := []string{"10.10.1.1", "10.10.2.1", "10.10.3.1"}
	cfg = &Config{Targets: TargetsConfig{IPRanges: ips, ExcludeTargets: []string{"10.10.2.1"}}}
	got, err = cfg.ParseTargets()
	if err != nil {
		t.Fatalf("ParseTargets() error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseTargets() = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(ips, []string{"10.10.1.1", "10.10.2.1", "10.10.3.1"}) {
		t.Errorf("ip_ranges was modified: %v", ips)
	}

	cfg.Targets.ExcludeTargets = []string{"10.10.1.1", "10.10.2.1", "10.10.3.1"}
	if _, err := cfg.ParseTargets(); err == nil {
		t.Error("ParseTargets() with all targets excluded = nil error, want error")
	}
}

func TestDefaultConfigRequiresTargets(t *testing.T) {
	// Сгенерированный конфиг не должен молча атаковать чьи-то адреса
	var cfg Config
	if _, err := toml.Decode(defaultConfig, &cfg); err != nil {
		t.Fatalf("decoding defaultConfig: %v", err)
	}
	if _, err := cfg.ParseTargets(); err == nil {
		t.Error("defaultConfig has active targets, want none")
	}
}

func TestApplyDefaultsAlertRounds(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   int
	}{
		// В конфигах, созданных до появления alert_rounds, ключа нет - берётся значение по умолчанию
		{"missing key", "[runner]\nscript_timeout = \"30s\"\n", DefaultAlertRounds},
		{"explicit zero disables", "[runner]\nalert_rounds = 0\n", 0},
		{"explicit value", "[runner]\nalert_rounds = 3\n", 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Config
			md, err := toml.Decode(tt.config, &cfg)
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}
			applyDefaults(&cfg, md)
			if got := cfg.Runner.AlertRounds; got != tt.want {
				t.Errorf("AlertRounds = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestApplyDefaultsServerListen(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   string
	}{
		{"missing key", "[runner]\n", DefaultListen},
		{"explicit value", "[server]\nlisten = \"127.0.0.1:9000\"\n", "127.0.0.1:9000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Config
			md, err := toml.Decode(tt.config, &cfg)
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}
			applyDefaults(&cfg, md)
			if got := cfg.Server.Listen; got != tt.want {
				t.Errorf("Listen = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClientServerConfig(t *testing.T) {
	// В конфиге по умолчанию адрес клиента закомментирован: -r без настройки должен ошибаться
	var defaults Config
	if _, err := toml.Decode(defaultConfig, &defaults); err != nil {
		t.Fatalf("decoding defaultConfig: %v", err)
	}
	if defaults.Server.Listen != DefaultListen || defaults.Client.Server != "" || defaults.Client.Secret != "" {
		t.Errorf("defaultConfig: listen = %q, client server = %q, client secret = %q", defaults.Server.Listen, defaults.Client.Server, defaults.Client.Secret)
	}

	var cfg Config
	if _, err := toml.Decode("[client]\nserver = \"http://10.10.10.1:8081\"\nsecret = \"0123456789abcdef0123456789abcdef\"\n", &cfg); err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if cfg.Client.Server != "http://10.10.10.1:8081" || cfg.Client.Secret != "0123456789abcdef0123456789abcdef" {
		t.Errorf("Client = %+v", cfg.Client)
	}
}

func TestLoadAlertRounds(t *testing.T) {
	// Load() читает конфиг из домашнего каталога
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	// При первом запуске создаётся конфиг по умолчанию
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Runner.AlertRounds != DefaultAlertRounds {
		t.Errorf("AlertRounds from generated config = %d, want %d", cfg.Runner.AlertRounds, DefaultAlertRounds)
	}

	// Старый конфиг без ключа получает значение по умолчанию
	configPath := filepath.Join(home, ".farm", "config.toml")
	if err := os.WriteFile(configPath, []byte("[runner]\nscript_timeout = \"30s\"\n"), 0600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Runner.AlertRounds != DefaultAlertRounds {
		t.Errorf("AlertRounds from config without the key = %d, want %d", cfg.Runner.AlertRounds, DefaultAlertRounds)
	}

	// Явный 0 выключает контроль
	if err := os.WriteFile(configPath, []byte("[runner]\nalert_rounds = 0\n"), 0600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Runner.AlertRounds != 0 {
		t.Errorf("AlertRounds from config with 0 = %d, want 0", cfg.Runner.AlertRounds)
	}
}
