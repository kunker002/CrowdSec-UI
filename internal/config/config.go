package config

import (
	"encoding/json"
	"flag"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config holds the runtime configuration for CrowdSec-UI.
type Config struct {
	ListenAddr     string `json:"listen_addr"`
	LAPIURL        string `json:"lapi_url"`
	APIKey         string `json:"api_key"`
	SQLitePath     string `json:"sqlite_path"`
	StreamInterval int    `json:"stream_interval_sec"`
	EnableCSCLI    bool   `json:"enable_cscli"`
	DemoMode       bool   `json:"demo_mode"`
	AutoDemo       bool   `json:"auto_demo"`
	AuthToken      string `json:"auth_token,omitempty"`
	ConfigFile     string `json:"-"`
}

// PublicConfig is safe to return to the frontend (masks secrets).
type PublicConfig struct {
	ListenAddr     string `json:"listen_addr"`
	LAPIURL        string `json:"lapi_url"`
	APIKeyMasked   string `json:"api_key_masked"`
	HasAPIKey      bool   `json:"has_api_key"`
	SQLitePath     string `json:"sqlite_path"`
	StreamInterval int    `json:"stream_interval_sec"`
	EnableCSCLI    bool   `json:"enable_cscli"`
	DemoMode       bool   `json:"demo_mode"`
	AutoDemo       bool   `json:"auto_demo"`
}

// Manager provides thread-safe read/update access to Config.
type Manager struct {
	mu  sync.RWMutex
	cfg Config
}

func Default() Config {
	return Config{
		ListenAddr:     ":8088",
		LAPIURL:        "http://127.0.0.1:9180/v1",
		APIKey:         "",
		SQLitePath:     "/var/lib/crowdsec/data/crowdsec.db",
		StreamInterval: 5,
		EnableCSCLI:    true,
		DemoMode:       false,
		AutoDemo:       true,
	}
}

func Load() *Manager {
	cfg := Default()

	var configFile string
	flag.StringVar(&configFile, "config", envOr("CROWDSEC_UI_CONFIG", "config.json"), "配置文件路径 (可选)")
	listenFlag := flag.String("listen", envOr("LISTEN_ADDR", ""), "HTTP 监听地址 (例如 :8088 或 127.0.0.1:8088)")
	lapiFlag := flag.String("lapi-url", envOr("CROWDSEC_LAPI_URL", ""), "CrowdSec LAPI 地址 (例如 http://127.0.0.1:9180/v1)")
	keyFlag := flag.String("api-key", envOr("CROWDSEC_API_KEY", ""), "CrowdSec Bouncer X-Api-Key")
	dbFlag := flag.String("db-path", envOr("CROWDSEC_DB_PATH", ""), "CrowdSec SQLite 数据库路径")
	intervalFlag := flag.Int("interval", envInt("CROWDSEC_STREAM_INTERVAL", 0), "流式增量轮询间隔(秒)")
	cscliFlag := flag.Bool("enable-cscli", envBool("CROWDSEC_ENABLE_CSCLI", true), "当 LAPI Key 仅只读时允许调用本机 cscli 执行封禁/解封")
	demoFlag := flag.Bool("demo", envBool("CROWDSEC_DEMO", false), "强制开启模拟演示数据模式")
	autoDemoFlag := flag.Bool("auto-demo", envBool("CROWDSEC_AUTO_DEMO", true), "当 LAPI 与 SQLite 均不可达时自动启用演示数据")
	authFlag := flag.String("auth-token", envOr("CROWDSEC_UI_TOKEN", ""), "控制台访问保护 Token (可选)")
	flag.Parse()

	cfg.ConfigFile = configFile
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}

	if port := os.Getenv("PORT"); port != "" && *listenFlag == "" {
		cfg.ListenAddr = ":" + strings.TrimPrefix(port, ":")
	}
	if *listenFlag != "" {
		cfg.ListenAddr = *listenFlag
	}
	if *lapiFlag != "" {
		cfg.LAPIURL = strings.TrimRight(*lapiFlag, "/")
	}
	if *keyFlag != "" {
		cfg.APIKey = strings.TrimSpace(*keyFlag)
	}
	if *dbFlag != "" {
		cfg.SQLitePath = strings.TrimSpace(*dbFlag)
	}
	if *intervalFlag > 0 {
		cfg.StreamInterval = *intervalFlag
	}
	cfg.EnableCSCLI = *cscliFlag
	if *demoFlag {
		cfg.DemoMode = true
	}
	cfg.AutoDemo = *autoDemoFlag
	if *authFlag != "" {
		cfg.AuthToken = *authFlag
	}

	if cfg.StreamInterval < 2 {
		cfg.StreamInterval = 2
	}
	cfg.LAPIURL = NormalizeLAPIURL(cfg.LAPIURL)

	return &Manager{cfg: cfg}
}

func NormalizeLAPIURL(raw string) string {
	u := strings.TrimSpace(raw)
	u = strings.TrimRight(u, "/")
	if u == "" {
		return "http://127.0.0.1:9180/v1"
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "http://" + u
	}
	if !strings.HasSuffix(u, "/v1") {
		u = u + "/v1"
	}
	return u
}

func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *Manager) Public() PublicConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return PublicConfig{
		ListenAddr:     m.cfg.ListenAddr,
		LAPIURL:        m.cfg.LAPIURL,
		APIKeyMasked:   MaskKey(m.cfg.APIKey),
		HasAPIKey:      m.cfg.APIKey != "",
		SQLitePath:     m.cfg.SQLitePath,
		StreamInterval: m.cfg.StreamInterval,
		EnableCSCLI:    m.cfg.EnableCSCLI,
		DemoMode:       m.cfg.DemoMode,
		AutoDemo:       m.cfg.AutoDemo,
	}
}

type UpdatePatch struct {
	LAPIURL        *string `json:"lapi_url"`
	APIKey         *string `json:"api_key"`
	SQLitePath     *string `json:"sqlite_path"`
	StreamInterval *int    `json:"stream_interval_sec"`
	EnableCSCLI    *bool   `json:"enable_cscli"`
	DemoMode       *bool   `json:"demo_mode"`
	Persist        bool    `json:"persist"`
}

func (m *Manager) Update(patch UpdatePatch) (Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if patch.LAPIURL != nil {
		m.cfg.LAPIURL = NormalizeLAPIURL(*patch.LAPIURL)
	}
	if patch.APIKey != nil {
		trimmed := strings.TrimSpace(*patch.APIKey)
		// Allow empty string to clear, or update if not masked placeholder
		if !strings.Contains(trimmed, "••••") {
			m.cfg.APIKey = trimmed
		}
	}
	if patch.SQLitePath != nil {
		m.cfg.SQLitePath = strings.TrimSpace(*patch.SQLitePath)
	}
	if patch.StreamInterval != nil && *patch.StreamInterval >= 2 && *patch.StreamInterval <= 3600 {
		m.cfg.StreamInterval = *patch.StreamInterval
	}
	if patch.EnableCSCLI != nil {
		m.cfg.EnableCSCLI = *patch.EnableCSCLI
	}
	if patch.DemoMode != nil {
		m.cfg.DemoMode = *patch.DemoMode
		// Explicit manual toggle disables auto_demo override
		m.cfg.AutoDemo = false
	}

	if patch.Persist && m.cfg.ConfigFile != "" {
		data, err := json.MarshalIndent(m.cfg, "", "  ")
		if err != nil {
			return m.cfg, err
		}
		if err := os.WriteFile(m.cfg.ConfigFile, data, 0600); err != nil {
			return m.cfg, err
		}
	}
	return m.cfg, nil
}

func (m *Manager) PollDuration() time.Duration {
	c := m.Get()
	if c.StreamInterval < 2 {
		return 5 * time.Second
	}
	return time.Duration(c.StreamInterval) * time.Second
}

func MaskKey(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "••••••••"
	}
	return k[:4] + "••••••••" + k[len(k)-4:]
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return fallback
}
