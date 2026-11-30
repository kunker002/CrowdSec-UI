package config

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const pbkdf2Iterations = 100_000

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

	// Authentication & Anti-Brute-Force settings
	AuthEnabled     bool   `json:"auth_enabled"`
	AuthUsername    string `json:"auth_username"`
	PasswordHash    string `json:"password_hash,omitempty"`
	PasswordSalt    string `json:"password_salt,omitempty"`
	AuthMaxRetry    int    `json:"auth_max_retry"`
	AuthBanMinutes  int    `json:"auth_ban_minutes"`
	SessionTTLHours int    `json:"session_ttl_hours"`
	TrustProxy      bool   `json:"trust_proxy"`
	AuthToken       string `json:"auth_token,omitempty"`

	ConfigFile      string `json:"-"`
	GeneratedInitPW string `json:"-"` // non-empty only when a random initial password was generated at startup
}

// PublicConfig is safe to return to the frontend (masks secrets).
type PublicConfig struct {
	ListenAddr      string `json:"listen_addr"`
	LAPIURL         string `json:"lapi_url"`
	APIKeyMasked    string `json:"api_key_masked"`
	HasAPIKey       bool   `json:"has_api_key"`
	SQLitePath      string `json:"sqlite_path"`
	StreamInterval  int    `json:"stream_interval_sec"`
	EnableCSCLI     bool   `json:"enable_cscli"`
	DemoMode        bool   `json:"demo_mode"`
	AutoDemo        bool   `json:"auto_demo"`
	AuthEnabled     bool   `json:"auth_enabled"`
	AuthUsername    string `json:"auth_username"`
	AuthMaxRetry    int    `json:"auth_max_retry"`
	AuthBanMinutes  int    `json:"auth_ban_minutes"`
	SessionTTLHours int    `json:"session_ttl_hours"`
	TrustProxy      bool   `json:"trust_proxy"`
	UsingTempPW     bool   `json:"using_temp_password"`
}

// Manager provides thread-safe read/update access to Config.
type Manager struct {
	mu  sync.RWMutex
	cfg Config
}

func Default() Config {
	return Config{
		ListenAddr:      ":8088",
		LAPIURL:         "http://127.0.0.1:9180/v1",
		APIKey:          "",
		SQLitePath:      "/var/lib/crowdsec/data/crowdsec.db",
		StreamInterval:  5,
		EnableCSCLI:     true,
		DemoMode:        false,
		AutoDemo:        true,
		AuthEnabled:     true,
		AuthUsername:    "admin",
		AuthMaxRetry:    5,
		AuthBanMinutes:  15,
		SessionTTLHours: 24,
		TrustProxy:      false,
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

	authEnabledFlag := envOr("CROWDSEC_UI_AUTH_ENABLED", "")
	enableAuthCLI := flag.Bool("auth", true, "启用控制台账号密码登录保护 (默认开启，可用 -auth=false 关闭)")
	userFlag := flag.String("auth-user", envOr("CROWDSEC_UI_USER", ""), "控制台管理员用户名 (默认 admin)")
	passFlag := flag.String("auth-pass", envOr("CROWDSEC_UI_PASSWORD", ""), "控制台管理员登录密码 (未设置时自动生成随机初始密码)")
	maxRetryFlag := flag.Int("auth-max-retry", envInt("CROWDSEC_UI_MAX_RETRY", 0), "防爆破最大连续失败次数 (默认 5 次)")
	banMinFlag := flag.Int("auth-ban-minutes", envInt("CROWDSEC_UI_BAN_MINUTES", 0), "防爆破触发后 IP 锁定时长(分钟，默认 15 分钟)")
	trustProxyFlag := flag.Bool("trust-proxy", envBool("CROWDSEC_UI_TRUST_PROXY", false), "信任反向代理 X-Forwarded-For / X-Real-IP 请求头")
	authFlag := flag.String("auth-token", envOr("CROWDSEC_UI_TOKEN", ""), "API 自动化访问 Bearer Token (可选)")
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

	// Apply auth overrides
	flagExplicitAuth := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "auth" {
			flagExplicitAuth = true
		}
		if f.Name == "trust-proxy" {
			cfg.TrustProxy = *trustProxyFlag
		}
	})
	if flagExplicitAuth {
		cfg.AuthEnabled = *enableAuthCLI
	} else if authEnabledFlag != "" {
		cfg.AuthEnabled = envBool("CROWDSEC_UI_AUTH_ENABLED", true)
	}
	if *userFlag != "" {
		cfg.AuthUsername = strings.TrimSpace(*userFlag)
	}
	if cfg.AuthUsername == "" {
		cfg.AuthUsername = "admin"
	}
	if *maxRetryFlag > 0 {
		cfg.AuthMaxRetry = *maxRetryFlag
	}
	if cfg.AuthMaxRetry < 2 {
		cfg.AuthMaxRetry = 5
	}
	if *banMinFlag > 0 {
		cfg.AuthBanMinutes = *banMinFlag
	}
	if cfg.AuthBanMinutes < 1 {
		cfg.AuthBanMinutes = 15
	}
	if cfg.SessionTTLHours < 1 {
		cfg.SessionTTLHours = 24
	}
	if os.Getenv("CROWDSEC_UI_TRUST_PROXY") != "" {
		cfg.TrustProxy = *trustProxyFlag
	}
	if *authFlag != "" {
		cfg.AuthToken = *authFlag
	}

	// Set password from CLI/env if supplied; otherwise ensure a password hash exists when AuthEnabled is true.
	if *passFlag != "" {
		salt, hash, err := HashPassword(*passFlag)
		if err == nil {
			cfg.PasswordSalt = salt
			cfg.PasswordHash = hash
			cfg.GeneratedInitPW = ""
		}
	} else if cfg.AuthEnabled && (cfg.PasswordHash == "" || cfg.PasswordSalt == "") {
		initPW := generateRandomPassword(12)
		salt, hash, err := HashPassword(initPW)
		if err == nil {
			cfg.PasswordSalt = salt
			cfg.PasswordHash = hash
			cfg.GeneratedInitPW = initPW
		}
	}

	if cfg.StreamInterval < 2 {
		cfg.StreamInterval = 2
	}
	cfg.LAPIURL = NormalizeLAPIURL(cfg.LAPIURL)

	return &Manager{cfg: cfg}
}

// HashPassword derives a PBKDF2-HMAC-SHA256 hash with a fresh 16-byte random salt.
func HashPassword(plain string) (saltHex string, hashHex string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	dk, err := pbkdf2.Key(sha256.New, plain, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(salt), hex.EncodeToString(dk), nil
}

// VerifyPasswordHash computes PBKDF2-HMAC-SHA256 using the stored hex salt and returns raw derived bytes.
func DerivePasswordWithSalt(plain, saltHex string) ([]byte, error) {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return nil, err
	}
	return pbkdf2.Key(sha256.New, plain, salt, pbkdf2Iterations, 32)
}

func generateRandomPassword(length int) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, length)
	_, _ = rand.Read(buf)
	out := make([]byte, length)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out)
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
		ListenAddr:      m.cfg.ListenAddr,
		LAPIURL:         m.cfg.LAPIURL,
		APIKeyMasked:    MaskKey(m.cfg.APIKey),
		HasAPIKey:       m.cfg.APIKey != "",
		SQLitePath:      m.cfg.SQLitePath,
		StreamInterval:  m.cfg.StreamInterval,
		EnableCSCLI:     m.cfg.EnableCSCLI,
		DemoMode:        m.cfg.DemoMode,
		AutoDemo:        m.cfg.AutoDemo,
		AuthEnabled:     m.cfg.AuthEnabled,
		AuthUsername:    m.cfg.AuthUsername,
		AuthMaxRetry:    m.cfg.AuthMaxRetry,
		AuthBanMinutes:  m.cfg.AuthBanMinutes,
		SessionTTLHours: m.cfg.SessionTTLHours,
		TrustProxy:      m.cfg.TrustProxy,
		UsingTempPW:     m.cfg.GeneratedInitPW != "",
	}
}

type UpdatePatch struct {
	LAPIURL        *string `json:"lapi_url"`
	APIKey         *string `json:"api_key"`
	SQLitePath     *string `json:"sqlite_path"`
	StreamInterval *int    `json:"stream_interval_sec"`
	EnableCSCLI    *bool   `json:"enable_cscli"`
	DemoMode       *bool   `json:"demo_mode"`
	AuthMaxRetry   *int    `json:"auth_max_retry"`
	AuthBanMinutes *int    `json:"auth_ban_minutes"`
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
		m.cfg.AutoDemo = false
	}
	if patch.AuthMaxRetry != nil && *patch.AuthMaxRetry >= 2 && *patch.AuthMaxRetry <= 50 {
		m.cfg.AuthMaxRetry = *patch.AuthMaxRetry
	}
	if patch.AuthBanMinutes != nil && *patch.AuthBanMinutes >= 1 && *patch.AuthBanMinutes <= 10080 {
		m.cfg.AuthBanMinutes = *patch.AuthBanMinutes
	}

	if patch.Persist && m.cfg.ConfigFile != "" {
		if err := m.saveLocked(); err != nil {
			return m.cfg, err
		}
	}
	return m.cfg, nil
}

// UpdateCredentials updates username and PBKDF2 password hash, optionally persisting to config.json.
func (m *Manager) UpdateCredentials(newUsername, newPassword string, persist bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.TrimSpace(newUsername) != "" {
		m.cfg.AuthUsername = strings.TrimSpace(newUsername)
	}
	salt, hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	m.cfg.PasswordSalt = salt
	m.cfg.PasswordHash = hash
	m.cfg.GeneratedInitPW = ""

	if persist && m.cfg.ConfigFile != "" {
		return m.saveLocked()
	}
	return nil
}

func (m *Manager) saveLocked() error {
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.cfg.ConfigFile, data, 0600)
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
