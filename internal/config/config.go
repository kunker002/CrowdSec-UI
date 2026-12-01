package config

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	LockConfig     bool   `json:"lock_config"`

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
	GeneratedInitPW string `json:"-"`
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
	LockConfig      bool   `json:"lock_config"`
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

func NewManager(cfg Config) *Manager {
	return &Manager{cfg: cfg}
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
		LockConfig:      false,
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
	lockCfgFlag := flag.Bool("lock-config", envBool("CROWDSEC_UI_LOCK_CONFIG", false), "禁止通过 Web 界面修改 LAPI 地址与 SQLite 路径")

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
	if *lockCfgFlag {
		cfg.LockConfig = true
	}

	flagExplicitAuth := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "auth" {
			flagExplicitAuth = true
		}
		if f.Name == "trust-proxy" {
			cfg.TrustProxy = *trustProxyFlag
		}
		if f.Name == "lock-config" {
			cfg.LockConfig = *lockCfgFlag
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
	if norm, err := ValidateLAPIURL(cfg.LAPIURL); err == nil {
		cfg.LAPIURL = norm
	} else {
		cfg.LAPIURL = "http://127.0.0.1:9180/v1"
	}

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

// DerivePasswordWithSalt computes PBKDF2-HMAC-SHA256 using the stored hex salt and returns raw derived bytes.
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

// ValidateLAPIURL normalizes and validates LAPI URL, blocking SSRF to cloud metadata endpoints or invalid schemes.
func ValidateLAPIURL(raw string) (string, error) {
	uStr := strings.TrimSpace(raw)
	uStr = strings.TrimRight(uStr, "/")
	if uStr == "" {
		return "http://127.0.0.1:9180/v1", nil
	}
	if !strings.Contains(uStr, "://") {
		uStr = "http://" + uStr
	}
	parsed, err := url.Parse(uStr)
	if err != nil {
		return "", fmt.Errorf("无效的 URL 格式: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("LAPI URL 仅允许 http 或 https 协议")
	}
	if parsed.User != nil {
		return "", errors.New("LAPI URL 不允许包含认证用户信息")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("LAPI URL 不允许包含查询参数或锚点")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", errors.New("LAPI URL 缺少主机名")
	}
	if host == "metadata.google.internal" || host == "metadata" || host == "instance-data" {
		return "", errors.New("禁止将 LAPI 指向云实例元数据服务地址")
	}
	if addr, aErr := netip.ParseAddr(host); aErr == nil {
		unmapped := addr.Unmap()
		// Block AWS/GCP/Azure/Alibaba link-local metadata 169.254.0.0/16 & fd00:ec2::254
		if unmapped.IsLinkLocalUnicast() || unmapped.String() == "fd00:ec2::254" || unmapped.String() == "100.100.100.200" {
			return "", errors.New("禁止将 LAPI 指向云元数据或链路本地地址")
		}
	}
	if !strings.HasSuffix(parsed.Path, "/v1") {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + "/v1"
	}
	return parsed.String(), nil
}

// NormalizeLAPIURL preserves backwards compatibility, returning default on invalid input.
func NormalizeLAPIURL(raw string) string {
	norm, err := ValidateLAPIURL(raw)
	if err != nil {
		return "http://127.0.0.1:9180/v1"
	}
	return norm
}

// ValidateSQLitePath ensures SQLite path does not target special pseudo-filesystems and has a valid database extension.
func ValidateSQLitePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	cleaned := filepath.Clean(p)
	for _, forbiddenPrefix := range []string{"/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(cleaned+"/", forbiddenPrefix) {
			return "", errors.New("禁止访问系统特殊设备目录")
		}
	}
	ext := strings.ToLower(filepath.Ext(cleaned))
	if ext != ".db" && ext != ".sqlite" && ext != ".sqlite3" {
		return "", errors.New("SQLite 数据库文件必须以 .db / .sqlite / .sqlite3 结尾")
	}
	return cleaned, nil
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
		LockConfig:      m.cfg.LockConfig,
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

	var newAPIKeyProvided bool
	var candidateKey string
	if patch.APIKey != nil {
		trimmed := strings.TrimSpace(*patch.APIKey)
		if !strings.Contains(trimmed, "••••") {
			newAPIKeyProvided = true
			candidateKey = trimmed
		}
	}

	if patch.LAPIURL != nil {
		validatedURL, err := ValidateLAPIURL(*patch.LAPIURL)
		if err != nil {
			return m.cfg, err
		}
		if m.cfg.LockConfig && m.cfg.LAPIURL != "" && validatedURL != m.cfg.LAPIURL {
			return m.cfg, errors.New("当前已开启 -lock-config 配置锁定，禁止在线修改 LAPI 地址")
		}
		// Prevent stored APIKey from being silently redirected to a different LAPI host!
		if m.cfg.LAPIURL != "" && !sameURLOrigin(m.cfg.LAPIURL, validatedURL) && m.cfg.APIKey != "" && !newAPIKeyProvided {
			return m.cfg, errors.New("修改 LAPI 主机地址时必须同时重新输入对应的 X-Api-Key，以防已存密钥泄露")
		}
		m.cfg.LAPIURL = validatedURL
	}

	if newAPIKeyProvided {
		m.cfg.APIKey = candidateKey
	}

	if patch.SQLitePath != nil {
		validatedDB, err := ValidateSQLitePath(*patch.SQLitePath)
		if err != nil {
			return m.cfg, err
		}
		if m.cfg.LockConfig && m.cfg.SQLitePath != "" && validatedDB != m.cfg.SQLitePath {
			return m.cfg, errors.New("当前已开启 -lock-config 配置锁定，禁止在线修改 SQLite 路径")
		}
		m.cfg.SQLitePath = validatedDB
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

func sameURLOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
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
