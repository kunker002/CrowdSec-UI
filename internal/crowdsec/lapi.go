package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// LAPIClient communicates with CrowdSec Local API (/v1).
type LAPIClient struct {
	httpClient *http.Client
}

func NewLAPIClient() *LAPIClient {
	return &LAPIClient{
		httpClient: &http.Client{
			Timeout: 25 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("LAPI 重定向次数过多")
				}
				if len(via) > 0 && (!strings.EqualFold(req.URL.Host, via[0].URL.Host) || !strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme)) {
					return errors.New("安全策略：拒绝向跨源地址重定向转发 X-Api-Key")
				}
				return nil
			},
		},
	}
}

// FetchStream calls GET /v1/decisions/stream?startup=<true|false>.
func (c *LAPIClient) FetchStream(ctx context.Context, baseURL, apiKey string, startup bool) (*StreamResponse, int64, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, 0, errors.New("未配置 CrowdSec X-Api-Key")
	}
	endpoint := fmt.Sprintf("%s/decisions/stream?startup=%t", strings.TrimRight(baseURL, "/"), startup)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "crowdsec-ui-go/1.0")

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return nil, latencyMs, fmt.Errorf("请求 LAPI 失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024)) // up to 64MB for large CAPI startup lists
	if err != nil {
		return nil, latencyMs, fmt.Errorf("读取响应失败: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, latencyMs, fmt.Errorf("LAPI 返回 HTTP %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var sr StreamResponse
	if len(strings.TrimSpace(string(body))) > 0 && strings.TrimSpace(string(body)) != "null" {
		if err := json.Unmarshal(body, &sr); err != nil {
			return nil, latencyMs, fmt.Errorf("解析 LAPI Stream JSON 失败: %w", err)
		}
	}

	now := time.Now()
	for i := range sr.New {
		NormalizeDecision(&sr.New[i], now)
	}
	for i := range sr.Deleted {
		NormalizeDecision(&sr.Deleted[i], now)
	}
	return &sr, latencyMs, nil
}

// FetchDecisions calls GET /v1/decisions with optional query parameters (e.g. ip, origins, type).
func (c *LAPIClient) FetchDecisions(ctx context.Context, baseURL, apiKey string, params map[string]string) ([]Decision, int64, error) {
	if strings.TrimSpace(apiKey) == "" {
		return nil, 0, errors.New("未配置 CrowdSec X-Api-Key")
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/") + "/decisions")
	if err != nil {
		return nil, 0, err
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "crowdsec-ui-go/1.0")

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return nil, latencyMs, fmt.Errorf("请求 LAPI /decisions 失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, latencyMs, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, latencyMs, fmt.Errorf("LAPI 返回 HTTP %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return []Decision{}, latencyMs, nil
	}

	var list []Decision
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, latencyMs, fmt.Errorf("解析 /decisions JSON 失败: %w", err)
	}
	now := time.Now()
	for i := range list {
		NormalizeDecision(&list[i], now)
	}
	return list, latencyMs, nil
}

// DeleteDecision calls DELETE /v1/decisions?ip=<target> (or /v1/decisions/<id>) with X-Api-Key,
// and optionally falls back to local `cscli decisions delete` if LAPI key is read-only (Bouncer key).
func (c *LAPIClient) DeleteDecision(ctx context.Context, baseURL, apiKey, targetIP string, id int64, allowCSCLI bool) (string, error) {
	targetIP = strings.TrimSpace(targetIP)
	if targetIP != "" {
		if err := ValidateIPOrCIDR(targetIP); err != nil {
			return "", err
		}
	} else if id <= 0 {
		return "", errors.New("请提供需要解封的 IP/网段 或 决策 ID")
	}

	var lapiErr error
	if strings.TrimSpace(apiKey) != "" {
		var endpoint string
		if targetIP != "" {
			u, err := url.Parse(strings.TrimRight(baseURL, "/") + "/decisions")
			if err != nil {
				return "", err
			}
			q := u.Query()
			if strings.Contains(targetIP, "/") {
				q.Set("range", targetIP)
			} else {
				q.Set("ip", targetIP)
			}
			u.RawQuery = q.Encode()
			endpoint = u.String()
		} else {
			endpoint = fmt.Sprintf("%s/decisions/%d", strings.TrimRight(baseURL, "/"), id)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
		if err == nil {
			req.Header.Set("X-Api-Key", apiKey)
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "crowdsec-ui-go/1.0")

			resp, doErr := c.httpClient.Do(req)
			if doErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					return "已通过 LAPI DELETE 接口成功解封", nil
				}
				lapiErr = fmt.Errorf("LAPI DELETE 返回 HTTP %d (%s)", resp.StatusCode, strings.TrimSpace(string(body)))
			} else {
				lapiErr = doErr
			}
		}
	}

	// Fallback to local cscli if enabled and available on the host
	if allowCSCLI && HasCSCLI() {
		var args []string
		if targetIP != "" {
			if strings.Contains(targetIP, "/") {
				args = []string{"decisions", "delete", "--range", targetIP}
			} else {
				args = []string{"decisions", "delete", "--ip", targetIP}
			}
		} else {
			args = []string{"decisions", "delete", "--id", strconv.FormatInt(id, 10)}
		}
		cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cmdCtx, "cscli", args...).CombinedOutput()
		if err == nil {
			return "已通过本机 cscli 成功解封", nil
		}
		return "", fmt.Errorf("%v；尝试 cscli 回退也失败: %v (%s)", lapiErr, err, strings.TrimSpace(string(out)))
	}

	if lapiErr != nil {
		return "", fmt.Errorf("%w（提示：标准 Bouncer X-Api-Key 默认仅具只读权限，若需解封可在同机启用 cscli 回退或配置反向代理权限）", lapiErr)
	}
	return "", errors.New("未配置 API Key 且本机未检测到 cscli")
}

// AddDecisionViaCSCLI adds a manual ban using local `cscli decisions add` safely (no shell).
func AddDecisionViaCSCLI(ctx context.Context, target, duration, reason, actionType string) error {
	target = strings.TrimSpace(target)
	if err := ValidateIPOrCIDR(target); err != nil {
		return err
	}
	if duration == "" {
		duration = "4h"
	}
	if _, err := ParseCrowdSecDuration(duration); err != nil {
		return fmt.Errorf("封禁时长格式无效 (示例: 4h, 24h, 7d): %w", err)
	}
	reason = sanitizeReason(reason)
	actionType = strings.ToLower(strings.TrimSpace(actionType))
	if actionType != "ban" && actionType != "captcha" {
		actionType = "ban"
	}
	if !HasCSCLI() {
		return errors.New("本机未检测到 cscli 命令，无法写入新手动封禁（演示模式下可直接体验）")
	}

	var args []string
	if strings.Contains(target, "/") {
		args = []string{"decisions", "add", "--range", target, "--duration", duration, "--reason=" + reason, "--type", actionType}
	} else {
		args = []string{"decisions", "add", "--ip", target, "--duration", duration, "--reason=" + reason, "--type", actionType}
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "cscli", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("执行 cscli 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func HasCSCLI() bool {
	_, err := exec.LookPath("cscli")
	return err == nil
}

func sanitizeReason(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 80 {
			break
		}
	}
	s := strings.TrimLeft(strings.TrimSpace(b.String()), "-=@+\t\r\n")
	if s == "" {
		return "manual/console-ban"
	}
	return s
}

// ValidateIPOrCIDR strictly validates an IPv4/IPv6 address or CIDR prefix.
func ValidateIPOrCIDR(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("IP 地址不能为空")
	}
	if strings.Contains(s, "/") {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("无效的 CIDR 网段格式 %q", s)
		}
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("无效的 IP 地址格式 %q", s)
	}
	return nil
}

var dayDurationRe = regexp.MustCompile(`^(\d+)d(.*)$`)

// ParseCrowdSecDuration parses Go duration strings plus optional leading days (e.g. "7d", "7d12h", "158h33m12.4s").
func ParseCrowdSecDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	var days time.Duration
	if m := dayDurationRe.FindStringSubmatch(s); len(m) == 3 {
		dNum, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, err
		}
		days = time.Duration(dNum) * 24 * time.Hour
		s = m[2]
	}
	var rest time.Duration
	if s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		rest = d
	}
	total := days + rest
	if neg {
		total = -total
	}
	return total, nil
}

// FormatDurationCompact formats remaining duration cleanly like "298h14m" or "45m12s".
func FormatDurationCompact(d time.Duration) string {
	if d <= 0 {
		return "即将过期"
	}
	totalSec := int64(d.Seconds())
	hours := totalSec / 3600
	mins := (totalSec % 3600) / 60
	secs := totalSec % 60
	if hours >= 24 {
		return fmt.Sprintf("%dh%02dm", hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", hours, mins, secs)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm%02ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

// NormalizeDecision populates Until, Remaining, IsLocal, Scope, and compact Duration.
func NormalizeDecision(d *Decision, now time.Time) {
	if d.Scope == "" {
		if strings.Contains(d.Value, "/") {
			d.Scope = "Range"
		} else {
			d.Scope = "Ip"
		}
	}
	if d.Type == "" {
		d.Type = "ban"
	}
	d.IsLocal = !strings.EqualFold(d.Origin, "CAPI")

	if !d.Until.IsZero() {
		rem := d.Until.Sub(now)
		if rem < 0 {
			rem = 0
		}
		d.Remaining = int64(rem.Seconds())
		d.Duration = FormatDurationCompact(rem)
		return
	}

	if d.Duration != "" {
		if parsed, err := ParseCrowdSecDuration(d.Duration); err == nil {
			if parsed < 0 {
				parsed = 0
			}
			d.Until = now.Add(parsed)
			d.Remaining = int64(parsed.Seconds())
			d.Duration = FormatDurationCompact(parsed)
		}
	}
}
