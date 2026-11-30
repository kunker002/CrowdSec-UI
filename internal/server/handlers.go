package server

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/config"
	"github.com/kunker002/CrowdSec-UI/internal/crowdsec"
)

type Server struct {
	cfgMgr *config.Manager
	engine *crowdsec.Engine
	webFS  fs.FS
}

func New(cfgMgr *config.Manager, engine *crowdsec.Engine, webFS fs.FS) *Server {
	return &Server{
		cfgMgr: cfgMgr,
		engine: engine,
		webFS:  webFS,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/decisions", s.handleListDecisions)
	mux.HandleFunc("GET /api/decisions/check", s.handleCheckIP)
	mux.HandleFunc("POST /api/decisions", s.handleAddDecision)
	mux.HandleFunc("DELETE /api/decisions", s.handleDeleteDecision)
	mux.HandleFunc("POST /api/sync", s.handleForceSync)
	mux.HandleFunc("GET /api/alerts", s.handleListAlerts)
	mux.HandleFunc("GET /api/events", s.handleSSE)
	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("PUT /api/config", s.handleUpdateConfig)
	mux.HandleFunc("POST /api/config/test", s.handleTestConfig)

	fileServer := http.FileServer(http.FS(s.webFS))
	mux.Handle("/", fileServer)

	return s.authMiddleware(mux)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		cfg := s.cfgMgr.Get()
		if cfg.AuthToken == "" {
			next.ServeHTTP(w, r)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" {
			tok = r.Header.Get("X-Auth-Token")
		}
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if tok != cfg.AuthToken {
			writeError(w, http.StatusUnauthorized, "需要有效的控制台访问令牌 (Auth Token)")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.Status())
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.Stats())
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))

	pageSize := parseInt(q.Get("page_size"), 25)
	page := parseInt(q.Get("page"), 1)
	if format == "csv" || format == "json_export" {
		page = 1
		pageSize = 10000
	}

	dq := crowdsec.DecisionQuery{
		ScopeTab: q.Get("scope_tab"),
		Origin:   q.Get("origin"),
		Scenario: q.Get("scenario"),
		Type:     q.Get("type"),
		Country:  q.Get("country"),
		Search:   q.Get("q"),
		SortBy:   q.Get("sort"),
		Page:     page,
		PageSize: pageSize,
	}

	res := s.engine.QueryDecisions(dq)

	if format == "csv" {
		filename := fmt.Sprintf("crowdsec-decisions-%s.csv", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		_, _ = w.Write([]byte("\xEF\xBB\xBF")) // UTF-8 BOM for Excel compatibility
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"ID", "IP/Range", "Scope", "Type", "Origin", "Scenario", "Country", "ASN", "Remaining", "Until"})
		for _, d := range res.Items {
			_ = cw.Write([]string{
				strconv.FormatInt(d.ID, 10),
				d.Value,
				d.Scope,
				d.Type,
				d.Origin,
				d.Scenario,
				d.Country,
				d.ASName,
				d.Duration,
				d.Until.Format(time.RFC3339),
			})
		}
		cw.Flush()
		return
	}

	if format == "json_export" {
		filename := fmt.Sprintf("crowdsec-decisions-%s.json", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res.Items)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCheckIP(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	res, err := s.engine.CheckIP(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAddDecision(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP       string `json:"ip"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
		Type     string `json:"type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "请求 JSON 格式错误")
		return
	}
	msg, err := s.engine.AddBan(r.Context(), body.IP, body.Duration, body.Reason, body.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
	})
}

func (s *Server) handleDeleteDecision(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	id := int64(parseInt(q.Get("id"), 0))
	msg, err := s.engine.Unban(r.Context(), ip, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
	})
}

func (s *Server) handleForceSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Startup bool `json:"startup"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	s.engine.TriggerResync(body.Startup)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已触发后台同步任务",
	})
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	aq := crowdsec.AlertQuery{
		Search:   q.Get("q"),
		Country:  q.Get("country"),
		Scenario: q.Get("scenario"),
		Page:     parseInt(q.Get("page"), 1),
		PageSize: parseInt(q.Get("page_size"), 50),
	}
	res, err := s.engine.QueryAlerts(r.Context(), aq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "当前连接不支持流式推送 (SSE)")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, history, unsubscribe := s.engine.SubscribeSSE()
	defer unsubscribe()

	// Send initial recent stream activity history
	if histBytes, err := json.Marshal(history); err == nil {
		fmt.Fprintf(w, "event: history\ndata: %s\n\n", histBytes)
		flusher.Flush()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if data, err := json.Marshal(ev); err == nil {
				fmt.Fprintf(w, "event: stream\ndata: %s\n\n", data)
				flusher.Flush()
			}
		case <-ticker.C:
			st := s.engine.Status()
			if data, err := json.Marshal(st); err == nil {
				fmt.Fprintf(w, "event: heartbeat\ndata: %s\n\n", data)
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cfgMgr.Public())
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var patch config.UpdatePatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "配置 JSON 格式错误")
		return
	}
	_, err := s.cfgMgr.Update(patch)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	s.engine.TriggerResync(true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": s.cfgMgr.Public(),
	})
}

func (s *Server) handleTestConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LAPIURL    string `json:"lapi_url"`
		APIKey     string `json:"api_key"`
		SQLitePath string `json:"sqlite_path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	out := s.engine.TestConnection(r.Context(), req.LAPIURL, req.APIKey, req.SQLitePath)
	writeJSON(w, http.StatusOK, out)
}

func parseInt(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
