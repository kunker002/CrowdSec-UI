package crowdsec

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/config"
)

// Engine coordinates LAPI streaming, SQLite queries, in-memory indexing, and SSE live notifications.
type Engine struct {
	cfgMgr *config.Manager
	lapi   *LAPIClient
	sqlite *SQLiteReader
	demo   *DemoStore

	mu             sync.RWMutex
	decisions      map[int64]Decision
	ipIndex        map[string][]int64
	ipMeta         map[string]IPMeta
	alertsTotal    int
	alerts24h      int
	topCountries   []BucketItem
	topASNs        []BucketItem
	mode           string // "live", "sqlite_only", "demo"
	demoReason     string
	lapiConnected  bool
	lapiLatencyMs  int64
	lapiError      string
	sqliteOK       bool
	sqliteError    string
	lastSyncAt     time.Time
	needStartup    bool
	recentEvents   []StreamEvent

	pollCount      atomic.Int64
	addedTotal     atomic.Int64
	deletedTotal   atomic.Int64
	eventSeq       atomic.Int64

	subsMu         sync.Mutex
	subscribers    map[chan StreamEvent]struct{}
	resyncCh       chan bool
}

func NewEngine(cfgMgr *config.Manager) *Engine {
	return &Engine{
		cfgMgr:      cfgMgr,
		lapi:        NewLAPIClient(),
		sqlite:      NewSQLiteReader(),
		demo:        NewDemoStore(),
		decisions:   make(map[int64]Decision),
		ipIndex:     make(map[string][]int64),
		ipMeta:      make(map[string]IPMeta),
		mode:        "live",
		needStartup: true,
		subscribers: make(map[chan StreamEvent]struct{}),
		resyncCh:    make(chan bool, 4),
	}
}

// Start launches the background stream synchronization loop.
func (e *Engine) Start(ctx context.Context) {
	// Immediate initial sync before serving traffic
	e.syncOnce(ctx, true)

	go func() {
		for {
			wait := e.cfgMgr.PollDuration()
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				e.sqlite.Close()
				return
			case fullStartup := <-e.resyncCh:
				timer.Stop()
				e.syncOnce(ctx, fullStartup)
			case <-timer.C:
				e.syncOnce(ctx, false)
			}
		}
	}()
}

// TriggerResync forces an immediate full (`startup=true`) or delta (`startup=false`) synchronization.
func (e *Engine) TriggerResync(fullStartup bool) {
	if fullStartup {
		e.mu.Lock()
		e.needStartup = true
		e.mu.Unlock()
	}
	select {
	case e.resyncCh <- fullStartup:
	default:
	}
}

func (e *Engine) syncOnce(ctx context.Context, forceStartup bool) {
	cfg := e.cfgMgr.Get()
	e.pollCount.Add(1)

	// 1. Check SQLite availability & refresh geo/ASN metadata
	sqliteCtx, cancelSQL := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSQL()
	var sqlOK bool
	var sqlErrStr string
	if cfg.SQLitePath != "" {
		if err := e.sqlite.Ping(sqliteCtx, cfg.SQLitePath); err == nil {
			sqlOK = true
			tot, d24, countries, asns, meta, aggErr := e.sqlite.FetchAlertAggregates(sqliteCtx, cfg.SQLitePath)
			if aggErr == nil {
				e.mu.Lock()
				e.alertsTotal = tot
				e.alerts24h = d24
				e.topCountries = countries
				e.topASNs = asns
				e.ipMeta = meta
				e.mu.Unlock()
			}
		} else {
			sqlErrStr = err.Error()
		}
	} else {
		sqlErrStr = "未设置 SQLite 路径"
	}

	// 2. If user explicitly enabled DemoMode, run DemoStore
	if cfg.DemoMode {
		e.syncFromDemo(forceStartup, "手动开启模拟演练模式", sqlErrStr)
		return
	}

	// 3. Try live LAPI /v1/decisions/stream
	e.mu.RLock()
	startup := forceStartup || e.needStartup || e.mode != "live"
	e.mu.RUnlock()

	lapiCtx, cancelLAPI := context.WithTimeout(ctx, 20*time.Second)
	defer cancelLAPI()
	sr, latency, lapiErr := e.lapi.FetchStream(lapiCtx, cfg.LAPIURL, cfg.APIKey, startup)
	if lapiErr == nil && sr != nil {
		e.applyStream("live", "", true, latency, "", sqlOK, sqlErrStr, startup, sr)
		return
	}

	lapiErrMsg := ""
	if lapiErr != nil {
		lapiErrMsg = lapiErr.Error()
	}

	// 4. If LAPI failed, check if local SQLite decisions table is readable!
	if sqlOK {
		decs, dbDecErr := e.sqlite.FetchActiveDecisions(sqliteCtx, cfg.SQLitePath)
		if dbDecErr == nil {
			fakeSR := &StreamResponse{New: decs}
			e.applyStream("sqlite_only", "", false, latency, lapiErrMsg, true, "", true, fakeSR)
			return
		}
	}

	// 5. Neither LAPI nor SQLite is reachable: if AutoDemo is enabled, fall back cleanly to DemoStore
	if cfg.AutoDemo {
		reason := "未检测到运行中的本机 CrowdSec LAPI 或 SQLite，已自动加载实时模拟数据（配置真实连接后自动切换）"
		e.mu.Lock()
		wasDemo := e.mode == "demo"
		e.lapiConnected = false
		e.lapiLatencyMs = latency
		e.lapiError = lapiErrMsg
		e.sqliteOK = false
		e.sqliteError = sqlErrStr
		e.mu.Unlock()
		e.syncFromDemo(forceStartup || !wasDemo, reason, sqlErrStr)
		return
	}

	// Otherwise record disconnected state
	e.mu.Lock()
	e.mode = "disconnected"
	e.demoReason = ""
	e.lapiConnected = false
	e.lapiLatencyMs = latency
	e.lapiError = lapiErrMsg
	e.sqliteOK = sqlOK
	e.sqliteError = sqlErrStr
	e.needStartup = true
	e.mu.Unlock()
}

func (e *Engine) syncFromDemo(startup bool, reason, sqlErrStr string) {
	var sr StreamResponse
	if startup {
		sr = e.demo.StartupSnapshot()
	} else {
		sr = e.demo.StepDelta()
	}
	e.mu.RLock()
	lapiErr := e.lapiError
	e.mu.RUnlock()
	e.applyStream("demo", reason, false, 0, lapiErr, false, sqlErrStr, startup, &sr)
}

func (e *Engine) applyStream(
	mode, demoReason string,
	lapiOK bool, latency int64, lapiErr string,
	sqlOK bool, sqlErr string,
	startup bool, sr *StreamResponse,
) {
	now := time.Now()
	e.mu.Lock()

	e.mode = mode
	e.demoReason = demoReason
	e.lapiConnected = lapiOK
	e.lapiLatencyMs = latency
	e.lapiError = lapiErr
	e.sqliteOK = sqlOK
	e.sqliteError = sqlErr
	e.lastSyncAt = now
	e.needStartup = false

	if startup {
		e.decisions = make(map[int64]Decision, len(sr.New))
	}

	// Apply deletions (match by ID first, or by Value+Origin/Type if ID == 0)
	deletedActual := make([]Decision, 0, len(sr.Deleted))
	for _, del := range sr.Deleted {
		if del.ID > 0 {
			if existing, ok := e.decisions[del.ID]; ok {
				deletedActual = append(deletedActual, existing)
				delete(e.decisions, del.ID)
				continue
			}
		}
		if del.Value != "" {
			for id, existing := range e.decisions {
				if strings.EqualFold(existing.Value, del.Value) {
					deletedActual = append(deletedActual, existing)
					delete(e.decisions, id)
				}
			}
		}
	}

	// Apply additions
	addedActual := make([]Decision, 0, len(sr.New))
	for _, d := range sr.New {
		NormalizeDecision(&d, now)
		if d.Country == "" {
			if meta, ok := e.ipMeta[d.Value]; ok {
				d.Country = meta.Country
				d.ASName = meta.ASName
				d.ASNumber = meta.ASNumber
			}
		}
		if d.ID == 0 {
			d.ID = time.Now().UnixNano()
		}
		e.decisions[d.ID] = d
		addedActual = append(addedActual, d)
	}

	// Prune expired entries & refresh remaining duration + rebuild IP index
	e.rebuildIndexLocked(now)

	totalNow, localNow, capiNow := e.countsLocked()

	var ev *StreamEvent
	if startup || len(addedActual) > 0 || len(deletedActual) > 0 {
		if !startup {
			e.addedTotal.Add(int64(len(addedActual)))
			e.deletedTotal.Add(int64(len(deletedActual)))
		}
		kind := "delta"
		summary := fmt.Sprintf("增量同步: +%d 新增封禁, -%d 解封/过期", len(addedActual), len(deletedActual))
		if startup {
			kind = "startup"
			summary = fmt.Sprintf("全量基线同步完成: 加载 %d 条生效决策 (本地 %d / 云端 %d)", totalNow, localNow, capiNow)
		}
		cappedAdd := addedActual
		if len(cappedAdd) > 15 {
			cappedAdd = cappedAdd[:15]
		}
		cappedDel := deletedActual
		if len(cappedDel) > 15 {
			cappedDel = cappedDel[:15]
		}
		seq := e.eventSeq.Add(1)
		newEv := StreamEvent{
			ID:        seq,
			Timestamp: now,
			Kind:      kind,
			Summary:   summary,
			Added:     cappedAdd,
			Deleted:   cappedDel,
			AddedCnt:  len(addedActual),
			DelCnt:    len(deletedActual),
			TotalNow:  totalNow,
			LocalNow:  localNow,
			CAPINow:   capiNow,
		}
		e.pushEventHistoryLocked(newEv)
		ev = &newEv
	}

	e.mu.Unlock()

	if ev != nil {
		e.broadcast(*ev)
	}
}

func (e *Engine) rebuildIndexLocked(now time.Time) {
	idx := make(map[string][]int64, len(e.decisions))
	for id, d := range e.decisions {
		if !d.Until.IsZero() && !d.Until.After(now) {
			delete(e.decisions, id)
			continue
		}
		NormalizeDecision(&d, now)
		if d.Country == "" {
			if meta, ok := e.ipMeta[d.Value]; ok {
				d.Country = meta.Country
				d.ASName = meta.ASName
				d.ASNumber = meta.ASNumber
			}
		}
		e.decisions[id] = d
		key := strings.ToLower(d.Value)
		idx[key] = append(idx[key], id)
	}
	e.ipIndex = idx
}

func (e *Engine) countsLocked() (total, local, capi int) {
	for _, d := range e.decisions {
		total++
		if d.IsLocal {
			local++
		} else {
			capi++
		}
	}
	return
}

func (e *Engine) pushEventHistoryLocked(ev StreamEvent) {
	e.recentEvents = append([]StreamEvent{ev}, e.recentEvents...)
	if len(e.recentEvents) > 60 {
		e.recentEvents = e.recentEvents[:60]
	}
}

const maxSSEClients = 64

// SubscribeSSE registers a client channel for real-time stream deltas.
func (e *Engine) SubscribeSSE() (chan StreamEvent, []StreamEvent, func(), error) {
	e.subsMu.Lock()
	if len(e.subscribers) >= maxSSEClients {
		e.subsMu.Unlock()
		return nil, nil, nil, fmt.Errorf("实时流并发订阅数已达上限 (%d)", maxSSEClients)
	}
	ch := make(chan StreamEvent, 16)
	e.subscribers[ch] = struct{}{}
	e.subsMu.Unlock()

	e.mu.RLock()
	history := append([]StreamEvent{}, e.recentEvents...)
	e.mu.RUnlock()

	unsubscribe := func() {
		e.subsMu.Lock()
		if _, ok := e.subscribers[ch]; ok {
			delete(e.subscribers, ch)
			close(ch)
		}
		e.subsMu.Unlock()
	}
	return ch, history, unsubscribe, nil
}

func (e *Engine) broadcast(ev StreamEvent) {
	e.subsMu.Lock()
	defer e.subsMu.Unlock()
	for ch := range e.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

// Status returns current health and connection metadata.
func (e *Engine) Status() ConnectionStatus {
	cfg := e.cfgMgr.Get()
	e.subsMu.Lock()
	sseCount := len(e.subscribers)
	e.subsMu.Unlock()

	e.mu.RLock()
	defer e.mu.RUnlock()
	return ConnectionStatus{
		Mode:              e.mode,
		DemoReason:        e.demoReason,
		LAPIURL:           cfg.LAPIURL,
		LAPIConnected:     e.lapiConnected,
		LAPILatencyMs:     e.lapiLatencyMs,
		LAPIError:         e.lapiError,
		SQLitePath:        cfg.SQLitePath,
		SQLiteConnected:   e.sqliteOK,
		SQLiteError:       e.sqliteError,
		CSCLIAvailable:    HasCSCLI(),
		LastSyncAt:        e.lastSyncAt,
		StreamPollCount:   e.pollCount.Load(),
		StreamIntervalSec: cfg.StreamInterval,
		SSEClients:        sseCount,
	}
}

// Stats computes live telemetry counters and top rankings.
func (e *Engine) Stats() StatsSummary {
	now := time.Now()
	e.mu.RLock()
	defer e.mu.RUnlock()

	var s StatsSummary
	s.StreamAddedTotal = e.addedTotal.Load()
	s.StreamDelTotal = e.deletedTotal.Load()

	scenarioAll := make(map[string]int)
	scenarioLocal := make(map[string]int)
	origins := make(map[string]int)
	actions := make(map[string]int)
	decisionCountries := make(map[string]int)
	decisionASNs := make(map[string]int)

	for _, d := range e.decisions {
		if !d.Until.IsZero() && !d.Until.After(now) {
			continue
		}
		s.TotalActive++
		origins[d.Origin]++
		actions[d.Type]++
		if d.Scenario != "" {
			scenarioAll[d.Scenario]++
		}
		if d.Until.Sub(now) <= time.Hour {
			s.ExpiringSoon1h++
		}
		if d.IsLocal {
			s.LocalActive++
			if d.Scenario != "" {
				scenarioLocal[d.Scenario]++
			}
			switch strings.ToLower(d.Origin) {
			case "crowdsec":
				s.CrowdSecActive++
			case "cscli":
				s.ManualActive++
			case "lists":
				s.ListsActive++
			}
		} else {
			s.CAPIActive++
		}
		if d.Country != "" && d.Country != "LOCAL" && d.Country != "OP" {
			decisionCountries[d.Country]++
		}
		if d.ASName != "" && d.ASName != "Manual Operator Rule" {
			decisionASNs[d.ASName]++
		}
	}

	s.TopScenarios = topBuckets(scenarioAll, 8)
	s.LocalScenarios = topBuckets(scenarioLocal, 8)
	s.TopOrigins = topBuckets(origins, 6)
	s.ActionTypes = topBuckets(actions, 5)

	if e.mode == "demo" {
		ap := e.demo.QueryAlerts(AlertQuery{Page: 1, PageSize: 200})
		s.AlertsTotal = ap.Total
		cutoff := now.Add(-24 * time.Hour)
		cMap := make(map[string]int)
		aMap := make(map[string]int)
		for _, al := range ap.Items {
			if al.CreatedAt.After(cutoff) {
				s.Alerts24h++
			}
			if al.Country != "" && al.Country != "OP" {
				cMap[al.Country]++
			}
			if al.ASName != "" {
				aMap[al.ASName]++
			}
		}
		s.TopCountries = topBuckets(cMap, 8)
		s.TopASNs = topBuckets(aMap, 6)
	} else if e.sqliteOK {
		s.AlertsTotal = e.alertsTotal
		s.Alerts24h = e.alerts24h
		s.TopCountries = e.topCountries
		s.TopASNs = e.topASNs
	} else {
		s.TopCountries = topBuckets(decisionCountries, 8)
		s.TopASNs = topBuckets(decisionASNs, 6)
	}

	return s
}

// QueryDecisions filters, sorts, and paginates in-memory decisions with fresh remaining durations.
func (e *Engine) QueryDecisions(q DecisionQuery) DecisionPage {
	now := time.Now()
	if q.Page < 1 {
		q.Page = 1
	}
	if q.PageSize < 1 {
		q.PageSize = 25
	}
	if q.PageSize > 10000 {
		q.PageSize = 10000
	}

	search := strings.ToLower(strings.TrimSpace(q.Search))
	var parsedQueryIP netip.Addr
	hasQueryIP := false
	if search != "" && !strings.Contains(search, "/") {
		if addr, err := netip.ParseAddr(search); err == nil {
			parsedQueryIP = addr
			hasQueryIP = true
		}
	}

	originFilter := strings.ToLower(strings.TrimSpace(q.Origin))
	scenarioFilter := strings.ToLower(strings.TrimSpace(q.Scenario))
	typeFilter := strings.ToLower(strings.TrimSpace(q.Type))
	countryFilter := strings.ToUpper(strings.TrimSpace(q.Country))

	e.mu.RLock()
	var counts TabCounts
	matched := make([]Decision, 0, 128)

	for _, d := range e.decisions {
		if !d.Until.IsZero() && !d.Until.After(now) {
			continue
		}
		NormalizeDecision(&d, now)

		// Apply non-tab filters first so tab badges reflect active search/filter!
		if originFilter != "" && strings.ToLower(d.Origin) != originFilter {
			continue
		}
		if typeFilter != "" && strings.ToLower(d.Type) != typeFilter {
			continue
		}
		if countryFilter != "" && strings.ToUpper(d.Country) != countryFilter {
			continue
		}
		if scenarioFilter != "" && !strings.Contains(strings.ToLower(d.Scenario), scenarioFilter) {
			continue
		}
		if search != "" {
			ipMatch := strings.Contains(strings.ToLower(d.Value), search)
			cidrMatch := false
			if !ipMatch && hasQueryIP && strings.Contains(d.Value, "/") {
				if pfx, err := netip.ParsePrefix(d.Value); err == nil && pfx.Contains(parsedQueryIP) {
					cidrMatch = true
				}
			}
			metaMatch := strings.Contains(strings.ToLower(d.Scenario), search) ||
				strings.Contains(strings.ToLower(d.Origin), search) ||
				strings.Contains(strings.ToLower(d.ASName), search) ||
				strings.EqualFold(d.Country, search)
			if !ipMatch && !cidrMatch && !metaMatch {
				continue
			}
		}

		counts.All++
		if d.IsLocal {
			counts.Local++
		} else {
			counts.CAPI++
		}

		switch strings.ToLower(q.ScopeTab) {
		case "local":
			if !d.IsLocal {
				continue
			}
		case "capi":
			if d.IsLocal {
				continue
			}
		}

		matched = append(matched, d)
	}
	lastSync := e.lastSyncAt
	ds := e.mode
	e.mu.RUnlock()

	sortDecisions(matched, q.SortBy)

	total := len(matched)
	totalPages := (total + q.PageSize - 1) / q.PageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if q.Page > totalPages {
		q.Page = totalPages
	}
	start := (q.Page - 1) * q.PageSize
	end := start + q.PageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	return DecisionPage{
		Items:      matched[start:end],
		Total:      total,
		Page:       q.Page,
		PageSize:   q.PageSize,
		TotalPages: totalPages,
		TabCounts:  counts,
		LastSyncAt: lastSync,
		DataSource: ds,
	}
}

// CheckIP inspects whether an IP is banned (in-memory + live LAPI ?ip=... + SQLite historical alerts).
func (e *Engine) CheckIP(ctx context.Context, rawIP string) (*IPCheckResult, error) {
	ipStr := strings.TrimSpace(rawIP)
	res := &IPCheckResult{
		QueryIP:   ipStr,
		CheckedAt: time.Now(),
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return res, fmt.Errorf("请输入合法的 IPv4 或 IPv6 地址: %w", err)
	}
	res.IsValid = true

	now := time.Now()
	e.mu.RLock()
	mode := e.mode
	for _, d := range e.decisions {
		if !d.Until.IsZero() && !d.Until.After(now) {
			continue
		}
		if strings.EqualFold(d.Value, ipStr) {
			NormalizeDecision(&d, now)
			res.MatchedBans = append(res.MatchedBans, d)
			continue
		}
		if strings.Contains(d.Value, "/") {
			if pfx, pErr := netip.ParsePrefix(d.Value); pErr == nil && pfx.Contains(addr) {
				NormalizeDecision(&d, now)
				res.MatchedBans = append(res.MatchedBans, d)
			}
		}
	}
	if meta, ok := e.ipMeta[ipStr]; ok {
		res.Country = meta.Country
		res.ASName = meta.ASName
	}
	e.mu.RUnlock()

	cfg := e.cfgMgr.Get()
	if mode == "live" && cfg.APIKey != "" {
		direct, _, lErr := e.lapi.FetchDecisions(ctx, cfg.LAPIURL, cfg.APIKey, map[string]string{"ip": ipStr})
		res.LAPIChecked = true
		if lErr != nil {
			res.LAPIError = lErr.Error()
		} else {
			res.LAPIDirectBans = direct
			if len(direct) > 0 && len(res.MatchedBans) == 0 {
				res.MatchedBans = direct
			}
		}
	}

	alertsPage, _ := e.QueryAlerts(ctx, AlertQuery{Search: ipStr, Page: 1, PageSize: 10})
	if alertsPage != nil {
		for _, a := range alertsPage.Items {
			if strings.EqualFold(a.SourceIP, ipStr) {
				res.RecentAlerts = append(res.RecentAlerts, a)
				if res.Country == "" && a.Country != "" {
					res.Country = a.Country
					res.ASName = a.ASName
				}
			}
		}
	}
	if len(res.MatchedBans) > 0 && res.Country == "" {
		res.Country = res.MatchedBans[0].Country
		res.ASName = res.MatchedBans[0].ASName
	}

	res.IsBanned = len(res.MatchedBans) > 0 || len(res.LAPIDirectBans) > 0
	return res, nil
}

// Unban removes decisions for an IP or decision ID across Demo or Live LAPI/cscli and broadcasts SSE update.
func (e *Engine) Unban(ctx context.Context, targetIP string, id int64) (string, error) {
	e.mu.RLock()
	mode := e.mode
	if targetIP == "" && id > 0 {
		if d, ok := e.decisions[id]; ok {
			targetIP = d.Value
		}
	}
	e.mu.RUnlock()

	var msg string
	if mode == "demo" {
		removed, err := e.demo.Delete(targetIP, id)
		if err != nil {
			return "", err
		}
		msg = fmt.Sprintf("演示模式：已解封 %s (%d 条记录)", targetIP, len(removed))
	} else {
		cfg := e.cfgMgr.Get()
		m, err := e.lapi.DeleteDecision(ctx, cfg.LAPIURL, cfg.APIKey, targetIP, id, cfg.EnableCSCLI)
		if err != nil {
			return "", err
		}
		msg = m
	}

	// Optimistically remove from in-memory map & broadcast event immediately
	now := time.Now()
	e.mu.Lock()
	var deletedList []Decision
	for k, d := range e.decisions {
		if (id > 0 && k == id) || (targetIP != "" && strings.EqualFold(d.Value, targetIP)) {
			deletedList = append(deletedList, d)
			delete(e.decisions, k)
		}
	}
	e.rebuildIndexLocked(now)
	tot, loc, capi := e.countsLocked()
	e.deletedTotal.Add(int64(len(deletedList)))
	ev := StreamEvent{
		ID:        e.eventSeq.Add(1),
		Timestamp: now,
		Kind:      "unban",
		Summary:   fmt.Sprintf("手动解封 IP %s", targetIP),
		Deleted:   deletedList,
		DelCnt:    len(deletedList),
		TotalNow:  tot,
		LocalNow:  loc,
		CAPINow:   capi,
	}
	e.pushEventHistoryLocked(ev)
	e.mu.Unlock()
	e.broadcast(ev)

	return msg, nil
}

// AddBan adds a manual decision via DemoStore or host `cscli decisions add`.
func (e *Engine) AddBan(ctx context.Context, target, duration, reason, actionType string) (string, error) {
	e.mu.RLock()
	mode := e.mode
	e.mu.RUnlock()

	if mode == "demo" {
		d, err := e.demo.AddManual(target, duration, reason, actionType)
		if err != nil {
			return "", err
		}
		now := time.Now()
		e.mu.Lock()
		e.decisions[d.ID] = d
		e.rebuildIndexLocked(now)
		tot, loc, capi := e.countsLocked()
		e.addedTotal.Add(1)
		ev := StreamEvent{
			ID:        e.eventSeq.Add(1),
			Timestamp: now,
			Kind:      "ban",
			Summary:   fmt.Sprintf("手动封禁 %s (%s, %s)", d.Value, d.Duration, d.Scenario),
			Added:     []Decision{d},
			AddedCnt:  1,
			TotalNow:  tot,
			LocalNow:  loc,
			CAPINow:   capi,
		}
		e.pushEventHistoryLocked(ev)
		e.mu.Unlock()
		e.broadcast(ev)
		return fmt.Sprintf("演示模式：已成功封禁 %s (%s)", d.Value, duration), nil
	}

	cfg := e.cfgMgr.Get()
	if !cfg.EnableCSCLI {
		return "", fmt.Errorf("当前已在设置中禁用 cscli 调用，无法直接写入新封禁")
	}
	if err := AddDecisionViaCSCLI(ctx, target, duration, reason, actionType); err != nil {
		return "", err
	}
	e.TriggerResync(false)
	return fmt.Sprintf("已通过 cscli 成功添加封禁: %s (%s)", target, duration), nil
}

// QueryAlerts queries SQLite historical alerts (or DemoStore alerts when in demo mode) and marks currently banned IPs.
func (e *Engine) QueryAlerts(ctx context.Context, q AlertQuery) (*AlertPage, error) {
	e.mu.RLock()
	mode := e.mode
	sqlOK := e.sqliteOK
	e.mu.RUnlock()

	var page *AlertPage
	var err error

	if mode == "demo" {
		page = e.demo.QueryAlerts(q)
	} else if sqlOK {
		cfg := e.cfgMgr.Get()
		page, err = e.sqlite.QueryAlerts(ctx, cfg.SQLitePath, q)
		if err != nil {
			return nil, err
		}
	} else {
		return &AlertPage{
			Items:      []Alert{},
			Total:      0,
			Page:       1,
			PageSize:   q.PageSize,
			TotalPages: 1,
			DataSource: "unavailable",
		}, nil
	}

	// Cross-reference active bans
	e.mu.RLock()
	for i := range page.Items {
		ipKey := strings.ToLower(page.Items[i].SourceIP)
		if ids, ok := e.ipIndex[ipKey]; ok && len(ids) > 0 {
			page.Items[i].IsBanned = true
		}
	}
	e.mu.RUnlock()

	return page, nil
}

// TestConnection tests candidate LAPI & SQLite parameters before or during configuration save.
func (e *Engine) TestConnection(ctx context.Context, lapiURL, apiKey, sqlitePath string) map[string]any {
	cfg := e.cfgMgr.Get()
	out := map[string]any{
		"cscli_ok": HasCSCLI(),
	}

	validatedURL, urlErr := config.ValidateLAPIURL(lapiURL)
	if urlErr != nil {
		out["lapi_ok"] = false
		out["lapi_error"] = urlErr.Error()
		out["sqlite_ok"] = false
		out["sqlite_error"] = "已跳过（LAPI URL 校验未通过）"
		return out
	}
	if cfg.LockConfig && cfg.LAPIURL != "" && validatedURL != cfg.LAPIURL {
		out["lapi_ok"] = false
		out["lapi_error"] = "已开启 -lock-config 配置锁定，禁止探测其他 LAPI 地址"
		return out
	}
	out["lapi_url"] = validatedURL

	trimmedKey := strings.TrimSpace(apiKey)
	useStoredKey := trimmedKey == "" || strings.Contains(trimmedKey, "••••")
	if useStoredKey {
		// Security check: NEVER attach stored APIKey if target LAPI URL differs from configured LAPI URL!
		if !strings.EqualFold(validatedURL, cfg.LAPIURL) && cfg.APIKey != "" {
			out["lapi_ok"] = false
			out["lapi_error"] = "更改 LAPI 地址测试连通性时，必须手动输入新地址对应的完整 X-Api-Key（防止原密钥外泄）"
		} else {
			trimmedKey = cfg.APIKey
		}
	}

	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	if _, alreadyFailed := out["lapi_ok"]; !alreadyFailed {
		list, lat, err := e.lapi.FetchDecisions(tCtx, validatedURL, trimmedKey, nil)
		if err != nil {
			out["lapi_ok"] = false
			out["lapi_error"] = err.Error()
		} else {
			out["lapi_ok"] = true
			out["lapi_latency_ms"] = lat
			out["lapi_sample_count"] = len(list)
		}
	}

	if strings.TrimSpace(sqlitePath) != "" {
		cleanDB, dbErr := config.ValidateSQLitePath(sqlitePath)
		if dbErr != nil {
			out["sqlite_ok"] = false
			out["sqlite_error"] = dbErr.Error()
		} else if cfg.LockConfig && cfg.SQLitePath != "" && cleanDB != cfg.SQLitePath {
			out["sqlite_ok"] = false
			out["sqlite_error"] = "已开启 -lock-config 配置锁定，禁止探测其他数据库路径"
		} else {
			out["sqlite_path"] = cleanDB
			tmpSQL := NewSQLiteReader()
			defer tmpSQL.Close()
			if sErr := tmpSQL.Ping(tCtx, cleanDB); sErr != nil {
				out["sqlite_ok"] = false
				out["sqlite_error"] = "无法打开或验证 CrowdSec SQLite 数据库"
			} else {
				out["sqlite_ok"] = true
			}
		}
	} else {
		out["sqlite_ok"] = false
		out["sqlite_error"] = "未填写 SQLite 路径"
	}

	return out
}

func sortDecisions(list []Decision, sortBy string) {
	switch sortBy {
	case "remaining_desc":
		sort.Slice(list, func(i, j int) bool {
			if list[i].Remaining == list[j].Remaining {
				return list[i].ID > list[j].ID
			}
			return list[i].Remaining > list[j].Remaining
		})
	case "remaining_asc":
		sort.Slice(list, func(i, j int) bool {
			if list[i].Remaining == list[j].Remaining {
				return list[i].ID > list[j].ID
			}
			return list[i].Remaining < list[j].Remaining
		})
	case "ip_asc":
		sort.Slice(list, func(i, j int) bool {
			return list[i].Value < list[j].Value
		})
	case "id_desc":
		sort.Slice(list, func(i, j int) bool {
			return list[i].ID > list[j].ID
		})
	default: // "local_first" (prioritize local crowdsec/cscli detections, then newest ID)
		sort.Slice(list, func(i, j int) bool {
			if list[i].IsLocal != list[j].IsLocal {
				return list[i].IsLocal
			}
			return list[i].ID > list[j].ID
		})
	}
}

func topBuckets(m map[string]int, limit int) []BucketItem {
	items := make([]BucketItem, 0, len(m))
	for k, c := range m {
		items = append(items, BucketItem{Key: k, Count: c})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Key < items[j].Key
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
