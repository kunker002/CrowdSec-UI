package crowdsec

import "time"

// Decision represents an active CrowdSec ban/remediation decision from LAPI or SQLite.
type Decision struct {
	ID        int64     `json:"id"`
	Value     string    `json:"value"`               // IP or CIDR range
	Scope     string    `json:"scope"`               // Ip, Range, Country, AS
	Type      string    `json:"type"`                // ban, captcha, throttle
	Scenario  string    `json:"scenario"`            // e.g. crowdsecurity/ssh-bf
	Origin    string    `json:"origin"`              // crowdsec, cscli, CAPI, lists
	Duration  string    `json:"duration"`            // formatted remaining duration e.g. 158h33m12s
	Simulated bool      `json:"simulated,omitempty"` // simulation mode flag
	UUID      string    `json:"uuid,omitempty"`
	Until     time.Time `json:"until"`               // computed expiration timestamp
	CreatedAt time.Time `json:"created_at,omitempty"`
	Remaining int64     `json:"remaining_sec"`       // remaining seconds until expiry
	Country   string    `json:"country,omitempty"`   // enriched from SQLite alerts if available
	ASName    string    `json:"as_name,omitempty"`   // enriched from SQLite alerts if available
	ASNumber  string    `json:"as_number,omitempty"`
	IsLocal   bool      `json:"is_local"`            // true when origin != "CAPI"
}

// StreamResponse mirrors GET /v1/decisions/stream response payload.
type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

// Alert represents a historical CrowdSec alert row from SQLite alerts table.
type Alert struct {
	ID          int64     `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	Scenario    string    `json:"scenario"`
	Message     string    `json:"message"`
	EventsCount int       `json:"events_count"`
	SourceIP    string    `json:"source_ip"`
	SourceRange string    `json:"source_range,omitempty"`
	Country     string    `json:"source_country"`
	ASNumber    string    `json:"source_as_number,omitempty"`
	ASName      string    `json:"source_as_name"`
	Latitude    float64   `json:"latitude,omitempty"`
	Longitude   float64   `json:"longitude,omitempty"`
	Remediation bool      `json:"remediation"`
	Simulated   bool      `json:"simulated,omitempty"`
	IsBanned    bool      `json:"is_banned"` // cross-referenced against active decisions
}

// BucketItem is a generic name/count aggregation item for charts.
type BucketItem struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	Count int    `json:"count"`
}

// StatsSummary provides aggregated telemetry for the dashboard overview.
type StatsSummary struct {
	TotalActive      int          `json:"total_active"`
	LocalActive      int          `json:"local_active"`      // origin != CAPI
	CrowdSecActive   int          `json:"crowdsec_active"`   // origin == crowdsec
	ManualActive     int          `json:"manual_active"`     // origin == cscli
	ListsActive      int          `json:"lists_active"`      // origin == lists
	CAPIActive       int          `json:"capi_active"`       // origin == CAPI
	AlertsTotal      int          `json:"alerts_total"`      // total alerts in SQLite
	Alerts24h        int          `json:"alerts_24h"`        // alerts in last 24h
	ExpiringSoon1h   int          `json:"expiring_soon_1h"`  // decisions expiring within 1h
	StreamAddedTotal int64        `json:"stream_added_total"`
	StreamDelTotal   int64        `json:"stream_deleted_total"`
	TopScenarios     []BucketItem `json:"top_scenarios"`     // prioritized on local decisions + all
	LocalScenarios   []BucketItem `json:"local_scenarios"`
	TopOrigins       []BucketItem `json:"top_origins"`
	TopCountries     []BucketItem `json:"top_countries"`
	TopASNs          []BucketItem `json:"top_asns"`
	ActionTypes      []BucketItem `json:"action_types"`
}

// ConnectionStatus reports health of LAPI, SQLite, cscli, and stream sync.
type ConnectionStatus struct {
	Mode              string    `json:"mode"` // "live", "sqlite_only", "demo"
	DemoReason        string    `json:"demo_reason,omitempty"`
	LAPIURL           string    `json:"lapi_url"`
	LAPIConnected     bool      `json:"lapi_connected"`
	LAPILatencyMs     int64     `json:"lapi_latency_ms"`
	LAPIError         string    `json:"lapi_error,omitempty"`
	SQLitePath        string    `json:"sqlite_path"`
	SQLiteConnected   bool      `json:"sqlite_connected"`
	SQLiteError       string    `json:"sqlite_error,omitempty"`
	CSCLIAvailable    bool      `json:"cscli_available"`
	LastSyncAt        time.Time `json:"last_sync_at,omitempty"`
	StreamPollCount   int64     `json:"stream_poll_count"`
	StreamIntervalSec int       `json:"stream_interval_sec"`
	SSEClients        int       `json:"sse_clients"`
}

// StreamEvent is sent via SSE to connected browsers and stored in recent activity ring buffer.
type StreamEvent struct {
	ID        int64      `json:"id"`
	Timestamp time.Time  `json:"timestamp"`
	Kind      string     `json:"kind"` // "startup", "delta", "unban", "ban", "status"
	Summary   string     `json:"summary"`
	Added     []Decision `json:"added,omitempty"`
	Deleted   []Decision `json:"deleted,omitempty"`
	AddedCnt  int        `json:"added_count"`
	DelCnt    int        `json:"deleted_count"`
	TotalNow  int        `json:"total_now"`
	LocalNow  int        `json:"local_now"`
	CAPINow   int        `json:"capi_now"`
}

// DecisionQuery defines filtering, sorting, and pagination parameters.
type DecisionQuery struct {
	ScopeTab string // "local" (origin != CAPI), "capi" (origin == CAPI), "all"
	Origin   string // exact origin filter
	Scenario string // substring or exact scenario
	Type     string // ban, captcha, etc.
	Country  string // ISO country code
	Search   string // IP, CIDR, scenario, ASN substring, or CIDR containment check
	SortBy   string // "id_desc", "remaining_desc", "remaining_asc", "ip_asc", "local_first"
	Page     int
	PageSize int
}

// DecisionPage returns paginated decisions and counts for tabs.
type DecisionPage struct {
	Items       []Decision `json:"items"`
	Total       int        `json:"total"`        // total matching current filter
	Page        int        `json:"page"`
	PageSize    int        `json:"page_size"`
	TotalPages  int        `json:"total_pages"`
	TabCounts   TabCounts  `json:"tab_counts"`
	LastSyncAt  time.Time  `json:"last_sync_at"`
	DataSource  string     `json:"data_source"`
}

type TabCounts struct {
	All   int `json:"all"`
	Local int `json:"local"`
	CAPI  int `json:"capi"`
}

// AlertQuery defines filtering and pagination for historical SQLite alerts.
type AlertQuery struct {
	Search   string
	Country  string
	Scenario string
	Page     int
	PageSize int
}

type AlertPage struct {
	Items      []Alert `json:"items"`
	Total      int     `json:"total"`
	Page       int     `json:"page"`
	PageSize   int     `json:"page_size"`
	TotalPages int     `json:"total_pages"`
	DataSource string  `json:"data_source"`
}

// IPCheckResult is returned by /api/decisions/check?ip=...
type IPCheckResult struct {
	QueryIP         string     `json:"query_ip"`
	IsValid         bool       `json:"is_valid"`
	IsBanned        bool       `json:"is_banned"`
	MatchedBans     []Decision `json:"matched_bans"`     // includes exact IP + matching CIDR ranges!
	LAPIDirectBans  []Decision `json:"lapi_direct_bans"` // direct real-time GET /v1/decisions?ip=... result
	LAPIChecked     bool       `json:"lapi_checked"`
	LAPIError       string     `json:"lapi_error,omitempty"`
	RecentAlerts    []Alert    `json:"recent_alerts"`
	Country         string     `json:"country,omitempty"`
	ASName          string     `json:"as_name,omitempty"`
	CheckedAt       time.Time  `json:"checked_at"`
}
