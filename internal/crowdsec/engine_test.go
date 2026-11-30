package crowdsec

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/config"
	_ "modernc.org/sqlite"
)

func TestLAPIClientAndSQLiteIntegration(t *testing.T) {
	const testKey = "test-dashboard-api-key-12345"

	// 1. Create a real temporary CrowdSec SQLite database with decisions & alerts tables
	tmpDir := t.TempDir()
	dbFile := filepath.Join(tmpDir, "crowdsec.db")
	rawDB, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatalf("open temp sqlite: %v", err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE decisions (
			id INTEGER PRIMARY KEY,
			created_at DATETIME,
			updated_at DATETIME,
			until DATETIME,
			scenario TEXT,
			type TEXT,
			scope TEXT,
			value TEXT,
			origin TEXT,
			simulated INTEGER DEFAULT 0
		);
		CREATE TABLE alerts (
			id INTEGER PRIMARY KEY,
			created_at DATETIME,
			scenario TEXT,
			message TEXT,
			events_count INTEGER,
			source_ip TEXT,
			source_country TEXT,
			source_as_number INTEGER,
			source_as_name TEXT,
			source_latitude REAL,
			source_longitude REAL,
			remediation INTEGER,
			simulated INTEGER DEFAULT 0
		);
	`)
	if err != nil {
		t.Fatalf("create schema: %v", err)
	}

	nowUTC := time.Now().UTC().Format("2006-01-02 15:04:05")
	untilUTC := time.Now().UTC().Add(6 * time.Hour).Format("2006-01-02 15:04:05")
	_, err = rawDB.Exec(`
		INSERT INTO decisions (id, created_at, until, scenario, type, scope, value, origin)
		VALUES (2, ?, ?, 'ssh brute-force', 'ban', 'Ip', '45.148.10.46', 'cscli');
		INSERT INTO alerts (id, created_at, scenario, message, events_count, source_ip, source_country, source_as_number, source_as_name, remediation)
		VALUES (101, ?, 'crowdsecurity/ssh-bf', 'Ip 45.148.10.46 performed ssh-bf (8 events)', 8, '45.148.10.46', 'NL', 202425, 'IP Volume inc', 1);
	`, nowUTC, untilUTC, nowUTC)
	if err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}
	_ = rawDB.Close()

	// 2. Spin up a mock CrowdSec LAPI HTTP server verifying X-Api-Key, /v1/decisions/stream, /v1/decisions, and DELETE
	var streamCalls atomic.Int32
	var deletedIP atomic.Value

	lapiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != testKey {
			http.Error(w, `{"message":"Forbidden"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/decisions/stream":
			callNum := streamCalls.Add(1)
			if r.URL.Query().Get("startup") == "true" || callNum == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"new": []map[string]any{
						{
							"id":       2,
							"value":    "45.148.10.46",
							"scope":    "Ip",
							"type":     "ban",
							"scenario": "ssh brute-force",
							"origin":   "cscli",
							"duration": "717h32m",
						},
						{
							"id":       4217,
							"value":    "121.40.47.210",
							"scope":    "Ip",
							"type":     "ban",
							"scenario": "ssh:bruteforce",
							"origin":   "CAPI",
							"duration": "158h33m",
						},
						{
							"id":       5001,
							"value":    "103.152.220.0/24",
							"scope":    "Range",
							"type":     "ban",
							"scenario": "manual/subnet",
							"origin":   "crowdsec",
							"duration": "24h",
						},
					},
					"deleted": nil,
				})
				return
			}
			// Incremental stream delta (`startup=false`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"new": []map[string]any{
					{
						"id":       6002,
						"value":    "185.220.101.9",
						"scope":    "Ip",
						"type":     "ban",
						"scenario": "crowdsecurity/http-probing",
						"origin":   "crowdsec",
						"duration": "4h",
					},
				},
				"deleted": []map[string]any{
					{"id": 4217, "value": "121.40.47.210"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/decisions":
			qIP := r.URL.Query().Get("ip")
			if qIP == "45.148.10.46" {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"id": 2, "value": "45.148.10.46", "origin": "cscli", "type": "ban", "scenario": "ssh brute-force", "duration": "717h32m"},
				})
				return
			}
			_, _ = w.Write([]byte("null")) // CrowdSec returns null on empty match

		case r.Method == http.MethodDelete && r.URL.Path == "/v1/decisions":
			deletedIP.Store(r.URL.Query().Get("ip"))
			_, _ = w.Write([]byte(`{"nbDeleted":"1"}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer lapiSrv.Close()

	// 3. Initialize Config & Engine against mock LAPI + temp SQLite
	cfgMgr := &config.Manager{}
	lapiURL := lapiSrv.URL + "/v1"
	apiKey := testKey
	demoOff := false
	_, err = cfgMgr.Update(config.UpdatePatch{
		LAPIURL:    &lapiURL,
		APIKey:     &apiKey,
		SQLitePath: &dbFile,
		DemoMode:   &demoOff,
	})
	if err != nil {
		t.Fatalf("update config: %v", err)
	}

	eng := NewEngine(cfgMgr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initial startup sync
	eng.syncOnce(ctx, true)

	st := eng.Status()
	if st.Mode != "live" || !st.LAPIConnected || !st.SQLiteConnected {
		t.Fatalf("expected live mode with LAPI & SQLite connected, got: %+v", st)
	}

	// Verify local != CAPI vs CAPI filtering
	localPage := eng.QueryDecisions(DecisionQuery{ScopeTab: "local", Page: 1, PageSize: 25})
	if localPage.Total != 2 || localPage.TabCounts.CAPI != 1 || localPage.TabCounts.All != 3 {
		t.Fatalf("unexpected counts after startup: %+v", localPage.TabCounts)
	}

	// Verify SQLite Geo/ASN enrichment onto LAPI decision 45.148.10.46
	checkRes, err := eng.CheckIP(ctx, "45.148.10.46")
	if err != nil || !checkRes.IsBanned || checkRes.Country != "NL" || len(checkRes.RecentAlerts) != 1 {
		t.Fatalf("unexpected CheckIP result: %+v, err=%v", checkRes, err)
	}

	// Verify CIDR containment check (103.152.220.88 inside 103.152.220.0/24)
	cidrRes, err := eng.CheckIP(ctx, "103.152.220.88")
	if err != nil || !cidrRes.IsBanned {
		t.Fatalf("expected CIDR containment ban match for 103.152.220.88, got: %+v, err=%v", cidrRes, err)
	}

	// Trigger incremental delta sync (`startup=false`) -> adds 185.220.101.9, deletes 121.40.47.210
	eng.syncOnce(ctx, false)
	allPage := eng.QueryDecisions(DecisionQuery{ScopeTab: "all", Page: 1, PageSize: 25})
	if allPage.Total != 3 || allPage.TabCounts.CAPI != 0 || allPage.TabCounts.Local != 3 {
		t.Fatalf("expected 3 local and 0 CAPI after delta sync, got: %+v", allPage.TabCounts)
	}

	// Verify Unban calls DELETE /v1/decisions?ip=45.148.10.46
	if _, err := eng.Unban(ctx, "45.148.10.46", 0); err != nil {
		t.Fatalf("unban failed: %v", err)
	}
	if deletedIP.Load() != "45.148.10.46" {
		t.Fatalf("expected LAPI DELETE for 45.148.10.46, got %v", deletedIP.Load())
	}
}

func TestParseCrowdSecDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"717h32m":  717*time.Hour + 32*time.Minute,
		"158h33m":  158*time.Hour + 33*time.Minute,
		"7d":       168 * time.Hour,
		"2d12h30m": 60*time.Hour + 30*time.Minute,
	}
	for input, want := range cases {
		got, err := ParseCrowdSecDuration(input)
		if err != nil || got != want {
			t.Fatalf("ParseCrowdSecDuration(%q) = %v, %v; want %v", input, got, err, want)
		}
	}
}
