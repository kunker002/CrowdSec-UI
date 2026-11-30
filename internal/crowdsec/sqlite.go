package crowdsec

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteReader provides read-only non-blocking queries against CrowdSec's crowdsec.db.
type SQLiteReader struct {
	mu     sync.Mutex
	dbPath string
	db     *sql.DB
}

func NewSQLiteReader() *SQLiteReader {
	return &SQLiteReader{}
}

func (r *SQLiteReader) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.db != nil {
		_ = r.db.Close()
		r.db = nil
	}
}

func (r *SQLiteReader) open(dbPath string) (*sql.DB, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil, errors.New("未配置 SQLite 数据库路径")
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("数据库文件不存在: %s", dbPath)
		}
		return nil, fmt.Errorf("无法访问数据库文件: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("路径是目录而非数据库文件: %s", dbPath)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.db != nil && r.dbPath == dbPath {
		return r.db, nil
	}
	if r.db != nil {
		_ = r.db.Close()
		r.db = nil
	}

	// Open strictly read-only with busy_timeout so we never contend with CrowdSec's WAL writer.
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)", url.PathEscape(dbPath))
	// Note: url.PathEscape escapes slashes; build file URI preserving path slashes cleanly:
	u := &url.URL{
		Scheme: "file",
		Path:   dbPath,
	}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(1)")
	u.RawQuery = q.Encode()
	dsn = u.String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接 SQLite 失败: %w", err)
	}

	r.db = db
	r.dbPath = dbPath
	return db, nil
}

// Ping verifies that the SQLite file exists and contains decisions or alerts tables.
func (r *SQLiteReader) Ping(ctx context.Context, dbPath string) error {
	db, err := r.open(dbPath)
	if err != nil {
		return err
	}
	var count int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('decisions', 'alerts')`).Scan(&count)
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("SQLite 文件中未找到 CrowdSec 的 decisions 或 alerts 表")
	}
	return nil
}

// FetchActiveDecisions reads active decisions directly from SQLite decisions table:
// SELECT id, value as ip, scenario, origin, until, created_at FROM decisions WHERE until > CURRENT_TIMESTAMP
func (r *SQLiteReader) FetchActiveDecisions(ctx context.Context, dbPath string) ([]Decision, error) {
	db, err := r.open(dbPath)
	if err != nil {
		return nil, err
	}

	query := `
		SELECT
			id,
			COALESCE(value, ''),
			COALESCE(scope, 'Ip'),
			COALESCE(type, 'ban'),
			COALESCE(scenario, ''),
			COALESCE(origin, ''),
			until,
			created_at,
			COALESCE(simulated, 0)
		FROM decisions
		WHERE until > datetime('now')
		ORDER BY id DESC
	`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("查询 decisions 表失败: %w", err)
	}
	defer rows.Close()

	now := time.Now()
	var list []Decision
	for rows.Next() {
		var d Decision
		var untilRaw, createdRaw any
		var simInt int
		if err := rows.Scan(&d.ID, &d.Value, &d.Scope, &d.Type, &d.Scenario, &d.Origin, &untilRaw, &createdRaw, &simInt); err != nil {
			continue
		}
		d.Until = parseSQLiteTime(untilRaw)
		d.CreatedAt = parseSQLiteTime(createdRaw)
		d.Simulated = simInt != 0
		if !d.Until.IsZero() && d.Until.After(now) {
			NormalizeDecision(&d, now)
			list = append(list, d)
		}
	}
	return list, rows.Err()
}

// QueryAlerts queries historical attack alerts from SQLite alerts table with filtering and pagination.
func (r *SQLiteReader) QueryAlerts(ctx context.Context, dbPath string, q AlertQuery) (*AlertPage, error) {
	db, err := r.open(dbPath)
	if err != nil {
		return nil, err
	}

	if q.Page < 1 {
		q.Page = 1
	}
	if q.PageSize < 1 || q.PageSize > 200 {
		q.PageSize = 50
	}

	var conds []string
	var args []any

	if s := strings.TrimSpace(q.Search); s != "" {
		like := "%" + s + "%"
		conds = append(conds, "(COALESCE(source_ip,'') LIKE ? OR COALESCE(scenario,'') LIKE ? OR COALESCE(message,'') LIKE ? OR COALESCE(source_as_name,'') LIKE ?)")
		args = append(args, like, like, like, like)
	}
	if c := strings.TrimSpace(q.Country); c != "" {
		conds = append(conds, "UPPER(COALESCE(source_country,'')) = UPPER(?)")
		args = append(args, c)
	}
	if sc := strings.TrimSpace(q.Scenario); sc != "" {
		conds = append(conds, "COALESCE(scenario,'') LIKE ?")
		args = append(args, "%"+sc+"%")
	}

	whereSQL := ""
	if len(conds) > 0 {
		whereSQL = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	countSQL := "SELECT COUNT(*) FROM alerts " + whereSQL
	if err := db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("统计 alerts 表失败: %w", err)
	}

	offset := (q.Page - 1) * q.PageSize
	dataArgs := append(append([]any{}, args...), q.PageSize, offset)

	dataSQL := fmt.Sprintf(`
		SELECT
			id,
			created_at,
			COALESCE(source_ip, COALESCE(source_value, '')),
			COALESCE(source_country, ''),
			COALESCE(source_as_name, ''),
			COALESCE(CAST(source_as_number AS TEXT), ''),
			COALESCE(scenario, ''),
			COALESCE(message, ''),
			COALESCE(events_count, 1),
			COALESCE(source_latitude, 0),
			COALESCE(source_longitude, 0),
			COALESCE(remediation, 1),
			COALESCE(simulated, 0)
		FROM alerts
		%s
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, whereSQL)

	rows, err := db.QueryContext(ctx, dataSQL, dataArgs...)
	if err != nil {
		// Fallback to minimal column set in case an older CrowdSec schema omits geo/events columns
		return r.queryAlertsMinimal(ctx, db, whereSQL, args, total, q.Page, q.PageSize, offset)
	}
	defer rows.Close()

	items := make([]Alert, 0, q.PageSize)
	for rows.Next() {
		var a Alert
		var createdRaw any
		var remInt, simInt int
		if err := rows.Scan(
			&a.ID,
			&createdRaw,
			&a.SourceIP,
			&a.Country,
			&a.ASName,
			&a.ASNumber,
			&a.Scenario,
			&a.Message,
			&a.EventsCount,
			&a.Latitude,
			&a.Longitude,
			&remInt,
			&simInt,
		); err != nil {
			continue
		}
		a.CreatedAt = parseSQLiteTime(createdRaw)
		a.Remediation = remInt != 0
		a.Simulated = simInt != 0
		items = append(items, a)
	}

	totalPages := (total + q.PageSize - 1) / q.PageSize
	if totalPages == 0 {
		totalPages = 1
	}

	return &AlertPage{
		Items:      items,
		Total:      total,
		Page:       q.Page,
		PageSize:   q.PageSize,
		TotalPages: totalPages,
		DataSource: "sqlite",
	}, nil
}

func (r *SQLiteReader) queryAlertsMinimal(ctx context.Context, db *sql.DB, whereSQL string, args []any, total, page, pageSize, offset int) (*AlertPage, error) {
	dataArgs := append(append([]any{}, args...), pageSize, offset)
	sqlText := fmt.Sprintf(`
		SELECT id, created_at, COALESCE(source_ip,''), COALESCE(source_country,''), COALESCE(source_as_name,''), COALESCE(scenario,''), COALESCE(message,'')
		FROM alerts
		%s
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, whereSQL)

	rows, err := db.QueryContext(ctx, sqlText, dataArgs...)
	if err != nil {
		return nil, fmt.Errorf("查询 alerts 表失败: %w", err)
	}
	defer rows.Close()

	items := make([]Alert, 0, pageSize)
	for rows.Next() {
		var a Alert
		var createdRaw any
		if err := rows.Scan(&a.ID, &createdRaw, &a.SourceIP, &a.Country, &a.ASName, &a.Scenario, &a.Message); err != nil {
			continue
		}
		a.CreatedAt = parseSQLiteTime(createdRaw)
		a.EventsCount = 1
		a.Remediation = true
		items = append(items, a)
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	return &AlertPage{
		Items:      items,
		Total:      total,
		Page:       page,
		PageSize:   pageSize,
		TotalPages: totalPages,
		DataSource: "sqlite",
	}, nil
}

// IPMeta holds geo/ASN metadata cached from SQLite alerts to enrich LAPI decisions.
type IPMeta struct {
	Country  string
	ASName   string
	ASNumber string
}

// FetchAlertAggregates fetches recent IP geo metadata and 24h alert statistics from SQLite.
func (r *SQLiteReader) FetchAlertAggregates(ctx context.Context, dbPath string) (total int, last24h int, countries []BucketItem, asns []BucketItem, ipMeta map[string]IPMeta, err error) {
	db, err := r.open(dbPath)
	if err != nil {
		return 0, 0, nil, nil, nil, err
	}

	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts`).Scan(&total)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE created_at >= datetime('now', '-24 hours')`).Scan(&last24h)

	cRows, qErr := db.QueryContext(ctx, `
		SELECT UPPER(COALESCE(source_country, 'UNKNOWN')), COUNT(*) as cnt
		FROM alerts
		WHERE COALESCE(source_country, '') != ''
		GROUP BY UPPER(source_country)
		ORDER BY cnt DESC
		LIMIT 10
	`)
	if qErr == nil {
		for cRows.Next() {
			var b BucketItem
			if cRows.Scan(&b.Key, &b.Count) == nil {
				countries = append(countries, b)
			}
		}
		cRows.Close()
	}

	aRows, aErr := db.QueryContext(ctx, `
		SELECT COALESCE(source_as_name, ''), COUNT(*) as cnt
		FROM alerts
		WHERE COALESCE(source_as_name, '') != ''
		GROUP BY source_as_name
		ORDER BY cnt DESC
		LIMIT 8
	`)
	if aErr == nil {
		for aRows.Next() {
			var b BucketItem
			if aRows.Scan(&b.Key, &b.Count) == nil {
				asns = append(asns, b)
			}
		}
		aRows.Close()
	}

	ipMeta = make(map[string]IPMeta)
	mRows, mErr := db.QueryContext(ctx, `
		SELECT COALESCE(source_ip,''), COALESCE(source_country,''), COALESCE(source_as_name,''), COALESCE(CAST(source_as_number AS TEXT),'')
		FROM alerts
		WHERE COALESCE(source_ip,'') != ''
		ORDER BY id DESC
		LIMIT 2000
	`)
	if mErr == nil {
		for mRows.Next() {
			var ip, country, asName, asNum string
			if mRows.Scan(&ip, &country, &asName, &asNum) == nil && ip != "" {
				if _, exists := ipMeta[ip]; !exists {
					ipMeta[ip] = IPMeta{Country: country, ASName: asName, ASNumber: asNum}
				}
			}
		}
		mRows.Close()
	}

	return total, last24h, countries, asns, ipMeta, nil
}

func parseSQLiteTime(v any) time.Time {
	switch val := v.(type) {
	case time.Time:
		return val
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return time.Time{}
		}
		layouts := []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05.999999999-07:00",
			"2006-01-02 15:04:05.999999999+00:00",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05-07:00",
			"2006-01-02 15:04:05+00:00",
			"2006-01-02 15:04:05",
		}
		for _, layout := range layouts {
			if t, err := time.Parse(layout, s); err == nil {
				return t
			}
		}
	case []byte:
		return parseSQLiteTime(string(val))
	}
	return time.Time{}
}
