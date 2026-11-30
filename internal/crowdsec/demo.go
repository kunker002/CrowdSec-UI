package crowdsec

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"time"
)

type demoActor struct {
	prefix  string
	country string
	asNum   string
	asName  string
}

var demoActors = []demoActor{
	{"45.148.10", "NL", "202425", "IP Volume inc"},
	{"185.220.101", "DE", "205100", "F3 Netze e.V."},
	{"121.40.47", "CN", "37963", "Hangzhou Alibaba Advertising Co."},
	{"159.223.84", "SG", "14061", "DigitalOcean, LLC"},
	{"193.32.162", "FR", "16276", "OVH SAS"},
	{"91.92.240", "BG", "212238", "Datacamp Limited"},
	{"167.99.214", "US", "14061", "DigitalOcean, LLC"},
	{"95.216.144", "FI", "24940", "Hetzner Online GmbH"},
	{"118.25.63", "CN", "45090", "Shenzhen Tencent Computer Systems"},
	{"194.26.29", "RU", "49505", "Selectel Network"},
	{"177.54.148", "BR", "262589", "Maxihost Ltda"},
	{"103.152.220", "VN", "131429", "Viettel Group"},
	{"51.89.172", "GB", "16276", "OVH Hosting Ltd"},
	{"141.98.11", "LT", "209605", "UAB Host Baltic"},
}

var demoLocalScenarios = []struct {
	scenario string
	msgTpl   string
}{
	{"crowdsecurity/ssh-bf", "Ip %s performed 'crowdsecurity/ssh-bf' (6 events over 4s) on sshd"},
	{"crowdsecurity/ssh-slow-bf", "Ip %s performed 'crowdsecurity/ssh-slow-bf' (11 events over 4m52s) on sshd"},
	{"crowdsecurity/http-probing", "Ip %s performed 'crowdsecurity/http-probing' (15 404/403 requests over 8s) on nginx"},
	{"crowdsecurity/http-sensitive-files", "Ip %s probed /.env, /.git/config, /wp-config.php.bak on vhost :443"},
	{"crowdsecurity/http-cve-2021-41773", "Ip %s attempted Apache Path Traversal payload (/cgi-bin/.%2e/%2e%2e/bin/sh)"},
	{"crowdsecurity/nginx-req-limit-exceeded", "Ip %s exceeded rate limit zone 'api_limit' (42 req/s)"},
	{"crowdsecurity/http-bad-user-agent", "Ip %s matched malicious scanner UA (Nuclei / Masscan / ZGrab2)"},
}

var demoCAPIScenarios = []string{
	"ssh:bruteforce",
	"http:scan",
	"http:exploit",
	"crowdsecurity/ssh-bf",
	"crowdsecurity/http-probing",
	"crowdsecurity/http-cve",
	"tcp:portscan",
}

// DemoStore simulates a realistic CrowdSec LAPI + SQLite dataset when live CrowdSec is offline or DemoMode is enabled.
type DemoStore struct {
	mu        sync.Mutex
	rng       *rand.Rand
	nextID    int64
	nextAlert int64
	decisions map[int64]Decision
	alerts    []Alert
}

func NewDemoStore() *DemoStore {
	s := &DemoStore{
		rng:       rand.New(rand.NewSource(time.Now().UnixNano())),
		nextID:    4200,
		nextAlert: 900,
		decisions: make(map[int64]Decision),
	}
	s.seed()
	return s
}

func (s *DemoStore) seed() {
	now := time.Now()

	// 1. Seed iconic samples from user's specification + realistic local crowdsec & cscli decisions
	seedLocal := []struct {
		ip       string
		origin   string
		scenario string
		action   string
		dur      time.Duration
		actorIdx int
	}{
		{"45.148.10.46", "cscli", "ssh brute-force", "ban", 717*time.Hour + 32*time.Minute, 0},
		{"185.220.101.34", "crowdsec", "crowdsecurity/ssh-bf", "ban", 3*time.Hour + 54*time.Minute, 1},
		{"159.223.84.119", "crowdsec", "crowdsecurity/http-sensitive-files", "ban", 3*time.Hour + 41*time.Minute, 3},
		{"91.92.240.58", "crowdsec", "crowdsecurity/http-cve-2021-41773", "ban", 23*time.Hour + 18*time.Minute, 5},
		{"194.26.29.102", "crowdsec", "crowdsecurity/ssh-slow-bf", "ban", 3*time.Hour + 28*time.Minute, 9},
		{"193.32.162.77", "crowdsec", "crowdsecurity/http-probing", "ban", 2*time.Hour + 49*time.Minute, 4},
		{"167.99.214.19", "crowdsec", "crowdsecurity/nginx-req-limit-exceeded", "captcha", 1*time.Hour + 52*time.Minute, 6},
		{"141.98.11.64", "crowdsec", "crowdsecurity/ssh-bf", "ban", 3*time.Hour + 12*time.Minute, 13},
		{"95.216.144.208", "lists", "firehol_level1", "ban", 47*time.Hour + 15*time.Minute, 7},
		{"103.152.220.0/24", "cscli", "manual/subnet-block", "ban", 167*time.Hour + 40*time.Minute, 11},
	}

	for _, item := range seedLocal {
		s.nextID++
		act := demoActors[item.actorIdx]
		d := Decision{
			ID:        s.nextID,
			Value:     item.ip,
			Scope:     scopeFor(item.ip),
			Type:      item.action,
			Scenario:  item.scenario,
			Origin:    item.origin,
			CreatedAt: now.Add(-time.Duration(5+s.rng.Intn(90)) * time.Minute),
			Until:     now.Add(item.dur),
			Country:   act.country,
			ASName:    act.asName,
			ASNumber:  act.asNum,
		}
		NormalizeDecision(&d, now)
		s.decisions[d.ID] = d
	}

	// Add 28 more local crowdsec detections
	for i := 0; i < 28; i++ {
		s.nextID++
		act := demoActors[s.rng.Intn(len(demoActors))]
		sc := demoLocalScenarios[s.rng.Intn(len(demoLocalScenarios))]
		ip := fmt.Sprintf("%s.%d", act.prefix, 10+s.rng.Intn(235))
		dur := time.Duration(45+s.rng.Intn(230)) * time.Minute
		createdAgo := time.Duration(2+s.rng.Intn(180)) * time.Minute
		d := Decision{
			ID:        s.nextID,
			Value:     ip,
			Scope:     "Ip",
			Type:      "ban",
			Scenario:  sc.scenario,
			Origin:    "crowdsec",
			CreatedAt: now.Add(-createdAgo),
			Until:     now.Add(dur),
			Country:   act.country,
			ASName:    act.asName,
			ASNumber:  act.asNum,
		}
		NormalizeDecision(&d, now)
		s.decisions[d.ID] = d
	}

	// 2. Seed CAPI cloud blocklist decisions (including 121.40.47.210 from prompt + ~620 global threat IPs)
	s.nextID++
	capiSample := Decision{
		ID:        s.nextID,
		Value:     "121.40.47.210",
		Scope:     "Ip",
		Type:      "ban",
		Scenario:  "ssh:bruteforce",
		Origin:    "CAPI",
		CreatedAt: now.Add(-6 * time.Hour),
		Until:     now.Add(158*time.Hour + 33*time.Minute),
		Country:   "CN",
		ASName:    "Hangzhou Alibaba Advertising Co.",
		ASNumber:  "37963",
	}
	NormalizeDecision(&capiSample, now)
	s.decisions[capiSample.ID] = capiSample

	usedIPs := map[string]bool{"121.40.47.210": true, "45.148.10.46": true}
	for i := 0; i < 620; i++ {
		act := demoActors[s.rng.Intn(len(demoActors))]
		ip := fmt.Sprintf("%d.%d.%d.%d",
			20+s.rng.Intn(200),
			1+s.rng.Intn(250),
			1+s.rng.Intn(250),
			2+s.rng.Intn(252),
		)
		if i%3 == 0 {
			ip = fmt.Sprintf("%s.%d", act.prefix, 2+s.rng.Intn(250))
		}
		if usedIPs[ip] {
			continue
		}
		usedIPs[ip] = true
		s.nextID++
		dur := time.Duration(24+s.rng.Intn(145)) * time.Hour + time.Duration(s.rng.Intn(59))*time.Minute
		d := Decision{
			ID:        s.nextID,
			Value:     ip,
			Scope:     "Ip",
			Type:      "ban",
			Scenario:  demoCAPIScenarios[s.rng.Intn(len(demoCAPIScenarios))],
			Origin:    "CAPI",
			CreatedAt: now.Add(-time.Duration(1+s.rng.Intn(20)) * time.Hour),
			Until:     now.Add(dur),
			Country:   act.country,
			ASName:    act.asName,
			ASNumber:  act.asNum,
		}
		NormalizeDecision(&d, now)
		s.decisions[d.ID] = d
	}

	// 3. Seed 85 rich historical SQLite alerts
	for i := 85; i >= 1; i-- {
		s.nextAlert++
		act := demoActors[s.rng.Intn(len(demoActors))]
		sc := demoLocalScenarios[s.rng.Intn(len(demoLocalScenarios))]
		ip := fmt.Sprintf("%s.%d", act.prefix, 10+s.rng.Intn(235))
		if i == 1 {
			ip = "45.148.10.46"
			act = demoActors[0]
			sc = demoLocalScenarios[0]
		}
		created := now.Add(-time.Duration(i*17+s.rng.Intn(12)) * time.Minute)
		s.alerts = append(s.alerts, Alert{
			ID:          s.nextAlert,
			CreatedAt:   created,
			Scenario:    sc.scenario,
			Message:     fmt.Sprintf(sc.msgTpl, ip),
			EventsCount: 5 + s.rng.Intn(38),
			SourceIP:    ip,
			Country:     act.country,
			ASNumber:    act.asNum,
			ASName:      act.asName,
			Remediation: true,
		})
	}
	// Reverse alerts so newest ID is first
	for i, j := 0, len(s.alerts)-1; i < j; i, j = i+1, j-1 {
		s.alerts[i], s.alerts[j] = s.alerts[j], s.alerts[i]
	}
}

func (s *DemoStore) StartupSnapshot() StreamResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]Decision, 0, len(s.decisions))
	for id, d := range s.decisions {
		if d.Until.Before(now) {
			delete(s.decisions, id)
			continue
		}
		NormalizeDecision(&d, now)
		out = append(out, d)
	}
	return StreamResponse{New: out, Deleted: []Decision{}}
}

// StepDelta occasionally simulates realistic stream incremental updates (new ban or expired IP).
func (s *DemoStore) StepDelta() StreamResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	var added, deleted []Decision

	// Remove naturally expired
	for id, d := range s.decisions {
		if !d.Until.After(now) {
			deleted = append(deleted, d)
			delete(s.decisions, id)
		}
	}

	// ~45% chance on a poll tick to emit a simulated incremental attack ban or CAPI sync delta
	roll := s.rng.Intn(100)
	if roll < 45 {
		s.nextID++
		act := demoActors[s.rng.Intn(len(demoActors))]
		ip := fmt.Sprintf("%s.%d", act.prefix, 2+s.rng.Intn(251))
		isLocal := roll < 28
		origin := "CAPI"
		scenario := demoCAPIScenarios[s.rng.Intn(len(demoCAPIScenarios))]
		dur := time.Duration(72+s.rng.Intn(96)) * time.Hour
		if isLocal {
			origin = "crowdsec"
			sc := demoLocalScenarios[s.rng.Intn(len(demoLocalScenarios))]
			scenario = sc.scenario
			dur = 4 * time.Hour

			s.nextAlert++
			newAlert := Alert{
				ID:          s.nextAlert,
				CreatedAt:   now,
				Scenario:    sc.scenario,
				Message:     fmt.Sprintf(sc.msgTpl, ip),
				EventsCount: 6 + s.rng.Intn(22),
				SourceIP:    ip,
				Country:     act.country,
				ASNumber:    act.asNum,
				ASName:      act.asName,
				Remediation: true,
			}
			s.alerts = append([]Alert{newAlert}, s.alerts...)
			if len(s.alerts) > 300 {
				s.alerts = s.alerts[:300]
			}
		}

		d := Decision{
			ID:        s.nextID,
			Value:     ip,
			Scope:     "Ip",
			Type:      "ban",
			Scenario:  scenario,
			Origin:    origin,
			CreatedAt: now,
			Until:     now.Add(dur),
			Country:   act.country,
			ASName:    act.asName,
			ASNumber:  act.asNum,
		}
		NormalizeDecision(&d, now)
		s.decisions[d.ID] = d
		added = append(added, d)
	}

	// ~20% chance to expire 1 old CAPI IP to demonstrate stream `deleted` events
	if roll >= 35 && roll < 55 && len(s.decisions) > 100 {
		for id, d := range s.decisions {
			if d.Origin == "CAPI" && d.Value != "121.40.47.210" {
				deleted = append(deleted, d)
				delete(s.decisions, id)
				break
			}
		}
	}

	return StreamResponse{New: added, Deleted: deleted}
}

func (s *DemoStore) Delete(targetIP string, id int64) ([]Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var removed []Decision
	for k, d := range s.decisions {
		if (id > 0 && k == id) || (targetIP != "" && strings.EqualFold(d.Value, targetIP)) {
			removed = append(removed, d)
			delete(s.decisions, k)
		}
	}
	return removed, nil
}

func (s *DemoStore) AddManual(target, durationStr, reason, actionType string) (Decision, error) {
	if err := ValidateIPOrCIDR(target); err != nil {
		return Decision{}, err
	}
	dur, err := ParseCrowdSecDuration(durationStr)
	if err != nil || dur <= 0 {
		dur = 4 * time.Hour
	}
	if reason == "" {
		reason = "manual/console-ban"
	}
	if actionType != "ban" && actionType != "captcha" {
		actionType = "ban"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.nextID++
	d := Decision{
		ID:        s.nextID,
		Value:     strings.TrimSpace(target),
		Scope:     scopeFor(target),
		Type:      actionType,
		Scenario:  reason,
		Origin:    "cscli",
		CreatedAt: now,
		Until:     now.Add(dur),
		Country:   "LOCAL",
		ASName:    "Manual Operator Rule",
	}
	NormalizeDecision(&d, now)
	s.decisions[d.ID] = d

	s.nextAlert++
	s.alerts = append([]Alert{{
		ID:          s.nextAlert,
		CreatedAt:   now,
		Scenario:    reason,
		Message:     fmt.Sprintf("Operator manually added %s decision on %s (%s)", actionType, target, durationStr),
		EventsCount: 1,
		SourceIP:    target,
		Country:     "OP",
		ASName:      "Console Manual Action",
		Remediation: true,
	}}, s.alerts...)

	return d, nil
}

func (s *DemoStore) QueryAlerts(q AlertQuery) *AlertPage {
	s.mu.Lock()
	defer s.mu.Unlock()

	if q.Page < 1 {
		q.Page = 1
	}
	if q.PageSize < 1 || q.PageSize > 200 {
		q.PageSize = 50
	}

	search := strings.ToLower(strings.TrimSpace(q.Search))
	country := strings.ToUpper(strings.TrimSpace(q.Country))
	scenario := strings.ToLower(strings.TrimSpace(q.Scenario))

	var filtered []Alert
	for _, a := range s.alerts {
		if country != "" && strings.ToUpper(a.Country) != country {
			continue
		}
		if scenario != "" && !strings.Contains(strings.ToLower(a.Scenario), scenario) {
			continue
		}
		if search != "" {
			hay := strings.ToLower(a.SourceIP + " " + a.Scenario + " " + a.Message + " " + a.ASName)
			if !strings.Contains(hay, search) {
				continue
			}
		}
		filtered = append(filtered, a)
	}

	total := len(filtered)
	totalPages := (total + q.PageSize - 1) / q.PageSize
	if totalPages == 0 {
		totalPages = 1
	}
	start := (q.Page - 1) * q.PageSize
	if start > total {
		start = total
	}
	end := start + q.PageSize
	if end > total {
		end = total
	}

	return &AlertPage{
		Items:      append([]Alert{}, filtered[start:end]...),
		Total:      total,
		Page:       q.Page,
		PageSize:   q.PageSize,
		TotalPages: totalPages,
		DataSource: "demo",
	}
}

func scopeFor(v string) string {
	if strings.Contains(v, "/") {
		return "Range"
	}
	return "Ip"
}
