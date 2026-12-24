package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arumes31/resolix/webgui/internal/api"
	"github.com/arumes31/resolix/webgui/internal/config"
	"github.com/arumes31/resolix/webgui/internal/filter"
	"github.com/arumes31/resolix/webgui/internal/forwarder"
	"github.com/arumes31/resolix/webgui/internal/models"
	"github.com/arumes31/resolix/webgui/internal/parser"
	"github.com/arumes31/resolix/webgui/internal/storage"
)

func TestEmbeddedVersion(t *testing.T) {
	if strings.TrimSpace(embeddedVersion) == "" {
		t.Fatal("embedded version is empty")
	}
	if Version == "" {
		t.Fatal("Version is empty")
	}
}

func TestEnvironmentDefaultDocumentationConsistency(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate main_test.go")
	}
	repositoryRoot := filepath.Dir(filepath.Dir(sourceFile))
	readFile := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repositoryRoot, name)) // #nosec G304 -- fixed repository documentation path
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(data)
	}

	const operatorGuide = "docs/operator-guide.md"
	defaults := parseOperatorGuideEnvironmentDefaults(readFile(operatorGuide))
	if len(defaults) < 30 {
		t.Fatalf("parsed only %d literal operator guide environment defaults; table format may have changed", len(defaults))
	}
	sources := []struct {
		name    string
		content string
	}{
		{name: ".env.example", content: readFile(".env.example")},
		{name: "defaultEnvContent()", content: defaultEnvContent()},
	}

	var mismatches []string
	for _, source := range sources {
		assignments := parseDocumentedEnvironmentAssignments(source.content)
		for variable, want := range defaults {
			values := assignments[variable]
			if _, found := values[want]; found {
				continue
			}
			mismatches = append(mismatches, fmt.Sprintf(
				"%s: %s default is %q in the operator guide, documented values are %v",
				source.name, variable, want, sortedEnvironmentValues(values),
			))
		}
	}
	if len(mismatches) > 0 {
		sort.Strings(mismatches)
		t.Fatalf("environment default documentation differs:\n  %s", strings.Join(mismatches, "\n  "))
	}
}

func parseOperatorGuideEnvironmentDefaults(content string) map[string]string {
	rowPattern := regexp.MustCompile("^\\|\\s*`([A-Z][A-Z0-9_]*)`\\s*\\|.*\\|\\s*`([^`]*)`\\s*\\|\\s*$")
	dynamic := map[string]bool{"unset": true, "automatic": true, "OS hostname": true}
	defaults := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		match := rowPattern.FindStringSubmatch(strings.TrimSpace(line))
		if len(match) != 3 || dynamic[match[2]] {
			continue
		}
		defaults[match[1]] = match[2]
	}
	return defaults
}

func parseDocumentedEnvironmentAssignments(content string) map[string]map[string]struct{} {
	assignmentPattern := regexp.MustCompile("^([A-Z][A-Z0-9_]*)=(.*)$")
	assignments := make(map[string]map[string]struct{})
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimSpace(strings.TrimPrefix(line, "#"))
		match := assignmentPattern.FindStringSubmatch(line)
		if len(match) != 3 {
			continue
		}
		value := strings.TrimSpace(match[2])
		if annotation := strings.Index(value, " ("); annotation >= 0 {
			value = strings.TrimSpace(value[:annotation])
		}
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
		if assignments[match[1]] == nil {
			assignments[match[1]] = make(map[string]struct{})
		}
		assignments[match[1]][value] = struct{}{}
	}
	return assignments
}

func sortedEnvironmentValues(values map[string]struct{}) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func setupTest() (*config.Config, *storage.Store, *parser.Parser, *api.Server) {
	cfg := config.LoadConfig()
	cfg.MaxEvents = 1000
	// httptest.NewRequest addresses example.com by default.
	cfg.AllowedHosts = []string{"example.com"}
	tmp, err := os.MkdirTemp("", "history-test")
	if err != nil {
		panic(fmt.Sprintf("failed to create temp dir: %v", err))
	}
	cfg.HistoryDir = tmp
	cfg.ConfigDir = tmp
	store := storage.NewStore(cfg)
	store.Init()
	prs := parser.NewParser(store, false)
	tmpl := template.Must(template.New("test").Parse("{{range .Events}}{{.Domain}}{{end}}"))
	srv := api.NewServer(cfg, store, prs, tmpl)
	return cfg, store, prs, srv
}

func TestWaitForDNSServerIsBounded(t *testing.T) {
	cfg := &config.Config{HTTPShutdownTimeout: 20 * time.Millisecond}
	start := time.Now()
	waitForDNSServer(cfg, make(chan struct{}))
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("DNS shutdown wait took %s", elapsed)
	}

	done := make(chan struct{})
	close(done)
	start = time.Now()
	waitForDNSServer(cfg, done)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("closed DNS shutdown wait took %s", elapsed)
	}
}

func TestWaitForForwarderIsBoundedAndObservesCompletion(t *testing.T) {
	cfg := &config.Config{HTTPShutdownTimeout: 20 * time.Millisecond}
	started := time.Now()
	waitForForwarder(cfg, make(chan error))
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("forwarder shutdown wait took %s", elapsed)
	}

	done := make(chan error, 1)
	done <- nil
	started = time.Now()
	waitForForwarder(cfg, done)
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("completed forwarder wait took %s", elapsed)
	}
}

func TestParseLogBytes(t *testing.T) {
	_, store, prs, _ := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()
	node := "test-node"

	// 1. Test Query
	line1 := []byte("Jan 02 15:04:05 dnsmasq[123]: query[A] google.com from 192.168.1.1")
	prs.ParseLogBytes(line1, node)

	events := store.GetRecentEvents(0)
	if len(events) != 1 {
		t.Errorf("Expected 1 event, got %d", len(events))
	}
	if events[0].Domain != "google.com" || events[0].ClientIP != "192.168.1.1" {
		t.Errorf("Incorrect query parsing: %+v", events[0])
	}

	// 2. Test Forwarded
	line2 := []byte("Jan 02 15:04:05 dnsmasq[123]: forwarded google.com to 8.8.8.8")
	prs.ParseLogBytes(line2, node)

	// 3. Test Reply (Latency)
	line3 := []byte("Jan 02 15:04:05 dnsmasq[123]: reply google.com is 1.2.3.4")
	prs.ParseLogBytes(line3, node)

	events = store.GetRecentEvents(0)
	if events[0].Upstream != "8.8.8.8" {
		t.Errorf("Expected upstream 8.8.8.8 in event, got %s", events[0].Upstream)
	}
	if !events[0].Latency.Valid {
		t.Error("Expected reply parsing to produce a latency value")
	} else if events[0].Latency.Float64 < 0 {
		t.Error("Latency should be >= 0")
	}

	// 4. Test Feature #200: Internal Override Recognition
	line4 := []byte("Jan 02 15:04:05 dnsmasq[123]: query[A] private.local from 100.64.1.2")
	prs.ParseLogBytes(line4, node)
	line5 := []byte("Jan 02 15:04:05 dnsmasq[123]: forwarded private.local to 127.0.0.1#5353")
	prs.ParseLogBytes(line5, node)
	line6 := []byte("Jan 02 15:04:05 dnsmasq[123]: reply private.local is 10.0.0.5")
	prs.ParseLogBytes(line6, node)

	events = store.GetRecentEvents(0)
	latest := events[len(events)-1]
	if latest.Domain != "private.local" {
		t.Errorf("Expected domain private.local, got %s", latest.Domain)
	}
	if latest.Upstream != "Local Override" {
		t.Errorf("Expected 'Local Override' for 127.0.0.1#5353, got %s", latest.Upstream)
	}
}

func TestApiIngest(t *testing.T) {
	cfg, store, _, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	payload := map[string]interface{}{
		"node": "agent-1",
		"batch": []string{
			"Jan 02 15:04:05 dnsmasq[1]: query[A] d1.com from 1.1.1.1",
			"Jan 02 15:04:05 dnsmasq[1]: query[A] d2.com from 2.2.2.2",
		},
	}
	data, _ := json.Marshal(payload)

	req := httptest.NewRequest("POST", "/api/ingest", bytes.NewBuffer(data))
	cfg.IngestSecret = "test-secret"
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	srv.SetupMux().ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Errorf("Expected status 204, got %d", rr.Code)
	}

	events := store.GetRecentEvents(0)
	if len(events) != 2 {
		t.Errorf("Expected 2 events, got %d", len(events))
	}
}

// TestApiIngestEvents verifies the new ingest format: a top-level JSON array
// of structured QueryEvent produced by dnsserver-based agents.
func TestApiIngestEvents(t *testing.T) {
	cfg, store, _, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	now := time.Now().Unix()
	events := []models.QueryEvent{
		{UnixTime: now, Type: "A", Domain: "e1.example.com", ClientIP: "100.64.0.1", Node: "agent-1", Upstream: "8.8.8.8:53", ResponseCode: "NOERROR"},
		{UnixTime: now, Type: "AAAA", Domain: "e2.example.com", ClientIP: "100.64.0.2", Node: "agent-1", Upstream: "System Cache", ResponseCode: "NXDOMAIN"},
	}
	data, _ := json.Marshal(events)

	req := httptest.NewRequest("POST", "/api/ingest", bytes.NewBuffer(data))
	cfg.IngestSecret = "test-secret"
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()

	srv.SetupMux().ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Errorf("Expected status 204, got %d", rr.Code)
	}

	stored := store.GetRecentEvents(0)
	if len(stored) != 2 {
		t.Fatalf("Expected 2 events, got %d", len(stored))
	}
	// GetRecentEvents returns oldest first.
	if stored[0].Domain != "e1.example.com" || stored[0].Node != "agent-1" {
		t.Errorf("Unexpected stored event: %+v", stored[0])
	}

	// Node status should have been created from the event node name.
	if ns := store.GetNodeStatus("agent-1"); ns == nil {
		t.Error("Expected node status for agent-1 after events ingest")
	}
}

// TestQuerylogBlockUnblock exercises the query-log actions end to end:
// block adds a user rule (domain becomes blocked), unblock removes it when
// it came from the user file, and otherwise adds an exception rule.
func TestQuerylogBlockUnblock(t *testing.T) {
	cfg, store, _, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	// Filter engine with the user-rules file source (as main wires it).
	userRules := filepath.Join(cfg.HistoryDir, "user_rules.txt")
	if err := os.WriteFile(userRules, []byte("! user rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng := filter.New()
	eng.AddFileSource(userRules, false)
	// A second source blocking a domain NOT in the user file.
	otherList := filepath.Join(cfg.HistoryDir, "other.txt")
	if err := os.WriteFile(otherList, []byte("||external.example.com^\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	eng.AddFileSource(otherList, false)
	srv.SetFilter(eng)

	handler := srv.SetupMux()
	post := func(path, domain string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"domain": domain})
		req := httptest.NewRequest("POST", path, bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("POST %s %s: status %d, body %s", path, domain, rr.Code, rr.Body.String())
		}
	}

	// 1. Block: user rule added, domain now blocked.
	post("/api/querylog/block", "ads.example.com")
	if res := eng.Match("ads.example.com"); !res.Blocked {
		t.Fatal("domain not blocked after /api/querylog/block")
	}
	if res := eng.Match("www.ads.example.com"); !res.Blocked {
		t.Error("subdomain must also be blocked")
	}
	data, _ := os.ReadFile(userRules) // #nosec G304 -- test reads a file it just created under cfg.HistoryDir (t.TempDir)
	if !strings.Contains(string(data), "||ads.example.com^") {
		t.Error("user rules file missing block rule")
	}

	// 2. Unblock: the rule came from the user file → removed (no exception).
	post("/api/querylog/unblock", "ads.example.com")
	if res := eng.Match("ads.example.com"); res.Blocked {
		t.Error("domain still blocked after /api/querylog/unblock")
	}
	data, _ = os.ReadFile(userRules) // #nosec G304 -- test reads a file it just created under cfg.HistoryDir (t.TempDir)
	if strings.Contains(string(data), "ads.example.com") {
		t.Error("user rules file still contains the domain")
	}

	// 3. Unblock a domain blocked by a different source → exception added.
	post("/api/querylog/unblock", "external.example.com")
	if res := eng.Match("external.example.com"); res.Blocked || !res.Allowed {
		t.Errorf("expected exception after unblock of external rule, got %+v", res)
	}
	data, _ = os.ReadFile(userRules) // #nosec G304 -- test reads a file it just created under cfg.HistoryDir (t.TempDir)
	if !strings.Contains(string(data), "@@||external.example.com^") {
		t.Error("user rules file missing exception rule")
	}
}

func TestApiEvents(t *testing.T) {
	cfg, store, _, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()
	now := time.Now().Unix()

	store.AddEvent(models.QueryEvent{UnixTime: now - 10, Domain: "old.com", Node: cfg.NodeName})
	store.AddEvent(models.QueryEvent{UnixTime: now, Domain: "new.com", Node: cfg.NodeName})

	handler := srv.SetupMux()

	// 1. Test all events
	req := httptest.NewRequest("GET", "/api/events", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}

	var resp []models.QueryEvent
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Failed to unmarshal events: %v", err)
	}
	if len(resp) != 2 {
		t.Errorf("Expected 2 events, got %d", len(resp))
	}
}

func TestApiStats(t *testing.T) {
	cfg, store, prs, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	nowStr := time.Now().Format("Jan 02 15:04:05")
	prs.ParseLogBytes([]byte(nowStr+" dnsmasq[1]: query[A] domain1.com from 1.1.1.1"), cfg.NodeName)
	prs.ParseLogBytes([]byte(nowStr+" dnsmasq[1]: query[A] domain1.com from 1.1.1.1"), cfg.NodeName)
	prs.ParseLogBytes([]byte(nowStr+" dnsmasq[1]: query[A] domain2.com from 2.2.2.2"), "node2")

	store.ArchiveStep(time.Now())

	handler := srv.SetupMux()
	req := httptest.NewRequest("GET", "/api/stats", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	var resp map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Failed to unmarshal stats: %v", err)
	}

	val, ok := resp["total"].(float64)
	if !ok {
		t.Fatalf("Expected float64 for total, got %T", resp["total"])
	}
	if val != 3 {
		t.Errorf("Expected total 3, got %v", val)
	}
}

func TestRootHandler(t *testing.T) {
	cfg, store, prs, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()
	prs.ParseLogBytes([]byte("Jan 02 15:04:05 dnsmasq[1]: query[A] root.com from 1.1.1.1"), cfg.NodeName)

	handler := srv.SetupMux()
	req := httptest.NewRequest("GET", "/", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if strings.Contains(rr.Body.String(), "root.com") {
		t.Error("Dashboard HTML duplicated query history from the events API")
	}

	eventsReq := httptest.NewRequest("GET", "/api/events?limit=10", nil)
	eventsRecorder := httptest.NewRecorder()
	handler.ServeHTTP(eventsRecorder, eventsReq)
	if !strings.Contains(eventsRecorder.Body.String(), "root.com") {
		t.Error("Events API did not contain injected event")
	}
}

func TestConcurrency(t *testing.T) {
	cfg, store, prs, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()
	cfg.IngestSecret = "test-secret"
	handler := srv.SetupMux()

	const workers = 10
	const iterations = 50

	done := make(chan bool)

	// Concurrent Ingestors
	for i := 0; i < workers; i++ {
		go func(id int) {
			for j := 0; j < iterations; j++ {
				line := []byte(fmt.Sprintf("Jan 02 15:04:05 dnsmasq[1]: query[A] domain-%d-%d.com from 1.1.1.1", id, j))
				prs.ParseLogBytes(line, "node-1")

				payload := map[string]interface{}{
					"node": "agent-1",
					"batch": []string{
						fmt.Sprintf("Jan 02 15:04:05 dnsmasq[1]: query[A] batch-%d-%d.com from 2.2.2.2", id, j),
					},
				}
				data, _ := json.Marshal(payload)
				req := httptest.NewRequest("POST", "/api/ingest", bytes.NewBuffer(data))
				req.Header.Set("Authorization", "Bearer test-secret")
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)
			}
			done <- true
		}(i)
	}

	for i := 0; i < workers; i++ {
		<-done
	}

	events := store.GetRecentEvents(0)
	expected := workers * iterations * 2
	if len(events) < expected {
		t.Errorf("Expected at least %d events, got %d", expected, len(events))
	}
}

func TestApiIngestAuth(t *testing.T) {
	cfg, store, _, srv := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	cfg.IngestSecret = "secret123"
	handler := srv.SetupMux()

	payload := map[string]interface{}{
		"node":  "agent-1",
		"batch": []string{"Jan 02 15:04:05 dnsmasq[1]: query[A] d1.com from 1.1.1.1"},
	}
	data, _ := json.Marshal(payload)

	// 1. Unauthorized
	req := httptest.NewRequest("POST", "/api/ingest", bytes.NewBuffer(data))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401, got %d", rr.Code)
	}

	// 2. Authorized
	req = httptest.NewRequest("POST", "/api/ingest", bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Bearer secret123")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Errorf("Expected status 204, got %d", rr.Code)
	}
}

func TestParseLogMalformed(t *testing.T) {
	_, store, prs, _ := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	// Test short query[
	line := []byte("Jan 02 15:04:05 dnsmasq[1]: query[")
	ev := prs.ParseLogBytes(line, "node")
	if ev != nil {
		t.Error("Expected nil for malformed query[")
	}

	// Test exactly query[A] (length 8)
	line2 := []byte("Jan 02 15:04:05 dnsmasq[1]: query[A] ok.com from 1.1.1.1")
	ev2 := prs.ParseLogBytes(line2, "node")
	if ev2 == nil || ev2.Type != "A" {
		t.Errorf("Expected successful parse for query[A], got %+v", ev2)
	}
}

func TestArchiveStep(t *testing.T) {
	cfg, store, _, _ := setupTest()
	defer func() { _ = os.RemoveAll(store.GetConfig().HistoryDir) }()

	now := time.Now().Unix()
	// Add some old events
	store.AddEvent(models.QueryEvent{UnixTime: now - 7200, Domain: "old1.com", Node: cfg.NodeName})
	store.AddEvent(models.QueryEvent{UnixTime: now - 3601, Domain: "old2.com", Node: cfg.NodeName})
	// Add a new event
	store.AddEvent(models.QueryEvent{UnixTime: now, Domain: "new.com", Node: cfg.NodeName})

	archived := store.ArchiveStep(time.Now())
	if archived != 3 {
		t.Errorf("Expected 3 events archived, got %d", archived)
	}

	// Verify data exists in sqlite via stats
	stats := store.GetStats()
	if total, ok := stats["total"].(int64); !ok || total < 1 {
		t.Errorf("Expected > 0 total events in SQLite after archive, got %v", total)
	}
}

func TestFlushArchiveQueuePersistsPendingEvents(t *testing.T) {
	cfg := &config.Config{
		MaxEvents:                100,
		HistoryDir:               t.TempDir(),
		DBPath:                   "shutdown-flush.db",
		HistoryRetention:         72 * time.Hour,
		UpstreamLatencyThreshold: 200,
	}
	store := storage.NewStore(cfg)
	store.Init()
	defer store.Close()
	store.AddEvent(models.QueryEvent{
		UnixTime: time.Now().Unix(),
		Domain:   "shutdown-flush.example",
		Type:     "A",
	})

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	archived, err := flushArchiveQueue(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if archived != 1 {
		t.Fatalf("archived = %d, want 1", archived)
	}
	if metrics := store.ArchiveMetrics(); metrics.Pending != 0 {
		t.Fatalf("pending after shutdown flush = %d, want 0", metrics.Pending)
	}
	var rows int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM queries WHERE domain = 'shutdown-flush.example'").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("persisted rows = %d, want 1", rows)
	}
}

func TestFlushArchiveQueueStopsAtDeadlineAndRetainsPendingEvents(t *testing.T) {
	cfg := &config.Config{
		MaxEvents:                100,
		HistoryDir:               t.TempDir(),
		DBPath:                   "shutdown-flush-failure.db",
		HistoryRetention:         72 * time.Hour,
		UpstreamLatencyThreshold: 200,
	}
	store := storage.NewStore(cfg)
	store.Init()
	defer store.Close()
	store.AddEvent(models.QueryEvent{
		UnixTime: time.Now().Unix(),
		Domain:   "retained-on-failure.example",
		Type:     "A",
	})
	if _, err := store.DB().Exec("DROP TABLE queries"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	archived, err := flushArchiveQueue(ctx, store)
	if err == nil {
		t.Fatal("flushArchiveQueue() error = nil, want database failure")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("flushArchiveQueue() error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("flushArchiveQueue() took %s, want a bounded retry", elapsed)
	}
	if archived != 0 {
		t.Fatalf("archived = %d, want 0", archived)
	}
	if metrics := store.ArchiveMetrics(); metrics.Pending != 1 {
		t.Fatalf("pending after failed shutdown flush = %d, want 1", metrics.Pending)
	}
}

func TestForwarder_NoPanic(t *testing.T) {
	_ = t // Ignore unused param warning
	cfg := &config.Config{Mode: config.ModeAgent, ControllerURL: "http://localhost:12345", NodeName: "agent-1"}
	fwd := forwarder.NewForwarder(cfg)

	// Test EnqueueEvent adds to backlog
	fwd.EnqueueEvent(models.QueryEvent{Domain: "line1.example.com", Node: "agent-1"})
	fwd.EnqueueEvent(models.QueryEvent{Domain: "line2.example.com", Node: "agent-1"})

	// Verify backlog indirectly or via reflection if needed,
	// but let's just ensure no panic and basic functionality.
	// We can't easily test the Start() loop without a mock server here.
}
