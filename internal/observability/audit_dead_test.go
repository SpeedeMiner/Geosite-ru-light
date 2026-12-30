package observability

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/data"
)

type mockDeadDNSRecord struct {
	ips      []netip.Addr
	ipErr    error
	cname    string
	cnameErr error
	ns       []*net.NS
	nsErr    error
}

type mockDeadDNSResolver struct {
	records map[string]mockDeadDNSRecord
}

func (m *mockDeadDNSResolver) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	rec, ok := m.records[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return rec.ips, rec.ipErr
}

func (m *mockDeadDNSResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	rec, ok := m.records[host]
	if !ok {
		return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return rec.cname, rec.cnameErr
}

func (m *mockDeadDNSResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	rec, ok := m.records[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return rec.ns, rec.nsErr
}

func nxdomainErr(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func timeoutDNSErr(host string) error {
	return &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true, IsTemporary: true}
}

func servfailDNSErr(host string) error {
	return &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
}

func TestAuditDeadConservativeClassification(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	statePath := filepath.Join(dir, "dead-domain-strikes.json")

	lines := []string{
		"# sample ru.txt",
		"domain:alive-a.example",
		"full:alive-cname.example",
		"domain:alive-ns-only.example",
		"domain:dead-nxdomain.example",
		"domain:timeout-ip.example",
		"domain:servfail-ns.example",
		"domain:partial-ns-timeout.example",
		"domain:net-error.example",
		"domain:nodata-empty.example",
		"regexp:^ignored\\.example$",
	}
	if err := os.WriteFile(input, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	resolver := &mockDeadDNSResolver{
		records: map[string]mockDeadDNSRecord{
			"alive-a.example": {
				ips: []netip.Addr{netip.MustParseAddr("198.51.100.10")},
			},
			"alive-cname.example": {
				ipErr: nxdomainErr("alive-cname.example"),
				cname: "target.cdn.example.",
				nsErr: nxdomainErr("alive-cname.example"),
			},
			"alive-ns-only.example": {
				ipErr:    nxdomainErr("alive-ns-only.example"),
				cnameErr: nxdomainErr("alive-ns-only.example"),
				ns:       []*net.NS{{Host: "ns1.alive-ns-only.example."}},
			},
			"dead-nxdomain.example": {
				ipErr:    nxdomainErr("dead-nxdomain.example"),
				cnameErr: nxdomainErr("dead-nxdomain.example"),
				nsErr:    nxdomainErr("dead-nxdomain.example"),
			},
			"timeout-ip.example": {
				ipErr:    timeoutDNSErr("timeout-ip.example"),
				cnameErr: nxdomainErr("timeout-ip.example"),
				nsErr:    nxdomainErr("timeout-ip.example"),
			},
			"servfail-ns.example": {
				ipErr:    nxdomainErr("servfail-ns.example"),
				cnameErr: nxdomainErr("servfail-ns.example"),
				nsErr:    servfailDNSErr("servfail-ns.example"),
			},
			"partial-ns-timeout.example": {
				ipErr:    nxdomainErr("partial-ns-timeout.example"),
				cnameErr: nxdomainErr("partial-ns-timeout.example"),
				nsErr:    context.DeadlineExceeded,
			},
			"net-error.example": {
				ipErr:    errors.New("connection refused"),
				cnameErr: errors.New("connection refused"),
				nsErr:    errors.New("connection refused"),
			},
			"nodata-empty.example": {
				// NOERROR with empty answers must NOT be treated as NXDOMAIN.
				ips:   nil,
				ipErr: nil,
				ns:    nil,
				nsErr: nil,
			},
		},
	}

	day1 := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	report, err := runAuditDead(context.Background(), auditDeadOptions{
		Input:           input,
		State:           statePath, // does not exist yet -> empty state
		RetireThreshold: 3,
		Concurrency:     4,
		Timeout:         2 * time.Second,
		BudgetSeconds:   30,
	}, resolver, day1)
	if err != nil {
		t.Fatalf("runAuditDead failed: %v", err)
	}

	if report.Summary.TotalInputDomains != 9 {
		t.Fatalf("TotalInputDomains = %d, want 9", report.Summary.TotalInputDomains)
	}
	if report.Summary.Checked != 9 {
		t.Fatalf("Checked = %d, want 9", report.Summary.Checked)
	}
	if report.Summary.Alive != 3 {
		t.Fatalf("Alive = %d, want 3", report.Summary.Alive)
	}
	if report.Summary.TransientErrors != 5 {
		t.Fatalf("TransientErrors = %d, want 5", report.Summary.TransientErrors)
	}
	if report.Summary.ConfirmedNXDOMAIN != 1 {
		t.Fatalf("ConfirmedNXDOMAIN = %d, want 1", report.Summary.ConfirmedNXDOMAIN)
	}
	if report.Summary.NewStrikes != 1 {
		t.Fatalf("NewStrikes = %d, want 1", report.Summary.NewStrikes)
	}
	if len(report.State.Domains) != 1 {
		t.Fatalf("State.Domains = %+v, want only dead-nxdomain.example", report.State.Domains)
	}
	entry, ok := report.State.Domains["dead-nxdomain.example"]
	if !ok {
		t.Fatalf("dead-nxdomain.example missing from state")
	}
	if entry.Strikes != 1 || entry.FirstSeen != "2026-12-01" || entry.LastSeen != "2026-12-01" {
		t.Fatalf("unexpected strike entry: %+v", entry)
	}
}

func TestAuditDeadApplyRetireFullDomainProtectionAndFormatting(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	statePath := filepath.Join(dir, "state.json")
	assertions := filepath.Join(dir, "assertions.json")
	content := "# keep this comment\nfull:dead-full.example # full comment\n\n domain:dead-domain.example  # domain comment\nfull:protected-full.example\ndomain:protected-root.example\nfull:api.protected-root.example\nfull:unrelated.example\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assertions, []byte(`{"must_match_ru":["protected-full.example","api.protected-root.example"],"must_not_match_ru":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	date := "2026-12-29"
	state := deadDomainState{SchemaVersion: 1, Domains: map[string]deadDomainStrike{}}
	for _, host := range []string{"dead-full.example", "dead-domain.example", "protected-full.example", "protected-root.example"} {
		state.Domains[host] = deadDomainStrike{Strikes: 3, FirstSeen: date, LastSeen: date}
	}
	if err := writeDeadDomainState(statePath, state); err != nil {
		t.Fatal(err)
	}
	report, err := runAuditDead(context.Background(), auditDeadOptions{Input: input, State: statePath, RetireThreshold: 3, Concurrency: 1, Timeout: time.Second, BudgetSeconds: 10, ApplyRetire: true, Assertions: assertions, MaxRetire: 10}, &mockDeadDNSResolver{}, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	want := "# keep this comment\n\nfull:protected-full.example\ndomain:protected-root.example\nfull:api.protected-root.example\nfull:unrelated.example\n"
	if string(got) != want {
		t.Fatalf("input after retire:\n%q\nwant:\n%q", got, want)
	}
	if report.Summary.Retired != 2 || report.Summary.RetireProtected != 2 {
		t.Fatalf("retired=%d protected=%d", report.Summary.Retired, report.Summary.RetireProtected)
	}
	if _, ok := report.State.Domains["dead-full.example"]; ok {
		t.Fatal("retired full strike remains")
	}
	if _, ok := report.State.Domains["dead-domain.example"]; ok {
		t.Fatal("retired domain strike remains")
	}
	if _, ok := report.State.Domains["protected-root.example"]; !ok {
		t.Fatal("protected domain strike was cleared")
	}
}

func TestAuditDeadApplyRetireCapKeepsExcessInputAndState(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	statePath := filepath.Join(dir, "state.json")
	content := "full:a.example\ndomain:b.example\nfull:c.example\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	state := deadDomainState{SchemaVersion: 1, Domains: map[string]deadDomainStrike{}}
	for _, host := range []string{"a.example", "b.example", "c.example"} {
		state.Domains[host] = deadDomainStrike{Strikes: 3, FirstSeen: "2026-12-29", LastSeen: "2026-12-29"}
	}
	if err := writeDeadDomainState(statePath, state); err != nil {
		t.Fatal(err)
	}
	report, err := runAuditDead(context.Background(), auditDeadOptions{Input: input, State: statePath, RetireThreshold: 3, Concurrency: 1, Timeout: time.Second, BudgetSeconds: 10, ApplyRetire: true, Assertions: "", MaxRetire: 1}, &mockDeadDNSResolver{}, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Retired != 1 || report.Summary.RetireSkippedCap != 2 {
		t.Fatalf("retired=%d skipped_cap=%d", report.Summary.Retired, report.Summary.RetireSkippedCap)
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "domain:b.example\nfull:c.example\n" {
		t.Fatalf("input after capped retire %q", raw)
	}
	if len(report.State.Domains) != 2 {
		t.Fatalf("state domains=%v, want 2", report.State.Domains)
	}
}

func TestAuditDeadStrikesRecoveryAndThreshold(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	statePath := filepath.Join(dir, "state", "dead-domain-strikes.json")
	reportPath := filepath.Join(dir, "out", "dead.md")

	inputContent := strings.Join([]string{
		"domain:zombie.example",
		"domain:flaky.example",
		"domain:recovered.example",
		"domain:fresh-dead.example",
	}, "\n") + "\n"
	if err := os.WriteFile(input, []byte(inputContent), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	// Seed previous state after 2 consecutive weekly runs.
	initialState := deadDomainState{
		SchemaVersion: deadDomainStateSchemaVersion,
		Domains: map[string]deadDomainStrike{
			"zombie.example":    {Strikes: 2, FirstSeen: "2026-11-17", LastSeen: "2026-11-24"},
			"flaky.example":     {Strikes: 2, FirstSeen: "2026-11-17", LastSeen: "2026-11-24"},
			"recovered.example": {Strikes: 2, FirstSeen: "2026-11-17", LastSeen: "2026-11-24"},
			"removed.example":   {Strikes: 2, FirstSeen: "2026-11-17", LastSeen: "2026-11-24"}, // no longer in ru.txt
		},
	}
	if err := writeDeadDomainState(statePath, initialState); err != nil {
		t.Fatalf("write initial state: %v", err)
	}

	resolver := &mockDeadDNSResolver{
		records: map[string]mockDeadDNSRecord{
			"zombie.example": {
				ipErr:    nxdomainErr("zombie.example"),
				cnameErr: nxdomainErr("zombie.example"),
				nsErr:    nxdomainErr("zombie.example"),
			},
			"flaky.example": {
				ipErr:    timeoutDNSErr("flaky.example"),
				cnameErr: timeoutDNSErr("flaky.example"),
				nsErr:    servfailDNSErr("flaky.example"),
			},
			"recovered.example": {
				ips: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			},
			"fresh-dead.example": {
				ipErr:    nxdomainErr("fresh-dead.example"),
				cnameErr: nxdomainErr("fresh-dead.example"),
				nsErr:    nxdomainErr("fresh-dead.example"),
			},
		},
	}

	day3 := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	report, err := runAuditDead(context.Background(), auditDeadOptions{
		Input:           input,
		State:           statePath,
		RetireThreshold: 3,
		Concurrency:     4,
		Timeout:         2 * time.Second,
		BudgetSeconds:   30,
		ReportMD:        reportPath,
	}, resolver, day3)
	if err != nil {
		t.Fatalf("runAuditDead failed: %v", err)
	}

	if err := writeDeadDomainState(statePath, report.State); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := writeAuditDeadMarkdown(reportPath, report); err != nil {
		t.Fatalf("write markdown: %v", err)
	}

	// Verify summary counts.
	if report.Summary.Alive != 1 || report.Summary.ClearedStrikes != 1 {
		t.Fatalf("Alive=%d ClearedStrikes=%d, want 1 and 1", report.Summary.Alive, report.Summary.ClearedStrikes)
	}
	if report.Summary.TransientErrors != 1 {
		t.Fatalf("TransientErrors=%d, want 1", report.Summary.TransientErrors)
	}
	if report.Summary.ConfirmedNXDOMAIN != 2 || report.Summary.NewStrikes != 1 || report.Summary.Incremented != 1 {
		t.Fatalf("NXDOMAIN=%d New=%d Inc=%d, want 2, 1, 1", report.Summary.ConfirmedNXDOMAIN, report.Summary.NewStrikes, report.Summary.Incremented)
	}
	if report.Summary.RetireCandidates != 1 {
		t.Fatalf("RetireCandidates=%d, want 1", report.Summary.RetireCandidates)
	}

	// Verify persisted state JSON.
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read persisted state: %v", err)
	}
	var persisted deadDomainState
	if err := json.Unmarshal(rawState, &persisted); err != nil {
		t.Fatalf("unmarshal persisted state: %v", err)
	}
	if len(persisted.Domains) != 3 {
		t.Fatalf("len(persisted.Domains) = %d, want 3 (%+v)", len(persisted.Domains), persisted.Domains)
	}
	if _, exists := persisted.Domains["recovered.example"]; exists {
		t.Fatalf("recovered.example should have been removed from state")
	}
	if _, exists := persisted.Domains["removed.example"]; exists {
		t.Fatalf("removed.example (absent from input) should have been pruned from state")
	}
	if got := persisted.Domains["zombie.example"]; got.Strikes != 3 || got.FirstSeen != "2026-11-17" || got.LastSeen != "2026-12-01" {
		t.Fatalf("zombie.example state = %+v", got)
	}
	if got := persisted.Domains["flaky.example"]; got.Strikes != 2 || got.FirstSeen != "2026-11-17" || got.LastSeen != "2026-11-24" {
		t.Fatalf("flaky.example state should be unchanged on transient error, got %+v", got)
	}
	if got := persisted.Domains["fresh-dead.example"]; got.Strikes != 1 || got.FirstSeen != "2026-12-01" || got.LastSeen != "2026-12-01" {
		t.Fatalf("fresh-dead.example state = %+v", got)
	}

	// Verify deterministic sorted key order in serialized JSON.
	stateStr := string(rawState)
	idxFlaky := strings.Index(stateStr, `"flaky.example"`)
	idxFresh := strings.Index(stateStr, `"fresh-dead.example"`)
	idxZombie := strings.Index(stateStr, `"zombie.example"`)
	if !(idxFlaky > 0 && idxFlaky < idxFresh && idxFresh < idxZombie) {
		t.Fatalf("state JSON keys not sorted:\n%s", stateStr)
	}

	// Verify Markdown report separates retirement candidates from watchlist.
	rawMD, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report-md: %v", err)
	}
	md := string(rawMD)
	if !strings.Contains(md, "## Candidates for `data/retired-domains.json` (`strikes >= 3`)") {
		t.Fatalf("missing retirement candidates section:\n%s", md)
	}
	if !strings.Contains(md, "| `zombie.example` | 3 | `2026-11-17` | `2026-12-01` |") {
		t.Fatalf("missing zombie.example candidate row:\n%s", md)
	}
	if !strings.Contains(md, "## Watchlist (`1 <= strikes < 3`)") {
		t.Fatalf("missing watchlist section:\n%s", md)
	}
	if !strings.Contains(md, "| `flaky.example` | 2 |") || !strings.Contains(md, "| `fresh-dead.example` | 1 |") {
		t.Fatalf("missing watchlist rows:\n%s", md)
	}

	// Verify input file was not modified.
	afterInput, err := os.ReadFile(input)
	if err != nil {
		t.Fatalf("read input after run: %v", err)
	}
	if string(afterInput) != inputContent {
		t.Fatalf("input file was modified")
	}
}

func TestAuditDeadBudgetCanceledPreservesState(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	statePath := filepath.Join(dir, "state.json")

	if err := os.WriteFile(input, []byte("domain:a.example\ndomain:b.example\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := writeDeadDomainState(statePath, deadDomainState{
		SchemaVersion: deadDomainStateSchemaVersion,
		Domains: map[string]deadDomainStrike{
			"a.example": {Strikes: 2, FirstSeen: "2026-11-01", LastSeen: "2026-11-08"},
		},
	}); err != nil {
		t.Fatalf("write state: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	report, err := runAuditDead(canceledCtx, auditDeadOptions{
		Input:           input,
		State:           statePath,
		RetireThreshold: 3,
		Concurrency:     2,
		Timeout:         time.Second,
		BudgetSeconds:   30,
	}, &mockDeadDNSResolver{}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("runAuditDead failed: %v", err)
	}

	if report.Summary.BudgetSkipped != 2 || report.Summary.Checked != 0 {
		t.Fatalf("BudgetSkipped=%d Checked=%d, want 2 and 0", report.Summary.BudgetSkipped, report.Summary.Checked)
	}
	if got := report.State.Domains["a.example"]; got.Strikes != 2 || got.LastSeen != "2026-11-08" {
		t.Fatalf("existing strike should be preserved when skipped by budget, got %+v", got)
	}
}

func TestAuditDeadValidationErrors(t *testing.T) {
	base := auditDeadOptions{
		Input:           "local/ru.txt",
		RetireThreshold: 3,
		Concurrency:     16,
		Timeout:         2 * time.Second,
		BudgetSeconds:   60,
	}

	badThreshold := base
	badThreshold.RetireThreshold = 0
	if err := validateAuditDeadOptions(badThreshold); err == nil {
		t.Fatalf("expected error for retire-threshold=0")
	}

	badConc := base
	badConc.Concurrency = 0
	if err := validateAuditDeadOptions(badConc); err == nil {
		t.Fatalf("expected error for concurrency=0")
	}

	badTimeout := base
	badTimeout.Timeout = 10 * time.Millisecond
	if err := validateAuditDeadOptions(badTimeout); err == nil {
		t.Fatalf("expected error for timeout=10ms")
	}

	badBudget := base
	badBudget.BudgetSeconds = -1
	if err := validateAuditDeadOptions(badBudget); err == nil {
		t.Fatalf("expected error for budget-seconds=-1")
	}
}

func TestAuditDeadSameDayIdempotent(t *testing.T) {
	dir := t.TempDir()
	input, state := filepath.Join(dir, "ru.txt"), filepath.Join(dir, "state.json")
	if err := os.WriteFile(input, []byte("domain:zombie.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	resolver := &mockDeadDNSResolver{records: map[string]mockDeadDNSRecord{"zombie.example": {ipErr: nxdomainErr("zombie.example"), cnameErr: nxdomainErr("zombie.example"), nsErr: nxdomainErr("zombie.example")}}}
	opts := auditDeadOptions{Input: input, State: state, RetireThreshold: 3, Concurrency: 1, Timeout: time.Second, BudgetSeconds: 30}
	day := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	first, err := runAuditDead(context.Background(), opts, resolver, day)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeDeadDomainState(state, first.State); err != nil {
		t.Fatal(err)
	}
	second, err := runAuditDead(context.Background(), opts, resolver, day.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.State.Domains["zombie.example"].Strikes != 1 || second.Summary.Incremented != 0 {
		t.Fatalf("second: %+v", second)
	}
	if err = writeDeadDomainState(state, second.State); err != nil {
		t.Fatal(err)
	}
	third, err := runAuditDead(context.Background(), opts, resolver, day.AddDate(0, 0, 1))
	if err != nil || third.State.Domains["zombie.example"].Strikes != 2 || third.Summary.Incremented != 1 {
		t.Fatalf("third: %+v %v", third, err)
	}
}

func TestAuditDeadRetirementRegistryEntryValidatesAndProtectedTLDStays(t *testing.T) {
	dir := t.TempDir()
	registry := filepath.Join(dir, "retired-domains.json")
	if err := os.WriteFile(registry, []byte("{\"schema_version\":1,\"domains\":{}}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := addRetiredDomain(registry, "gone.example", "full:gone.example", "2026-12-24"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.Parse(raw); err != nil {
		t.Fatalf("audit entry rejected by retirement validator: %v", err)
	}

	input := filepath.Join(dir, "ru.txt")
	if err := os.WriteFile(input, []byte("domain:example.ru\n"), 0644); err != nil {
		t.Fatal(err)
	}
	candidates := []deadDomainCandidate{{Domain: "example.ru", Strikes: 3}}
	kinds, err := deadAuditRuleKinds(input, candidates)
	if err != nil {
		t.Fatal(err)
	}
	retired, protected, err := applyDeadRetirements(input, candidates, nil, 10, kinds)
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) != 0 || len(protected) != 1 || protected[0] != "example.ru" {
		t.Fatalf("retired=%v protected=%v", retired, protected)
	}
	if err := addRetiredDomain(registry, "example.ru", "domain:example.ru", "2026-12-24"); err == nil {
		t.Fatal("protected TLD was accepted into retirement registry")
	}
}
