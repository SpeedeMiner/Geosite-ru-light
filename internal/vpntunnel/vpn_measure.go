package vpntunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/observability"
)

type vpnMeasureExitInfo struct {
	IP                string
	ASN               int
	Country           string
	Org               string
	VerifiedBySources int
	ASNConflict       bool
}

type vpnMeasureBatch struct {
	Rows    []MeasureTarget
	Binding EvidenceBinding
}

type vpnMeasurePlan struct {
	SHA     string
	Batches []vpnMeasureBatch
}

var vpnMeasureCommitID = regexp.MustCompile(`^[0-9a-f]{40}$`)
var vpnMeasureBatchFile = regexp.MustCompile(`^batch-([0-9]{3})\.tsv$`)

const vpnMeasureBatchSize = 20

type vpnMeasureDeps struct {
	requireNamespace func() error
	fetchCatalog     func(ctx context.Context) (string, error)
	fetchVPNObratno  func(ctx context.Context, maxUniqueHosts int) ([]vpnTunnelServer, error)
	firewallEnter    func(dir, ip, proto string, port int) error
	firewallRestore  func(dir string) error
	startTunnel      func(ctx context.Context, configPath, logPath, readyPath string, timeout time.Duration) (string, func(), error)
	verifyExit       func(ctx context.Context, tun string) (vpnMeasureExitInfo, error)
	probeHealth      func(ctx context.Context, probeBin, tun string) (bool, map[string]any)
	probeNames       func(ctx context.Context, probeBin, prefixesPath, redirectRules, tun string, names []string, canary bool) (map[string]map[string]any, map[string]any, error)
	parkingRegPath   string
	hintsPath        string
	now              func() time.Time
	runtime          RuntimeDeps
	readPlan         func(string, bool) (EvidencePlan, error)
	evaluateCanary   func(map[string]any) (map[string]any, error)
	buildRecords     func(map[string]any) (map[string]any, error)
}

// DefaultMeasureDeps returns the platform and network defaults for MeasureRun.
func DefaultMeasureDeps() MeasureDeps {
	return MeasureDeps{Runtime: RuntimeDeps{ValidHost: vpnValidHost}}
}

// MeasureRun executes a VPN measurement using the supplied CLI callbacks.
func MeasureRun(args []string, deps MeasureDeps) error {
	base := defaultVPNMeasureDeps()
	base.runtime = deps.Runtime
	base.readPlan = deps.ReadEvidencePlan
	base.evaluateCanary = deps.EvaluateCanary
	base.buildRecords = deps.BuildObservationRecords
	return vpnMeasureRun(args, base)
}

func defaultVPNMeasureDeps() vpnMeasureDeps {
	return vpnMeasureDeps{
		requireNamespace: vpnTunnelRequireNamespace,
		fetchCatalog:     vpnMeasureFetchCatalog,
		fetchVPNObratno:  vpnMeasureDiscoverVPNObratno,
		firewallEnter: func(dir, ip, proto string, port int) error {
			return vpnTunnelFirewallEnter(dir, ip, proto, port, vpnTunnelRun)
		},
		firewallRestore: func(dir string) error {
			return vpnTunnelFirewallRestore(dir, vpnTunnelRun)
		},
		startTunnel:    vpnMeasureStartTunnel,
		verifyExit:     vpnMeasureVerifyExit,
		probeHealth:    vpnMeasureProbeHealth,
		probeNames:     vpnMeasureProbeNames,
		parkingRegPath: "data/parking-fingerprints.json",
		now:            time.Now,
		runtime:        RuntimeDeps{ValidHost: vpnValidHost},
	}
}

const vpnGateCatalogURL = "https://www.vpngate.net/api/iphone/"

func vpnMeasureHasCatalogHeader(text string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#HostName,") {
			return true
		}
	}
	return false
}

func vpnMeasureFetchCatalog(parent context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vpnGateCatalogURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "geosite-delta-vpn-measure/1")
	client := &http.Client{Timeout: 40 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("VPN catalog HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func vpnMeasureStartTunnel(parent context.Context, configPath, logPath, readyPath string, timeout time.Duration) (string, func(), error) {
	logFile, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return "", nil, err
	}
	tctx, cancel := context.WithCancel(parent)
	done := make(chan error, 1)
	go func() {
		done <- vpnTunnelSuperviseContext(tctx, configPath, logPath, readyPath, timeout, logFile)
	}()

	stop := func() {
		cancel()
		<-done
		_ = logFile.Close()
	}

	deadline := time.NewTimer(timeout + 3*time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case err := <-done:
			cancel()
			_ = logFile.Close()
			if err != nil {
				return "", nil, err
			}
			return "", nil, errors.New("OpenVPN supervisor exited before tunnel readiness")
		case <-deadline.C:
			stop()
			return "", nil, errors.New("OpenVPN tunnel readiness deadline exceeded")
		case <-parent.Done():
			stop()
			return "", nil, parent.Err()
		case <-tick.C:
			if info, err := os.Stat(readyPath); err == nil && info.Mode().IsRegular() {
				dev := vpnTunnelRouteDevice()
				if dev != "" {
					return dev, stop, nil
				}
			}
		}
	}
}

var vpnASNPrefixRe = regexp.MustCompile(`(?i)\bAS([0-9]+)\b`)

func vpnMeasureParseASNString(s string) (int, string) {
	s = strings.TrimSpace(s)
	if m := vpnASNPrefixRe.FindStringSubmatch(s); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			org := strings.TrimSpace(strings.TrimPrefix(s, m[0]))
			return n, org
		}
	}
	return 0, s
}

func vpnMeasureHTTPClient(tun string) *http.Client {
	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: -1,
		Control:   vpnTunnelBindToDevice(tun),
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func vpnMeasureFetchJSON(ctx context.Context, client *http.Client, rawURL string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "geosite-delta-vpn-measure/1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := common.DecodeStrictJSON(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func vpnMeasureParseMetadataPayload(m map[string]any) (ip, country string, asn int, org string, ok bool) {
	if m == nil {
		return "", "", 0, "", false
	}
	if s, exists := m["success"]; exists && s == false {
		return "", "", 0, "", false
	}
	ip = strings.TrimSpace(fmt.Sprint(m["ip"]))
	if !vpnPublicExit(ip) {
		return "", "", 0, "", false
	}
	for _, key := range []string{"country_code", "country_iso", "country", "cc"} {
		if raw, exists := m[key]; exists && raw != nil {
			c := strings.ToUpper(strings.TrimSpace(fmt.Sprint(raw)))
			if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
				country = c
				break
			}
		}
	}
	if country == "" {
		return "", "", 0, "", false
	}
	parseASNVal := func(v any) (int, string) {
		if v == nil {
			return 0, ""
		}
		if n, ok := vpnEvidenceInt(v); ok && n > 0 {
			return int(n), ""
		}
		return vpnMeasureParseASNString(fmt.Sprint(v))
	}
	if conn, ok := m["connection"].(map[string]any); ok {
		asn, _ = parseASNVal(conn["asn"])
		for _, k := range []string{"org", "isp"} {
			if raw, exists := conn[k]; exists && raw != nil {
				s := strings.TrimSpace(fmt.Sprint(raw))
				if s != "" && s != "<nil>" {
					org = s
					break
				}
			}
		}
	}
	if asn == 0 {
		if a, _ := parseASNVal(m["asn"]); a > 0 {
			asn = a
		}
	}
	if asn == 0 {
		if a, _ := parseASNVal(m["as_number"]); a > 0 {
			asn = a
		}
	}
	if org == "" {
		for _, k := range []string{"asn_org", "organization", "org", "aso", "isp_name"} {
			if raw, exists := m[k]; exists && raw != nil {
				s := strings.TrimSpace(fmt.Sprint(raw))
				if s != "" && s != "<nil>" {
					if a, rest := vpnMeasureParseASNString(s); a > 0 {
						if asn == 0 {
							asn = a
						}
						if rest != "" {
							org = rest
						} else {
							org = s
						}
					} else {
						org = s
					}
					break
				}
			}
		}
	}
	if asn == 0 && org != "" {
		if a, rest := vpnMeasureParseASNString(org); a > 0 {
			asn = a
			if rest != "" {
				org = rest
			}
		}
	}
	return ip, country, asn, org, true
}

func vpnMeasureVerifyExitWith(ctx context.Context, fetch func(context.Context, string) (map[string]any, error)) (vpnMeasureExitInfo, error) {
	type obs struct {
		ip      string
		country string
		asn     int
		org     string
	}
	endpoints := []string{
		"https://ipinfo.io/json",
		"https://4.ident.me/json",
		"https://ipleak.net/json/",
	}
	var results []obs
	for _, ep := range endpoints {
		m, err := fetch(ctx, ep)
		if err != nil {
			continue
		}
		ip, country, asn, org, ok := vpnMeasureParseMetadataPayload(m)
		if ok {
			results = append(results, obs{ip: ip, country: country, asn: asn, org: org})
		}
	}

	if len(results) < 2 {
		return vpnMeasureExitInfo{}, errors.New("VPN exit verification failed: fewer than two metadata sources")
	}

	bestIP := results[0].ip
	metaASNs := map[int]bool{}
	chosenOrg := ""
	for _, r := range results {
		if r.ip != bestIP || r.country != "RU" {
			return vpnMeasureExitInfo{}, errors.New("VPN exit verification failed: metadata IP or country conflict")
		}
		if r.asn > 0 {
			metaASNs[r.asn] = true
		}
		if chosenOrg == "" && r.org != "" && r.org != "<nil>" {
			chosenOrg = r.org
		}
	}
	if len(metaASNs) > 1 {
		return vpnMeasureExitInfo{IP: bestIP, Country: "RU", VerifiedBySources: len(results), ASNConflict: true},
			errors.New("VPN exit verification failed: metadata ASN conflict")
	}

	// Corroborate ASN via fast RIPEstat network-info, falling back to prefix-overview.
	ripeASN := 0
	ripeOrg := ""
	if m, err := fetch(ctx, "https://stat.ripe.net/data/network-info/data.json?resource="+bestIP); err == nil {
		if data, ok := m["data"].(map[string]any); ok {
			if asns, ok := data["asns"].([]any); ok && len(asns) == 1 {
				if n, ok := vpnEvidenceInt(asns[0]); ok && n > 0 {
					ripeASN = int(n)
				} else if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(asns[0]))); err == nil && n > 0 {
					ripeASN = n
				}
			}
		}
	}
	if ripeASN == 0 {
		if m, err := fetch(ctx, "https://stat.ripe.net/data/prefix-overview/data.json?resource="+bestIP); err == nil {
			if data, ok := m["data"].(map[string]any); ok {
				if asns, ok := data["asns"].([]any); ok && len(asns) == 1 {
					if first, ok := asns[0].(map[string]any); ok {
						if n, ok := vpnEvidenceInt(first["asn"]); ok && n > 0 {
							ripeASN = int(n)
							ripeOrg = strings.TrimSpace(fmt.Sprint(first["holder"]))
						}
					}
				}
			}
		}
	}

	if ripeASN > 0 {
		metaASNs[ripeASN] = true
		if chosenOrg == "" && ripeOrg != "" && ripeOrg != "<nil>" {
			chosenOrg = ripeOrg
		}
	}
	if len(metaASNs) != 1 {
		return vpnMeasureExitInfo{
			IP: bestIP, Country: "RU", VerifiedBySources: len(results), ASNConflict: len(metaASNs) > 1,
		}, errors.New("VPN exit verification failed: missing or conflicting origin ASN")
	}
	chosenASN := 0
	for asn := range metaASNs {
		chosenASN = asn
	}
	return vpnMeasureExitInfo{
		IP:                bestIP,
		ASN:               chosenASN,
		Country:           "RU",
		Org:               chosenOrg,
		VerifiedBySources: len(results),
		ASNConflict:       false,
	}, nil
}

func vpnMeasureVerifyExit(ctx context.Context, tun string) (vpnMeasureExitInfo, error) {
	client := vpnMeasureHTTPClient(tun)
	return vpnMeasureVerifyExitWith(ctx, func(c context.Context, rawURL string) (map[string]any, error) {
		return vpnMeasureFetchJSON(c, client, rawURL)
	})
}

func vpnMeasureProbeHealth(parent context.Context, probeBin, tun string) (bool, map[string]any) {
	ctx, cancel := context.WithTimeout(parent, 16*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probeBin, "--interface", tun, "--timeout", "8s", "--canary-health")
	out, err := cmd.Output()
	report := map[string]any{}
	healthy := false
	if len(out) > 0 {
		if decErr := common.DecodeStrictJSON(out, &report); decErr == nil && err == nil {
			healthy = report["healthy"] == true &&
				report["ru_https"] == true &&
				report["global_https"] == true &&
				report["doh"] == true
		}
	}
	return healthy, report
}

func vpnMeasureProbeNames(parent context.Context, probeBin, prefixesPath, redirectRules, tun string, names []string, canary bool) (map[string]map[string]any, map[string]any, error) {
	timeoutStr := "15s"
	if canary {
		timeoutStr = "6s"
	}
	args := []string{"--interface", tun, "--timeout", timeoutStr, "--concurrency", "20", "--ru-prefixes", prefixesPath}
	if canary {
		args = append(args, "--canary")
	} else if redirectRules != "" {
		args = append(args, "--redirect-rules", redirectRules)
	}
	payload, err := json.Marshal(names)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 26*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probeBin, args...)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("utls-probe failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return vpnParseProbeResults(stdout.String(), names)
}

func vpnParseProbeResults(raw string, names []string) (map[string]map[string]any, map[string]any, error) {
	lines := vpnJSONLLines(raw)
	if len(lines) != len(names) {
		return nil, nil, fmt.Errorf("Go probe result partition mismatch: got %d want %d", len(lines), len(names))
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	byHost := make(map[string]map[string]any, len(names))
	opReports := make([]any, 0, len(names))
	for _, line := range lines {
		var row map[string]any
		if err := common.DecodeStrictJSON([]byte(line), &row); err != nil || row == nil {
			return nil, nil, fmt.Errorf("invalid Go probe JSONL row")
		}
		host, _ := row["host"].(string)
		if !want[host] || byHost[host] != nil {
			return nil, nil, fmt.Errorf("Go probe result partition mismatch")
		}
		opReports = append(opReports, row["operation_counts"])
		delete(row, "operation_counts")
		byHost[host] = row
	}
	return byHost, observability.TelemetryCombine(opReports), nil
}

// ParseProbeResults validates the exact JSONL partition and combines telemetry.
func ParseProbeResults(raw string, names []string) (map[string]map[string]any, map[string]any, error) {
	return vpnParseProbeResults(raw, names)
}

type vpnMetricsWriter struct {
	mu   sync.Mutex
	path string
	next int
}

func (w *vpnMetricsWriter) writeEvent(fields map[string]any) {
	if w == nil || w.path == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	raw, err := common.CanonicalJSONUTF8(fields)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(w.path), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(raw, '\n'))
	_ = f.Close()
}

func (w *vpnMetricsWriter) nextID() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	id := w.next
	w.next++
	return id
}

type vpnMeasureVerifiedExit struct {
	ASN  int64  `json:"asn"`
	IP   string `json:"ip"`
	URLs int    `json:"urls"`
	Org  string `json:"org,omitempty"`
}

type vpnMeasureProviderRow struct {
	Hostname    string
	ServerIP    string
	Status      string
	ExitIP      string
	ExitCountry string
	ExitASN     int
	ExitOrg     string
	Diagnostics string
}

func vpnMeasureCaptureCanary(
	ctx context.Context,
	deps vpnMeasureDeps,
	metrics *vpnMetricsWriter,
	probeBin, prefixesPath, tun string,
	asn int,
	phase string,
) (map[string]any, error) {
	hosts := deps.runtime.CanaryHosts
	if len(hosts) == 0 || deps.evaluateCanary == nil {
		return nil, errors.New("VPN canary dependencies unavailable")
	}
	start := deps.now().UTC().Unix()
	id := metrics.nextID()
	metrics.writeEvent(map[string]any{"event": "start", "id": id})
	rawMap, opCounts, err := deps.probeNames(ctx, probeBin, prefixesPath, "", tun, hosts, true)
	metrics.writeEvent(map[string]any{"event": "finish", "id": id, "operation_counts": opCounts})
	end := deps.now().UTC().Unix()
	if err != nil {
		return nil, err
	}
	if end < start {
		end = start
	}
	rawAny := make(map[string]any, len(hosts))
	for _, host := range hosts {
		obs, ok := rawMap[host]
		if !ok {
			return nil, fmt.Errorf("incomplete canary probe output for %s", host)
		}
		rawAny[host] = obs
	}
	report, err := deps.evaluateCanary(rawAny)
	if err != nil {
		return nil, err
	}
	logMap := map[string]any{
		"asn":      asn,
		"phase":    phase,
		"status":   report["status"],
		"passed":   report["passed"],
		"controls": report["controls"],
	}
	if logRaw, err := common.CanonicalJSONUTF8(logMap); err == nil {
		fmt.Printf("VPN_CANARY %s\n", string(logRaw))
	}
	return map[string]any{
		"status":   report["status"],
		"passed":   report["passed"],
		"controls": report["controls"],
		"raw":      rawAny,
		"started":  start,
		"finished": end,
	}, nil
}

// Match the daily budget window in UTC, including its ten-minute midnight guard.
func vpnMeasureCheckWindow(cycle any, now time.Time) error {
	day, ok := cycle.(string)
	now = now.UTC()
	if !ok || now.Format(time.DateOnly) != day || now.Add(10*time.Minute).Format(time.DateOnly) != day {
		return fmt.Errorf("VPN measurement outside planned UTC window")
	}
	return nil
}

func vpnMeasureRun(args []string, deps vpnMeasureDeps) error {
	runCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	fs := flag.NewFlagSet("vpn-measure", flag.ContinueOnError)
	exitsWanted := fs.Int("exits", 2, "distinct RU ASN exits required")
	attempts := fs.Int("attempts", 6, "max tunnel attempts")
	connectTimeout := fs.Int("connect-timeout", 16, "connect timeout seconds")
	var pos []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) < 4 {
		return fmt.Errorf("usage: geosite-delta vpn-measure PLAN INVENTORY UPSTREAM OUTPUT [--exits 2] [--attempts 6] [--connect-timeout 16]")
	}
	if *exitsWanted < 1 || *exitsWanted > 6 || *attempts < 1 || *attempts > 6 || *connectTimeout < 1 {
		return fmt.Errorf("invalid vpn-measure flags: exits=%d attempts=%d connect-timeout=%d", *exitsWanted, *attempts, *connectTimeout)
	}
	planPath, outDir := pos[0], pos[3]
	absPlan, err := filepath.Abs(planPath)
	if err != nil {
		return err
	}
	planDir := filepath.Dir(absPlan)
	manifestRaw, err := os.ReadFile(filepath.Join(planDir, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest map[string]any
	if err := common.DecodeStrictJSON(manifestRaw, &manifest); err != nil || manifest == nil {
		return fmt.Errorf("invalid VPN manifest")
	}
	if deps.readPlan == nil {
		return fmt.Errorf("VPN evidence-plan callback unavailable")
	}
	plan, err := deps.readPlan(planDir, true)
	if err != nil {
		return err
	}
	if plan.SHA != common.SHA256Hex(manifestRaw) {
		return fmt.Errorf("VPN manifest changed during validation")
	}
	if manifest["event"] == "schedule" || manifest["event"] == "workflow_dispatch" {
		if !vpnMeasureCommitID.MatchString(os.Getenv("VPN_RESERVED_STATE_TIP")) || plan.SHA != os.Getenv("VPN_PLAN_SHA256") {
			return fmt.Errorf("VPN measurement requires same-attempt durable plan binding")
		}
		if err := vpnMeasureCheckWindow(manifest["cycle_key"], deps.now()); err != nil {
			return err
		}
	} else if os.Getenv("VPN_PLAN_SHA256") != "" && plan.SHA != os.Getenv("VPN_PLAN_SHA256") {
		return fmt.Errorf("VPN measurement requires same-attempt durable plan binding")
	}
	m := vpnMeasureBatchFile.FindStringSubmatch(filepath.Base(absPlan))
	if len(m) != 2 {
		return fmt.Errorf("invalid batch filename")
	}
	batchIdx, _ := strconv.Atoi(m[1])
	if batchIdx < 0 || batchIdx >= 256 || batchIdx >= len(plan.Batches) {
		return fmt.Errorf("invalid batch index")
	}
	planned := plan.Batches[batchIdx]
	batch := vpnMeasureBatch{Rows: planned.Rows, Binding: planned.Binding}
	rows := batch.Rows
	if len(rows) == 0 || len(rows) > vpnMeasureBatchSize {
		return fmt.Errorf("invalid measurement shard size: %d", len(rows))
	}
	seenHosts := make(map[string]bool, len(rows))
	targetNames := make([]string, 0, len(rows))
	for _, r := range rows {
		validHost := vpnValidHost
		if deps.runtime.ValidHost != nil {
			validHost = deps.runtime.ValidHost
		}
		compact := deps.runtime.CompactTarget != nil && deps.runtime.CompactTarget(r.Host)
		if !validHost(r.Host) || compact || seenHosts[r.Host] || r.URL != "https://"+r.Host+"/" {
			return fmt.Errorf("invalid measurement shard target: %s", r.Host)
		}
		seenHosts[r.Host] = true
		targetNames = append(targetNames, r.Host)
	}
	probeBin := os.Getenv("UTLS_PROBE")
	prefixesPath := os.Getenv("UTLS_RU_PREFIXES")
	redirectRules := os.Getenv("UTLS_REDIRECT_RULES")
	if probeBin == "" || prefixesPath == "" {
		return fmt.Errorf("probe binary or prefix snapshot unavailable")
	}
	if err := deps.requireNamespace(); err != nil {
		return err
	}
	if deps.evaluateCanary == nil || deps.buildRecords == nil {
		return fmt.Errorf("VPN domain callbacks unavailable")
	}
	runDeadline := deps.now().Add(720 * time.Second)
	discoveryCtx, cancelDiscovery := context.WithDeadline(runCtx, runDeadline)
	defer cancelDiscovery()
	type vpnMeasureCandidate struct {
		Server vpnTunnelServer
		Source string
		Hint   int
	}
	var rawCandidates []vpnMeasureCandidate
	var catErr error
	voCount, vgCount := 0, 0
	poolCap := vpnPoolSkipCap + 6
	if deps.fetchVPNObratno != nil {
		if extra, verr := deps.fetchVPNObratno(discoveryCtx, poolCap); verr == nil {
			for _, s := range extra {
				rawCandidates = append(rawCandidates, vpnMeasureCandidate{Server: s, Source: "VPNOBRATNO"})
				voCount++
			}
		} else {
			catErr = fmt.Errorf("fetch VPNObratno catalog: %w", verr)
			fmt.Printf("[vpn-measure] vpnobratno_unavailable err=%v\n", verr)
		}
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	if deps.fetchCatalog != nil {
		if catalogText, ferr := deps.fetchCatalog(discoveryCtx); ferr != nil {
			if catErr == nil {
				catErr = fmt.Errorf("fetch VPN catalog: %w", ferr)
			}
			fmt.Printf("[vpn-measure] vpngate_unavailable err=%v\n", ferr)
		} else if parsed, perr := vpnTunnelCatalog(catalogText); perr != nil {
			if catErr == nil {
				catErr = perr
			}
			fmt.Printf("[vpn-measure] vpngate_parse_error err=%v\n", perr)
		} else {
			for _, s := range parsed {
				rawCandidates = append(rawCandidates, vpnMeasureCandidate{Server: s, Source: "VPN_GATE"})
				vgCount++
			}
		}
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	if len(rawCandidates) == 0 {
		if catErr != nil {
			return catErr
		}
		return errors.New("missing VPN catalog header")
	}
	fmt.Printf("[vpn-measure] catalog_servers vpnobratno=%d vpngate=%d total=%d\n", voCount, vgCount, len(rawCandidates))
	identities := make([]vpnCatalogIdentity, 0, len(rawCandidates))
	for _, c := range rawCandidates {
		identities = append(identities, vpnCatalogIdentity{IP: c.Server.ServerIP, Host: c.Server.Hostname})
	}
	keepIndices, err := vpnCatalogIndices(identities)
	if err != nil {
		return err
	}
	deduped := make([]vpnMeasureCandidate, 0, len(keepIndices))
	for _, idx := range keepIndices {
		deduped = append(deduped, rawCandidates[idx])
	}

	budgetLimit := *attempts
	if budgetLimit < *exitsWanted {
		budgetLimit = *exitsWanted
	}
	var cycleDay *string
	if ck, ok := manifest["cycle_key"].(string); ok {
		if _, err := time.Parse(time.DateOnly, ck); err == nil {
			cycleDay = &ck
		}
	}
	hintsPath := deps.hintsPath
	if hintsPath == "" {
		const defaultHintsPath = ".vpn-pilot/geoip-release/geoip_RU_BY_KZ_asn_bgp_prefixes.txt"
		if info, serr := os.Stat(defaultHintsPath); serr == nil && info.Mode().IsRegular() {
			hintsPath = defaultHintsPath
		}
	}
	poolIn := make([]vpnPoolServer, 0, len(deduped))
	for _, c := range deduped {
		poolIn = append(poolIn, vpnPoolServer{
			IP:     c.Server.ServerIP,
			Host:   c.Server.Hostname,
			Score:  float64(c.Server.Score),
			Source: c.Source,
		})
	}
	pool := make([]vpnMeasureCandidate, 0, len(deduped))
	poolRes, perr := vpnSelectPool(vpnPoolRequest{
		Servers:     poolIn,
		MaxServers:  *exitsWanted,
		MaxAttempts: budgetLimit,
		Day:         cycleDay,
		Batch:       batchIdx,
		HintsPath:   hintsPath,
	})
	if perr != nil {
		return perr
	}
	hintHits := 0
	if selected, ok := poolRes["selected"].([]map[string]int); ok {
		for _, entry := range selected {
			c := deduped[entry["index"]]
			c.Hint = entry["hint"]
			if c.Hint > 0 {
				hintHits++
			}
			pool = append(pool, c)
		}
	}
	fmt.Printf("[vpn-measure] selected_pool count=%d hints=%d hints_file=%t\n", len(pool), hintHits, hintsPath != "")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}

	metrics := &vpnMetricsWriter{path: os.Getenv("VPN_OPERATION_METRICS")}
	metrics.writeEvent(map[string]any{
		"event":          "begin",
		"source_run":     os.Getenv("GITHUB_RUN_ID"),
		"source_sha":     os.Getenv("GITHUB_SHA"),
		"source_attempt": os.Getenv("GITHUB_RUN_ATTEMPT"),
	})
	defer metrics.writeEvent(map[string]any{"event": "end"})

	obsPath := filepath.Join(outDir, "vpnobratno-observations.jsonl")
	var acceptedASNs []int64
	var degradedASNs []int64
	var acceptedIPs []string
	var verifiedExits []vpnMeasureVerifiedExit
	var providerRows []vpnMeasureProviderRow
	var measurementRows []map[string]any
	totalMeasurements := 0
	attemptCount := 0
	connectedRU := 0

	bindingMap := vpnAdmissionRow{
		"evidence_contract": batch.Binding.Version,
		"batch_index":       batch.Binding.Batch,
		"plan_sha256":       batch.Binding.PlanSHA,
		"batch_sha256":      batch.Binding.BatchSHA,
	}
	obsIdentity := vpnAdmissionRow{
		"source_run":     os.Getenv("GITHUB_RUN_ID"),
		"source_sha":     os.Getenv("GITHUB_SHA"),
		"source_attempt": os.Getenv("GITHUB_RUN_ATTEMPT"),
	}
	targetRows := make([]vpnAdmissionRow, 0, len(rows))
	for _, r := range rows {
		targetRows = append(targetRows, vpnAdmissionRow{
			"host": r.Host,
			"url":  r.URL,
			"rule": r.Rule,
			"type": r.Type,
		})
	}

	addDegraded := func(asn int64) {
		for _, d := range degradedASNs {
			if d == asn {
				return
			}
		}
		degradedASNs = append(degradedASNs, asn)
	}

	type vpnAttemptResult struct {
		Outcome   string
		Connected bool
		Tested    int
	}

	runAttempt := func(server vpnTunnelServer) (res vpnAttemptResult) {
		prov := vpnMeasureProviderRow{
			Hostname: server.Hostname,
			ServerIP: server.ServerIP,
			Status:   "failed",
		}
		defer func() {
			providerRows = append(providerRows, prov)
		}()

		profile, err := vpnTunnelInspect(server.Config)
		if err != nil {
			prov.Status = "invalid_profile"
			return vpnAttemptResult{}
		}
		tmpDir, err := os.MkdirTemp("", "geosite-vpn-attempt-")
		if err != nil {
			prov.Status = "tempdir_error"
			return vpnAttemptResult{}
		}
		defer os.RemoveAll(tmpDir)

		authPath := filepath.Join(tmpDir, "auth.txt")
		if err := os.WriteFile(authPath, []byte("vpn\nvpn\n"), 0600); err != nil {
			prov.Status = "auth_write_error"
			return vpnAttemptResult{}
		}
		renderedCfg, err := vpnTunnelConfig(profile, server.ServerIP, authPath)
		if err != nil {
			prov.Status = "invalid_config"
			return vpnAttemptResult{}
		}
		cfgPath := filepath.Join(tmpDir, "client.ovpn")
		if err := os.WriteFile(cfgPath, []byte(renderedCfg), 0600); err != nil {
			prov.Status = "config_write_error"
			return vpnAttemptResult{}
		}
		fwDir := filepath.Join(tmpDir, "firewall")
		if err := os.Mkdir(fwDir, 0700); err != nil {
			prov.Status = "firewall_dir_error"
			return vpnAttemptResult{}
		}
		if err := deps.firewallEnter(fwDir, server.ServerIP, profile.Proto, profile.Port); err != nil {
			if _, statErr := os.Stat(filepath.Join(fwDir, "snapshots-ready")); statErr == nil {
				_ = deps.firewallRestore(fwDir)
			}
			prov.Status = "firewall_enter_failed"
			return vpnAttemptResult{}
		}
		activeFwDir := fwDir
		defer func() {
			if activeFwDir != "" {
				_ = deps.firewallRestore(activeFwDir)
			}
		}()

		logPath := filepath.Join(tmpDir, "openvpn.log")
		readyPath := filepath.Join(tmpDir, "openvpn.ready")
		attemptDeadline := deps.now().Add(120 * time.Second)
		if runDeadline.Before(attemptDeadline) {
			attemptDeadline = runDeadline
		}
		ctx, cancel := context.WithDeadline(discoveryCtx, attemptDeadline)
		defer cancel()
		tun, stopTunnel, err := deps.startTunnel(ctx, cfgPath, logPath, readyPath, time.Duration(*connectTimeout)*time.Second)
		if err != nil {
			fallbackProfile, fallbackErr := vpnTunnelInspect(server.FallbackConfig)
			fallbackValid := server.FallbackConfig != "" && server.FallbackProfile != nil && fallbackErr == nil &&
				fallbackProfile.Proto != profile.Proto && vpnPublicExit(server.FallbackServerIP)
			if fallbackValid && deps.now().Before(attemptDeadline) && deps.now().Before(runDeadline) && ctx.Err() == nil {
				if logRaw, rerr := os.ReadFile(logPath); rerr == nil {
					prov.Diagnostics = strings.Join(vpnTunnelDiagnostics(logRaw), ",")
				}
				if restoreErr := deps.firewallRestore(fwDir); restoreErr != nil {
					prov.Status = "firewall_restore_failed"
					return vpnAttemptResult{}
				}
				activeFwDir = ""
				renderedFallback, renderErr := vpnTunnelConfig(fallbackProfile, server.FallbackServerIP, authPath)
				if renderErr != nil || os.WriteFile(cfgPath, []byte(renderedFallback), 0600) != nil {
					prov.Status = "invalid_config"
					return vpnAttemptResult{}
				}
				fallbackFwDir := filepath.Join(tmpDir, "firewall-fallback")
				if err := os.Mkdir(fallbackFwDir, 0700); err != nil {
					prov.Status = "firewall_dir_error"
					return vpnAttemptResult{}
				}
				if err := deps.firewallEnter(fallbackFwDir, server.FallbackServerIP, fallbackProfile.Proto, fallbackProfile.Port); err != nil {
					if _, statErr := os.Stat(filepath.Join(fallbackFwDir, "snapshots-ready")); statErr == nil {
						_ = deps.firewallRestore(fallbackFwDir)
					}
					prov.Status = "firewall_enter_failed"
					return vpnAttemptResult{}
				}
				activeFwDir = fallbackFwDir
				fallbackLogPath := filepath.Join(tmpDir, "openvpn-fallback.log")
				fallbackReadyPath := filepath.Join(tmpDir, "openvpn-fallback.ready")
				tun, stopTunnel, err = deps.startTunnel(ctx, cfgPath, fallbackLogPath, fallbackReadyPath, time.Duration(*connectTimeout)*time.Second)
				if err == nil {
					defer stopTunnel()
				}
			}
			if err != nil {
				if logRaw, rerr := os.ReadFile(logPath); rerr == nil {
					prov.Diagnostics = strings.Join(vpnTunnelDiagnostics(logRaw), ",")
				}
				prov.Status = "tunnel_connect_failed"
				return vpnAttemptResult{}
			}
		} else {
			defer stopTunnel()
		}

		exitInfo, err := deps.verifyExit(ctx, tun)
		prov.ExitIP = exitInfo.IP
		prov.ExitCountry = exitInfo.Country
		prov.ExitASN = exitInfo.ASN
		prov.ExitOrg = exitInfo.Org
		if err != nil || exitInfo.Country != "RU" || exitInfo.ASNConflict || exitInfo.ASN <= 0 ||
			exitInfo.VerifiedBySources < 2 || !vpnPublicExit(exitInfo.IP) {
			prov.Status = "exit_verification_failed"
			return vpnAttemptResult{}
		}

		action, err := vpnExitAdmission(vpnExitAdmissionRequest{
			ASN:      int64(exitInfo.ASN),
			IP:       exitInfo.IP,
			Accepted: acceptedASNs,
			Degraded: degradedASNs,
			IPs:      acceptedIPs,
		})
		if err != nil || action != "measure" {
			if action != "" {
				prov.Status = action
			} else {
				prov.Status = "admission_rejected"
			}
			if action == "already_used_asn" || action == "degraded_asn" {
				return vpnAttemptResult{Outcome: action, Connected: true}
			}
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}

		healthy, report := deps.probeHealth(ctx, probeBin, tun)
		if healthRaw, err := common.CanonicalJSONUTF8(map[string]any{"healthy": healthy, "report": report}); err == nil {
			fmt.Printf("VPN_SHARD_CANARY %s\n", string(healthRaw))
		}
		if !healthy {
			addDegraded(int64(exitInfo.ASN))
			prov.Status = "degraded_health"
			return vpnAttemptResult{Outcome: "degraded", Connected: true}
		}

		preCanary, err := vpnMeasureCaptureCanary(ctx, deps, metrics, probeBin, prefixesPath, tun, exitInfo.ASN, "pre")
		if err != nil || preCanary["status"] != "HEALTHY" {
			addDegraded(int64(exitInfo.ASN))
			prov.Status = "degraded_pre_canary"
			return vpnAttemptResult{Outcome: "degraded", Connected: true}
		}

		scanID := metrics.nextID()
		metrics.writeEvent(map[string]any{"event": "start", "id": scanID})
		obsMap, opCounts, err := deps.probeNames(ctx, probeBin, prefixesPath, redirectRules, tun, targetNames, false)
		metrics.writeEvent(map[string]any{"event": "finish", "id": scanID, "operation_counts": opCounts})
		if err != nil {
			prov.Status = "probe_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}

		postCanary, err := vpnMeasureCaptureCanary(ctx, deps, metrics, probeBin, prefixesPath, tun, exitInfo.ASN, "post")
		if err != nil || postCanary["status"] != "HEALTHY" {
			addDegraded(int64(exitInfo.ASN))
			prov.Status = "degraded_post_canary"
			return vpnAttemptResult{Outcome: "degraded", Connected: true}
		}

		receiptObj := map[string]any{
			"evidence_contract":   batch.Binding.Version,
			"batch_index":         batch.Binding.Batch,
			"plan_sha256":         batch.Binding.PlanSHA,
			"batch_sha256":        batch.Binding.BatchSHA,
			"source_run":          os.Getenv("GITHUB_RUN_ID"),
			"source_sha":          os.Getenv("GITHUB_SHA"),
			"source_attempt":      os.Getenv("GITHUB_RUN_ATTEMPT"),
			"event":               os.Getenv("GITHUB_EVENT_NAME"),
			"vpn_asn":             exitInfo.ASN,
			"vpn_exit_ip":         exitInfo.IP,
			"verified_by_sources": exitInfo.VerifiedBySources,
			"pre":                 preCanary,
			"post":                postCanary,
		}
		receiptRaw, err := common.CanonicalJSONUTF8(receiptObj)
		if err != nil {
			prov.Status = "receipt_encode_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}
		receiptSHA, err := vpnReceiptWrite(outDir, receiptRaw)
		if err != nil {
			prov.Status = "receipt_write_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}

		orderedObs := make([]vpnAdmissionRow, 0, len(rows))
		for _, r := range rows {
			orderedObs = append(orderedObs, obsMap[r.Host])
		}
		recResult, err := deps.buildRecords(map[string]any{
			"targets": targetRows, "observations": orderedObs, "binding": bindingMap,
			"identity": obsIdentity, "asn": exitInfo.ASN, "address": exitInfo.IP,
			"sources": exitInfo.VerifiedBySources, "receipt": receiptSHA,
		})
		if err != nil {
			prov.Status = "observation_records_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}
		records, _ := recResult["records"].([]vpnAdmissionRow)
		answered, _ := recResult["answered"].(int)

		f, err := os.OpenFile(obsPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
		if err != nil {
			prov.Status = "observation_write_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}
		for _, rec := range records {
			line, merr := json.Marshal(rec)
			if merr != nil {
				_ = f.Close()
				prov.Status = "observation_marshal_failed"
				return vpnAttemptResult{Outcome: "failed", Connected: true}
			}
			if _, werr := f.Write(append(line, '\n')); werr != nil {
				_ = f.Close()
				prov.Status = "observation_write_failed"
				return vpnAttemptResult{Outcome: "failed", Connected: true}
			}
		}
		if err := f.Close(); err != nil {
			prov.Status = "observation_close_failed"
			return vpnAttemptResult{Outcome: "failed", Connected: true}
		}

		if logRaw, rerr := os.ReadFile(logPath); rerr == nil {
			prov.Diagnostics = strings.Join(vpnTunnelDiagnostics(logRaw), ",")
		}
		prov.Status = "verified"
		connectedRU++
		acceptedASNs = append(acceptedASNs, int64(exitInfo.ASN))
		acceptedIPs = append(acceptedIPs, exitInfo.IP)
		totalMeasurements += len(records)
		verifiedExits = append(verifiedExits, vpnMeasureVerifiedExit{
			ASN:  int64(exitInfo.ASN),
			IP:   exitInfo.IP,
			URLs: len(rows),
			Org:  exitInfo.Org,
		})
		httpsResult := "INCONCLUSIVE"
		if answered > 0 {
			httpsResult = "HTTP_RESPONSE"
		}
		measurementRows = append(measurementRows, map[string]any{
			"SOURCE":           "vpn_gate",
			"OBSERVED_AT":      deps.now().UTC().Format("2006-01-02T15:04:05Z"),
			"TARGET_ID":        fmt.Sprintf("batch-%03d", batchIdx),
			"TARGET_DOMAIN":    rows[0].Host,
			"DNS_A_RESULT":     "BATCH",
			"DNS_A_ADDRESSES":  "",
			"DNS_AAAA_RESULT":  "BATCH",
			"DNS_AAAA_ADDRESS": "",
			"HTTPS_RESULT":     httpsResult,
			"HTTP_STATUS":      "",
			"EXIT_IP":          exitInfo.IP,
			"EXIT_COUNTRY":     "RU",
			"EXIT_ASN":         exitInfo.ASN,
			"EXIT_ORG":         exitInfo.Org,
		})
		if batchLog, err := common.CanonicalJSONUTF8(map[string]any{
			"requested": len(rows),
			"completed": len(obsMap),
			"http":      answered,
			"asn":       exitInfo.ASN,
		}); err == nil {
			fmt.Printf("UTLS_BATCH %s\n", string(batchLog))
		}
		return vpnAttemptResult{Outcome: "healthy", Connected: true, Tested: len(rows)}
	}

	toInts := func(in []int64) []int {
		out := make([]int, len(in))
		for i, v := range in {
			out[i] = int(v)
		}
		return out
	}

	budgetState := vpnBudgetState{Stop: "candidate_pool_exhausted"}
	remaining := append([]vpnMeasureCandidate(nil), pool...)
	for len(verifiedExits) < *exitsWanted {
		if err := runCtx.Err(); err != nil {
			return err
		}
		projected := make([]vpnBudgetServer, len(remaining))
		for i, c := range remaining {
			projected[i] = vpnBudgetServer{
				IP:      c.Server.ServerIP,
				Hint:    c.Hint,
				Catalog: c.Source,
				Score:   float64(c.Server.Score),
			}
		}
		nextState, nextIdx, berr := vpnBudgetStep(vpnBudgetRequest{
			Operation: "next",
			State:     budgetState,
			Servers:   projected,
			Accepted:  toInts(acceptedASNs),
			Degraded:  toInts(degradedASNs),
			Limit:     budgetLimit,
			Required:  *exitsWanted,
			Expired:   !deps.now().Before(runDeadline),
		})
		if berr != nil {
			return berr
		}
		budgetState = nextState
		if nextIdx < 0 {
			break
		}
		cand := remaining[nextIdx]
		remaining = append(remaining[:nextIdx], remaining[nextIdx+1:]...)
		attemptCount++
		res := runAttempt(cand.Server)
		if err := runCtx.Err(); err != nil {
			return err
		}
		finState, _, berr := vpnBudgetStep(vpnBudgetRequest{
			Operation: "finish",
			State:     budgetState,
			Servers: []vpnBudgetServer{{
				IP:      cand.Server.ServerIP,
				Hint:    cand.Hint,
				Catalog: cand.Source,
				Score:   float64(cand.Server.Score),
			}},
			Accepted:  toInts(acceptedASNs),
			Degraded:  toInts(degradedASNs),
			Limit:     budgetLimit,
			Required:  *exitsWanted,
			Outcome:   res.Outcome,
			Connected: res.Connected,
			Tested:    res.Tested,
			Targets:   len(rows),
		})
		if berr != nil {
			return berr
		}
		budgetState = finState
	}
	if len(verifiedExits) >= *exitsWanted {
		budgetState.Stop = "complete"
	}
	if budgetRaw, err := common.CanonicalJSONUTF8(map[string]any{
		"charged":             budgetState.Charged,
		"degraded_skips":      budgetState.DegradedSkips,
		"healthy":             budgetState.Healthy,
		"pre_admission_fails": budgetState.PreAdmissionFails,
		"stop":                budgetState.Stop,
		"used_skips":          budgetState.UsedSkips,
	}); err == nil {
		fmt.Printf("VPN_SELECTION_BUDGET %s\n", string(budgetRaw))
	}

	state := "INCOMPLETE"
	quorumMode := "incomplete"
	if len(verifiedExits) >= *exitsWanted {
		state = "COMPLETE"
		if *exitsWanted >= 2 {
			quorumMode = "dual_ru_asn"
		} else {
			quorumMode = "single_ru_asn"
		}
	} else if len(verifiedExits) == 1 && *exitsWanted >= 2 && budgetState.Stop == "candidate_pool_exhausted" &&
		totalMeasurements == len(rows) && verifiedExits[0].URLs == len(rows) {
		state = "COMPLETE"
		quorumMode = "single_ru_asn"
	}
	if quorumRaw, err := common.CanonicalJSONUTF8(map[string]any{
		"exits_verified": len(verifiedExits),
		"exits_wanted":   *exitsWanted,
		"quorum_mode":    quorumMode,
		"reason":         budgetState.Stop,
	}); err == nil {
		fmt.Printf("VPN_QUORUM %s\n", string(quorumRaw))
	}

	if err := vpnMeasureWriteArtifacts(outDir, batch, state, quorumMode, *exitsWanted, len(rows), attemptCount, connectedRU, totalMeasurements, verifiedExits, providerRows, measurementRows, budgetState, budgetLimit); err != nil {
		return err
	}

	compReq := vpnCompletionRequest{
		State:        state,
		QuorumMode:   quorumMode,
		Measurements: totalMeasurements,
		Attempted:    len(rows),
		ExitsWanted:  *exitsWanted,
		URLsWanted:   len(rows),
	}
	for _, ex := range verifiedExits {
		compReq.Exits = append(compReq.Exits, struct {
			ASN  int64  `json:"asn"`
			IP   string `json:"ip"`
			URLs int    `json:"urls"`
		}{ASN: ex.ASN, IP: ex.IP, URLs: ex.URLs})
	}
	if !vpnComplete(compReq) {
		return fmt.Errorf("vpn-measure incomplete: verified %d/%d distinct RU exits after %d attempts", len(verifiedExits), *exitsWanted, attemptCount)
	}
	return nil
}

func vpnMeasureWriteArtifacts(
	outDir string,
	batch vpnMeasureBatch,
	state, quorumMode string,
	exitsWanted, urlsWanted, attempts, connectedRU, totalMeasurements int,
	verifiedExits []vpnMeasureVerifiedExit,
	providerRows []vpnMeasureProviderRow,
	measurementRows []map[string]any,
	budget vpnBudgetState,
	budgetLimit int,
) error {
	exitsList := make([]map[string]any, 0, len(verifiedExits))
	for _, ex := range verifiedExits {
		exitsList = append(exitsList, map[string]any{
			"asn":  ex.ASN,
			"ip":   ex.IP,
			"urls": ex.URLs,
			"org":  ex.Org,
		})
	}
	obratnoSummary := map[string]any{
		"upstream_state": state,
		"quorum_mode":    quorumMode,
		"quorum_reason":  budget.Stop,
		"measurements":   totalMeasurements,
		"attempted_urls": urlsWanted,
		"exits_wanted":   exitsWanted,
		"verified_exits": exitsList,
		"batch_index":    batch.Binding.Batch,
		"plan_sha256":    batch.Binding.PlanSHA,
		"batch_sha256":   batch.Binding.BatchSHA,
	}
	writeSummaryJSON := func(path string, v any) error {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(raw, '\n'), 0644)
	}
	if err := writeSummaryJSON(filepath.Join(outDir, "geosite-vpnobratno-summary.json"), obratnoSummary); err != nil {
		return err
	}
	gateSummary := map[string]any{
		"state":                          state,
		"quorum_mode":                    quorumMode,
		"quorum_reason":                  budget.Stop,
		"attempts":                       attempts,
		"connected_ru_exit":              connectedRU,
		"exits_wanted":                   exitsWanted,
		"verified_exits":                 exitsList,
		"attempts_failed":                budget.Failed,
		"real_attempts_charged":          budget.Charged,
		"already_used_asn_skips":         budget.UsedSkips,
		"degraded_asn_skips":             budget.DegradedSkips,
		"distinct_healthy_asns":          budget.Healthy,
		"real_attempt_cap":               budgetLimit,
		"asn_skip_cap":                   vpnPoolSkipCap,
		"pre_admission_fails":            budget.PreAdmissionFails,
		"pre_admission_fail_cap":         vpnPreAdmissionCap,
		"catalog_attempts":               budget.Catalogs,
		"catalog_pre_admission_failures": budget.Failures,
		"selection_stop_reason":          budget.Stop,
	}
	if err := writeSummaryJSON(filepath.Join(outDir, "vpn_gate_summary.json"), gateSummary); err != nil {
		return err
	}

	var tsv strings.Builder
	tsv.WriteString("HOSTNAME\tSERVER_IP\tSTATUS\tEXIT_IP\tEXIT_COUNTRY\tEXIT_ASN\tEXIT_ORG\tDIAGNOSTICS\n")
	for _, p := range providerRows {
		asnStr := ""
		if p.ExitASN > 0 {
			asnStr = strconv.Itoa(p.ExitASN)
		}
		fmt.Fprintf(&tsv, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Hostname, p.ServerIP, p.Status, p.ExitIP, p.ExitCountry, asnStr,
			strings.ReplaceAll(p.ExitOrg, "\t", " "), p.Diagnostics)
	}
	if err := os.WriteFile(filepath.Join(outDir, "vpn_gate_providers.tsv"), []byte(tsv.String()), 0644); err != nil {
		return err
	}

	var measBuf bytes.Buffer
	sort.SliceStable(measurementRows, func(i, j int) bool {
		return fmt.Sprint(measurementRows[i]["EXIT_ASN"]) < fmt.Sprint(measurementRows[j]["EXIT_ASN"])
	})
	for _, row := range measurementRows {
		line, err := json.Marshal(row)
		if err != nil {
			return err
		}
		measBuf.Write(line)
		measBuf.WriteByte('\n')
	}
	return os.WriteFile(filepath.Join(outDir, "vpn_gate_measurements.jsonl"), measBuf.Bytes(), 0644)
}
