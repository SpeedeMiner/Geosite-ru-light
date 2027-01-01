package observability

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

const (
	scheduleWorkflowID         = int64(367492053)
	scheduleWorkflowPath       = ".github/workflows/blank.yml"
	scheduleRepository         = "SpeedeMiner/Geosite-ru-light"
	scheduleMaxRuns            = 100
	scheduleHistoryDays        = 3
	scheduleHour               = 1
	scheduleMinute             = 17
	scheduleLateAfter          = int64(2 * 3600)
	scheduleMissingAfter       = int64(12 * 3600)
	scheduleQueueAfter         = int64(3600)
	scheduleActiveAfter        = int64(2 * 3600)
	scheduleMaxCompletedRuns   = 6
	scheduleMaxJobs            = 100
	scheduleMaxDiagnosticsSize = 256 * 1024
)

var (
	scheduleSHARe    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	scheduleDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	scheduleSourceRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

	scheduleActiveStatuses = map[string]bool{
		"queued": true, "requested": true, "waiting": true, "pending": true, "in_progress": true,
	}
	scheduleConclusions = map[string]bool{
		"success": true, "failure": true, "cancelled": true, "timed_out": true,
		"action_required": true, "neutral": true, "skipped": true, "stale": true, "startup_failure": true,
	}
	scheduleFailureConclusions = map[string]bool{
		"failure": true, "cancelled": true, "timed_out": true,
		"action_required": true, "stale": true, "startup_failure": true,
	}
	scheduleDiagnosticReasons = map[string]bool{
		"network_failure": true, "http_404": true, "upstream_unavailable": true, "http_failure": true,
		"snapshot_missing": true, "checksum_mismatch": true, "archive_invalid": true, "lkg_allowed": true,
		"live_source_failure": true, "live_freshness_blocked": true, "no_eligible_promotion": true,
		"eligible_promotion_validation_failed": true, "verified": true,
	}
	scheduleDiagnosticMethods = map[string]bool{
		"local_snapshot": true, "durable_storage": true, "pinned_upstream": true,
		"live_lkg": true, "live_upstream": true, "promotion_plan": true, "promotion_validation": true,
	}
)

func scheduleParseUTC(value string) (time.Time, error) {
	if !strings.HasSuffix(value, "Z") {
		return time.Time{}, fmt.Errorf("expected UTC timestamp")
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("expected UTC timestamp")
}

func scheduleFormatISO(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05+00:00")
}

func ScheduleJSONInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := n.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		val, err := strconv.ParseInt(s, 10, 64)
		return val, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func schedulePositiveInt(v any) (int64, bool) {
	n, ok := ScheduleJSONInt64(v)
	return n, ok && n > 0
}

func ScheduleDecodeJSON(raw []byte) (any, error) {
	var out any
	if err := common.DecodeStrictJSON(raw, &out); err == common.ErrTrailingJSON {
		return nil, fmt.Errorf("trailing JSON data")
	} else if err != nil {
		return nil, err
	}
	return out, nil
}

func scheduleInspectRun(raw any, now time.Time, firstDay time.Time) (map[string]any, error) {
	run, ok := raw.(map[string]any)
	if !ok || run == nil {
		return nil, fmt.Errorf("invalid run")
	}
	if ev, _ := run["event"].(string); ev != "schedule" {
		return nil, fmt.Errorf("unexpected run query scope")
	}
	if br, _ := run["head_branch"].(string); br != "main" {
		return nil, fmt.Errorf("unexpected run query scope")
	}
	createdStr, ok := run["created_at"].(string)
	if !ok {
		return nil, fmt.Errorf("expected UTC timestamp")
	}
	created, err := scheduleParseUTC(createdStr)
	if err != nil {
		return nil, err
	}
	slotDay := scheduleRunSlotDay(created)
	createdDay := time.Date(created.Year(), created.Month(), created.Day(), 0, 0, 0, 0, time.UTC)
	nowDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if slotDay.Before(firstDay) {
		return nil, nil
	}
	if createdDay.After(nowDay) || created.After(now) {
		return nil, fmt.Errorf("run outside requested observation window")
	}
	wfID, wfOK := ScheduleJSONInt64(run["workflow_id"])
	pathStr, _ := run["path"].(string)
	if !wfOK || wfID != scheduleWorkflowID {
		if pathStr == scheduleWorkflowPath {
			return nil, fmt.Errorf("unexpected production workflow identity")
		}
		return nil, nil
	}
	if pathStr != scheduleWorkflowPath {
		return nil, fmt.Errorf("unexpected production workflow path")
	}
	runID, idOK := schedulePositiveInt(run["id"])
	attempt, attOK := schedulePositiveInt(run["run_attempt"])
	if !idOK || !attOK {
		return nil, fmt.Errorf("invalid run identity")
	}
	headSHA, shaOK := run["head_sha"].(string)
	if !shaOK || !scheduleSHARe.MatchString(headSHA) {
		return nil, fmt.Errorf("invalid source SHA")
	}
	status, _ := run["status"].(string)
	if !scheduleActiveStatuses[status] && status != "completed" {
		return nil, fmt.Errorf("unknown run status")
	}
	conclusionVal := run["conclusion"]
	var conclusion any
	if status == "completed" {
		cs, ok := conclusionVal.(string)
		if !ok || !scheduleConclusions[cs] {
			return nil, fmt.Errorf("inconsistent run conclusion")
		}
		conclusion = cs
	} else {
		if conclusionVal != nil {
			return nil, fmt.Errorf("inconsistent run conclusion")
		}
		conclusion = nil
	}
	var started *time.Time
	var startedRaw any
	if rawStarted, exists := run["run_started_at"]; exists && rawStarted != nil {
		ss, ok := rawStarted.(string)
		if !ok {
			return nil, fmt.Errorf("expected UTC timestamp")
		}
		if ss != "" {
			t, err := scheduleParseUTC(ss)
			if err != nil {
				return nil, err
			}
			started = &t
			startedRaw = ss
		}
	}
	updatedStr, ok := run["updated_at"].(string)
	if !ok {
		return nil, fmt.Errorf("expected UTC timestamp")
	}
	updated, err := scheduleParseUTC(updatedStr)
	if err != nil {
		return nil, err
	}
	if updated.Before(created) || updated.After(now) {
		return nil, fmt.Errorf("invalid run timestamps")
	}
	if started != nil && (started.Before(created) || started.After(updated)) {
		return nil, fmt.Errorf("invalid run timestamps")
	}
	if (status == "completed" || status == "in_progress") && started == nil {
		return nil, fmt.Errorf("missing run start timestamp")
	}
	expected := time.Date(slotDay.Year(), slotDay.Month(), slotDay.Day(), scheduleHour, scheduleMinute, 0, 0, time.UTC)
	delay := int64(created.Sub(expected).Seconds())
	queueAge := int64(now.Sub(created).Seconds())
	var elapsed any
	var elapsedVal int64
	if started != nil {
		ref := now
		if status == "completed" {
			ref = updated
		}
		elapsedVal = int64(ref.Sub(*started).Seconds())
		elapsed = elapsedVal
	}
	var state string
	switch status {
	case "completed":
		cs := conclusion.(string)
		if cs == "success" {
			state = "run_success"
		} else {
			state = "run_" + cs
		}
	case "in_progress":
		if elapsedVal >= scheduleActiveAfter {
			state = "active_overdue"
		} else {
			state = "active"
		}
	default:
		if queueAge >= scheduleQueueAfter {
			state = "queued_overdue"
		} else {
			state = "queued"
		}
	}
	return map[string]any{
		"id":                     runID,
		"attempt":                attempt,
		"source_sha":             headSHA,
		"created_at":             createdStr,
		"started_at":             startedRaw,
		"updated_at":             updatedStr,
		"status":                 status,
		"conclusion":             conclusion,
		"observation":            state,
		"creation_delay_seconds": delay,
		"late":                   delay >= scheduleLateAfter,
		"elapsed_seconds":        elapsed,
	}, nil
}

func scheduleRunSlotDay(created time.Time) time.Time {
	created = created.UTC()
	expected := time.Date(created.Year(), created.Month(), created.Day(), scheduleHour, scheduleMinute, 0, 0, time.UTC)
	// A scheduled run can be queued past midnight. Attribute an early creation
	// timestamp to the prior day's slot.
	if created.Before(expected) {
		expected = expected.AddDate(0, 0, -1)
	}
	return time.Date(expected.Year(), expected.Month(), expected.Day(), 0, 0, 0, 0, time.UTC)
}

func scheduleObserve(payload map[string]any, now time.Time) (map[string]any, error) {
	if payload == nil {
		return nil, fmt.Errorf("invalid run inventory")
	}
	now = now.UTC()
	runsRaw, runsOK := payload["workflow_runs"].([]any)
	total, totalOK := ScheduleJSONInt64(payload["total_count"])
	if !runsOK || !totalOK || total < 0 || int(total) != len(runsRaw) || len(runsRaw) > scheduleMaxRuns {
		return nil, fmt.Errorf("incomplete or oversized run inventory")
	}
	nowDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	firstDay := nowDay.AddDate(0, 0, -(scheduleHistoryDays - 1))
	groups := map[string][]map[string]any{}
	seenIDs := map[int64]bool{}
	for _, raw := range runsRaw {
		run, err := scheduleInspectRun(raw, now, firstDay)
		if err != nil {
			return nil, err
		}
		if run == nil {
			continue
		}
		id := run["id"].(int64)
		if seenIDs[id] {
			return nil, fmt.Errorf("duplicate API run identity")
		}
		seenIDs[id] = true
		created, _ := scheduleParseUTC(run["created_at"].(string))
		dayKey := scheduleRunSlotDay(created).Format("2006-01-02")
		groups[dayKey] = append(groups[dayKey], run)
	}
	cycles := make([]any, 0, scheduleHistoryDays)
	for offset := 0; offset < scheduleHistoryDays; offset++ {
		day := firstDay.AddDate(0, 0, offset)
		dayKey := day.Format("2006-01-02")
		expected := time.Date(day.Year(), day.Month(), day.Day(), scheduleHour, scheduleMinute, 0, 0, time.UTC)
		age := int64(now.Sub(expected).Seconds())
		items := groups[dayKey]
		sort.Slice(items, func(i, j int) bool {
			ci, cj := items[i]["created_at"].(string), items[j]["created_at"].(string)
			if ci != cj {
				return ci < cj
			}
			return items[i]["id"].(int64) < items[j]["id"].(int64)
		})
		var state string
		if len(items) == 0 {
			if age >= scheduleMissingAfter {
				state = "not_observed"
			} else {
				state = "within_grace"
			}
		} else if len(items) > 1 {
			state = "multiple_runs"
		} else {
			state = items[0]["observation"].(string)
		}
		alertSet := map[string]bool{}
		if state == "not_observed" {
			alertSet["no_schedule_run_observed"] = true
		}
		if state == "multiple_runs" {
			alertSet["multiple_distinct_schedule_runs"] = true
		}
		itemSlice := make([]any, 0, len(items))
		for _, r := range items {
			itemSlice = append(itemSlice, r)
			if late, _ := r["late"].(bool); late {
				alertSet["late_creation"] = true
			}
			obs := r["observation"].(string)
			if obs != "run_success" && obs != "active" && obs != "queued" {
				alertSet[obs] = true
			}
		}
		alerts := make([]string, 0, len(alertSet))
		for a := range alertSet {
			alerts = append(alerts, a)
		}
		sort.Strings(alerts)
		cycles = append(cycles, map[string]any{
			"cycle":       dayKey,
			"expected_at": scheduleFormatISO(expected),
			"observation": state,
			"runs":        itemSlice,
			"alerts":      alerts,
		})
	}
	return map[string]any{
		"schema_version": 1,
		"observed_at":    scheduleFormatISO(now),
		"workflow_id":    scheduleWorkflowID,
		"workflow_path":  scheduleWorkflowPath,
		"grouping":       "attributed UTC schedule slot day",
		"thresholds_seconds": map[string]any{
			"late":    scheduleLateAfter,
			"missing": scheduleMissingAfter,
			"queued":  scheduleQueueAfter,
			"active":  scheduleActiveAfter,
		},
		"cycles":            cycles,
		"authorization":     false,
		"delivery_verified": false,
	}, nil
}

func scheduleDecodeDiagnostics(raw []byte, modes map[string]bool) ([]map[string]any, error) {
	if len(raw) > scheduleMaxDiagnosticsSize {
		return nil, fmt.Errorf("diagnostic receipt too large")
	}
	result := make([]map[string]any, 0)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		val, err := ScheduleDecodeJSON(line)
		if err != nil {
			return nil, err
		}
		row, ok := val.(map[string]any)
		if !ok || len(row) != 7 {
			return nil, fmt.Errorf("invalid diagnostic receipt fields")
		}
		for _, k := range []string{"schema", "mode", "source", "revision", "expected_digest", "fetch_method", "failure_reason"} {
			if _, exists := row[k]; !exists {
				return nil, fmt.Errorf("invalid diagnostic receipt fields")
			}
		}
		schemaNum, schemaOK := ScheduleJSONInt64(row["schema"])
		modeStr, _ := row["mode"].(string)
		methodStr, _ := row["fetch_method"].(string)
		reasonStr, _ := row["failure_reason"].(string)
		sourceStr, _ := row["source"].(string)
		if !schemaOK || schemaNum != 1 || !modes[modeStr] || !scheduleDiagnosticMethods[methodStr] || !scheduleDiagnosticReasons[reasonStr] || !scheduleSourceRe.MatchString(sourceStr) {
			return nil, fmt.Errorf("invalid diagnostic identity")
		}
		for _, pair := range []struct {
			key string
			re  *regexp.Regexp
		}{{"revision", scheduleSHARe}, {"expected_digest", scheduleDigestRe}} {
			v := row[pair.key]
			if v != nil {
				s, ok := v.(string)
				if !ok || !pair.re.MatchString(s) {
					return nil, fmt.Errorf("invalid diagnostic digest")
				}
			}
		}
		result = append(result, row)
	}
	if len(result) > 1024 {
		return nil, fmt.Errorf("too many diagnostic rows")
	}
	return result, nil
}

func scheduleReadDiagnosticZip(raw []byte, asset map[string]any, run map[string]any, filename string, modes map[string]bool) ([]map[string]any, error) {
	sum := sha256.Sum256(raw)
	digest, _ := asset["digest"].(string)
	size, sizeOK := ScheduleJSONInt64(asset["size_in_bytes"])
	if digest != "sha256:"+hex.EncodeToString(sum[:]) || !sizeOK || size != int64(len(raw)) || len(raw) > scheduleMaxDiagnosticsSize {
		return nil, fmt.Errorf("diagnostic artifact digest/size mismatch")
	}
	ident, _ := asset["workflow_run"].(map[string]any)
	identID, _ := ScheduleJSONInt64(ident["id"])
	identSHA, _ := ident["head_sha"].(string)
	if identID != run["id"].(int64) || identSHA != run["source_sha"].(string) {
		return nil, fmt.Errorf("diagnostic artifact run identity mismatch")
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) != 1 || zr.File[0].Name != filename || zr.File[0].UncompressedSize64 > scheduleMaxDiagnosticsSize {
		return nil, fmt.Errorf("invalid diagnostic artifact inventory")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, scheduleMaxDiagnosticsSize+1))
	if err != nil {
		return nil, err
	}
	return scheduleDecodeDiagnostics(data, modes)
}

func scheduleFetchDiagnostics(run map[string]any) ([]map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	runID := run["id"].(int64)
	attempt := run["attempt"].(int64)
	endpoint := fmt.Sprintf("repos/%s/actions/runs/%d/artifacts?per_page=100", scheduleRepository, runID)
	listing, err := exec.CommandContext(ctx, "gh", "api", "--method", "GET", endpoint).Output()
	if err != nil {
		return nil, err
	}
	if len(listing) > 2*1024*1024 {
		return nil, fmt.Errorf("diagnostic artifact inventory too large")
	}
	val, err := ScheduleDecodeJSON(listing)
	if err != nil {
		return nil, err
	}
	inv, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid diagnostic artifact inventory")
	}
	assets, assetsOK := inv["artifacts"].([]any)
	total, totalOK := ScheduleJSONInt64(inv["total_count"])
	if !assetsOK || !totalOK || int(total) != len(assets) || len(assets) > 100 {
		return nil, fmt.Errorf("incomplete diagnostic artifact inventory")
	}
	specs := []struct {
		stem, filename string
		modes          map[string]bool
	}{
		{"geosite-input-diagnostics", "geosite-input-diagnostics.jsonl", map[string]bool{"live": true, "locked": true}},
		{"geosite-promotion-diagnostics", "input-diagnostics.jsonl", map[string]bool{"locked": true, "promotion": true}},
	}
	found := make([]map[string]any, 0)
	for _, spec := range specs {
		target := fmt.Sprintf("%s-%d", spec.stem, attempt)
		var matches []map[string]any
		for _, a := range assets {
			am, ok := a.(map[string]any)
			if !ok {
				continue
			}
			expired, _ := am["expired"].(bool)
			if name, _ := am["name"].(string); name == target && !expired {
				matches = append(matches, am)
			}
		}
		if len(matches) == 0 {
			continue
		}
		if len(matches) != 1 {
			return nil, fmt.Errorf("invalid diagnostic artifact")
		}
		asset := matches[0]
		assetID, idOK := schedulePositiveInt(asset["id"])
		sz, szOK := ScheduleJSONInt64(asset["size_in_bytes"])
		if !idOK || !szOK || sz <= 0 || sz > scheduleMaxDiagnosticsSize {
			return nil, fmt.Errorf("invalid diagnostic artifact")
		}
		zctx, zcancel := context.WithTimeout(context.Background(), 12*time.Second)
		raw, err := exec.CommandContext(zctx, "gh", "api", "--method", "GET", fmt.Sprintf("repos/%s/actions/artifacts/%d/zip", scheduleRepository, assetID)).Output()
		zcancel()
		if err != nil {
			return nil, err
		}
		rows, err := scheduleReadDiagnosticZip(raw, asset, run, spec.filename, spec.modes)
		if err != nil {
			return nil, err
		}
		found = append(found, rows...)
	}
	return found, nil
}

func scheduleJobObservation(run map[string]any, payload map[string]any) (map[string]any, error) {
	if payload == nil {
		return nil, fmt.Errorf("invalid job inventory")
	}
	jobsRaw, jobsOK := payload["jobs"].([]any)
	total, totalOK := ScheduleJSONInt64(payload["total_count"])
	if !jobsOK || !totalOK || total < 0 || int(total) != len(jobsRaw) || len(jobsRaw) > scheduleMaxJobs {
		return nil, fmt.Errorf("incomplete job inventory")
	}
	runID := run["id"].(int64)
	attempt := run["attempt"].(int64)
	sourceSHA := run["source_sha"].(string)
	seen := map[int64]bool{}
	rows := make([]map[string]any, 0, len(jobsRaw))
	for _, raw := range jobsRaw {
		j, ok := raw.(map[string]any)
		if !ok || j == nil {
			return nil, fmt.Errorf("invalid or duplicate job ID")
		}
		jid, idOK := schedulePositiveInt(j["id"])
		if !idOK || seen[jid] {
			return nil, fmt.Errorf("invalid or duplicate job ID")
		}
		jRunID, _ := ScheduleJSONInt64(j["run_id"])
		jAtt, _ := ScheduleJSONInt64(j["run_attempt"])
		jSHA, _ := j["head_sha"].(string)
		if jRunID != runID || jAtt != attempt || jSHA != sourceSHA {
			return nil, fmt.Errorf("job/run attempt identity mismatch")
		}
		name, nameOK := j["name"].(string)
		if !nameOK || len(name) == 0 || len(name) > 256 {
			return nil, fmt.Errorf("invalid job name")
		}
		for _, r := range name {
			if r < 32 {
				return nil, fmt.Errorf("invalid job name")
			}
		}
		jStatus, _ := j["status"].(string)
		jConc, _ := j["conclusion"].(string)
		if jStatus != "completed" || !scheduleConclusions[jConc] {
			return nil, fmt.Errorf("nonterminal job in completed run")
		}
		seen[jid] = true
		rows = append(rows, map[string]any{"id": jid, "name": name, "conclusion": jConc})
	}
	sort.Slice(rows, func(i, j int) bool {
		ni, nj := rows[i]["name"].(string), rows[j]["name"].(string)
		if ni != nj {
			return ni < nj
		}
		return rows[i]["id"].(int64) < rows[j]["id"].(int64)
	})
	failed := make([]any, 0)
	byName := map[string][]string{}
	rowsAny := make([]any, 0, len(rows))
	for _, r := range rows {
		rowsAny = append(rowsAny, r)
		c := r["conclusion"].(string)
		if scheduleFailureConclusions[c] {
			failed = append(failed, r)
		}
		n := r["name"].(string)
		byName[n] = append(byName[n], c)
	}
	observed := func(name string) string {
		vals := byName[name]
		if len(vals) == 1 {
			return vals[0]
		}
		if len(vals) == 0 {
			return "not_observed"
		}
		return "ambiguous"
	}
	build, recovery := observed("build"), observed("recovery")
	publish, delivery := observed("publish"), observed("post-publish")
	kind := "build_not_confirmed"
	conc, _ := run["conclusion"].(string)
	if attempt == 1 && conc == "success" {
		if build == "success" && (recovery == "success" || recovery == "skipped" || recovery == "not_observed") {
			kind = "build_completed_observed"
		} else if recovery == "success" && build == "skipped" && publish == "skipped" && delivery == "skipped" && len(failed) == 0 {
			kind = "recovery_only_observed"
		}
	}
	var checked []map[string]any
	if rawDiag, exists := payload["input_diagnostics"]; exists && rawDiag != nil {
		diagList, ok := rawDiag.([]any)
		if !ok {
			return nil, fmt.Errorf("invalid diagnostic inventory")
		}
		var buf bytes.Buffer
		for i, item := range diagList {
			b, err := json.Marshal(item)
			if err != nil {
				return nil, err
			}
			if i > 0 {
				buf.WriteByte('\n')
			}
			buf.Write(b)
		}
		var err error
		checked, err = scheduleDecodeDiagnostics(buf.Bytes(), map[string]bool{"live": true, "locked": true, "promotion": true})
		if err != nil {
			return nil, err
		}
	}
	out := map[string]any{
		"run_id":                 runID,
		"attempt":                attempt,
		"source_sha":             sourceSHA,
		"run_kind":               kind,
		"recovery":               recovery,
		"toolkit":                observed("weekly-vpn-kit"),
		"jobs":                   rowsAny,
		"failed_jobs":            failed,
		"publish":                publish,
		"delivery":               delivery,
		"build":                  build,
		"collector":              observed("weekly-vpn-collect"),
		"quarantine":             observed("weekly-vpn-quarantine"),
		"promotion":              observed("auto-promotion"),
		"partial_rerun_possible": attempt > 1,
		"delivery_verified":      false,
	}
	if len(checked) > 0 {
		out["input_diagnostics"] = checked
	}
	return out, nil
}

func scheduleIncident(key, cycle, kind string, details map[string]any) (map[string]any, error) {
	stable := map[string]any{
		"key":     key,
		"cycle":   cycle,
		"kind":    kind,
		"details": details,
	}
	raw, err := common.CanonicalJSON(stable)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"key":                 key,
		"cycle":               cycle,
		"kind":                kind,
		"details":             details,
		"fingerprint":         common.SHA256Hex(raw),
		"resolution_verified": false,
	}, nil
}

func scheduleProposals(report map[string]any, jobPayloads map[string]map[string]any) (map[string]any, error) {
	cyclesRaw := report["cycles"].([]any)
	var completed []map[string]any
	for _, c := range cyclesRaw {
		cm := c.(map[string]any)
		for _, r := range cm["runs"].([]any) {
			rm := r.(map[string]any)
			if rm["status"].(string) == "completed" {
				completed = append(completed, rm)
			}
		}
	}
	if len(completed) > scheduleMaxCompletedRuns {
		return nil, fmt.Errorf("completed run budget exceeded")
	}
	expected := map[string]bool{}
	for _, r := range completed {
		expected[strconv.FormatInt(r["id"].(int64), 10)] = true
	}
	if len(jobPayloads) != len(expected) {
		return nil, fmt.Errorf("missing or extra attempt inventory")
	}
	for k := range expected {
		if _, ok := jobPayloads[k]; !ok {
			return nil, fmt.Errorf("missing or extra attempt inventory")
		}
	}
	observations := make([]any, 0)
	incidents := make([]map[string]any, 0)
	cycleDays := make([]string, 0, len(cyclesRaw))
	for _, c := range cyclesRaw {
		cm := c.(map[string]any)
		day := cm["cycle"].(string)
		cycleDays = append(cycleDays, day)
		prefix := fmt.Sprintf("geosite:%d:%s", scheduleWorkflowID, day)
		obs := cm["observation"].(string)
		if obs == "not_observed" {
			inc, err := scheduleIncident(prefix+":missing", day, "missing", map[string]any{})
			if err != nil {
				return nil, err
			}
			incidents = append(incidents, inc)
		}
		if obs == "multiple_runs" {
			runs := cm["runs"].([]any)
			ids := make([]int64, 0, len(runs))
			for _, r := range runs {
				ids = append(ids, r.(map[string]any)["id"].(int64))
			}
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			inc, err := scheduleIncident(prefix+":multiple", day, "multiple", map[string]any{"run_ids": ids})
			if err != nil {
				return nil, err
			}
			incidents = append(incidents, inc)
		}
		for _, r := range cm["runs"].([]any) {
			rm := r.(map[string]any)
			rid := rm["id"].(int64)
			runkey := fmt.Sprintf("%s:run:%d", prefix, rid)
			if late, _ := rm["late"].(bool); late {
				inc, err := scheduleIncident(runkey+":late", day, "late", map[string]any{
					"creation_delay_seconds": rm["creation_delay_seconds"].(int64),
				})
				if err != nil {
					return nil, err
				}
				incidents = append(incidents, inc)
			}
			state := rm["observation"].(string)
			var jobs map[string]any
			if rm["status"].(string) == "completed" {
				var err error
				jobs, err = scheduleJobObservation(rm, jobPayloads[strconv.FormatInt(rid, 10)])
				if err != nil {
					return nil, err
				}
				jobs["cycle"] = day
				observations = append(observations, jobs)
			}
			var failedJobs []any
			if jobs != nil {
				failedJobs = jobs["failed_jobs"].([]any)
			} else {
				failedJobs = []any{}
			}
			if (state != "run_success" && state != "active" && state != "queued") || len(failedJobs) > 0 {
				details := map[string]any{
					"run_id":      rid,
					"attempt":     rm["attempt"].(int64),
					"observation": state,
					"failed_jobs": failedJobs,
				}
				if jobs != nil {
					if diags, ok := jobs["input_diagnostics"]; ok {
						details["input_diagnostics"] = diags
					}
				}
				inc, err := scheduleIncident(runkey+":execution", day, "execution", details)
				if err != nil {
					return nil, err
				}
				incidents = append(incidents, inc)
			}
		}
	}
	sort.Slice(incidents, func(i, j int) bool {
		return incidents[i]["key"].(string) < incidents[j]["key"].(string)
	})
	seenKeys := map[string]bool{}
	incidentsAny := make([]any, 0, len(incidents))
	for _, inc := range incidents {
		k := inc["key"].(string)
		if seenKeys[k] {
			return nil, fmt.Errorf("duplicate incident key")
		}
		seenKeys[k] = true
		incidentsAny = append(incidentsAny, inc)
	}
	return map[string]any{
		"schema_version":    1,
		"observed_at":       report["observed_at"],
		"cycles":            cycleDays,
		"job_observations":  observations,
		"incidents":         incidentsAny,
		"authorization":     false,
		"delivery_verified": false,
	}, nil
}

func scheduleCompare(previous, current map[string]any) ([]map[string]any, error) {
	sv, svOK := ScheduleJSONInt64(previous["schema_version"])
	auth, authOK := previous["authorization"].(bool)
	deliv, delivOK := previous["delivery_verified"].(bool)
	if !svOK || sv != 1 || !authOK || auth || !delivOK || deliv {
		return nil, fmt.Errorf("invalid prior incident snapshot")
	}
	prevIncidents, ok := previous["incidents"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid prior incident snapshot")
	}
	old := map[string]map[string]any{}
	for _, raw := range prevIncidents {
		row, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid previous incident")
		}
		key, _ := row["key"].(string)
		cycle, _ := row["cycle"].(string)
		kind, _ := row["kind"].(string)
		details, detOK := row["details"].(map[string]any)
		if !detOK {
			return nil, fmt.Errorf("invalid previous incident")
		}
		rebuilt, err := scheduleIncident(key, cycle, kind, details)
		if err != nil {
			return nil, err
		}
		a, err1 := common.CanonicalJSON(row)
		b, err2 := common.CanonicalJSON(rebuilt)
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) || old[key] != nil {
			return nil, fmt.Errorf("invalid previous incident")
		}
		old[key] = row
	}
	currentCycles := map[string]bool{}
	switch cs := current["cycles"].(type) {
	case []string:
		for _, c := range cs {
			currentCycles[c] = true
		}
	case []any:
		for _, c := range cs {
			if s, ok := c.(string); ok {
				currentCycles[s] = true
			}
		}
	}
	updates := make([]map[string]any, 0)
	for _, raw := range current["incidents"].([]any) {
		row := raw.(map[string]any)
		key := row["key"].(string)
		prior, exists := old[key]
		delete(old, key)
		status := "new"
		if exists {
			if row["fingerprint"].(string) == prior["fingerprint"].(string) {
				status = "unchanged"
			} else {
				status = "changed"
			}
		}
		updates = append(updates, map[string]any{
			"key":                 key,
			"change":              status,
			"resolution_verified": false,
		})
	}
	for key, row := range old {
		status := "outside_window"
		if currentCycles[row["cycle"].(string)] {
			status = "no_longer_observed_unverified"
		}
		updates = append(updates, map[string]any{
			"key":                 key,
			"change":              status,
			"resolution_verified": false,
		})
	}
	sort.Slice(updates, func(i, j int) bool {
		return updates[i]["key"].(string) < updates[j]["key"].(string)
	})
	return updates, nil
}

func scheduleFetchJobs(report map[string]any) (map[string]map[string]any, error) {
	var runs []map[string]any
	for _, c := range report["cycles"].([]any) {
		for _, r := range c.(map[string]any)["runs"].([]any) {
			rm := r.(map[string]any)
			if rm["status"].(string) == "completed" {
				runs = append(runs, rm)
			}
		}
	}
	if len(runs) > scheduleMaxCompletedRuns {
		return nil, fmt.Errorf("completed run budget exceeded")
	}
	result := map[string]map[string]any{}
	for _, run := range runs {
		rid := run["id"].(int64)
		att := run["attempt"].(int64)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		endpoint := fmt.Sprintf("repos/%s/actions/runs/%d/attempts/%d/jobs?per_page=100", scheduleRepository, rid, att)
		raw, err := exec.CommandContext(ctx, "gh", "api", "--method", "GET", endpoint).Output()
		cancel()
		if err != nil {
			return nil, err
		}
		if len(raw) > 8*1024*1024 {
			return nil, fmt.Errorf("job response exceeds limit")
		}
		val, err := ScheduleDecodeJSON(raw)
		if err != nil {
			return nil, err
		}
		payload, ok := val.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid job inventory")
		}
		if _, err := scheduleJobObservation(run, payload); err != nil {
			return nil, err
		}
		if diags, err := scheduleFetchDiagnostics(run); err == nil && len(diags) > 0 {
			diagAny := make([]any, 0, len(diags))
			for _, d := range diags {
				diagAny = append(diagAny, d)
			}
			payload["input_diagnostics"] = diagAny
		}
		result[strconv.FormatInt(rid, 10)] = payload
	}
	return result, nil
}

func scheduleReadJSONFile(path string, limit int64) (map[string]any, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("invalid snapshot file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	val, err := ScheduleDecodeJSON(raw)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid snapshot file")
	}
	return m, nil
}

func scheduleWriteExclusiveJSON(path string, value any) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}

func ScheduleWatchdogCommand(args []string) error {
	fs := flag.NewFlagSet("schedule-watchdog", flag.ContinueOnError)
	nowStr := fs.String("now", "", "UTC ISO timestamp")
	output := fs.String("output", "", "output JSON path")
	summary := fs.String("summary", "", "optional markdown summary path to append")
	// Support positional inventory before or after flags.
	var invPath string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
			if i+1 < len(args) && !strings.Contains(args[i], "=") {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if invPath == "" {
			invPath = args[i]
		} else {
			return fmt.Errorf("usage: geosite-delta schedule-watchdog INVENTORY --now TS --output FILE [--summary FILE]")
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if invPath == "" || *nowStr == "" || *output == "" {
		return fmt.Errorf("usage: geosite-delta schedule-watchdog INVENTORY --now TS --output FILE [--summary FILE]")
	}
	inv, err := scheduleReadJSONFile(invPath, 4*1024*1024)
	if err != nil {
		return err
	}
	now, err := scheduleParseUTC(*nowStr)
	if err != nil {
		return err
	}
	report, err := scheduleObserve(inv, now)
	if err != nil {
		return err
	}
	if err := scheduleWriteExclusiveJSON(*output, report); err != nil {
		return err
	}
	var sumBuf strings.Builder
	if *summary != "" {
		sumBuf.WriteString("### Schedule observations (UTC creation date)\n")
		sumBuf.WriteString("| Date | Observation | Alerts |\n")
		sumBuf.WriteString("|---|---|---|\n")
	}
	for _, c := range report["cycles"].([]any) {
		cm := c.(map[string]any)
		alerts := cm["alerts"].([]string)
		fmt.Printf("SCHEDULE_WATCHDOG %s %s alerts=%s\n", cm["cycle"].(string), cm["observation"].(string), strings.Join(alerts, ","))
		if *summary != "" {
			label := "none"
			if len(alerts) > 0 {
				label = strings.Join(alerts, ", ")
				fmt.Printf("::warning::%s: %s\n", cm["cycle"].(string), label)
			}
			fmt.Fprintf(&sumBuf, "| %s | %s | %s |\n", cm["cycle"].(string), cm["observation"].(string), label)
		}
	}
	if *summary != "" {
		sumBuf.WriteString("\nActions success is not delivery verification. No recovery dispatched.\n")
		f, err := os.OpenFile(*summary, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(sumBuf.String())
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func ScheduleIncidentsCommand(args []string) error {
	fs := flag.NewFlagSet("schedule-incidents", flag.ContinueOnError)
	nowStr := fs.String("now", "", "UTC ISO timestamp")
	output := fs.String("output", "", "output JSON path")
	previous := fs.String("previous", "", "optional prior incident snapshot")
	jobsPath := fs.String("jobs", "", "offline jobs JSON path")
	fetchJobsFlag := fs.Bool("fetch-jobs", false, "fetch jobs via gh api")
	summary := fs.String("summary", "", "optional markdown summary path to append")
	var invPath string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if a != "--fetch-jobs" && a != "-fetch-jobs" && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if invPath == "" {
			invPath = a
		} else {
			return fmt.Errorf("usage: geosite-delta schedule-incidents INVENTORY --now TS --output FILE (--jobs FILE | --fetch-jobs)")
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if invPath == "" || *nowStr == "" || *output == "" || ((*jobsPath == "") == !*fetchJobsFlag) {
		return fmt.Errorf("usage: geosite-delta schedule-incidents INVENTORY --now TS --output FILE (--jobs FILE | --fetch-jobs)")
	}
	inv, err := scheduleReadJSONFile(invPath, 4*1024*1024)
	if err != nil {
		return err
	}
	now, err := scheduleParseUTC(*nowStr)
	if err != nil {
		return err
	}
	report, err := scheduleObserve(inv, now)
	if err != nil {
		return err
	}
	var jobPayloads map[string]map[string]any
	if *fetchJobsFlag {
		jobPayloads, err = scheduleFetchJobs(report)
		if err != nil {
			return err
		}
	} else {
		rawMap, err := scheduleReadJSONFile(*jobsPath, 48*1024*1024)
		if err != nil {
			return err
		}
		jobPayloads = make(map[string]map[string]any, len(rawMap))
		for k, v := range rawMap {
			m, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid job inventory")
			}
			jobPayloads[k] = m
		}
	}
	result, err := scheduleProposals(report, jobPayloads)
	if err != nil {
		return err
	}
	if *previous != "" {
		prev, err := scheduleReadJSONFile(*previous, 8*1024*1024)
		if err != nil {
			return err
		}
		comp, err := scheduleCompare(prev, result)
		if err != nil {
			return err
		}
		result["comparison"] = comp
	}
	if err := scheduleWriteExclusiveJSON(*output, result); err != nil {
		return err
	}
	incCount := len(result["incidents"].([]any))
	obsList := result["job_observations"].([]any)
	fmt.Printf("SCHEDULE_INCIDENTS incidents=%d completed_runs=%d resolution_verified=false\n", incCount, len(obsList))
	if *summary != "" {
		var sb strings.Builder
		fmt.Fprintf(&sb, "\nStable incident candidates: %d. No automatic resolution.\n", incCount)
		sb.WriteString("| Run | Attempt | Observed kind | Recovery job | Build job | Publish job | Delivery job | Failed jobs |\n")
		sb.WriteString("|---|---:|---|---|---|---|---|---:|\n")
		for _, o := range obsList {
			row := o.(map[string]any)
			fmt.Fprintf(&sb, "| %d | %d | %s | %s | %s | %s | %s | %d |\n",
				row["run_id"].(int64), row["attempt"].(int64), row["run_kind"].(string),
				row["recovery"].(string), row["build"].(string), row["publish"].(string),
				row["delivery"].(string), len(row["failed_jobs"].([]any)))
		}
		f, err := os.OpenFile(*summary, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(sb.String())
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
