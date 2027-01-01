package observability

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testWatchdogNow = time.Date(2026, 12, 9, 13, 47, 0, 0, time.UTC)

func makeTestScheduleRun(id int64, day, hour int, attempt int64, status string, conclusion any) map[string]any {
	created := fmt.Sprintf("2026-12-%02dT%02d:24:04Z", day, hour)
	return map[string]any{
		"id":             id,
		"workflow_id":    scheduleWorkflowID,
		"path":           scheduleWorkflowPath,
		"event":          "schedule",
		"head_branch":    "main",
		"head_sha":       strings.Repeat("a", 40),
		"run_attempt":    attempt,
		"created_at":     created,
		"run_started_at": created,
		"updated_at":     fmt.Sprintf("2026-12-%02dT%02d:30:11Z", day, hour),
		"status":         status,
		"conclusion":     conclusion,
	}
}

func makeTestInventory(runs ...map[string]any) map[string]any {
	list := make([]any, 0, len(runs))
	for _, r := range runs {
		list = append(list, r)
	}
	return map[string]any{"total_count": len(runs), "workflow_runs": list}
}

func makeTestScheduleJob(r map[string]any, id int64, name, conclusion string) map[string]any {
	return map[string]any{
		"id":          id,
		"run_id":      r["id"],
		"run_attempt": r["run_attempt"],
		"head_sha":    r["head_sha"],
		"name":        name,
		"status":      "completed",
		"conclusion":  conclusion,
	}
}

func makeTestJobPayload(jobs ...map[string]any) map[string]any {
	list := make([]any, 0, len(jobs))
	for _, j := range jobs {
		list = append(list, j)
	}
	return map[string]any{"total_count": len(jobs), "jobs": list}
}

func TestScheduleWatchdogHistoryAndThresholds(t *testing.T) {
	inv := makeTestInventory(
		makeTestScheduleRun(48268629337, 9, 1, 1, "completed", "success"),
		makeTestScheduleRun(48030688359, 8, 1, 1, "completed", "success"),
		makeTestScheduleRun(47759479739, 7, 1, 1, "completed", "failure"),
	)
	report, err := scheduleObserve(inv, testWatchdogNow)
	if err != nil {
		t.Fatal(err)
	}
	cycles := report["cycles"].([]any)
	gotObs := []string{
		cycles[0].(map[string]any)["observation"].(string),
		cycles[1].(map[string]any)["observation"].(string),
		cycles[2].(map[string]any)["observation"].(string),
	}
	wantObs := []string{"run_failure", "run_success", "run_success"}
	if !reflect.DeepEqual(gotObs, wantObs) {
		t.Fatalf("got %v want %v", gotObs, wantObs)
	}
	lastCycle := cycles[2].(map[string]any)
	lastRun := lastCycle["runs"].([]any)[0].(map[string]any)
	if lastRun["creation_delay_seconds"].(int64) != 424 {
		t.Fatalf("delay=%v", lastRun["creation_delay_seconds"])
	}
	if lastRun["elapsed_seconds"].(int64) != 367 {
		t.Fatalf("elapsed=%v", lastRun["elapsed_seconds"])
	}
	if !reflect.DeepEqual(lastCycle["alerts"], []string{}) {
		t.Fatalf("alerts=%v", lastCycle["alerts"])
	}
	if report["authorization"] != false || report["delivery_verified"] != false {
		t.Fatalf("unexpected authority flags")
	}

	// Missing after grace and other workflow ignored.
	other := makeTestScheduleRun(1, 9, 9, 1, "completed", "success")
	other["workflow_id"] = int64(123)
	other["path"] = ".github/workflows/watchdog.yml"
	rep2, err := scheduleObserve(makeTestInventory(other), testWatchdogNow)
	if err != nil {
		t.Fatal(err)
	}
	last2 := rep2["cycles"].([]any)[2].(map[string]any)
	if last2["observation"] != "not_observed" || !reflect.DeepEqual(last2["alerts"], []string{"no_schedule_run_observed"}) {
		t.Fatalf("unexpected missing observation: %v", last2)
	}
	early := time.Date(2026, 12, 9, 11, 59, 0, 0, time.UTC)
	repEarly, err := scheduleObserve(makeTestInventory(), early)
	if err != nil {
		t.Fatal(err)
	}
	if repEarly["cycles"].([]any)[2].(map[string]any)["observation"] != "within_grace" {
		t.Fatalf("expected within_grace")
	}

	// Exact grace & late thresholds.
	repExact, err := scheduleObserve(makeTestInventory(), time.Date(2026, 12, 9, 13, 17, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if repExact["cycles"].([]any)[2].(map[string]any)["observation"] != "not_observed" {
		t.Fatalf("expected not_observed at the grace boundary")
	}
	rEarly := makeTestScheduleRun(1, 9, 1, 1, "completed", "success")
	repE, err := scheduleObserve(makeTestInventory(rEarly), testWatchdogNow)
	if err != nil || repE["cycles"].([]any)[2].(map[string]any)["runs"].([]any)[0].(map[string]any)["late"] != false {
		t.Fatalf("expected not late")
	}
	rLate := makeTestScheduleRun(1, 9, 4, 1, "completed", "success")
	repL, err := scheduleObserve(makeTestInventory(rLate), testWatchdogNow)
	if err != nil || repL["cycles"].([]any)[2].(map[string]any)["runs"].([]any)[0].(map[string]any)["late"] != true {
		t.Fatalf("expected late")
	}
}

func TestScheduleWatchdogAttributesPastMidnightToPreviousSlot(t *testing.T) {
	run := makeTestScheduleRun(50000000001, 10, 0, 1, "completed", "success")
	run["created_at"] = "2026-12-10T00:05:00Z"
	run["run_started_at"] = "2026-12-10T00:05:10Z"
	run["updated_at"] = "2026-12-10T00:08:00Z"
	now := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	got, err := scheduleInspectRun(run, now, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if got["creation_delay_seconds"].(int64) != int64((22*time.Hour + 48*time.Minute).Seconds()) {
		t.Fatalf("creation delay=%v", got["creation_delay_seconds"])
	}
}

func TestScheduleObserveGroupsPastMidnightRunIntoPreviousSlot(t *testing.T) {
	lateRun := makeTestScheduleRun(50000000001, 10, 0, 1, "completed", "success")
	lateRun["created_at"] = "2026-12-10T00:05:00Z"
	lateRun["run_started_at"] = "2026-12-10T00:05:10Z"
	lateRun["updated_at"] = "2026-12-10T00:08:00Z"
	normalRun := makeTestScheduleRun(50000000002, 10, 1, 1, "completed", "success")
	normalRun["created_at"] = "2026-12-10T01:20:00Z"
	normalRun["run_started_at"] = "2026-12-10T01:20:10Z"
	normalRun["updated_at"] = "2026-12-10T01:30:00Z"

	now := time.Date(2026, 12, 10, 13, 47, 0, 0, time.UTC)
	report, err := scheduleObserve(makeTestInventory(lateRun, normalRun), now)
	if err != nil {
		t.Fatal(err)
	}
	cycles := report["cycles"].([]any)
	byDay := make(map[string]map[string]any, len(cycles))
	for _, raw := range cycles {
		cycle := raw.(map[string]any)
		byDay[cycle["cycle"].(string)] = cycle
	}

	previous := byDay["2026-12-09"]
	if previous == nil || previous["observation"] != "run_success" {
		t.Fatalf("previous-day cycle did not receive past-midnight run: %v", previous)
	}
	for _, alert := range previous["alerts"].([]string) {
		if alert == "no_schedule_run_observed" {
			t.Fatalf("previous-day cycle reported missing run: %v", previous["alerts"])
		}
	}
	previousRuns := previous["runs"].([]any)
	if len(previousRuns) != 1 || previousRuns[0].(map[string]any)["id"] != int64(50000000001) {
		t.Fatalf("previous-day runs=%v", previousRuns)
	}

	current := byDay["2026-12-10"]
	if current == nil || current["observation"] != "run_success" {
		t.Fatalf("current-day cycle did not receive its own run: %v", current)
	}
	for _, alert := range current["alerts"].([]string) {
		if alert == "multiple_distinct_schedule_runs" {
			t.Fatalf("current-day cycle reported multiple runs: %v", current["alerts"])
		}
	}
	currentRuns := current["runs"].([]any)
	if len(currentRuns) != 1 || currentRuns[0].(map[string]any)["id"] != int64(50000000002) {
		t.Fatalf("current-day runs=%v", currentRuns)
	}
}

func TestScheduleWatchdogValidationAndOverdue(t *testing.T) {
	for _, tc := range []struct{ status, want string }{
		{"queued", "queued_overdue"},
		{"in_progress", "active_overdue"},
		{"waiting", "queued_overdue"},
	} {
		rep, err := scheduleObserve(makeTestInventory(makeTestScheduleRun(1, 9, 9, 1, tc.status, nil)), testWatchdogNow)
		if err != nil {
			t.Fatal(err)
		}
		got := rep["cycles"].([]any)[2].(map[string]any)["observation"].(string)
		if got != tc.want {
			t.Fatalf("status=%s got=%s want=%s", tc.status, got, tc.want)
		}
	}
	// Duplicate run ID rejected.
	one := makeTestScheduleRun(1, 9, 9, 3, "completed", "success")
	if _, err := scheduleObserve(makeTestInventory(one, one), testWatchdogNow); err == nil {
		t.Fatalf("expected duplicate run error")
	}
	// Incomplete inventory rejected.
	bad := makeTestInventory(one)
	bad["total_count"] = 2
	if _, err := scheduleObserve(bad, testWatchdogNow); err == nil {
		t.Fatalf("expected incomplete inventory error")
	}
	// Invalid mutations rejected.
	mutations := []map[string]any{
		{"event": "push"},
		{"head_branch": "dev"},
		{"workflow_id": int64(99)},
		{"path": "wrong.yml"},
		{"head_sha": "not-a-sha"},
		{"status": "unknown"},
		{"conclusion": nil},
		{"run_attempt": true},
		{"updated_at": "2026-12-10T00:00:00Z"},
	}
	for _, m := range mutations {
		r := makeTestScheduleRun(1, 9, 9, 1, "completed", "success")
		for k, v := range m {
			r[k] = v
		}
		if _, err := scheduleObserve(makeTestInventory(r), testWatchdogNow); err == nil {
			t.Fatalf("expected mutation %v to fail", m)
		}
	}
	outsideWindow := makeTestScheduleRun(2, 6, 9, 1, "completed", "success")
	outsideReport, err := scheduleObserve(makeTestInventory(outsideWindow), testWatchdogNow)
	if err != nil {
		t.Fatalf("run attributed before firstDay should be ignored: %v", err)
	}
	for _, rawCycle := range outsideReport["cycles"].([]any) {
		if runs := rawCycle.(map[string]any)["runs"].([]any); len(runs) != 0 {
			t.Fatalf("outside-window run was included in cycle: %v", runs)
		}
	}
}

func TestScheduleIncidentsProposalsCompareAndFixture(t *testing.T) {
	// Historical fixture test.
	raw, err := os.ReadFile(filepath.Join(filepath.Join("..", ".."), "tests", "fixtures", "schedule-incidents-2026-12-09.json"))
	if err != nil {
		t.Fatal(err)
	}
	val, err := ScheduleDecodeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	fixture := val.(map[string]any)
	now, err := scheduleParseUTC(fixture["now"].(string))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := scheduleObserve(fixture["inventory"].(map[string]any), now)
	if err != nil {
		t.Fatal(err)
	}
	jobsMap := map[string]map[string]any{}
	for k, v := range fixture["jobs"].(map[string]any) {
		jobsMap[k] = v.(map[string]any)
	}
	res, err := scheduleProposals(obs, jobsMap)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]map[string]any{}
	for _, o := range res["job_observations"].([]any) {
		om := o.(map[string]any)
		byID[om["run_id"].(int64)] = om
	}
	if len(byID) != 3 {
		t.Fatalf("expected 3 job observations, got %d", len(byID))
	}
	if byID[48268629337]["delivery"] != "skipped" || byID[48030688359]["delivery"] != "success" || byID[48030688359]["delivery_verified"] != false {
		t.Fatalf("unexpected historical observations: %v", byID)
	}
	if byID[48268629337]["cycle"] != "2026-12-09" || byID[48030688359]["cycle"] != "2026-12-08" {
		t.Fatalf("unexpected job_observation cycles: %v %v", byID[48268629337]["cycle"], byID[48030688359]["cycle"])
	}
	if len(byID[47759479739]["failed_jobs"].([]any)) != 2 || len(res["incidents"].([]any)) != 4 {
		t.Fatalf("unexpected failed jobs or incident count")
	}

	// Compare across attempts & tamper detection.
	r1 := makeTestScheduleRun(10, 9, 9, 1, "completed", "failure")
	obs1, _ := scheduleObserve(makeTestInventory(r1), testWatchdogNow)
	oldRep, err := scheduleProposals(obs1, map[string]map[string]any{"10": makeTestJobPayload(makeTestScheduleJob(r1, 1, "build", "failure"))})
	if err != nil {
		t.Fatal(err)
	}
	r2 := makeTestScheduleRun(10, 9, 9, 2, "completed", "failure")
	obs2, _ := scheduleObserve(makeTestInventory(r2), testWatchdogNow)
	newRep, err := scheduleProposals(obs2, map[string]map[string]any{"10": makeTestJobPayload(makeTestScheduleJob(r2, 2, "build", "failure"))})
	if err != nil {
		t.Fatal(err)
	}
	changes, err := scheduleCompare(oldRep, newRep)
	if err != nil {
		t.Fatal(err)
	}
	gotChanges := make([]string, 0, len(changes))
	for _, c := range changes {
		gotChanges = append(gotChanges, c["change"].(string))
	}
	sort.Strings(gotChanges)
	if !reflect.DeepEqual(gotChanges, []string{"changed", "unchanged", "unchanged", "unchanged"}) {
		t.Fatalf("changes=%v", gotChanges)
	}

	// Tampered fingerprint rejected.
	rawOld, _ := json.Marshal(oldRep)
	var tampered any
	tampered, _ = ScheduleDecodeJSON(rawOld)
	tm := tampered.(map[string]any)
	tm["incidents"].([]any)[0].(map[string]any)["fingerprint"] = strings.Repeat("f", 64)
	if _, err := scheduleCompare(tm, oldRep); err == nil {
		t.Fatalf("expected tampered prior snapshot to fail")
	}

	// Diagnostic zip validation.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("geosite-input-diagnostics.jsonl")
	line := `{"expected_digest":"` + strings.Repeat("b", 64) + `","failure_reason":"network_failure","fetch_method":"live_upstream","mode":"live","revision":"` + strings.Repeat("a", 40) + `","schema":1,"source":"runetfreedom"}` + "\n"
	_, _ = w.Write([]byte(line))
	_ = zw.Close()
	zbytes := zbuf.Bytes()
	zsum := sha256.Sum256(zbytes)
	asset := map[string]any{
		"digest":        "sha256:" + hex.EncodeToString(zsum[:]),
		"size_in_bytes": int64(len(zbytes)),
		"workflow_run":  map[string]any{"id": int64(10), "head_sha": strings.Repeat("a", 40)},
	}
	runObj := obs1["cycles"].([]any)[2].(map[string]any)["runs"].([]any)[0].(map[string]any)
	diags, err := scheduleReadDiagnosticZip(zbytes, asset, runObj, "geosite-input-diagnostics.jsonl", map[string]bool{"live": true})
	if err != nil || len(diags) != 1 {
		t.Fatalf("diags=%v err=%v", diags, err)
	}
	// Wrong digest rejected.
	asset["digest"] = "sha256:" + strings.Repeat("0", 64)
	if _, err := scheduleReadDiagnosticZip(zbytes, asset, runObj, "geosite-input-diagnostics.jsonl", map[string]bool{"live": true}); err == nil {
		t.Fatalf("expected bad zip digest to fail")
	}
}

func TestScheduleCLIAndSummary(t *testing.T) {
	tmp := t.TempDir()
	invPath := filepath.Join(tmp, "inv.json")
	jobsPath := filepath.Join(tmp, "jobs.json")
	outWatch := filepath.Join(tmp, "watch.json")
	outInc := filepath.Join(tmp, "inc.json")
	summaryPath := filepath.Join(tmp, "summary.md")

	r := makeTestScheduleRun(100, 9, 9, 1, "completed", "success")
	bInv, _ := json.Marshal(makeTestInventory(r))
	if err := os.WriteFile(invPath, bInv, 0644); err != nil {
		t.Fatal(err)
	}
	bJobs, _ := json.Marshal(map[string]any{
		strconv.FormatInt(100, 10): makeTestJobPayload(makeTestScheduleJob(r, 1, "build", "success")),
	})
	if err := os.WriteFile(jobsPath, bJobs, 0644); err != nil {
		t.Fatal(err)
	}
	if err := ScheduleWatchdogCommand([]string{invPath, "--now", "2026-12-09T13:47:00Z", "--output", outWatch, "--summary", summaryPath}); err != nil {
		t.Fatal(err)
	}
	if err := ScheduleIncidentsCommand([]string{invPath, "--now", "2026-12-09T13:47:00Z", "--jobs", jobsPath, "--output", outInc, "--summary", summaryPath}); err != nil {
		t.Fatal(err)
	}
	sumRaw, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := string(sumRaw)
	for _, want := range []string{"### Schedule observations", "Stable incident candidates:", "| 100 | 1 | build_completed_observed |"} {
		if !strings.Contains(sum, want) {
			t.Fatalf("summary missing %q:\n%s", want, sum)
		}
	}
}
