package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
)

const (
	vpnBatchPolicy      = "balanced-contiguous-v1"
	vpnDefaultBatchSize = 20
)

func vpnPipelineBatchCount(targetCount int) int {
	if targetCount <= 0 {
		return 0
	}
	return (targetCount + vpnDefaultBatchSize - 1) / vpnDefaultBatchSize
}

var vpnBatchFileRe = regexp.MustCompile(`^batch-([0-9]{3})\.tsv$`)

func vpnManualFullEnv() bool {
	return os.Getenv("GITHUB_EVENT_NAME") == "workflow_dispatch" &&
		os.Getenv("GITHUB_REF") == "refs/heads/main" &&
		os.Getenv("FULL_WEEKLY_RUN") == "true"
}

func vpnWeeklyContextEnv() bool {
	return os.Getenv("GITHUB_REF") == "refs/heads/main" &&
		(os.Getenv("GITHUB_EVENT_NAME") == "schedule" || vpnManualFullEnv())
}

func vpnSortedUnique(values []string) []string {
	set := map[string]bool{}
	for _, v := range values {
		if v != "" {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func vpnMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func vpnStringValues(v any) []string {
	switch rows := v.(type) {
	case []string:
		return append([]string(nil), rows...)
	case []any:
		out := make([]string, 0, len(rows))
		for _, row := range rows {
			if s, ok := row.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
func vpnAdmissionRowKeys(m map[string]vpnAdmissionRow) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func vpnFilterRetiredQueue(queue map[string]vpnAdmissionRow, names []string) {
	for _, host := range names {
		delete(queue, host)
	}
}
func vpnApplyFinalizeManifest(manifest map[string]any, result vpnFinalizeResult) {
	manifest["deferred_candidates"] = result.Schedule.Deferred
	manifest["scheduler_seen"] = result.Seen
	manifest["scheduler_first_observation"] = result.FirstPending
	manifest["discovery_cohort"] = result.Discovery
	lanes := map[string]int{}
	for lane, rows := range result.Schedule.Lanes {
		lanes[strconv.Itoa(lane)] = len(rows)
	}
	manifest["scheduler_lanes"] = lanes
	manifest["deferred_queue_age_days"] = result.Schedule.DeferredAgeDays
	manifest["deferred_queue_age_missing"] = result.Schedule.DeferredAgeMissing
}

func vpnMergeQueueProvenance(old, incoming vpnAdmissionRow) vpnAdmissionRow {
	out := vpnAdmissionRow{}
	for k, v := range old {
		out[k] = v
	}
	for k, v := range incoming {
		if k != "reasons" && k != "signals" && k != "seeds" && k != "matched_core_asns" && k != "evidence" && k != "first_seen_at" && k != "first_seen_quality" && k != "first_source" && k != "last_seen_at" {
			out[k] = v
		}
	}
	for _, key := range []string{"reasons", "signals", "seeds", "matched_core_asns"} {
		if key == "matched_core_asns" && old[key] == nil && incoming[key] == nil {
			continue
		}
		vals := []string{}
		for _, src := range []vpnAdmissionRow{old, incoming} {
			vals = append(vals, vpnStringValues(src[key])...)
		}
		out[key] = vpnSortedUnique(vals)
	}
	oldEvidence, newEvidence := vpnAdmissionString(old["evidence"]), vpnAdmissionString(incoming["evidence"])
	if oldEvidence != "" || newEvidence != "" {
		evidence := oldEvidence
		if evidence == "" {
			evidence = newEvidence
		} else if newEvidence != "" && newEvidence != evidence && !strings.HasSuffix(evidence, "; "+newEvidence) && !strings.HasPrefix(evidence, newEvidence+"; ") && !strings.Contains(evidence, "; "+newEvidence+"; ") {
			evidence += "; " + newEvidence
		}
		runes := []rune(evidence)
		if len(runes) > 2048 {
			evidence = string(runes[:2048])
		}
		out["evidence"] = evidence
	}
	firstAt := vpnAdmissionString(old["first_seen_at"])
	firstSrc := vpnAdmissionString(old["first_source"])
	quality := vpnAdmissionString(old["first_seen_quality"])
	if firstAt == "" || (vpnAdmissionString(incoming["first_seen_at"]) != "" && vpnAdmissionString(incoming["first_seen_at"]) < firstAt) {
		firstAt = vpnAdmissionString(incoming["first_seen_at"])
		firstSrc = vpnAdmissionString(incoming["first_source"])
		quality = vpnAdmissionString(incoming["first_seen_quality"])
	}
	if firstAt != "" {
		out["first_seen_at"] = firstAt
	}
	if firstSrc != "" {
		out["first_source"] = firstSrc
	}
	if quality != "" {
		out["first_seen_quality"] = quality
	}
	lastAt := vpnAdmissionString(old["last_seen_at"])
	if v := vpnAdmissionString(incoming["last_seen_at"]); v > lastAt {
		lastAt = v
	}
	if lastAt != "" {
		out["last_seen_at"] = lastAt
	}
	return out
}

func vpnCycleDateCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta vpn-cycle-date YYYY-MM-DD")
	}
	if !vpnWeeklyContextEnv() {
		return fmt.Errorf("not a trusted weekly context")
	}
	d, err := time.Parse("2006-01-02", args[0])
	if err != nil {
		return fmt.Errorf("invalid cycle date: %w", err)
	}
	fmt.Println(d.Format("2006-01-02"))
	return nil
}

func vpnPartitionCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta vpn-partition BATCH.TSV")
	}
	batchPath := args[0]
	base := filepath.Base(batchPath)
	m := vpnBatchFileRe.FindStringSubmatch(base)
	if len(m) != 2 {
		return fmt.Errorf("invalid batch filename")
	}
	index, err := strconv.Atoi(m[1])
	if err != nil {
		return fmt.Errorf("invalid batch index")
	}
	manifestRaw, err := os.ReadFile(filepath.Join(filepath.Dir(batchPath), "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		Targets     []vpnTarget `json:"targets"`
		BatchPolicy string      `json:"batch_policy"`
		BatchCount  int         `json:"batch_count"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return err
	}
	if manifest.BatchPolicy != vpnBatchPolicy {
		return fmt.Errorf("invalid effective partition")
	}
	batches, err := vpnBalancedBatches(manifest.Targets, manifest.BatchCount)
	if err != nil || index < 0 || index >= len(batches) {
		return fmt.Errorf("invalid effective partition")
	}
	tsvRaw, err := os.ReadFile(batchPath)
	if err != nil {
		return err
	}
	if err := vpnEvidenceTSV(tsvRaw, batches[index]); err != nil {
		return fmt.Errorf("batch TSV differs from effective manifest: %w", err)
	}
	fmt.Printf("VPN batch %d: verified %d exact targets\n", index, len(batches[index]))
	return nil
}

func vpnJSONLLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func vpnShardOpCounts(shardDir string, manifest map[string]any) any {
	var found []string
	_ = filepath.WalkDir(shardDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "pipeline-operation-counts.jsonl" {
			found = append(found, path)
		}
		return nil
	})
	if len(found) != 1 {
		return nil
	}
	info, err := os.Stat(found[0])
	if err != nil || info.Size() > 1048576 {
		return nil
	}
	raw, err := os.ReadFile(found[0])
	if err != nil {
		return nil
	}
	lines := vpnJSONLLines(string(raw))
	if len(lines) < 2 {
		return nil
	}
	var events []map[string]any
	for _, line := range lines {
		v, err := scheduleDecodeJSON([]byte(line))
		if err != nil {
			return nil
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		events = append(events, m)
	}
	begin := events[0]
	end := events[len(events)-1]
	if begin["event"] != "begin" || end["event"] != "end" || len(end) != 1 {
		return nil
	}
	for _, k := range []string{"source_run", "source_sha", "source_attempt"} {
		if fmt.Sprint(begin[k]) != fmt.Sprint(manifest[k]) {
			return nil
		}
	}
	active := map[string]bool{}
	seen := map[string]bool{}
	var reports []any
	for _, row := range events[1 : len(events)-1] {
		ident := fmt.Sprint(row["id"])
		switch row["event"] {
		case "start":
			if seen[ident] {
				return nil
			}
			active[ident] = true
			seen[ident] = true
		case "finish":
			if !active[ident] {
				return nil
			}
			delete(active, ident)
			reports = append(reports, row["operation_counts"])
		default:
			return nil
		}
	}
	if len(active) > 0 || len(reports) == 0 {
		return nil
	}
	return telemetryCombine(reports)
}

type vpnDirectCorroboratorFunc func(ctx context.Context, host, expectedCategory string, reg *parkingRegistry) map[string]any

func vpnCollectRun(planDir, resultsDir string, requireCurrent, strictAllShards bool) (map[string]any, error) {
	return vpnCollectRunWithCorroborator(planDir, resultsDir, requireCurrent, strictAllShards, defaultDirectParkingCorroborator)
}

func vpnShardAllowsSingleExit(shardDir string, binding vpnEvidenceBinding, strict bool) bool {
	var summaryPaths []string
	_ = filepath.WalkDir(shardDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Name() == "geosite-vpnobratno-summary.json" {
			summaryPaths = append(summaryPaths, path)
		}
		return nil
	})
	if len(summaryPaths) != 1 {
		return false
	}
	fi, err := os.Lstat(summaryPaths[0])
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1024*1024 {
		return false
	}
	raw, err := os.ReadFile(summaryPaths[0])
	if err != nil {
		return false
	}
	v, err := scheduleDecodeJSON(raw)
	if err != nil {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if m["quorum_mode"] != "single_ru_asn" || m["upstream_state"] != "COMPLETE" || m["quorum_reason"] != "candidate_pool_exhausted" {
		return false
	}
	if strict {
		bi, biOK := scheduleJSONInt64(m["batch_index"])
		if !biOK || int(bi) != binding.Batch || m["plan_sha256"] != binding.PlanSHA || m["batch_sha256"] != binding.BatchSHA {
			return false
		}
	}
	return true
}

func vpnCollectRunWithCorroborator(planDir, resultsDir string, requireCurrent, strictAllShards bool, corroborator vpnDirectCorroboratorFunc) (map[string]any, error) {
	manifestRaw, err := os.ReadFile(filepath.Join(planDir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	mVal, err := scheduleDecodeJSON(manifestRaw)
	if err != nil {
		return nil, err
	}
	manifest, ok := mVal.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid manifest")
	}
	_, hasContract := manifest["evidence_contract"]
	strict := requireCurrent || hasContract
	var verifiedPlan vpnEvidencePlan
	if strict {
		verifiedPlan, err = vpnReadEvidencePlan(planDir, requireCurrent)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(manifestRaw)
		if verifiedPlan.SHA != hex.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("effective manifest changed during verification")
		}
	}
	registry, err := readParkingRegistry("data/parking-fingerprints.json")
	if err != nil {
		return nil, err
	}
	targetsRaw, _ := manifest["targets"].([]any)
	expected := map[string]map[string]any{}
	for _, t := range targetsRaw {
		tm, ok := t.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid target")
		}
		h, _ := tm["host"].(string)
		if expected[h] != nil {
			return nil, fmt.Errorf("duplicate target")
		}
		expected[h] = tm
	}
	evidence := map[string]map[string]map[string]any{}
	for h := range expected {
		evidence[h] = map[string]map[string]any{}
	}
	errorsList := []string{}
	partition := map[string]bool{}
	incompleteShards := []map[string]any{}
	omitted := map[string]bool{}
	hostQuorumMode := map[string]string{}
	redirectRules := map[string]any{}
	if strict {
		doms := make([]any, len(verifiedPlan.RedirectRules["domain"]))
		for idx, h := range verifiedPlan.RedirectRules["domain"] {
			doms[idx] = h
		}
		sufs := make([]any, len(verifiedPlan.RedirectRules["domain_suffix"]))
		for idx, h := range verifiedPlan.RedirectRules["domain_suffix"] {
			sufs[idx] = h
		}
		redirectRules = map[string]any{
			"domain":        doms,
			"domain_suffix": sufs,
		}
	}
	batchCount64, _ := scheduleJSONInt64(manifest["batch_count"])
	batchCount := int(batchCount64)
	flatBatch := -1
	if strict {
		if entries, err := os.ReadDir(resultsDir); err == nil {
			allowed := map[string]bool{}
			for i := 0; i < batchCount; i++ {
				allowed[fmt.Sprintf("weekly-vpn-shard-%d", i)] = true
			}
			badEntry := false
			for _, e := range entries {
				if !allowed[e.Name()] || !e.IsDir() {
					badEntry = true
					break
				}
			}
			if badEntry {
				allFlat := len(entries) > 0
				for _, e := range entries {
					if (e.Name() != "reports" && e.Name() != "metrics") || !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
						allFlat = false
						break
					}
				}
				if allFlat {
					indices := map[int]bool{}
					var rPaths []string
					_ = filepath.WalkDir(resultsDir, func(path string, d fs.DirEntry, err error) error {
						if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "vpn-exit-") && strings.HasSuffix(d.Name(), ".json") {
							rPaths = append(rPaths, path)
						}
						return nil
					})
					okFlat := len(rPaths) > 0
					for _, rp := range rPaths {
						_, rec, rerr := vpnReceiptRead(rp, registry)
						if rerr != nil {
							okFlat = false
							break
						}
						idx, iok := scheduleJSONInt64(rec["batch_index"])
						if !iok || int(idx) < 0 || int(idx) >= batchCount {
							okFlat = false
							break
						}
						indices[int(idx)] = true
					}
					if okFlat && len(indices) == 1 {
						for idx := range indices {
							flatBatch = idx
						}
					} else {
						errorsList = append(errorsList, "unexpected VPN shard artifact")
					}
				} else {
					errorsList = append(errorsList, "unexpected VPN shard artifact")
				}
			}
		}
	}

	for i := 0; i < batchCount; i++ {
		var batchTargets []vpnTarget
		var batchBinding vpnEvidenceBinding
		if strict {
			batchTargets = verifiedPlan.Batches[i].Rows
			batchBinding = verifiedPlan.Batches[i].Binding
		}
		batchSet := map[string]bool{}
		for _, r := range batchTargets {
			if batchSet[r.Host] || partition[r.Host] {
				return nil, fmt.Errorf("overlapping batches")
			}
			batchSet[r.Host] = true
			partition[r.Host] = true
		}
		errorStart := len(errorsList)
		shardDir := filepath.Join(resultsDir, fmt.Sprintf("weekly-vpn-shard-%d", i))
		if i == flatBatch {
			shardDir = resultsDir
		}
		var obsFiles []string
		var receiptPaths []string
		_ = filepath.WalkDir(shardDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if d.Name() == "vpnobratno-observations.jsonl" {
				obsFiles = append(obsFiles, path)
			} else if strings.HasPrefix(d.Name(), "vpn-exit-") && strings.HasSuffix(d.Name(), ".json") {
				receiptPaths = append(receiptPaths, path)
			}
			return nil
		})
		allowSingleExit := vpnShardAllowsSingleExit(shardDir, batchBinding, strict)
		receipts := map[string]map[string]any{}
		if strict {
			tooFew := strictAllShards && len(receiptPaths) != 2 && !(allowSingleExit && len(receiptPaths) == 1)
			if len(receiptPaths) > 2 || tooFew {
				errorsList = append(errorsList, fmt.Sprintf("batch %d: expected exactly two exit receipt files", i))
			} else {
				for _, rp := range receiptPaths {
					dig, rec, rerr := vpnReceiptRead(rp, registry)
					if rerr != nil {
						errorsList = append(errorsList, fmt.Sprintf("batch %d: %v", i, rerr))
						continue
					}
					if receipts[dig] != nil {
						errorsList = append(errorsList, fmt.Sprintf("batch %d: duplicate exit receipt", i))
						continue
					}
					receipts[dig] = rec
				}
			}
		}
		emptyObs := len(obsFiles) == 0
		if len(obsFiles) == 1 {
			if fi, err := os.Lstat(obsFiles[0]); err == nil && fi.Mode().IsRegular() && fi.Size() == 0 {
				emptyObs = true
			}
		}
		// A failed matrix job can still upload one of its two receipts, or only
		// an empty observations file. With no usable observations and no failed
		// integrity checks, treat the shard as absent and retain the other shards.
		if strict && !strictAllShards && len(receipts) < 2 && len(errorsList) == errorStart && emptyObs {
			hostsSorted := sortedMapKeys(batchSet)
			incTargets := make([]map[string]any, 0, len(hostsSorted))
			for _, h := range hostsSorted {
				incTargets = append(incTargets, map[string]any{
					"host": h, "cohort": expected[h]["cohort"], "type": expected[h]["type"],
				})
				omitted[h] = true
			}
			incompleteShards = append(incompleteShards, map[string]any{"batch_index": i, "targets": incTargets})
			continue
		}
		if len(obsFiles) == 0 {
			errorsList = append(errorsList, fmt.Sprintf("batch %d: missing observations", i))
		} else if strict && len(obsFiles) != 1 {
			errorsList = append(errorsList, fmt.Sprintf("batch %d: multiple observation files", i))
		}

		type candRec struct {
			host string
			asn  string
			rec  map[string]any
		}
		var candidates []candRec
		for _, p := range obsFiles {
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() {
				errorsList = append(errorsList, fmt.Sprintf("batch %d: invalid observation file", i))
				continue
			}
			rawBytes, err := os.ReadFile(p)
			if err != nil {
				errorsList = append(errorsList, fmt.Sprintf("batch %d: %v", i, err))
				continue
			}
			lines := vpnJSONLLines(string(rawBytes))
			parsed := make([]map[string]any, len(lines))
			parseErrs := make([]error, len(lines))
			for idx, line := range lines {
				v, perr := scheduleDecodeJSON([]byte(line))
				if perr != nil {
					parseErrs[idx] = perr
					continue
				}
				rm, ok := v.(map[string]any)
				if !ok {
					parseErrs[idx] = fmt.Errorf("invalid observation row")
					continue
				}
				parsed[idx] = rm
			}
			var envErrs []string
			if strict && len(parsed) > 0 {
				var bt []vpnTarget
				bt = append(bt, batchTargets...)
				ident := map[string]string{
					"source_run":     fmt.Sprint(manifest["source_run"]),
					"source_sha":     fmt.Sprint(manifest["source_sha"]),
					"source_attempt": fmt.Sprint(manifest["source_attempt"]),
					"event":          fmt.Sprint(manifest["event"]),
				}
				envErrs = vpnEnvelopeErrors(vpnEnvelopeRequest{
					Binding:  batchBinding,
					Identity: ident,
					Targets:  bt,
					Records:  parsed,
					Receipts: receipts,
				})
			} else {
				envErrs = make([]string, len(parsed))
			}
			for idx, r := range parsed {
				if parseErrs[idx] != nil {
					errorsList = append(errorsList, fmt.Sprintf("batch %d: %v", i, parseErrs[idx]))
					continue
				}
				if strict && envErrs[idx] != "" {
					errorsList = append(errorsList, fmt.Sprintf("batch %d: %s", i, envErrs[idx]))
					continue
				}
				host, _ := r["host"].(string)
				asn := fmt.Sprint(r["vpn_asn"])
				if r["engine"] == "utls-chrome" {
					obs, ok := r["evidence"].(map[string]any)
					if !ok {
						errorsList = append(errorsList, fmt.Sprintf("batch %d: invalid uTLS evidence", i))
						continue
					}
					cls := vpnClassify(registry.annotate(vpnClassificationInput{Evidence: obs}))
					exitIP, _ := r["vpn_exit_ip"].(string)
					if obs["host"] != host || cls.Verdict != r["verdict"] || r["observed_at"] != obs["observed_at"] || !vpnPublicExit(exitIP) {
						errorsList = append(errorsList, fmt.Sprintf("batch %d: invalid uTLS evidence", i))
						continue
					}
					if rv, _ := obs["redirect_verified"].(bool); rv {
						fu, _ := obs["final_url"].(string)
						u, uerr := url.Parse(fu)
						targetHost := ""
						if uerr == nil {
							targetHost = strings.ToLower(u.Hostname())
						}
						if targetHost == "" || !metricsHostMatchesRules(targetHost, redirectRules) {
							errorsList = append(errorsList, fmt.Sprintf("batch %d: unapproved final redirect target", i))
							continue
						}
					}
					if strict {
						if !vpnCollectTrustValid(obs, r) {
							errorsList = append(errorsList, fmt.Sprintf("batch %d: missing or invalid TLS trust store", i))
							continue
						}
						hops, _ := obs["hops"].([]any)
						var last map[string]any
						if len(hops) > 0 {
							last, _ = hops[len(hops)-1].(map[string]any)
						}
						var wantTLS any
						if tv, _ := last["tls_verified"].(bool); tv {
							wantTLS = json.Number("0")
						}
						wantState := cls.Verdict
						if wantState == "ALIVE_RU" {
							wantState = "available"
						}
						if r["reason"] != cls.Reason ||
							(r["reason_code"] != nil && r["reason_code"] != cls.Code) ||
							fmt.Sprint(r["http"]) != fmt.Sprint(last["http"]) ||
							fmt.Sprint(r["tls_verify_result"]) != fmt.Sprint(wantTLS) ||
							r["state"] != wantState {
							errorsList = append(errorsList, fmt.Sprintf("batch %d: derived evidence fields mismatch", i))
							continue
						}
					}
				}
				candidates = append(candidates, candRec{host: host, asn: asn, rec: r})
			}
		}

		identities := make([]vpnShardRecord, 0, len(candidates))
		for _, c := range candidates {
			ipStr, recSHA := "", ""
			if strict {
				ipStr, _ = c.rec["vpn_exit_ip"].(string)
				recSHA, _ = c.rec["exit_receipt_sha256"].(string)
			}
			identities = append(identities, vpnShardRecord{Host: c.host, ASN: c.asn, IP: ipStr, Receipt: recSHA})
		}
		receiptKeys := make([]string, 0, len(receipts))
		for k := range receipts {
			receiptKeys = append(receiptKeys, k)
		}
		shardRes := reconcileVPNShard(vpnShardRequest{
			Records:         identities,
			Hosts:           sortedMapKeys(batchSet),
			Receipts:        receiptKeys,
			Strict:          strict,
			StrictAll:       strictAllShards,
			AllowSingleExit: allowSingleExit,
			HadErrors:       len(errorsList) != errorStart,
		})
		for _, se := range shardRes.Errors {
			errorsList = append(errorsList, fmt.Sprintf("batch %d: %s", i, se))
		}
		if shardRes.Status == "incomplete" {
			hostsSorted := sortedMapKeys(batchSet)
			incTargets := make([]map[string]any, 0, len(hostsSorted))
			for _, h := range hostsSorted {
				incTargets = append(incTargets, map[string]any{
					"host": h, "cohort": expected[h]["cohort"], "type": expected[h]["type"],
				})
				omitted[h] = true
			}
			incompleteShards = append(incompleteShards, map[string]any{"batch_index": i, "targets": incTargets})
		} else {
			for _, idx := range shardRes.Accepted {
				c := candidates[idx]
				evidence[c.host][c.asn] = c.rec
				if shardRes.QuorumMode != "" {
					hostQuorumMode[c.host] = shardRes.QuorumMode
				}
			}
		}
	}

	if len(partition) != len(expected) {
		return nil, fmt.Errorf("batch partition mismatch")
	}
	if strict {
		if err := vpnPartialShardError(strictAllShards, batchCount, len(incompleteShards)); err != nil {
			errorsList = append(errorsList, err.Error())
		}
	}

	var coreProof any
	coreIPSet := map[string]bool{}
	if manifest["core_snapshot"] != nil {
		receiptRaw, err := os.ReadFile(filepath.Join(planDir, "geosite_RU_geoip_upstream.json"))
		if err != nil {
			return nil, fmt.Errorf("plan core receipt mismatch")
		}
		polRaw, err := os.ReadFile(filepath.Join(planDir, "policy.tsv"))
		if err != nil {
			return nil, err
		}
		prefRaw, err := os.ReadFile(filepath.Join(planDir, "core.txt"))
		if err != nil {
			return nil, err
		}
		inv, err := verifyCorporateCoreReceipt(receiptRaw, polRaw, prefRaw)
		if err != nil {
			return nil, err
		}
		coreProof = inv.Proof
		queries := map[string][]string{}
		for host, byASN := range evidence {
			if omitted[host] {
				continue
			}
			ips := map[string]bool{}
			var utlsRecs []map[string]any
			for _, r := range byASN {
				if r["engine"] == "utls-chrome" {
					utlsRecs = append(utlsRecs, r)
					if ip, ok := r["vpn_exit_ip"].(string); ok {
						ips[ip] = true
					}
				}
			}
			minExits := 2
			if hostQuorumMode[host] == "single_ru_asn" {
				minExits = 1
			}
			if len(utlsRecs) < minExits || len(ips) < minExits {
				continue
			}
			for _, r := range utlsRecs {
				obs, _ := r["evidence"].(map[string]any)
				hops, _ := obs["hops"].([]any)
				if len(hops) == 0 {
					continue
				}
				first, _ := hops[0].(map[string]any)
				ip, _ := first["ip"].(string)
				if ip != "" && first["tls_verified"] == true {
					queries[ip] = []string{ip}
				}
			}
		}
		if len(queries) > 0 {
			matches, err := matchCorporateCore(inv.Policy, inv.Prefixes, queries)
			if err != nil {
				return nil, err
			}
			for ip, m := range matches {
				if len(m.ASNs) > 0 {
					coreIPSet[ip] = true
				}
			}
		}
	}

	hostsSorted := make([]string, 0, len(evidence))
	for h := range evidence {
		if !omitted[h] {
			hostsSorted = append(hostsSorted, h)
		}
	}
	sort.Strings(hostsSorted)
	eventStr, _ := manifest["event"].(string)
	req := vpnCollectRequest{
		Core:   coreProof,
		Strict: strict,
		Event:  eventStr,
	}
	rows := make([]map[string]any, 0, len(hostsSorted))
	protocols := map[string]int{}
	stores := map[string]int{}
	for _, host := range hostsSorted {
		byASN := evidence[host]
		asns := make([]string, 0, len(byASN))
		for a := range byASN {
			asns = append(asns, a)
		}
		sort.Strings(asns)
		recs := make([]vpnCollectRecord, 0, len(asns))
		for _, a := range asns {
			rawRec, _ := fingerprintJSON(byASN[a])
			recs = append(recs, vpnCollectRecord{
				ASN:    a,
				Record: byASN[a],
				SHA:    fingerprintSHA(rawRec),
			})
		}
		qMode := hostQuorumMode[host]
		var directCorr map[string]any
		if qMode == "single_ru_asn" && len(recs) == 1 && recs[0].Record["engine"] == "utls-chrome" {
			obs := vpnAdmissionMap(recs[0].Record["evidence"])
			cls := vpnClassify(registry.annotate(vpnClassificationInput{Evidence: obs}))
			if expectedCat, needed := vpnNeedsDirectCorroboration(obs, cls, registry); needed && corroborator != nil {
				directCorr = corroborator(context.Background(), host, expectedCat, registry)
			}
		}
		row, prot, st, err := vpnCollectRow(vpnCollectInput{
			Target:              expected[host],
			Records:             recs,
			QuorumMode:          qMode,
			DirectCorroboration: directCorr,
		}, req, registry, coreIPSet)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
		for k, v := range prot {
			protocols[k] += v
		}
		for k, v := range st {
			stores[k] += v
		}
	}

	var shardReports []any
	for i := 0; i < batchCount; i++ {
		sd := filepath.Join(resultsDir, fmt.Sprintf("weekly-vpn-shard-%d", i))
		if i == flatBatch {
			sd = resultsDir
		}
		shardReports = append(shardReports, vpnShardOpCounts(sd, manifest))
	}
	if len(shardReports) == 0 {
		shardReports = []any{nil}
	}
	opCounts := telemetryCombine(shardReports)

	utlsComplete := 0
	completeCount := 0
	dualRUCount := 0
	singleRUCount := 0
	directCorroboratedCount := 0
	for _, r := range rows {
		if uc, _ := r["utls_complete"].(bool); uc {
			utlsComplete++
			completeCount++
		}
		switch r["quorum_mode"] {
		case "dual_ru_asn":
			dualRUCount++
		case "single_ru_asn":
			singleRUCount++
		}
		if dc := vpnAdmissionMap(r["direct_corroboration"]); dc != nil && dc["corroborated"] == true && dc["blocked_or_inconclusive"] != true {
			directCorroboratedCount++
		}
	}
	var repeated any
	if prevList, ok := manifest["previously_credited_this_cycle"].([]any); ok {
		prevSet := map[string]bool{}
		for _, x := range prevList {
			if s, ok := x.(string); ok {
				prevSet[s] = true
			}
		}
		rep := 0
		for _, r := range rows {
			if uc, _ := r["utls_complete"].(bool); uc && prevSet[fmt.Sprint(r["host"])] {
				rep++
			}
		}
		repeated = rep
	}
	status := "complete"
	if len(errorsList) > 0 {
		status = "error"
	} else if len(incompleteShards) > 0 {
		status = "warning"
	}
	out := map[string]any{
		"operation_counts":             opCounts,
		"repeated_work":                repeated,
		"work_items":                   utlsComplete,
		"schema_version":               2,
		"event":                        manifest["event"],
		"cycle_key":                    manifest["cycle_key"],
		"week_key":                     manifest["week_key"],
		"full_weekly_run":              manifest["full_weekly_run"] == true,
		"research_queue":               manifest["research_queue"],
		"state_tip":                    manifest["state_tip"],
		"deferred_queue_age_days":      manifest["deferred_queue_age_days"],
		"deferred_queue_age_missing":   manifest["deferred_queue_age_missing"],
		"tls_verified_hop_alpn":        protocols,
		"tls_verified_hop_trust_store": stores,
		"utls_complete":                utlsComplete,
		"source_run":                   manifest["source_run"],
		"source_sha":                   manifest["source_sha"],
		"source_attempt":               manifest["source_attempt"],
		"targets":                      len(expected),
		"complete":                     completeCount,
		"dual_ru_asn_rows":             dualRUCount,
		"single_ru_asn_rows":           singleRUCount,
		"direct_corroborated_rows":     directCorroboratedCount,
		"skipped":                      manifest["skipped"],
		"pilot_omitted":                manifest["pilot_omitted"],
		"errors":                       errorsList,
		"rows":                         rows,
		"batch_count":                  batchCount,
		"incomplete_shards":            incompleteShards,
		"status":                       status,
		"policy":                       "Network evidence only; no automatic RU approval or ownership inference.",
	}
	if out["research_queue"] == nil {
		out["research_queue"] = map[string]any{}
	}
	if out["pilot_omitted"] == nil {
		out["pilot_omitted"] = []any{}
	}
	if strict {
		out["evidence_contract"] = vpnEvidenceVersion
		out["plan_sha256"] = verifiedPlan.SHA
	}
	if rotation := journalObject(manifest["rotation"]); rotation != nil {
		out["rotation_days"] = rotation["partitions"]
	}
	if v, ok := manifest["scheduler_seen"]; ok {
		out["scheduler_seen"] = v
	}
	if v, ok := manifest["scheduler_first_observation"]; ok {
		out["scheduler_first_observation"] = v
	}
	return out, nil
}

func vpnPartialShardError(strictAll bool, batchCount, incomplete int) error {
	if batchCount < 0 || incomplete < 0 || incomplete > batchCount {
		return fmt.Errorf("invalid VPN shard accounting")
	}
	if incomplete == 0 || (!strictAll && incomplete < batchCount) {
		return nil
	}
	return fmt.Errorf("no complete VPN shards")
}

func vpnCollectRunCommand(args []string) error {
	fs := flag.NewFlagSet("vpn-collect-run", flag.ContinueOnError)
	strictAll := fs.Bool("strict-all-shards", false, "require every planned shard")
	var pos []string
	var flagArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			pos = append(pos, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) != 3 {
		return fmt.Errorf("usage: geosite-delta vpn-collect-run PLAN RESULTS OUTPUT [--strict-all-shards]")
	}
	report, err := vpnCollectRun(pos[0], pos[1], true, *strictAll)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(pos[2], raw, 0644); err != nil {
		return err
	}
	skippedCount := 0
	if sk, ok := report["skipped"].([]any); ok {
		skippedCount = len(sk)
	}
	errList, _ := report["errors"].([]string)
	fmt.Printf("VPN evidence: %v/%v hosts verified (dual_ru_asn=%v single_ru_asn=%v direct_corroborated=%v); skipped=%d integrity_errors=%d\n",
		report["complete"], report["targets"], report["dual_ru_asn_rows"], report["single_ru_asn_rows"], report["direct_corroborated_rows"], skippedCount, len(errList))
	pb, _ := json.Marshal(report["tls_verified_hop_alpn"])
	sb, _ := json.Marshal(report["tls_verified_hop_trust_store"])
	fmt.Println("VPN_PROTOCOLS " + string(pb))
	fmt.Println("VPN_TLS_TRUST_STORES " + string(sb))
	return nil
}

func vpnAugmentPlanCommand(args []string) error {
	fs := flag.NewFlagSet("vpn-augment-plan", flag.ContinueOnError)
	corporateDir := fs.String("corporate", "", "optional corporate discovery directory")
	officialPath := fs.String("official", "", "optional official endpoints JSON")
	researchQueuePath := fs.String("research-queue", "", "optional external research queue TSV")
	dnsProbe := fs.String("dns-probe", os.Getenv("UTLS_DNS_PREFILTER_PROBE"), "optional DNS prefilter probe binary")
	noDNSPrefilter := fs.Bool("no-dns-prefilter", false, "disable DNS prefilter")
	fresh := fs.Bool("fresh", false, "live sources fresh")
	pilot := fs.Bool("pilot", false, "PR pilot mode")
	var pos []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if a != "--fresh" && a != "-fresh" && a != "--pilot" && a != "-pilot" &&
				a != "--no-dns-prefilter" && a != "-no-dns-prefilter" && !strings.Contains(a, "=") && i+1 < len(args) {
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
	if len(pos) != 3 {
		return fmt.Errorf("usage: geosite-delta vpn-augment-plan BASE DAT OUTPUT [--corporate DIR] [--official FILE] [--research-queue FILE] [--fresh] [--pilot]")
	}
	baseDir, datPath, outDir := pos[0], pos[1], pos[2]
	manifestRaw, err := os.ReadFile(filepath.Join(baseDir, "manifest.json"))
	if err != nil {
		return err
	}
	mVal, err := scheduleDecodeJSON(manifestRaw)
	if err != nil {
		return err
	}
	manifest, ok := mVal.(map[string]any)
	if !ok {
		return fmt.Errorf("invalid base manifest")
	}
	for _, pair := range [][2]string{{"source_run", "GITHUB_RUN_ID"}, {"source_sha", "GITHUB_SHA"}, {"source_attempt", "GITHUB_RUN_ATTEMPT"}} {
		if fmt.Sprint(manifest[pair[0]]) != os.Getenv(pair[1]) {
			return fmt.Errorf("base plan provenance mismatch")
		}
	}
	if fmt.Sprint(manifest["event"]) != os.Getenv("GITHUB_EVENT_NAME") || (manifest["full_weekly_run"] == true) != vpnManualFullEnv() {
		return fmt.Errorf("weekly mode provenance mismatch")
	}
	cats, err := formatCategories(datPath)
	if err != nil {
		return err
	}
	offCats := rulesToOfficialCategories(cats)
	reviewsMap, err := loadReviewDecisions("data/v11-external-domain-review.tsv")
	if err != nil {
		return err
	}
	reviews := make(map[string]string, len(reviewsMap))
	for h, d := range reviewsMap {
		reviews[h] = d.status
	}
	excluded, err := loadMaintenanceExclusions(".")
	if err != nil {
		return err
	}
	holds, err := loadReviewedWeeklyHoldsList(".")
	if err != nil {
		return err
	}
	isWeekly := manifest["event"] == "schedule" || (manifest["event"] == "workflow_dispatch" && manifest["full_weekly_run"] == true)
	cycleKey, _ := manifest["cycle_key"].(string)
	daily := cycleKey != "" && !*pilot
	state := map[string]any{"domains": map[string]any{}}
	var stateTip any
	if isWeekly {
		observed, err := journalRemoteRead(journalGitCommand, journalStateRef)
		if err != nil {
			return err
		}
		if observed != nil {
			s := observed.(string)
			stateTip = s
			snap, err := stateTransactionReadTip(journalGitCommand, "", &s, "")
			if err != nil {
				return err
			}
			if len(snap.Data) > 0 {
				st, err := readLogicalStateBytes(snap.Data)
				if err != nil {
					return err
				}
				state = st
			}
		}
	}

	newQueue := map[string]map[string]any{}
	registry, err := readOptionalRetirementRegistry("data/retired-domains.json", retirement.Parse)
	if err != nil {
		return err
	}
	retirementNames := []string{}
	if registry != nil {
		for h := range registry {
			retirementNames = append(retirementNames, h)
		}
	}
	retirementNames = vpnSortedUnique(retirementNames)
	retirementMatcher := retirement.NewMatcher(registry)
	if *researchQueuePath != "" {
		baseClassify, err := officialLevel0(officialPolicy{Categories: offCats, Reviews: reviews, Banned: excluded, Holds: holds})
		if err != nil {
			return err
		}
		classify := func(host string) string {
			if baseClassify(host) != "" {
				return "forbidden_or_covered"
			}
			if retirementMatcher.Match(host, false) != "" {
				return "retired"
			}
			return ""
		}
		intake, err := vpnResearchQueueIntake(*researchQueuePath, classify, vpnAdmissionMap(state["domains"]),
			vpnAdmissionMap(state["research_queue"]), cycleKey, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		for h, row := range intake {
			newQueue[h] = vpnMergeQueueProvenance(newQueue[h], row)
		}
		fmt.Printf("RESEARCH_QUEUE_TSV admitted=%d limit=%d\n", len(intake), vpnResearchQueueLimit)
	}
	var coreProof any
	if *corporateDir != "" {
		queueTSV := filepath.Join(*corporateDir, "geosite_RU_discovery_review_queue.tsv")
		if _, err := os.Stat(queueTSV); err == nil {
			var policyMap map[string][2]string
			if rRaw, err := os.ReadFile(filepath.Join(*corporateDir, "geosite_RU_geoip_upstream.json")); err == nil {
				pRaw, _ := os.ReadFile(filepath.Join(*corporateDir, "policy.tsv"))
				cRaw, _ := os.ReadFile(filepath.Join(*corporateDir, "core.txt"))
				if inv, err := verifyCorporateCoreReceipt(rRaw, pRaw, cRaw); err == nil {
					coreProof = inv.Proof
					policyMap = make(map[string][2]string, len(inv.Policy))
					for asn, pair := range inv.Policy {
						policyMap[strconv.FormatUint(uint64(asn), 10)] = pair
					}
				}
			}
			if coreProof == nil {
				fmt.Println("CORPORATE_INTAKE warning=missing_CORE_inventory core=false")
			}
			cands, err := corporateIntake(corporateIntakeInput{
				Path:   queueTSV,
				Seeds:  "data/corporate_discovery_seeds.tsv",
				Deny:   "data/shared-infra-denylist.txt",
				Core:   coreProof != nil,
				Policy: policyMap,
				Stamp:  time.Now().UTC().Format(time.RFC3339),
			})
			if err != nil {
				return err
			}
			for h, m := range cands {
				newQueue[h] = vpnMergeQueueProvenance(newQueue[h], m)
			}
		}
	}
	if *officialPath != "" {
		regRaw, err := os.ReadFile("data/official-endpoint-sources.json")
		if err != nil {
			return err
		}
		reg, err := officialRegistry(regRaw)
		if err != nil {
			return err
		}
		offRaw, err := os.ReadFile(*officialPath)
		if err != nil {
			return err
		}
		ident := officialIdentity{
			Base:    fmt.Sprint(manifest["source_sha"]),
			Run:     fmt.Sprint(manifest["source_run"]),
			Attempt: fmt.Sprint(manifest["source_attempt"]),
			Event:   fmt.Sprint(manifest["event"]),
			Rolling: os.Getenv("OFFICIAL_ROLLING_SHA"),
		}
		rep, err := validateOfficialReport(offRaw, ident, reg)
		if err != nil {
			return err
		}
		classify, err := officialLevel0(officialPolicy{Categories: offCats, Reviews: reviews, Banned: excluded, Holds: holds})
		if err != nil {
			return err
		}
		stamp := time.Now().UTC().Format(time.RFC3339)
		admitted := 0
		for _, row := range rep.Candidates {
			if classify(row.Host) != "" {
				continue
			}
			admitted++
			if newQueue[row.Host] == nil {
				newQueue[row.Host] = map[string]any{
					"reasons": []string{}, "signals": []string{"OFFICIAL_ENDPOINT"}, "seeds": []string{},
					"official_endpoints": row.Provenance, "official_observation": ident,
					"first_seen_at": stamp, "first_source": "official_endpoints",
					"first_seen_quality": "observed", "last_seen_at": stamp,
				}
			}
		}
		fmt.Printf("OFFICIAL_ENDPOINT_INTAKE admitted=%d authorization=false\n", admitted)
	}

	traffic, err := vpnTrafficCandidates("data/auto-direct-traffic-candidates.tsv")
	if err != nil {
		return err
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	for h, rationale := range traffic {
		row := vpnAdmissionRow{"reasons": []string{"direct_traffic_candidate"}, "signals": []string{"DOCUMENTED_DIRECT"}, "seeds": []string{}, "evidence": rationale, "first_seen_at": stamp, "first_source": "direct_traffic_candidate", "first_seen_quality": "observed", "last_seen_at": stamp}
		newQueue[h] = vpnMergeQueueProvenance(newQueue[h], row)
	}

	// Merge research queue and run native admission.
	queue := map[string]vpnAdmissionRow{}
	if rq, ok := state["research_queue"].(map[string]any); ok {
		for h, v := range rq {
			if m, ok := v.(map[string]any); ok {
				queue[h] = m
			}
		}
	}
	newHosts := make([]string, 0, len(newQueue))
	for h := range newQueue {
		newHosts = append(newHosts, h)
	}
	sort.Strings(newHosts)
	for _, h := range newHosts {
		if queue[h] == nil && len(queue) >= vpnResearchQueueLimit {
			continue
		}
		queue[h] = vpnMergeQueueProvenance(queue[h], newQueue[h])
	}
	retired := []string{}
	if registry != nil {
		for h, e := range registry {
			if e.Status == "retired" {
				retired = append(retired, h)
			}
		}
	}
	retired = vpnSortedUnique(retired)
	for host := range queue {
		if retirementMatcher.Match(host, false) != "" {
			delete(queue, host)
		}
	}
	targetsMap := map[string]vpnAdmissionRow{}
	if tList, ok := manifest["targets"].([]any); ok {
		for _, t := range tList {
			if tm, ok := t.(map[string]any); ok {
				targetsMap[fmt.Sprint(tm["host"])] = tm
			}
		}
	}
	if daily {
		if bc, ok := manifest["base_candidates"].([]any); ok {
			for _, t := range bc {
				if tm, ok := t.(map[string]any); ok {
					h := fmt.Sprint(tm["host"])
					if targetsMap[h] == nil {
						targetsMap[h] = tm
					}
				}
			}
		}
	}
	domainsMap := map[string]vpnAdmissionRow{}
	if dm, ok := state["domains"].(map[string]any); ok {
		for h, v := range dm {
			if m, ok := v.(map[string]any); ok {
				domainsMap[h] = m
			}
		}
	}
	pendingMap := map[string]vpnAdmissionRow{}
	if daily {
		if pm, ok := state["vpn_pending"].(map[string]any); ok {
			for h, v := range pm {
				if m, ok := v.(map[string]any); ok {
					pendingMap[h] = m
				}
			}
		}
	}
	health := map[string]vpnAdmissionRow{}
	if daily && isWeekly {
		day, e := time.Parse(vpnDayLayout, cycleKey)
		if e != nil {
			return fmt.Errorf("invalid cycle key for health prescreen")
		}
		ru, protected, banned := vpnPlanningCoverage(offCats, excluded)
		allowed := func(h string) bool { return vpnPlanningAllowed(h, protected, banned, reviews) }
		suspended, published := []string{}, []string{}
		for h, row := range domainsMap {
			if vpnAdmissionTruthy(row["vpn_suspended"]) && vpnAdmissionString(row["next_check_after"]) <= day.Format(vpnDayLayout) && allowed(h) && !covered(ru, h, false) && row["quarantine_status"] != "promoted" && row["quarantine_status"] != "excluded" && row["quarantine_status"] != "evicted" {
				suspended = append(suspended, h)
			}
		}
		archiveProbe := []string{}
		if ah, ok := manifest["archive_hosts"].([]any); ok {
			for _, value := range ah {
				if host, ok := value.(string); ok {
					archiveProbe = append(archiveProbe, host)
				}
			}
		}
		archiveSet := vpnAdmissionSet(archiveProbe)
		var priorityPublished []string
		published, priorityPublished = vpnPublishedPrescreenInput(offCats, domainsMap, registry, archiveSet, targetsMap, allowed)
		observations, e := vpnPrescreen(vpnPrescreenRequest{
			Suspended:         suspended,
			Published:         published,
			Priority:          priorityPublished,
			Roots:             offCats["RU"].Suffix,
			Day:               cycleKey,
			LastSuccessfulDay: journalString(journalObject(state["daily_plan"])["cycle_key"]),
		})
		if e != nil {
			return e
		}
		for _, observation := range observations {
			if observation.Health == nil {
				continue
			}
			row := vpnAdmissionRow{"dns": observation.Health.DNS, "tls": observation.Health.TLS}
			if observation.Health.HTTP != nil {
				row["http"] = json.Number(strconv.Itoa(*observation.Health.HTTP))
			}
			health[observation.Host] = row
		}
	}
	var archiveHosts []string
	if daily {
		if ah, ok := manifest["archive_hosts"].([]any); ok {
			for _, x := range ah {
				if s, ok := x.(string); ok {
					archiveHosts = append(archiveHosts, s)
				}
			}
		}
	}
	plannedAt, _ := manifest["planned_at"].(string)
	manualContext := daily && isWeekly
	holdCooldown := []string{}
	if manualContext {
		cooldownHosts := append([]string(nil), holds...)
		for host, status := range reviews {
			if status == "hold" {
				cooldownHosts = append(cooldownHosts, host)
			}
		}
		cycleDay, e := time.Parse(vpnDayLayout, cycleKey)
		if e != nil {
			return fmt.Errorf("invalid cycle key for hold cooldown")
		}
		for _, host := range vpnSortedUnique(cooldownHosts) {
			prior := domainsMap[host]
			if pendingMap[host] != nil || !journalSuccess[journalString(prior["last_status"])] {
				continue
			}
			public := map[string]bool{}
			for _, receipt := range vpnAdmissionList(prior["success_receipts"]) {
				for _, raw := range journalObject(journalObject(receipt)["asns"]) {
					a := journalObject(raw)
					for _, key := range []string{"ip", "exit_ip"} {
						ip := journalString(a[key])
						if statePublicIP(ip) {
							public[ip] = true
						}
					}
				}
			}
			if !journalAdmissionStreak(prior, "success_receipts", 2, 1, journalSuccess, public, true, true) {
				continue
			}
			ok := true
			for _, receipt := range vpnAdmissionList(prior["success_receipts"]) {
				c := journalObject(receipt)
				if c["manual_hold"] != true || len(vpnAdmissionList(c["reasons"])) != 0 {
					ok = false
				}
			}
			priorDay, e := time.Parse(vpnDayLayout, vpnAdmissionString(prior["cycle_key"]))
			if ok && e == nil && cycleDay.Sub(priorDay) >= 0 && cycleDay.Sub(priorDay) < 30*24*time.Hour {
				holdCooldown = append(holdCooldown, host)
			}
		}
	}
	admRes, err := vpnAdmitEffective(vpnAdmissionRequest{
		Categories:    offCats,
		Reviews:       reviews,
		Excluded:      excluded,
		ManualHolds:   holds,
		Archive:       archiveHosts,
		Targets:       targetsMap,
		Queue:         queue,
		Domains:       domainsMap,
		Pending:       pendingMap,
		Health:        health,
		Cycle:         cycleKey,
		PlannedAt:     plannedAt,
		Daily:         daily,
		ManualContext: manualContext,
		Retired:       retired, RetirementNames: retirementNames, HoldCooldown: vpnSortedUnique(holdCooldown),
		Pilot: *pilot,
		Fresh: *fresh,
	})
	if err != nil {
		return err
	}
	recovery, monitor := []string{}, []string{}
	if daily && manifest["event"] == "schedule" && registry != nil {
		entries := map[string]vpnLifecycleEntry{}
		for h, e := range registry {
			entries[h] = vpnLifecycleFromRetirement(e)
		}
		observations := map[string]vpnLifecycleObservation{}
		for h, raw := range journalObject(state["recovery_observations"]) {
			m := journalObject(raw)
			observations[h] = vpnLifecycleObservation{Operation: journalString(m["operation_id"]), Status: journalString(m["status"]), Next: journalString(m["next_check_on"])}
		}
		applied := []string{}
		for oid := range journalObject(state["recovery_applied"]) {
			applied = append(applied, oid)
		}
		archive := []string{}
		for oid := range journalObject(state["retirement_archive"]) {
			archive = append(archive, oid)
		}
		life, e := vpnLifecycleTargets(vpnLifecycleRequest{Day: cycleKey, Limit: vpnLifecycleCap, Entries: entries, Domains: domainsMap, Observations: observations, Applied: applied, Exact: offCats["RU"].Full, Roots: offCats["RU"].Suffix, Archive: archive, Categories: offCats, Reviews: reviews, Excluded: excluded, Targets: admRes.Targets, New: newQueue, Health: health, Facts: admRes.Facts, Pending: vpnAdmissionRowKeys(pendingMap)})
		if e != nil {
			return e
		}
		admRes.Targets, recovery, monitor = life.Targets, life.Recovery, life.Monitor
	}
	var finRes vpnFinalizeResult
	if daily {
		queueOrigins, priorMeta := vpnFinalizeOrigins(admRes.Queue, state)
		priorQueue := vpnMapKeys(journalObject(state["research_queue"]))
		seen := map[string]string{}
		for h, v := range journalObject(state["scheduler_seen"]) {
			if s, ok := v.(string); ok {
				seen[h] = s
			}
		}
		pending := map[string]struct {
			Since string `json:"since"`
		}{}
		for h, raw := range pendingMap {
			pending[h] = struct {
				Since string `json:"since"`
			}{Since: journalString(raw["since"])}
		}
		finRes, err = vpnFinalizeDaily(vpnFinalizeRequest{Day: cycleKey, Planned: plannedAt, Categories: offCats, Reviews: reviews, Excluded: excluded, Targets: admRes.Targets, Domains: domainsMap, Queue: queueOrigins, PriorMeta: priorMeta, PriorQueue: priorQueue, Seen: seen, Pending: pending, Facts: admRes.Facts, Holds: admRes.Holds, Recovery: recovery, Monitor: monitor})
		if err != nil {
			return err
		}
		admRes.Targets = finRes.Targets
	}

	finalTargets := make([]vpnAdmissionRow, 0, len(admRes.Targets))
	targetHosts := make([]string, 0, len(admRes.Targets))
	for h := range admRes.Targets {
		targetHosts = append(targetHosts, h)
	}
	sort.Strings(targetHosts)
	for _, h := range targetHosts {
		finalTargets = append(finalTargets, admRes.Targets[h])
	}

	manifest["dns_prefilter_skipped"] = map[string]string{}
	if err := vpnRequireDNSProbe(*noDNSPrefilter, finalTargets, *dnsProbe); err != nil {
		return err
	}
	if !*noDNSPrefilter && len(finalTargets) > 0 {
		var skipped map[string]string
		finalTargets, skipped, err = vpnDNSPrefilter(finalTargets, *dnsProbe)
		if err != nil {
			return err
		}
		manifest["dns_prefilter_skipped"] = skipped
	}

	batchCount := vpnPipelineBatchCount(len(finalTargets))
	ruRules := offCats["RU"]
	var redirBuf strings.Builder
	for _, h := range ruRules.Full {
		redirBuf.WriteString("full:" + h + "\n")
	}
	for _, h := range ruRules.Suffix {
		redirBuf.WriteString("domain:" + h + "\n")
	}
	redirData := redirBuf.String()
	rSum := sha256.Sum256([]byte(redirData))

	manifest["targets"] = finalTargets
	manifest["research_queue"] = admRes.Queue
	manifest["deferred_candidates"] = []any{}
	if daily {
		vpnApplyFinalizeManifest(manifest, finRes)
	}
	manifest["batch_count"] = batchCount
	manifest["evidence_contract"] = vpnEvidenceVersion
	manifest["canary_required"] = true
	manifest["tls_trust_store_required"] = true
	manifest["state_tip"] = stateTip
	manifest["core_snapshot"] = coreProof
	manifest["redirect_rules_sha256"] = hex.EncodeToString(rSum[:])
	manifest["batch_policy"] = vpnBatchPolicy
	manifest["operation_counts"] = newCorpOpCounters().Snapshot()

	mOutBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	mOutBytes = append(mOutBytes, '\n')
	coreProofJSON := ""
	if coreProof != nil {
		cb, _ := json.Marshal(coreProof)
		coreProofJSON = string(cb)
	}
	corpArg := ""
	if coreProof != nil {
		corpArg = *corporateDir
	}
	ghOutputs, err := vpnWriteEffective(outDir, corpArg, vpnEffectiveRequest{
		Manifest:  string(mOutBytes),
		Redirect:  redirData,
		CoreProof: coreProofJSON,
	})
	if err != nil {
		return err
	}
	if ghOutPath := os.Getenv("GITHUB_OUTPUT"); ghOutPath != "" {
		f, err := os.OpenFile(ghOutPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(ghOutputs)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	fmt.Printf("RESEARCH_QUEUE new=%d pending=%d vpn_targets=%d\n", len(newQueue), len(admRes.Queue), len(finalTargets))
	return nil
}

func vpnMeasureCommand(args []string) error {
	return vpnMeasureRun(args)
}

func vpnPublishedPrescreenInput(offCats map[string]officialCategory, domainsMap map[string]vpnAdmissionRow, registry map[string]retirement.Entry, archiveSet map[string]bool, baseTargets map[string]vpnAdmissionRow, allowed func(string) bool) (published []string, priority []string) {
	ruRoots := rules{roots: vpnAdmissionSet(offCats["RU"].Suffix)}
	for _, h := range offCats["RU"].Full {
		if archiveSet[h] || !allowed(h) || covered(ruRoots, h, false) {
			continue
		}
		entry := registry[h]
		if entry.Status == "retired" {
			continue
		}
		row := domainsMap[h]
		if len(row) > 0 && ((row["source"] != vpnMonitorCohort && row["source"] != "unknown_rotation") || vpnAdmissionTruthy(row["parking_receipts"]) || row["quarantine_status"] == "excluded" || row["quarantine_status"] == "promoted" || row["quarantine_status"] == "evicted") {
			continue
		}
		isNew := len(row) == 0
		isDelta := baseTargets[h] != nil && baseTargets[h]["cohort"] == "weekly_delta"
		rt := vpnAdmissionString(row["rule_type"])
		ruleChanged := len(row) > 0 && rt != "" && rt != "full:"
		isRestoredUnmonitored := false
		if entry.Status == "restored" && len(row) > 0 {
			cycleKey := vpnAdmissionString(row["cycle_key"])
			restoredOn := vpnLifecycleFromRetirement(entry).Restored
			if cycleKey == "" || (restoredOn != "" && cycleKey < restoredOn) {
				isRestoredUnmonitored = true
			}
		}
		if isNew || isDelta || isRestoredUnmonitored || ruleChanged {
			priority = append(priority, h)
		}
		published = append(published, h)
	}
	return vpnSortedUnique(published), vpnSortedUnique(priority)
}

func vpnLifecycleFromRetirement(e retirement.Entry) vpnLifecycleEntry {
	entry := vpnLifecycleEntry{Status: e.Status, Rule: e.Rule, Operation: e.OperationID, Review: e.NextReviewOn}
	if e.Status == "restored" && len(e.History) > 0 {
		var event map[string]string
		if json.Unmarshal(e.History[0], &event) == nil {
			entry.Restored = event["restored_on"]
		}
	}
	return entry
}
