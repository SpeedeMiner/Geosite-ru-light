package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

const vpnBalancedPolicy = "balanced-contiguous-v1"
const vpnDayLayout = "2006-01-02"

type vpnSchedulerTarget struct {
	DirectReasons []string `json:"direct_reasons"`
	Degradation   bool     `json:"scheduler_degradation"`
	Research      struct {
		FirstSeenAt string `json:"first_seen_at"`
	} `json:"research"`
}
type vpnSchedulerPrior struct {
	Cycle           string            `json:"cycle_key"`
	Week            string            `json:"last_week_key"`
	NextCheck       string            `json:"next_check_after"`
	LastChecked     string            `json:"last_checked_at"`
	ParkingReceipts []json.RawMessage `json:"parking_receipts"`
}
type vpnSchedulerRequest struct {
	Targets  map[string]vpnSchedulerTarget `json:"targets"`
	Archived []string                      `json:"archived"`
	Domains  map[string]vpnSchedulerPrior  `json:"domains"`
	Seen     map[string]string             `json:"seen"`
	Day      string                        `json:"day"`
	Pending  map[string]struct {
		Since string `json:"since"`
	} `json:"pending"`
	Confirm  []string `json:"confirm"`
	Recovery []string `json:"recovery"`
	Monitor  []string `json:"monitor"`
	Cap      int      `json:"cap"`
}

func vpnSchedulerDay(value string) (time.Time, error) {
	if len(value) < 10 {
		return time.Time{}, fmt.Errorf("invalid VPN scheduler date %q", value)
	}
	return time.Parse(vpnDayLayout, value[:10])
}
func (r vpnSchedulerRequest) oldest(host string, day time.Time) (time.Time, error) {
	row, prior := r.Targets[host], r.Domains[host]
	var first time.Time
	for _, value := range []string{r.Seen[host], row.Research.FirstSeenAt, prior.Cycle, prior.Week} {
		if value == "" {
			continue
		}
		d, err := vpnSchedulerDay(value)
		if err != nil {
			return time.Time{}, err
		}
		if first.IsZero() || d.Before(first) {
			first = d
		}
	}
	if first.IsZero() {
		first = day
	}
	return first, nil
}
func (r vpnSchedulerRequest) due(host string, first time.Time) (time.Time, error) {
	if p, ok := r.Pending[host]; ok {
		return time.Parse(vpnDayLayout, p.Since)
	}
	prior := r.Domains[host]
	if prior.NextCheck != "" {
		return time.Parse(vpnDayLayout, prior.NextCheck)
	}
	if prior.Cycle != "" {
		d, e := time.Parse(vpnDayLayout, prior.Cycle)
		return d.AddDate(0, 0, 1), e
	}
	return first, nil
}
func vpnOldestDates(r vpnSchedulerRequest) (map[string]string, error) {
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for h := range r.Targets {
		d, e := r.oldest(h, day)
		if e != nil {
			return nil, e
		}
		out[h] = d.Format(vpnDayLayout)
	}
	return out, nil
}

type vpnSchedulerResult struct {
	Keep               []string         `json:"keep"`
	Lanes              map[int][]string `json:"lanes"`
	Deferred           []string         `json:"deferred"`
	DeferredAgeDays    []int            `json:"deferred_age_days"`
	DeferredAgeMissing int              `json:"deferred_age_missing"`
}
type vpnPriority struct {
	first, due time.Time
	score      int
	hash       [32]byte
}

func vpnSelectCandidates(r vpnSchedulerRequest) (vpnSchedulerResult, error) {
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil {
		return vpnSchedulerResult{}, err
	}
	if r.Cap < 0 || r.Cap > vpnPlanRunCap {
		return vpnSchedulerResult{}, fmt.Errorf("invalid VPN scheduler cap")
	}
	remaining := map[string]bool{}
	for h := range r.Targets {
		remaining[h] = true
	}
	lanes := map[int][]string{1: {}, 2: {}, 3: {}, 4: {}, 5: {}}
	archive := map[string]bool{}
	for _, h := range r.Archived {
		if !remaining[h] || archive[h] {
			return vpnSchedulerResult{}, fmt.Errorf("invalid archived VPN target")
		}
		archive[h] = true
		delete(remaining, h)
		lanes[4] = append(lanes[4], h)
	}
	sort.Strings(lanes[4])
	if len(archive)+r.Cap > vpnPlanRunCap {
		return vpnSchedulerResult{}, fmt.Errorf("archive rotation exceeds per-run shard limit")
	}
	filtered := func(names []string, exclude ...map[string]bool) map[string]bool {
		out := map[string]bool{}
		for _, h := range names {
			if !remaining[h] {
				continue
			}
			blocked := false
			for _, set := range exclude {
				blocked = blocked || set[h]
			}
			if !blocked {
				out[h] = true
			}
		}
		return out
	}
	recovery, monitor := filtered(r.Recovery), filtered(r.Monitor)
	confirm := filtered(r.Confirm, recovery, monitor)
	weights := map[string]int{"direct_traffic_candidate": 40, "trusted_external_ru_feed": 35, "corporate_san_or_seed": 30, "ru_asn_ip": 25}
	priority := map[string]vpnPriority{}
	for h := range remaining {
		first, e := r.oldest(h, day)
		if e != nil {
			return vpnSchedulerResult{}, e
		}
		due, e := r.due(h, first)
		if e != nil {
			return vpnSchedulerResult{}, e
		}
		score := min(40, 10*(max(0, int(day.Sub(due).Hours()/24))/7))
		// Reasons are a set; duplicates never increase scheduling priority.
		distinct := map[string]bool{}
		for _, reason := range r.Targets[h].DirectReasons {
			if !distinct[reason] {
				score += weights[reason]
				distinct[reason] = true
			}
		}
		if r.Targets[h].Degradation {
			score += 10
		}
		priority[h] = vpnPriority{first, due, score, sha256.Sum256([]byte(h))}
	}
	ordered := func(names map[string]bool) []string {
		out := []string{}
		for h := range names {
			if remaining[h] {
				out = append(out, h)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			a, b := priority[out[i]], priority[out[j]]
			if !a.due.Equal(b.due) {
				return a.due.Before(b.due)
			}
			if a.score != b.score {
				return a.score > b.score
			}
			if !a.first.Equal(b.first) {
				return a.first.Before(b.first)
			}
			return bytes.Compare(a.hash[:], b.hash[:]) < 0
		})
		return out
	}
	take := func(names map[string]bool, tier, n int) {
		sorted := ordered(names)
		for _, h := range sorted[:min(max(0, n), len(sorted))] {
			lanes[tier] = append(lanes[tier], h)
			delete(remaining, h)
		}
	}
	ordinary := func(h string) bool { return !recovery[h] && !monitor[h] && !confirm[h] }
	tail := map[string]bool{}
	for h := range remaining {
		_, pending := r.Pending[h]
		if ordinary(h) && (pending || len(r.Targets[h].DirectReasons) == 0 || priority[h].first.Before(day)) {
			tail[h] = true
		}
	}
	tailQuota, freshMin := (r.Cap+9)/10, (r.Cap+4)/5
	take(tail, 5, tailQuota)
	take(confirm, 1, min(r.Cap/2, r.Cap-tailQuota))
	high, fresh := map[string]bool{}, map[string]bool{}
	for h := range remaining {
		if ordinary(h) && len(r.Targets[h].DirectReasons) > 0 {
			high[h] = true
			if r.Domains[h].LastChecked == "" {
				fresh[h] = true
			}
		}
	}
	left := r.Cap - tailQuota - len(lanes[1])
	take(fresh, 2, min(freshMin, left))
	take(high, 2, min(freshMin-len(lanes[2]), left-len(lanes[2])))
	left -= len(lanes[2])
	specialSet := map[string]bool{}
	for h := range recovery {
		specialSet[h] = true
	}
	for h := range monitor {
		specialSet[h] = true
	}
	special := ordered(specialSet)
	critical := func(h string) bool { return recovery[h] || len(r.Domains[h].ParkingReceipts) > 0 }
	sort.SliceStable(special, func(i, j int) bool { return critical(special[i]) && !critical(special[j]) })
	for _, h := range special[:min(max(0, left), len(special))] {
		lanes[3] = append(lanes[3], h)
		delete(remaining, h)
	}
	left -= len(lanes[3])
	retry := map[string]bool{}
	for h := range r.Pending {
		if ordinary(h) {
			retry[h] = true
		}
	}
	take(retry, 2, left)
	left = r.Cap - tailQuota - len(lanes[1]) - len(lanes[2]) - len(lanes[3])
	take(high, 2, left)
	left = r.Cap - len(lanes[1]) - len(lanes[2]) - len(lanes[3]) - len(lanes[5])
	take(tail, 5, left)
	keep := []string{}
	for _, rows := range lanes {
		keep = append(keep, rows...)
	}
	sort.Strings(keep)
	deferred := []string{}
	for h := range remaining {
		deferred = append(deferred, h)
	}
	sort.Strings(deferred)
	ages := []int{}
	missing := 0
	for _, h := range deferred {
		if v, ok := r.Seen[h]; ok {
			d, e := time.Parse(vpnDayLayout, v)
			if e != nil {
				return vpnSchedulerResult{}, e
			}
			ages = append(ages, int((day.Unix()-d.Unix())/86400))
		} else {
			missing++
		}
	}
	return vpnSchedulerResult{Keep: keep, Lanes: lanes, Deferred: deferred, DeferredAgeDays: ages, DeferredAgeMissing: missing}, nil
}

// The plan writer preserves the caller's exact manifest bytes, including
// Python's established JSON encoding, until all State consumers are native.
type vpnEffectiveRequest struct {
	Manifest  string `json:"manifest"`
	Redirect  string `json:"redirect"`
	CoreProof string `json:"core_proof"`
}

func vpnBalancedBatches(targets []vpnTarget, count int) ([][]vpnTarget, error) {
	expected := (len(targets) + vpnPlanBatchSize - 1) / vpnPlanBatchSize
	if count != expected || count > 256 {
		return nil, fmt.Errorf("invalid VPN batch count")
	}
	seen := map[string]bool{}
	for _, r := range targets {
		if r.Host == "" {
			return nil, fmt.Errorf("missing VPN target host")
		}
		if seen[r.Host] {
			return nil, fmt.Errorf("duplicate VPN target")
		}
		seen[r.Host] = true
	}
	out := [][]vpnTarget{}
	if count == 0 {
		return out, nil
	}
	start := 0
	for i := 0; i < count; i++ {
		size := len(targets) / count
		if i < len(targets)%count {
			size++
		}
		out = append(out, targets[start:start+size])
		start += size
	}
	return out, nil
}
func vpnBatchBytes(rows []vpnTarget) []byte {
	// csv.DictWriter with the existing tab dialect, QUOTE_MINIMAL and CRLF.
	var b strings.Builder
	write := func(fields []string) {
		for i, v := range fields {
			if i > 0 {
				b.WriteByte('\t')
			}
			if strings.ContainsAny(v, "\t\r\n\"") {
				b.WriteByte('"')
				b.WriteString(strings.ReplaceAll(v, "\"", "\"\""))
				b.WriteByte('"')
			} else {
				b.WriteString(v)
			}
		}
		b.WriteString("\r\n")
	}
	write([]string{"cohort", "type", "rule", "host", "url", "markers", "source"})
	for _, r := range rows {
		write([]string{r.Cohort, r.Type, r.Rule, r.Host, r.URL, r.Markers, r.Source})
	}
	return []byte(b.String())
}
func vpnWriteEffective(out, corporate string, r vpnEffectiveRequest) (string, error) {
	var m struct {
		Targets      []vpnTarget     `json:"targets"`
		BatchCount   *int            `json:"batch_count"`
		BatchPolicy  string          `json:"batch_policy"`
		RedirectSHA  string          `json:"redirect_rules_sha256"`
		CoreSnapshot json.RawMessage `json:"core_snapshot"`
	}
	if err := json.Unmarshal([]byte(r.Manifest), &m); err != nil {
		return "", err
	}
	if m.Targets == nil || m.BatchCount == nil || m.BatchPolicy != vpnBalancedPolicy {
		return "", fmt.Errorf("invalid effective partition")
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(r.Redirect))) != m.RedirectSHA {
		return "", fmt.Errorf("redirect rule snapshot digest mismatch")
	}
	batches, err := vpnBalancedBatches(m.Targets, *m.BatchCount)
	if err != nil {
		return "", err
	}
	payloads := map[string][]byte{"manifest.json": []byte(r.Manifest), "redirect-rules.txt": []byte(r.Redirect)}
	if r.CoreProof != "" {
		if corporate == "" {
			return "", fmt.Errorf("missing corporate snapshot")
		}
		var planned, supplied any
		if ctDecode(bytes.NewReader(m.CoreSnapshot), &planned) != nil || ctDecode(strings.NewReader(r.CoreProof), &supplied) != nil || !reflect.DeepEqual(planned, supplied) {
			return "", fmt.Errorf("plan core receipt mismatch")
		}
		for _, file := range []string{"core.txt", "policy.tsv"} {
			raw, e := os.ReadFile(filepath.Join(corporate, file))
			if e != nil {
				return "", e
			}
			payloads[file] = raw
		}
		if _, e := verifyCorporateCoreReceipt([]byte(r.CoreProof), payloads["policy.tsv"], payloads["core.txt"]); e != nil {
			return "", e
		}
		payloads["geosite_RU_geoip_upstream.json"] = []byte(r.CoreProof)
	} else if len(m.CoreSnapshot) > 0 && string(m.CoreSnapshot) != "null" {
		return "", fmt.Errorf("missing corporate snapshot")
	}
	for i, rows := range batches {
		payloads[fmt.Sprintf("batch-%03d.tsv", i)] = vpnBatchBytes(rows)
	}
	if err = os.Mkdir(out, 0755); err != nil {
		return "", err
	}
	// A failed write never leaves an apparently complete manifest.
	names := make([]string, 0, len(payloads))
	for name := range payloads {
		if name != "manifest.json" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	names = append(names, "manifest.json")
	for _, name := range names {
		if err = os.WriteFile(filepath.Join(out, name), payloads[name], 0644); err != nil {
			return "", err
		}
	}
	indices := make([]string, len(batches))
	for i := range indices {
		indices[i] = fmt.Sprint(i)
	}
	return fmt.Sprintf("batches=[%s]\nhas_targets=%t\nplan_sha256=%x\n", strings.Join(indices, ", "), len(batches) > 0, sha256.Sum256([]byte(r.Manifest))), nil
}
func vpnEffectiveCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: geosite-delta vpn-effective-plan oldest|select|admit|prior-facts|prescreen|lifecycle|recovery-due|monitor-due|parking-scope-select|finalize|state-history|state-history-validate|state-validate|state-registration|write OUTPUT [CORPORATE]")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, (64<<20)+1))
	if err != nil {
		return err
	}
	if len(raw) > 64<<20 {
		return fmt.Errorf("VPN effective plan request too large")
	}
	switch args[0] {
	case "budget":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN budget arguments")
		}
		return vpnBudgetCommand(raw)
	case "pool":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN pool arguments")
		}
		return vpnPoolCommand(raw)
	case "state-persist-proof", "state-persist-identity", "state-binding-validate", "state-binding-plan", "state-binding-reserve", "state-binding-verify", "state-research":
		if len(args) != 1 {
			return fmt.Errorf("invalid State binding arguments")
		}
		return vpnStateBindingCommand(args[0], raw)
	case "state-transitions":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN transitions arguments")
		}
		return vpnStateTransitionsCommand(raw)
	case "state-registration-plan":
		if len(args) != 1 {
			return fmt.Errorf("invalid State registration plan arguments")
		}
		return vpnStateRegistrationPlanCommand(raw)
	case "state-recovery-record":
		if len(args) != 1 {
			return fmt.Errorf("invalid recovery record arguments")
		}
		return vpnRecoveryRecordCommand(raw)
	case "state-legacy":
		if len(args) != 1 {
			return fmt.Errorf("invalid legacy update arguments")
		}
		return vpnLegacyBatchCommand(raw)
	case "state-recovery":
		if len(args) != 1 {
			return fmt.Errorf("invalid recovery update arguments")
		}
		return vpnRecoveryUpdateCommand(raw)
	case "state-parking":
		if len(args) != 1 {
			return fmt.Errorf("invalid parking update arguments")
		}
		return vpnParkingUpdateCommand(raw)
	case "state-begin":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN State begin arguments")
		}
		return vpnStateBeginCommand(raw)
	case "state-finish":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN State finish arguments")
		}
		return vpnStateFinishCommand(raw)
	case "state-registration-apply":
		if len(args) != 1 {
			return fmt.Errorf("invalid registration apply arguments")
		}
		var request vpnRegistrationApplyRequest
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		result, err := vpnRegistrationApply(request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "state-registration":
		if len(args) != 1 {
			return fmt.Errorf("invalid registration schedule arguments")
		}
		return vpnRegistrationScheduleCommand(raw)
	case "state-history":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN history arguments")
		}
		return vpnHistoryCommand(raw)
	case "state-history-validate":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN State validation arguments")
		}
		return vpnHistoryValidateCommand(raw)
	case "state-validate":
		if len(args) != 1 {
			return fmt.Errorf("invalid logical State validation arguments")
		}
		return vpnLogicalStateValidateCommand(raw)
	case "finalize":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN finalizer arguments")
		}
		var request vpnFinalizeRequest
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		result, err := vpnFinalizeDaily(request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "parking-scope-select":
		if len(args) != 1 {
			return fmt.Errorf("invalid parking scope selection arguments")
		}
		var request vpnParkingScopeRequest
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		result, err := vpnParkingScopeSelect(request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "lifecycle", "recovery-due", "monitor-due":
		if len(args) != 1 {
			return fmt.Errorf("invalid lifecycle scheduler arguments")
		}
		var request vpnLifecycleRequest
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		var result any
		switch args[0] {
		case "recovery-due":
			result, err = vpnRecoveryDue(request)
		case "monitor-due":
			allowed := vpnAdmissionSet(request.Allowed)
			result, err = vpnMonitorDue(request, func(h string) bool { return allowed[h] })
		default:
			result, err = vpnLifecycleTargets(request)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "prescreen":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN prescreen arguments")
		}
		var request vpnPrescreenRequest
		if err = json.Unmarshal(raw, &request); err != nil {
			return err
		}
		result, err := vpnPrescreen(request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "admit", "prior-facts":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN admission arguments")
		}
		var request vpnAdmissionRequest
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			return err
		}
		if args[0] == "prior-facts" {
			return json.NewEncoder(os.Stdout).Encode(vpnAdmissionFacts(request.Domains, request.Health))
		}
		result, err := vpnAdmitEffective(request)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "oldest", "select":
		if len(args) != 1 {
			return fmt.Errorf("invalid VPN scheduler arguments")
		}
		var request vpnSchedulerRequest
		if err = json.Unmarshal(raw, &request); err != nil {
			return err
		}
		var result any
		if args[0] == "oldest" {
			result, err = vpnOldestDates(request)
		} else {
			result, err = vpnSelectCandidates(request)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	case "write":
		if len(args) < 2 || len(args) > 3 {
			return fmt.Errorf("invalid effective plan arguments")
		}
		var request vpnEffectiveRequest
		if err = json.Unmarshal(raw, &request); err != nil {
			return err
		}
		corporate := ""
		if len(args) == 3 {
			corporate = args[2]
		}
		output, e := vpnWriteEffective(args[1], corporate, request)
		if e != nil {
			return e
		}
		_, e = fmt.Print(output)
		return e
	default:
		return fmt.Errorf("unknown effective plan operation")
	}
}
