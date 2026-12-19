package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

// Observe applies the ordinary part of an admitted State transition. Registry
// recovery and terminal archive operations remain separate authority checks.
type vpnObserveRequest struct {
	Report        vpnAdmissionRow   `json:"report"`
	Row           vpnAdmissionRow   `json:"row"`
	Admission     vpnStateAdmitted  `json:"admission"`
	Prior         vpnAdmissionRow   `json:"prior"`
	Checked       string            `json:"checked"`
	History       vpnHistoryRequest `json:"history"`
	PublicAllowed []string          `json:"public_allowed"`
	Seeds         any               `json:"seeds"`
	Traffic       any               `json:"traffic"`
}

// Restrict independently classified public addresses to the credited window.
func vpnObservationIPs(history any, proof vpnAdmissionRow, continuous bool, limit int, allowed []string) []string {
	cycles := []any{}
	if continuous {
		cycles = append(cycles, vpnAdmissionList(history)...)
	}
	cycles = append(cycles, map[string]any{"asns": proof})
	if len(cycles) > limit {
		cycles = cycles[len(cycles)-limit:]
	}
	public := map[string]bool{}
	for _, ip := range allowed {
		public[ip] = true
	}
	found := map[string]bool{}
	for _, cycle := range cycles {
		for _, value := range journalObject(journalObject(cycle)["asns"]) {
			for _, key := range []string{"exit_ip", "ip"} {
				ip := journalString(journalObject(value)[key])
				if public[ip] {
					found[ip] = true
				}
			}
		}
	}
	result := make([]string, 0, len(found))
	for ip := range found {
		result = append(result, ip)
	}
	sort.Strings(result)
	return result
}

func vpnObserveBaseline(row vpnAdmissionRow) vpnAdmissionRow {
	out := vpnAdmissionRow{}
	if !vpnAdmissionTruthy(row["cycle_key"]) {
		return out
	}
	for _, key := range []string{"cycle_key", "last_checked_at", "source", "rule_type", "consecutive_success_cycles", "consecutive_failure_cycles", "success_receipts", "failure_receipts", "published_rule", "prohibited_receipts", "consecutive_prohibited_cycles", "parking_receipts", "last_status", "vpn_failure_kind", "vpn_stability", "next_check_after", "vpn_suspended"} {
		if v, ok := row[key]; ok {
			out[key] = v
		}
	}
	return out
}

func vpnObserve(r vpnObserveRequest, registry *parkingRegistry) (vpnAdmissionRow, error) {
	a, obs, report := r.Admission, r.Row, r.Report
	if (a.Action != "observe" && a.Action != "archive_observe") || len(a.ASNs) < 2 {
		return nil, fmt.Errorf("invalid admitted observation")
	}
	host := vpnAdmissionString(obs["host"])
	daily := vpnAdmissionTruthy(report["cycle_key"])
	day := vpnAdmissionString(report["week_key"])
	if daily {
		day = vpnAdmissionString(report["cycle_key"])
	}
	previous := r.Prior
	if daily {
		previous = vpnObserveBaseline(r.Prior)
		if a.Credit.SameDay {
			previous = journalObject(r.Prior["previous_daily_cycle"])
		}
	}
	if previous == nil {
		previous = vpnAdmissionRow{}
	}
	proof := journalObject(obs["cycle_evidence"])
	if proof == nil {
		proof = vpnAdmissionRow{}
	}
	publicIPs := vpnObservationIPs(previous["success_receipts"], proof, a.Credit.Continuous, 2, r.PublicAllowed)
	parkingIPs := vpnObservationIPs(previous["parking_receipts"], proof, a.Credit.Continuous, 3, r.PublicAllowed)
	cycle := vpnAdmissionRow{"run_id": vpnAdmissionText(report["source_run"]), "source_sha": report["source_sha"],
		"verdict": a.Credit.Verdict, "asns": proof, "reasons": obs["direct_reasons"],
		"early_rehearsal": a.Credit.Early, "research": obs["research"], "core_snapshot": obs["core_snapshot"]}
	if cycle["reasons"] == nil {
		cycle["reasons"] = []any{}
	}
	values := map[string]bool{}
	prohibited := false
	for _, v := range journalObject(obs["asn_verdicts"]) {
		s := vpnAdmissionString(v)
		values[s] = true
		switch s {
		case "PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE":
			prohibited = true
		}
	}
	if daily && report["event"] == "schedule" && obs["cohort"] == "weekly_hold" && obs["manual_hold"] == true && !a.Published && vpnAdmissionText(report["evidence_contract"]) == "2" && vpnStateSHA.MatchString(vpnAdmissionString(report["plan_sha256"])) {
		cycle["manual_hold"] = true
		cycle["reasons"] = []any{}
	}
	if daily {
		cycle["cycle_key"] = day
		cycle["checked_at"] = r.Checked
	} else {
		cycle["week_key"] = day
	}
	backoff := daily && !vpnAdmissionTrue(obs["contradictory"]) && len(values) == 1
	proofProjection := map[string]vpnAdmissionRow{}
	if backoff {
		for asn, value := range proof {
			p := journalObject(value)
			err := p["error"]
			if !vpnAdmissionTruthy(err) {
				err = p["reason"]
			}
			proofProjection[asn] = vpnAdmissionRow{"http": p["http"], "error": vpnAdmissionString(err)}
		}
	}
	q := vpnAssemblyRequest{Host: host, Source: a.Source, Rule: vpnAdmissionString(obs["rule_type"]),
		Run: vpnAdmissionText(report["source_run"]), Day: day, Checked: r.Checked, ASNs: a.ASNs,
		Daily: daily, Published: a.Published, ExplicitPublished: obs["published_rule"] == true,
		ManualReview: a.Source == "unknown_rotation" && len(values) == 1 && (values["PARKED"] || values["HTTP_ONLY"]) && !vpnAdmissionTrue(obs["contradictory"]),
		Previous:     previous, Prior: r.Prior, Credit: a.Credit, Cycle: cycle, Prohibited: prohibited,
		History: r.History, Backoff: backoff, Proof: proofProjection, PublicIPs: publicIPs, Seeds: r.Seeds, Traffic: r.Traffic}
	row, err := vpnAssemble(q)
	if err != nil {
		return nil, err
	}
	eligible := daily && report["event"] == "schedule" && a.Published && !a.Credit.Early && len(values) == 1 && (values["PARKED"] || values["UNKNOWN"]) && !vpnAdmissionTrue(obs["contradictory"]) && vpnAdmissionText(report["evidence_contract"]) == "2" && vpnStateSHA.MatchString(vpnAdmissionString(report["plan_sha256"]))
	if eligible {
		ips := make([]any, len(parkingIPs))
		for i, ip := range parkingIPs {
			ips[i] = ip
		}
		proof := func(cycles []any) bool {
			return journalLifecycleEvidence("evidence-parking", map[string]any{"cycles": cycles, "public_ips": ips}, registry)
		}
		patch := vpnParkingPatch(map[string]any{"eligible": true, "continuous": a.Credit.Continuous, "cycle": cycle, "previous": previous}, proof)
		for k, v := range patch {
			row[k] = v
		}
	}
	patch, err := vpnRegistrationCandidatePatch(vpnRegistrationCandidate{Row: row, Prior: r.Prior, Continuous: a.Credit.Continuous, Checked: r.Checked, Day: day, Daily: daily})
	if err != nil {
		return nil, err
	}
	for k, v := range patch {
		row[k] = v
	}
	return row, nil
}

func vpnObserveCommand(raw []byte) error {
	var request struct {
		Registry string              `json:"registry"`
		Rows     []vpnObserveRequest `json:"rows"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF || request.Rows == nil || len(request.Rows) > 512 {
		return fmt.Errorf("invalid VPN observation batch")
	}
	registry, err := readParkingRegistry(request.Registry)
	if err != nil {
		return err
	}
	rows := make([]vpnAdmissionRow, 0, len(request.Rows))
	for _, r := range request.Rows {
		row, err := vpnObserve(r, registry)
		if err != nil {
			return err
		}
		rows = append(rows, row)
	}
	return json.NewEncoder(os.Stdout).Encode(rows)
}
