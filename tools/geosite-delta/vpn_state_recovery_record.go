package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type vpnRecoveryRecordRequest struct {
	Host      string          `json:"host"`
	Report    vpnAdmissionRow `json:"report"`
	Row       vpnAdmissionRow `json:"row"`
	Entry     vpnAdmissionRow `json:"entry"`
	Domain    vpnAdmissionRow `json:"domain"`
	Prior     vpnAdmissionRow `json:"prior"`
	Applied   bool            `json:"applied"`
	PublicIPs []string        `json:"public_ips"`
	Seeds     []string        `json:"seeds"`
	Traffic   []string        `json:"traffic"`
}

func vpnRecoveryRecord(r vpnRecoveryRecordRequest) (map[string]any, error) {
	q, row, entry, old := r.Report, r.Row, r.Entry, r.Domain
	day := journalString(q["cycle_key"])
	if q["event"] != "schedule" || day == "" || journalAdmissionInt(q["evidence_contract"]) != 2 ||
		!liveSHA.MatchString(journalString(q["plan_sha256"])) || !officialOID.MatchString(journalString(q["source_sha"])) ||
		entry["status"] != "retired" || entry["rule"] != "full:"+r.Host ||
		old["quarantine_status"] != "excluded" || old["parking_shadow_only"] != false ||
		old["retirement_operation_id"] != entry["operation_id"] || r.Applied ||
		row["retirement_operation_id"] != entry["operation_id"] || row["rule_type"] != "full" ||
		row["published_rule"] != false || row["utls_complete"] != true {
		return nil, fmt.Errorf("unbound recovery target")
	}
	if r.Prior["last_cycle"] == day {
		return nil, nil
	}
	due := journalString(r.Prior["next_check_on"])
	if due == "" {
		due = journalString(entry["next_review_on"])
	}
	d, e1 := time.Parse(vpnDayLayout, day)
	next, e2 := time.Parse(vpnDayLayout, due)
	checked, e3 := time.Parse(time.RFC3339Nano, journalString(row["last_checked_at"]))
	if e1 != nil || e2 != nil || e3 != nil || d.Before(next) || checked.UTC().Format(vpnDayLayout) != day {
		return nil, fmt.Errorf("recovery observation outside due cycle")
	}
	values := journalObject(row["asn_verdicts"])
	verdicts := map[string]bool{}
	for _, v := range values {
		verdicts[journalString(v)] = true
	}
	if verdicts["VPN_EXIT_DEGRADED"] {
		return nil, nil
	}
	asns := journalObject(row["cycle_evidence"])
	bound := len(asns) == len(values)
	for id := range values {
		if _, ok := asns[id]; !ok {
			bound = false
		}
	}
	stampLayout := "2006-01-02T15:04:05+00:00"
	if checked.Nanosecond() != 0 {
		stampLayout = "2006-01-02T15:04:05.000000+00:00"
	}
	cycle := map[string]any{"cycle_key": day, "checked_at": checked.UTC().Format(stampLayout),
		"run_id": q["source_run"], "source_sha": q["source_sha"], "verdict": row["verdict"], "asns": asns,
		"reasons": row["direct_reasons"], "research": row["research"], "core_snapshot": row["core_snapshot"]}
	public := make([]any, len(r.PublicIPs))
	for i, ip := range r.PublicIPs {
		public[i] = ip
	}
	seeds, traffic := vpnAdmissionSet(r.Seeds), vpnAdmissionSet(r.Traffic)
	request := map[string]any{"host": r.Host, "day": day, "run": q["source_run"], "operation_id": entry["operation_id"],
		"cycle": cycle, "previous": map[string]any(r.Prior), "eligible": len(verdicts) == 1 && verdicts["ALIVE_RU"] && row["contradictory"] != true && bound}
	proof := func(cycles []any) bool {
		return journalLifecycleEvidence("evidence-recovery", map[string]any{"cycles": cycles, "host": r.Host,
			"public_ips": public}, nil)
	}
	reasons := func(c map[string]any) map[string]bool {
		return journalReasonSet(r.Host, c, "corporate_audit", seeds, traffic)
	}
	return vpnRecoveryPatch(request, proof, reasons)
}

func vpnRecoveryRecordCommand(raw []byte) error {
	var request vpnRecoveryRecordRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid recovery record request")
	}
	patch, err := vpnRecoveryRecord(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(patch)
}
