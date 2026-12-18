package main

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var lifecycleCategories = vpnAdmissionSet([]string{"dns_ns", "dns_cname", "tls_cert", "html_content"})
var lifecycleClosureMarkers = vpnAdmissionSet([]string{"shutdown_ru", "icq_shutdown"})
var lifecycleDNSFingerprints = map[string]string{"dns_ns": "registrar_parking_dns", "dns_cname": "parking_cname"}
var lifecycleTrustStores = vpnAdmissionSet([]string{"system", "russian_trusted_ca"})

// A proof's raw registry SHA is not sufficient: for current evidence (and
// historical evidence with the current SHA), require the actual versioned IDs.
func lifecycleFingerprintIDs(r *parkingRegistry) map[string]parkingSignal {
	out := map[string]parkingSignal{}
	for category := range lifecycleCategories {
		for _, strength := range []string{"strong", "supporting"} {
			for _, item := range r.Categories[category][strength] {
				if !parkingWeak[item.ID] {
					out[item.ID] = parkingSignal{ID: item.ID, Category: category, Strength: strength}
				}
			}
		}
	}
	return out
}
func lifecycleUniqueStrings(v any, min, max int, sorted bool) (map[string]bool, bool) {
	raw, ok := v.([]any)
	if !ok || len(raw) < min || len(raw) > max {
		return nil, false
	}
	out := map[string]bool{}
	prev := ""
	for i, x := range raw {
		s, ok := x.(string)
		if !ok || out[s] || (sorted && i > 0 && prev >= s) {
			return nil, false
		}
		out[s] = true
		prev = s
	}
	return out, true
}

func lifecycleParkingProof(p map[string]any, r *parkingRegistry, ids map[string]parkingSignal, current bool) bool {
	hash := journalString(p["registry_sha256"])
	if !liveSHA.MatchString(hash) || (current && hash != r.digest) || p["strong_page"] != true {
		return false
	}
	cats, ok := lifecycleUniqueStrings(p["categories"], 2, len(lifecycleCategories), false)
	if !ok || !cats["html_content"] {
		return false
	}
	for c := range cats {
		if !lifecycleCategories[c] {
			return false
		}
	}
	fingerprints, ok := lifecycleUniqueStrings(p["fingerprints"], 1, 64, false)
	if !ok {
		return false
	}
	mapped, strong := map[string]bool{}, false
	for id := range fingerprints {
		if utf8.RuneCountInString(id) > 100 {
			return false
		}
		if current || hash == r.digest {
			f, ok := ids[id]
			if !ok || !cats[f.Category] {
				return false
			}
			mapped[f.Category] = true
			strong = strong || (f.Category == "html_content" && f.Strength == "strong")
		}
	}
	return !(current || hash == r.digest) || (len(mapped) == len(cats) && strong)
}

func lifecycleClosureProof(a map[string]any, r *parkingRegistry, current bool) bool {
	p := journalObject(a["service_closed"])
	hash := journalString(p["registry_sha256"])
	if !journalExactFields(p, "registry_sha256", "http_status", "markers", "dns_categories", "dns_fingerprints") ||
		!liveSHA.MatchString(hash) || (current && hash != r.digest) ||
		journalAdmissionInt(p["http_status"]) != 410 || journalAdmissionInt(a["http"]) != 410 ||
		a["error"] != nil || !lifecycleTrustStores[journalString(a["first_tls_trust_store"])] {
		return false
	}
	markers, ok := lifecycleUniqueStrings(p["markers"], 1, len(lifecycleClosureMarkers), true)
	if !ok {
		return false
	}
	for m := range markers {
		if !lifecycleClosureMarkers[m] {
			return false
		}
	}
	cats, ok := lifecycleUniqueStrings(p["dns_categories"], 1, len(lifecycleDNSFingerprints), true)
	if !ok {
		return false
	}
	expected := []string{}
	for c := range cats {
		fp, ok := lifecycleDNSFingerprints[c]
		if !ok {
			return false
		}
		expected = append(expected, fp)
	}
	slices.Sort(expected)
	actual := vpnAdmissionList(p["dns_fingerprints"])
	if len(actual) != len(expected) {
		return false
	}
	for i, fp := range expected {
		if actual[i] != fp {
			return false
		}
	}
	return true
}

func lifecycleRecoveryProof(c map[string]any, host string) bool {
	raw, ok := c["reasons"].([]any)
	if !ok || len(raw) == 0 {
		return false
	}
	for _, reason := range raw {
		if !journalDirectReasons[journalString(reason)] {
			return false
		}
	}
	for _, v := range journalObject(c["asns"]) {
		a := journalObject(v)
		http := journalAdmissionInt(a["http"])
		if a["final_host"] != host || http < 200 || http >= 300 || a["error"] != nil || !lifecycleTrustStores[journalString(a["tls_trust_store"])] {
			return false
		}
	}
	return true
}

func lifecycleBoundRow(row, last map[string]any) bool {
	asns := map[string]bool{}
	for _, a := range vpnAdmissionList(row["last_asns"]) {
		asns[vpnAdmissionText(a)] = true
	}
	return row["cycle_key"] == last["cycle_key"] && row["last_status"] == last["verdict"] &&
		vpnAdmissionText(row["last_run_id"]) == vpnAdmissionText(last["run_id"]) &&
		journalSeenKeys(asns, journalObject(last["asns"]))
}

// Read-only predicate shared by State, retirement and restoration. No scope,
// rule, transaction or remote-write authorization is returned by this command.
func journalLifecycleEvidence(mode string, q map[string]any, r *parkingRegistry) bool {
	cycles := vpnAdmissionList(q["cycles"])
	max, interval := 3, 9
	if mode == "evidence-recovery" {
		max, interval = 2, 1
	} else if mode == "evidence-closure" {
		max = 1
	}
	if len(cycles) == 0 || len(cycles) > max {
		return false
	}
	public := journalAdmissionSet(q["public_ips"])
	current := q["current"] != false
	host := journalString(q["host"])
	verdict, registryHash := "", ""
	var ids map[string]parkingSignal
	if r != nil {
		ids = lifecycleFingerprintIDs(r)
	}
	runs := map[string]bool{}
	var prevDay, prevAt time.Time
	var previousReasons map[string]bool
	for i, raw := range cycles {
		c := journalObject(raw)
		kind := journalString(c["verdict"])
		if i == 0 {
			verdict = kind
		}
		if kind != verdict || (mode == "evidence-recovery" && kind != "ALIVE_RU") ||
			(mode == "evidence-closure" && kind != "UNKNOWN") ||
			(mode == "evidence-parking" && kind != "PARKED" && kind != "UNKNOWN") ||
			!journalVerifiedCycle(c, map[string]bool{kind: true}, public, true) {
			return false
		}
		day, e := time.Parse("2006-01-02", journalString(c["cycle_key"]))
		at, e2 := time.Parse(time.RFC3339Nano, journalString(c["checked_at"]))
		run := vpnAdmissionText(c["run_id"])
		if e != nil || e2 != nil || day.Year() < 1 || at.UTC().Format("2006-01-02") != journalString(c["cycle_key"]) ||
			runs[run] || (i > 0 && (!prevDay.AddDate(0, 0, interval).Equal(day) || at.Sub(prevAt) < 20*time.Hour)) {
			return false
		}
		runs[run] = true
		prevDay, prevAt = day, at
		if mode == "evidence-recovery" {
			if host == "" || !lifecycleRecoveryProof(c, host) {
				return false
			}
			reasons := journalAdmissionSet(c["reasons"])
			if i > 0 && len(journalReasonIntersection(previousReasons, reasons)) == 0 {
				return false
			}
			previousReasons = reasons
			continue
		}
		for _, raw := range journalObject(c["asns"]) {
			a := journalObject(raw)
			key := "parking"
			if kind == "UNKNOWN" {
				key = "service_closed"
				if !lifecycleClosureProof(a, r, current) {
					return false
				}
			} else if !lifecycleParkingProof(journalObject(a[key]), r, ids, current) {
				return false
			}
			h := journalString(journalObject(a[key])["registry_sha256"])
			if registryHash != "" && h != registryHash {
				return false
			}
			registryHash = h
		}
	}
	if raw, ok := q["row"]; ok && raw != nil {
		row := journalObject(raw)
		if row == nil || !lifecycleBoundRow(row, journalObject(cycles[len(cycles)-1])) {
			return false
		}
	}
	return true
}

// journalParkingScopeEvidence validates the independent registry identity
// attached to a parking observation. It is deliberately separate from
// parking receipts: RDAP registration and delegated DNS never establish that
// a hostname is parked or authorize a routing change.
func journalParkingScopeEvidence(host, cycle, run string, scope map[string]any) bool {
	if !vpnValidHost(host) || compactDiscoveryTarget(host) || cycle == "" || run == "" || scope == nil ||
		journalString(scope["cycle_key"]) != cycle || vpnAdmissionText(scope["run_id"]) != run {
		return false
	}
	reg := journalObject(scope["registration"])
	if reg == nil || reg["status"] != "registered" {
		return false
	}
	root := journalString(reg["registrable_domain"])
	if root == "" || !vpnValidHost(root) || (host != root && !strings.HasSuffix(host, "."+root)) {
		return false
	}
	psl, err := registrationPSLLoad()
	if err != nil {
		return false
	}
	suffix := registrationPSLSuffix(psl.icann, host, true)
	if suffix == "" {
		return false
	}
	labels, suffixLabels := strings.Split(host, "."), strings.Count(suffix, ".")+1
	if len(labels) <= suffixLabels || strings.Join(labels[len(labels)-suffixLabels-1:], ".") != root {
		return false
	}

	dns := journalObject(reg["dns"])
	answers, ok := dns["answers"].([]any)
	if !ok || dns["status"] != "delegated" || len(answers) == 0 {
		return false
	}
	delegated := false
	for _, raw := range answers {
		answer := journalObject(raw)
		if answer == nil {
			return false
		}
		if answer["rcode"] == "NXDOMAIN" {
			return false
		}
		rawIP := journalString(answer["ip"])
		if rawIP == "" {
			continue
		}
		ip, parseErr := netip.ParseAddr(rawIP)
		if parseErr != nil || ip.Zone() != "" {
			return false
		}
		ip = ip.Unmap()
		if !(publicASNIP(ip) || (ip == netip.MustParseAddr("192.0.0.9") || ip == netip.MustParseAddr("192.0.0.10"))) {
			continue
		}
		ns := false
		switch value := answer["ns"].(type) {
		case string:
			ns = value != ""
		case []any:
			ns = len(value) != 0
		}
		if answer["rcode"] == "NOERROR" && ns &&
			(answer["ns_referral"] == true || answer["aa"] == true) {
			delegated = true
		}
	}
	if !delegated {
		return false
	}

	rdap := journalObject(reg["rdap"])
	if rdap == nil || rdap["status"] != "registered" || journalAdmissionInt(rdap["http"]) != 200 {
		return false
	}
	rawURL := journalString(rdap["url"])
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Port() != "" && u.Port() != "443") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/domain/"+root)
}

func journalLifecycleRequest(mode string, q map[string]any) (any, error) {
	var registry *parkingRegistry
	if mode != "evidence-recovery" {
		var err error
		registry, err = readParkingRegistry(journalString(q["registry"]))
		if err != nil {
			return nil, err
		}
	}
	return journalLifecycleEvidence(mode, q, registry), nil
}
