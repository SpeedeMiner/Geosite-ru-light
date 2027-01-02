package journal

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
func lifecycleFingerprintIDs(r *ParkingRegistry) map[string]parkingSignal {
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

func lifecycleParkingProof(a, p map[string]any, r *ParkingRegistry, ids map[string]parkingSignal, host string, current bool) bool {
	if r == nil {
		return false
	}
	hash := JournalString(p["registry_sha256"])
	if !liveSHA.MatchString(hash) || (current && hash != r.Digest) || p["strong_page"] != true {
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
	if raw, exists := p["registrar_expired"]; exists {
		flag, ok := raw.(bool)
		if !ok {
			return false
		}
		if flag {
			if (!cats["dns_ns"] && !cats["dns_cname"]) ||
				(!fingerprints["registrar_parking_dns"] && !fingerprints["parking_cname"]) ||
				(!fingerprints["expired_ru"] && !fingerprints["expired_en"]) {
				return false
			}
			if host != "" && JournalString(a["final_host"]) != host {
				return false
			}
			if a["first_tls_trust_store"] != nil && !lifecycleTrustStores[JournalString(a["first_tls_trust_store"])] {
				return false
			}
		}
	}
	mapped, strong := map[string]bool{}, false
	for id := range fingerprints {
		if utf8.RuneCountInString(id) > 100 {
			return false
		}
		if current || hash == r.Digest {
			f, ok := ids[id]
			if !ok || !cats[f.Category] {
				return false
			}
			mapped[f.Category] = true
			strong = strong || (f.Category == "html_content" && f.Strength == "strong" && id != "for_sale_en" && id != "for_sale_ru")
		}
	}
	return !(current || hash == r.Digest) || (len(mapped) == len(cats) && strong)
}

func lifecycleClosureProof(a map[string]any, r *ParkingRegistry, host string, current bool) bool {
	if r == nil {
		return false
	}
	if host != "" && JournalString(a["final_host"]) != host {
		return false
	}
	p := JournalObject(a["service_closed"])
	hash := JournalString(p["registry_sha256"])
	if !JournalExactFields(p, "registry_sha256", "http_status", "markers", "dns_categories", "dns_fingerprints") ||
		!liveSHA.MatchString(hash) || (current && hash != r.Digest) ||
		JournalAdmissionInt(p["http_status"]) != 410 || JournalAdmissionInt(a["http"]) != 410 ||
		a["error"] != nil || !lifecycleTrustStores[JournalString(a["first_tls_trust_store"])] {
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
		if !journalDirectReasons[JournalString(reason)] {
			return false
		}
	}
	for _, v := range JournalObject(c["asns"]) {
		a := JournalObject(v)
		http := JournalAdmissionInt(a["http"])
		if a["final_host"] != host || http < 200 || http >= 300 || a["error"] != nil || !lifecycleTrustStores[JournalString(a["tls_trust_store"])] {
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
		journalSeenKeys(asns, JournalObject(last["asns"]))
}

// Read-only predicate shared by State, retirement and restoration. No scope,
// rule, transaction or remote-write authorization is returned by this command.
func JournalLifecycleEvidence(mode string, q map[string]any, r *ParkingRegistry) bool {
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
	public := JournalAdmissionSet(q["public_ips"])
	current := q["current"] != false
	host := JournalString(q["host"])
	if host == "" && q["row"] != nil {
		host = JournalString(JournalObject(q["row"])["domain"])
	}
	verdict, registryHash := "", ""
	var ids map[string]parkingSignal
	if r != nil {
		ids = lifecycleFingerprintIDs(r)
	}
	runs := map[string]bool{}
	var prevDay, prevAt time.Time
	var previousReasons map[string]bool
	for i, raw := range cycles {
		c := JournalObject(raw)
		kind := JournalString(c["verdict"])
		if i == 0 {
			verdict = kind
		}
		if kind != verdict || (mode == "evidence-recovery" && kind != "ALIVE_RU") ||
			(mode == "evidence-closure" && kind != "UNKNOWN") ||
			(mode == "evidence-parking" && kind != "PARKED" && kind != "UNKNOWN") ||
			!JournalVerifiedCycle(c, map[string]bool{kind: true}, public, true) {
			return false
		}
		day, e := time.Parse("2006-01-02", JournalString(c["cycle_key"]))
		at, e2 := time.Parse(time.RFC3339Nano, JournalString(c["checked_at"]))
		run := vpnAdmissionText(c["run_id"])
		validDay := prevDay.AddDate(0, 0, interval).Equal(day)
		if mode == "evidence-parking" {
			validDay = !day.Before(prevDay.AddDate(0, 0, interval-1)) && !day.After(prevDay.AddDate(0, 0, interval+1))
		}
		if e != nil || e2 != nil || day.Year() < 1 || at.UTC().Format("2006-01-02") != JournalString(c["cycle_key"]) ||
			runs[run] || (i > 0 && (!validDay || at.Sub(prevAt) < 20*time.Hour)) {
			return false
		}
		runs[run] = true
		prevDay, prevAt = day, at
		if mode == "evidence-recovery" {
			if host == "" || !lifecycleRecoveryProof(c, host) {
				return false
			}
			reasons := JournalAdmissionSet(c["reasons"])
			if i > 0 && len(JournalReasonIntersection(previousReasons, reasons)) == 0 {
				return false
			}
			previousReasons = reasons
			continue
		}
		if kind == "UNKNOWN" && len(JournalObject(c["asns"])) == 1 {
			if JournalString(JournalObject(c["direct_corroboration"])["matched_category"]) != "service_closed" {
				return false
			}
		}
		for _, raw := range JournalObject(c["asns"]) {
			a := JournalObject(raw)
			key := "parking"
			if kind == "UNKNOWN" {
				key = "service_closed"
				if !lifecycleClosureProof(a, r, host, current) {
					return false
				}
			} else if !lifecycleParkingProof(a, JournalObject(a[key]), r, ids, host, current) {
				return false
			}
			h := JournalString(JournalObject(a[key])["registry_sha256"])
			if registryHash != "" && h != registryHash {
				return false
			}
			registryHash = h
		}
	}
	if raw, ok := q["row"]; ok && raw != nil {
		row := JournalObject(raw)
		if row == nil || !lifecycleBoundRow(row, JournalObject(cycles[len(cycles)-1])) {
			return false
		}
	}
	return true
}

// JournalParkingScopeEvidence validates the independent registry identity
// attached to a parking observation. It is deliberately separate from
// parking receipts: RDAP registration and delegated DNS never establish that
// a hostname is parked or authorize a routing change.
func JournalParkingScopeEvidence(host, cycle, run string, scope map[string]any) bool {
	if !vpnValidHost(host) || compactDiscoveryTarget(host) || cycle == "" || run == "" || scope == nil ||
		JournalString(scope["cycle_key"]) != cycle || vpnAdmissionText(scope["run_id"]) != run {
		return false
	}
	reg := JournalObject(scope["registration"])
	if reg == nil || reg["status"] != "registered" {
		return false
	}
	root := JournalString(reg["registrable_domain"])
	if root == "" || !vpnValidHost(root) || (host != root && !strings.HasSuffix(host, "."+root)) {
		return false
	}
	suffix, err := registrationPSLSuffix(host)
	if err != nil || suffix == "" {
		return false
	}
	labels, suffixLabels := strings.Split(host, "."), strings.Count(suffix, ".")+1
	if len(labels) <= suffixLabels || strings.Join(labels[len(labels)-suffixLabels-1:], ".") != root {
		return false
	}

	dns := JournalObject(reg["dns"])
	answers, ok := dns["answers"].([]any)
	if !ok || dns["status"] != "delegated" || len(answers) == 0 {
		return false
	}
	delegated := false
	for _, raw := range answers {
		answer := JournalObject(raw)
		if answer == nil {
			return false
		}
		if answer["rcode"] == "NXDOMAIN" {
			return false
		}
		rawIP := JournalString(answer["ip"])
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

	rdap := JournalObject(reg["rdap"])
	if rdap == nil || rdap["status"] != "registered" || JournalAdmissionInt(rdap["http"]) != 200 {
		return false
	}
	rawURL := JournalString(rdap["url"])
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Port() != "" && u.Port() != "443") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/domain/"+root)
}

func journalLifecycleRequest(mode string, q map[string]any) (any, error) {
	var registry *ParkingRegistry
	if mode != "evidence-recovery" {
		var err error
		registry, err = readParkingRegistry(JournalString(q["registry"]))
		if err != nil {
			return nil, err
		}
	}
	return JournalLifecycleEvidence(mode, q, registry), nil
}
