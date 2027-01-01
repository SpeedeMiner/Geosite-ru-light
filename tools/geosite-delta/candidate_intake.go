package main

// Candidate intake only writes the discovery TSV. No rule or DAT writer is
// reachable from these commands.
import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var candidateNumberedNoiseLabelRE = regexp.MustCompile(`^(?:dev|test|stage|staging|qa|uat|preprod)[0-9]+$`)

// candidateNoiseHost identifies explicitly non-production host prefixes and
// numbered non-production environment labels (e.g. api.dev15.example.tech).
func candidateNoiseHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, prefix := range []string{"test.", "www.test.", "temp.", "old.", "www.old.", "l1-test.", "staging.", "dev."} {
		if strings.HasPrefix(host, prefix) {
			return true
		}
	}
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels)-1; i++ {
		if candidateNumberedNoiseLabelRE.MatchString(labels[i]) {
			return true
		}
	}
	return false
}

func candidateHost(raw string) string {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
			return ""
		}
		if u.Port() != "" {
			port, err := strconv.Atoi(u.Port())
			if err != nil || port < 1 || port > 65535 {
				return ""
			}
		}
		// Search URLs containing a test hostname are not candidate hosts.
		for _, values := range u.Query() {
			for _, value := range values {
				if candidateNoiseHost(value) {
					return ""
				}
			}
		}
		s = u.Hostname()
	} else if strings.Contains(s, ":") {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return ""
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
		s = host
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || !validDiscoveryDomain(ascii) {
		return ""
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
		return ""
	}
	last := ascii[strings.LastIndexByte(ascii, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return ""
	}
	switch last {
	case "local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa":
		return ""
	}
	if candidateNoiseHost(ascii) {
		return ""
	}
	return ascii
}

func candidateSuffix(host string, suffixes []string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, suffix := range suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// readCandidateRules loads local full:/domain: rules used to keep covered
// hosts out of the research queue.
func readCandidateRules(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rules := make(map[string]bool)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "domain:") || strings.HasPrefix(line, "full:") {
			host := strings.TrimSpace(line[strings.IndexByte(line, ':')+1:])
			if host != "" {
				host = strings.ToLower(strings.TrimSuffix(host, "."))
				rules[host] = rules[host] || strings.HasPrefix(line, "domain:")
			}
		}
	}
	return rules, sc.Err()
}

func candidateRuleBlocked(host string, rules map[string]bool) bool {
	for domain, descendants := range rules {
		if host == domain || (descendants && strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}

func readCandidateStateDomains(path string) (map[string]struct {
	QuarantineStatus string `json:"quarantine_status"`
	VPNSuspended     bool   `json:"vpn_suspended"`
}, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	type domainEntry struct {
		QuarantineStatus string `json:"quarantine_status"`
		VPNSuspended     bool   `json:"vpn_suspended"`
	}
	var envelope struct {
		Encoding string `json:"encoding"`
		State    struct {
			Domains map[string]domainEntry `json:"domains"`
		} `json:"state"`
		Domains map[string]domainEntry `json:"domains"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("invalid domain verification state")
	}
	domains := envelope.Domains
	if domains == nil && (envelope.Encoding == stateCodecEncoding || envelope.State.Domains != nil) {
		domains = envelope.State.Domains
	}
	if domains == nil {
		return nil, fmt.Errorf("invalid domain verification state")
	}
	out := make(map[string]struct {
		QuarantineStatus string `json:"quarantine_status"`
		VPNSuspended     bool   `json:"vpn_suspended"`
	}, len(domains))
	for host, domain := range domains {
		out[strings.ToLower(strings.TrimSuffix(host, "."))] = domain
	}
	return out, nil
}

func readCandidateState(path string) (map[string]bool, error) {
	if path == "" {
		return nil, nil
	}
	domains, err := readCandidateStateDomains(path)
	if err != nil {
		return nil, err
	}
	blocked := make(map[string]bool)
	for host, domain := range domains {
		switch strings.ToLower(domain.QuarantineStatus) {
		case "promoted", "excluded", "evicted":
			blocked[host] = true
		}
		if domain.VPNSuspended {
			blocked[host] = true
		}
	}
	return blocked, nil
}

func candidateStateBlocked(host string, blocked map[string]bool) bool {
	for domain := range blocked {
		if candidateSuffix(host, []string{domain}) {
			return true
		}
	}
	return false
}

var candidateCDN = strings.Fields("qrator.net qrator.ru ddos-guard.net ddos-guard.ru stormwall.pro stormwall.ru stormwall.network ngenix.net ngenix.ru edgecenter.ru edgecenter.net edgecdn.ru cloud.edgecore.ru yccdn.ru yccdn.cloud.yandex.net cdn.yandex.net mcs.mail.ru vkcloud-storage.ru cdn.vk.com selectel.ru selcdn.ru")
var candidateDNS = strings.Fields("reg.ru nic.ru timeweb.ru timeweb.com selectel.ru yandex.net beget.com beget.ru masterhost.ru")

func candidateTags(host string, cnames, ns, ips []string, table endpointASNTable, policy map[string][2]string, prefixes []asnPrefix) []string {
	tags := map[string]bool{}
	for _, name := range cnames {
		if candidateSuffix(name, candidateCDN) {
			tags["ru_cdn_cname"] = true
		}
	}
	for _, name := range ns {
		if candidateSuffix(name, candidateDNS) {
			tags["ru_dns_ns"] = true
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	if last != "ru" && last != "xn--p1ai" && last != "su" {
		for _, raw := range ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !publicASNIP(ip.Unmap()) {
				continue
			}
			row, ok := endpointASNLookup(table, raw)
			if ok && row.Verified && strings.TrimSpace(row.Source) != "" && strings.EqualFold(row.Country, "RU") {
				tags["non_ru_tld_in_ru_asn"] = true
			}
			p := originFor(ip, prefixes)
			if len(p.Origins) == 1 && policy[p.Origins[0]][0] == "CORE_CORPORATE" {
				tags["non_ru_tld_in_ru_asn"] = true
			}
		}
	}
	return sortedCandidateSet(tags)
}

func sortedCandidateSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func candidateScore(signals string) int {
	n := 0
	seen := map[string]bool{}
	for _, s := range strings.Split(signals, ",") {
		s = strings.TrimSpace(s)
		if seen[s] {
			continue
		}
		seen[s] = true
		switch s {
		case "non_ru_tld_in_ru_asn":
			n += 100
		case "ru_cdn_cname":
			n += 20
		case "ru_dns_ns":
			n += 10
		}
	}
	return n
}

func addCandidateSignals(row *discoveredDomainRow, signals ...string) {
	set := map[string]bool{}
	for _, s := range strings.Split(row.Signals, ",") {
		set[strings.TrimSpace(s)] = true
	}
	for _, s := range signals {
		set[s] = true
	}
	row.Signals = strings.Join(sortedCandidateSet(set), ",")
}

func appendCandidateEvidence(old, next string) string {
	if next == "" || old == next {
		return old
	}
	if old == "" {
		return next
	}
	type evidenceRecord struct {
		part string
		item importedCandidate
	}
	var textParts []string
	records := make(map[string]evidenceRecord)
	for _, part := range strings.Split(old, "; ") {
		var item importedCandidate
		if json.Unmarshal([]byte(part), &item) != nil || strings.TrimSpace(item.Source) == "" || candidateHost(item.Domain) == "" {
			if part != "" {
				textParts = append(textParts, part)
			}
			continue
		}
		domain := candidateHost(item.Domain)
		key := strings.ToLower(strings.TrimSpace(item.Source)) + "\x00" + domain
		records[key] = evidenceRecord{part: part, item: item}
	}
	var incoming importedCandidate
	if json.Unmarshal([]byte(next), &incoming) == nil && strings.TrimSpace(incoming.Source) != "" && candidateHost(incoming.Domain) != "" {
		domain := candidateHost(incoming.Domain)
		key := strings.ToLower(strings.TrimSpace(incoming.Source)) + "\x00" + domain
		records[key] = evidenceRecord{part: next, item: incoming}
	} else {
		found := false
		for _, part := range textParts {
			if part == next {
				found = true
				break
			}
		}
		if !found {
			textParts = append(textParts, next)
		}
	}
	ordered := make([]evidenceRecord, 0, len(records))
	for _, record := range records {
		ordered = append(ordered, record)
	}
	sort.Slice(ordered, func(i, j int) bool {
		pi, pj := discoverySourcePriority(ordered[i].item.Source), discoverySourcePriority(ordered[j].item.Source)
		if pi != pj {
			return pi < pj
		}
		if ordered[i].item.Source != ordered[j].item.Source {
			return ordered[i].item.Source < ordered[j].item.Source
		}
		return candidateHost(ordered[i].item.Domain) < candidateHost(ordered[j].item.Domain)
	})
	parts := append([]string(nil), textParts...)
	for _, record := range ordered {
		parts = append(parts, record.part)
	}
	return strings.Join(parts, "; ")
}

func mergeCSVUnique(a, b string) string {
	set := map[string]bool{}
	for _, raw := range []string{a, b} {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				set[part] = true
			}
		}
	}
	return strings.Join(sortedCandidateSet(set), ",")
}

// mergeDiscoveredRows deduplicates two queue rows for the same canonical host
// without losing signals, seeds, evidence, DNS metadata, or check status.
func mergeDiscoveredRows(old, next discoveredDomainRow) discoveredDomainRow {
	merged := old
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(old.Domain), "."))
	if host == "" {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(next.Domain), "."))
	}
	merged.Domain = host
	if next.Signals != "" {
		addCandidateSignals(&merged, strings.Split(next.Signals, ",")...)
	}
	merged.Seeds = appendCandidateEvidence(merged.Seeds, next.Seeds)
	merged.Evidence = appendCandidateEvidence(merged.Evidence, next.Evidence)
	merged.IPs = mergeCSVUnique(old.IPs, next.IPs)
	merged.ASNs = mergeCSVUnique(old.ASNs, next.ASNs)
	merged.Groups = mergeCSVUnique(old.Groups, next.Groups)
	if strings.EqualFold(strings.TrimSpace(old.DNSChecked), "yes") || strings.EqualFold(strings.TrimSpace(next.DNSChecked), "yes") {
		merged.DNSChecked = "yes"
	} else {
		merged.DNSChecked = "no"
	}
	return merged
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return fmt.Errorf("input path cannot be empty")
	}
	*s = append(*s, v)
	return nil
}

type importedCandidate struct {
	Domain   string `json:"domain"`
	Source   string `json:"source"`
	AppID    string `json:"app_id"`
	Evidence string `json:"evidence"`
}

func readCandidateLines(r io.Reader, visit func([]byte) bool) (int, int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 65536), 4<<20)
	good, bad := 0, 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if visit(line) {
			good++
		} else {
			bad++
		}
	}
	return good, bad, sc.Err()
}

func writeCandidateQueue(path string, rows map[string]discoveredDomainRow) error {
	names := make([]string, 0, len(rows))
	for name := range rows {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := candidateScore(rows[names[i]].Signals), candidateScore(rows[names[j]].Signals)
		if a != b {
			return a > b
		}
		_, ta := discoveryRowPrimarySource(rows[names[i]])
		_, tb := discoveryRowPrimarySource(rows[names[j]])
		if ta != tb {
			return ta < tb
		}
		return names[i] < names[j]
	})
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".candidate-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	w := csv.NewWriter(f)
	w.Comma = '\t'
	err = w.Write(strings.Fields("domain signals seeds evidence public_dns_ips matched_core_asns matched_core_groups dns_checked"))
	for _, name := range names {
		if err != nil {
			break
		}
		r := rows[name]
		err = w.Write([]string{r.Domain, r.Signals, r.Seeds, r.Evidence, r.IPs, r.ASNs, r.Groups, r.DNSChecked})
	}
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, path)
}

func candidateIntakeCommand(command string, args []string) error {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	var inputs stringListFlag
	fs.Var(&inputs, "input", "local JSONL input (repeatable)")
	queue := fs.String("queue", "", "discovery TSV queue to merge")
	dat := fs.String("dat", "", "published GeoSite DAT for coverage checks")
	review := fs.String("reviews", "", "existing review decisions TSV")
	deny := fs.String("denylist", "", "optional shared infrastructure suffix list")
	asn := fs.String("asn", "", "verified prefix/ASN/country JSON for DNS scoring")
	policy := fs.String("asn-policy", "", "project ASN policy TSV")
	prefix := fs.String("asn-prefixes", "", "project corporate prefixes")
	limit := fs.Int("limit", 200, "maximum DNS-scored candidates")
	maxNew := fs.Int("max-new", 0, "maximum new domains added to queue in one run (0 = unlimited)")
	localRU := fs.String("local-ru", "", "optional local/ru.txt rules used to prune covered queue hosts")
	localBlock := fs.String("local-block", "", "optional local/block.txt rules used to prune covered queue hosts")
	statePath := fs.String("state", "", "optional domain-verification-state.json used to prune resolved hosts")
	retiredPath := fs.String("retired", "", "optional retired-domains.json used to block re-import of retired hosts")
	pruneOnly := fs.Bool("prune-only", false, "allow 0 inputs to prune and deduplicate the existing queue")
	timeout := fs.Duration("timeout", 5*time.Second, "DNS timeout per candidate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *queue == "" || *dat == "" || *review == "" || (!*pruneOnly && len(inputs) == 0) {
		return fmt.Errorf("usage: %s -queue FILE.tsv -dat FILE.dat -reviews FILE.tsv [-input FILE.jsonl ...] [-prune-only] [options]", command)
	}
	if !strings.EqualFold(filepath.Ext(*queue), ".tsv") || *limit < 1 || *limit > 500 || *maxNew < 0 || *timeout < time.Second || *timeout > 30*time.Second {
		return fmt.Errorf("invalid queue extension or bounds")
	}
	qabs, err := filepath.Abs(*queue)
	if err != nil {
		return err
	}
	checkPaths := append([]string{*dat, *review, *deny, *asn, *policy, *prefix, *localRU, *localBlock, *statePath, *retiredPath}, inputs...)
	for _, path := range checkPaths {
		if path == "" {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if strings.EqualFold(qabs, abs) {
			return fmt.Errorf("queue must differ from inputs")
		}
		if a, e := os.Stat(qabs); e == nil {
			if b, e := os.Stat(abs); e == nil && os.SameFile(a, b) {
				return fmt.Errorf("queue aliases an input")
			}
		}
	}
	cats, err := decode(*dat)
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions(*review)
	if err != nil {
		return err
	}
	localRURules, err := readCandidateRules(*localRU)
	if err != nil {
		return err
	}
	localBlockRules, err := readCandidateRules(*localBlock)
	if err != nil {
		return err
	}
	stateBlocked, err := readCandidateState(*statePath)
	if err != nil {
		return err
	}
	var retiredMatcher retirement.Matcher
	hasRetiredMatcher := false
	if *retiredPath != "" {
		retiredEntries, err := readOptionalRetirementRegistry(*retiredPath, retirement.Parse)
		if err != nil {
			return err
		}
		if retiredEntries != nil {
			// NewMatcher ignores status=="restored", preserving confirmed restoration return path.
			retiredMatcher = retirement.NewMatcher(retiredEntries)
			hasRetiredMatcher = true
		}
	}
	prunedHosts := map[string]bool{}
	pruned := func(host string) bool {
		if candidateNoiseHost(host) || candidateRuleBlocked(host, localRURules) || candidateRuleBlocked(host, localBlockRules) || candidateStateBlocked(host, stateBlocked) {
			return true
		}
		if hasRetiredMatcher && retiredMatcher.Match(host, false) != "" {
			return true
		}
		return false
	}
	var denied []string
	if *deny != "" {
		raw, err := os.ReadFile(*deny)
		if err != nil {
			return err
		}
		denied = asnDenylist(string(raw))
	}
	eligible := func(host string) bool {
		if pruned(host) || compactDiscoveryTarget(host) || excludedDiscoveryPolicy(host) || asnDenied(host, denied) {
			if host != "" && pruned(host) {
				prunedHosts[host] = true
			}
			return false
		}
		if _, ok := reviews[host]; ok {
			return false
		}
		return true
	}
	eligibleForIntake := func(host string) bool {
		if host == "" || candidateHost(host) != host || !eligible(host) {
			return false
		}
		for _, r := range cats {
			if covered(r, host, false) {
				return false
			}
		}
		return true
	}
	rows := map[string]discoveredDomainRow{}
	if _, err := os.Stat(*queue); err == nil {
		existing, err := readDiscoveryTSVAllowDuplicates(*queue)
		if err != nil {
			return err
		}
		for _, row := range existing {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(row.Domain), "."))
			// Keep the persisted queue in sync with published RU coverage.
			// Coverage in BLOCK or another category must not remove candidates.
			if host == "" || !eligible(host) || covered(cats["RU"], host, false) {
				if host != "" {
					prunedHosts[host] = true
				}
				continue
			}
			row.Domain = host
			if prev, dup := rows[host]; dup {
				rows[host] = mergeDiscoveredRows(prev, row)
			} else {
				rows[host] = row
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	good, bad, added := 0, 0, 0

	add := func(raw, signal, seed, evidence string) {
		host := candidateHost(raw)
		if host == "" && candidateNoiseHost(raw) {
			prunedHosts[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))] = true
			return
		}
		if !eligibleForIntake(host) || host == seed {
			return
		}
		row, ok := rows[host]
		if !ok {
			if *maxNew > 0 && added >= *maxNew {
				return
			}
			row = discoveredDomainRow{Domain: host, DNSChecked: "no"}
			added++
		}
		addCandidateSignals(&row, signal)

		row.Seeds = appendCandidateEvidence(row.Seeds, seed)
		row.Evidence = appendCandidateEvidence(row.Evidence, evidence)
		rows[host] = row
	}
	type pendingCandidate struct {
		host      string
		tier      discoverySourceTier
		firstSeen int
		records   []importedCandidate
	}
	pendingByHost := make(map[string]*pendingCandidate)
	arrival := 0

	for _, inputPath := range inputs {
		f, err := os.Open(inputPath)
		if err != nil {
			return err
		}
		g, b, err := readCandidateLines(f, func(line []byte) bool {
			var item importedCandidate
			if json.Unmarshal(line, &item) != nil || candidateHost(item.Domain) == "" || strings.TrimSpace(item.Source) == "" || strings.TrimSpace(item.Evidence) == "" {
				return false
			}
			host := candidateHost(item.Domain)
			item.Domain = host
			meta, _ := json.Marshal(item)
			if existingRow, exists := rows[host]; exists {
				addCandidateSignals(&existingRow, "external_import")
				existingRow.Evidence = appendCandidateEvidence(existingRow.Evidence, string(meta))
				rows[host] = existingRow
				return true
			}
			if !eligibleForIntake(host) {
				if candidateNoiseHost(item.Domain) {
					prunedHosts[host] = true
				}
				return true
			}
			tier := discoverySourcePriority(item.Source)
			rec, ok := pendingByHost[host]
			if !ok {
				rec = &pendingCandidate{host: host, tier: tier, firstSeen: arrival}
				pendingByHost[host] = rec
			} else if tier < rec.tier {
				rec.tier = tier
			}
			rec.records = append(rec.records, item)
			arrival++
			return true
		})
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		good += g
		bad += b
	}

	pending := make([]*pendingCandidate, 0, len(pendingByHost))
	for _, rec := range pendingByHost {
		pending = append(pending, rec)
	}
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].tier != pending[j].tier {
			return pending[i].tier < pending[j].tier
		}
		return pending[i].firstSeen < pending[j].firstSeen
	})
	for _, rec := range pending {
		if *maxNew > 0 && added >= *maxNew {
			break
		}
		for _, item := range rec.records {
			meta, _ := json.Marshal(item)
			add(item.Domain, "external_import", "", string(meta))
		}
	}

	scored := 0

	if err := writeCandidateQueue(*queue, rows); err != nil {
		return err
	}
	fmt.Printf("AUDIT_CANDIDATES records=%d invalid=%d added=%d pruned=%d dns_scored=%d queue=%s auto_direct=NO\n", good, bad, added, len(prunedHosts), scored, *queue)
	return nil
}
