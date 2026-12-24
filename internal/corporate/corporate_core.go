package corporate

// Corporate CORE observations are evidence only; a prefix match never grants DIRECT.
import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

const corporateCoreClass = "CORE_CORPORATE"

var corporateOrigin = regexp.MustCompile(`(?i)\bAS([0-9]+)\b`)
var corporateTag = regexp.MustCompile(`^latest-geoip-client-v[0-9]+$`)

type CorporatePolicy map[uint32][2]string
type corporatePolicy = CorporatePolicy
type CorporateCorePrefix struct {
	Network string   `json:"network"`
	Origins []uint32 `json:"origins"`
}
type corporateCorePrefix = CorporateCorePrefix
type CorporateCoreMatch struct {
	ASNs   []string `json:"asns"`
	Groups []string `json:"groups"`
}
type corporateCoreMatch = CorporateCoreMatch

func parseCorporatePolicy(raw []byte) (corporatePolicy, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid ASN policy encoding")
	}
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\ufeff")))
	reader.Comma = '\t'
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	rows, e := reader.ReadAll()
	if e != nil {
		return nil, e
	}
	if len(rows) == 0 || len(rows[0]) < 3 || strings.Join(rows[0][:3], "\t") != "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP" {
		return nil, fmt.Errorf("invalid GeoIP corporate ASN policy header")
	}
	p := corporatePolicy{}
	ncore := 0
	for _, r := range rows[1:] {
		if len(r) == 0 || strings.TrimSpace(r[0]) == "" {
			continue
		}
		if len(r) != 4 || !strings.HasPrefix(r[0], "AS") {
			return nil, fmt.Errorf("invalid ASN policy row")
		}
		a, e := strconv.ParseUint(r[0][2:], 10, 32)
		if e != nil || a == 0 || r[0] != "AS"+strconv.FormatUint(a, 10) {
			return nil, fmt.Errorf("invalid ASN policy row")
		}
		asn := uint32(a)
		_, exists := p[asn]
		if exists || (r[1] != corporateCoreClass && r[1] != "SHARED_INFRA") {
			return nil, fmt.Errorf("invalid/duplicate ASN classification AS%d", asn)
		}
		p[asn] = [2]string{r[1], r[2]}
		if r[1] == corporateCoreClass {
			ncore++
		}
	}
	if ncore < 10 {
		return nil, fmt.Errorf("CORE_CORPORATE policy unexpectedly small")
	}
	return p, nil
}
func parseCorporateCore(raw []byte, p corporatePolicy) ([]corporateCorePrefix, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid CORE prefix encoding")
	}
	out := []corporateCorePrefix{}
	seen := map[netip.Prefix]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cidr, origin, ok := strings.Cut(line, "#")
		if !ok {
			return nil, fmt.Errorf("missing origin evidence on prefix line %d", i+1)
		}
		network, e := netip.ParsePrefix(strings.TrimSpace(cidr))
		if e != nil || network.Bits() == 0 || network != network.Masked() || seen[network] {
			return nil, fmt.Errorf("invalid/duplicate exact prefix on line %d", i+1)
		}
		seen[network] = true
		found := corporateOrigin.FindAllStringSubmatch(origin, -1)
		core := map[uint32]bool{}
		if len(found) == 0 {
			return nil, fmt.Errorf("unknown/missing origin on prefix line %d", i+1)
		}
		for _, m := range found {
			a, e := strconv.ParseUint(m[1], 10, 32)
			asn := uint32(a)
			v, exists := p[asn]
			if e != nil || !exists {
				return nil, fmt.Errorf("unknown/missing origin on prefix line %d", i+1)
			}
			if v[0] == corporateCoreClass {
				core[asn] = true
			}
		}
		if len(core) == 0 {
			return nil, fmt.Errorf("shared-only prefix in CORE snapshot at line %d", i+1)
		}
		asns := make([]uint32, 0, len(core))
		for a := range core {
			asns = append(asns, a)
		}
		sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
		out = append(out, corporateCorePrefix{network.String(), asns})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty CORE prefix snapshot")
	}
	return out, nil
}

// Match every covering exact prefix, not just longest-prefix origin. The latter
// is a distinct ambiguity guard used by ASN sampling, not the CORE evidence API.
func matchCorporateCore(p corporatePolicy, rows []corporateCorePrefix, queries map[string][]string) (map[string]corporateCoreMatch, error) {
	networks := make([]netip.Prefix, len(rows))
	for i, r := range rows {
		n, e := netip.ParsePrefix(r.Network)
		if e != nil || n != n.Masked() {
			return nil, fmt.Errorf("invalid CORE network")
		}
		networks[i] = n
		for _, a := range r.Origins {
			if _, ok := p[a]; !ok {
				return nil, fmt.Errorf("unknown CORE origin")
			}
		}
	}
	out := map[string]corporateCoreMatch{}
	for name, ips := range queries {
		seen := map[uint32]bool{}
		groups := map[string]bool{}
		for _, raw := range ips {
			ip, e := netip.ParseAddr(raw)
			if e != nil {
				return nil, e
			}
			for i, n := range networks {
				if n.Contains(ip) {
					for _, a := range rows[i].Origins {
						if p[a][0] == corporateCoreClass {
							seen[a] = true
							groups[p[a][1]] = true
						}
					}
				}
			}
		}
		ids := make([]uint32, 0, len(seen))
		for a := range seen {
			ids = append(ids, a)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		m := corporateCoreMatch{ASNs: []string{}, Groups: []string{}}
		for _, a := range ids {
			m.ASNs = append(m.ASNs, fmt.Sprintf("AS%d", a))
		}
		for g := range groups {
			m.Groups = append(m.Groups, g)
		}
		sort.Strings(m.Groups)
		out[name] = m
	}
	return out, nil
}

type CorporateCoreInventory struct {
	Proof    json.RawMessage       `json:"proof"`
	Policy   corporatePolicy       `json:"policy"`
	Prefixes []corporateCorePrefix `json:"prefixes"`
}
type corporateCoreInventory = CorporateCoreInventory

func verifyCorporateCoreReceipt(raw, policy, prefix []byte) (*corporateCoreInventory, error) {
	fields, e := discoveryFields(raw, []string{"repository", "tag", "assets", "validated_core_prefixes"})
	if e != nil {
		return nil, e
	}
	var proof struct {
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
		Assets     map[string]struct {
			Size int64  `json:"size"`
			SHA  string `json:"sha256"`
		} `json:"assets"`
		Count int `json:"validated_core_prefixes"`
	}
	if e := json.Unmarshal(raw, &proof); e != nil {
		return nil, e
	}
	if proof.Repository != "SpeedeMiner/Geoip-ru-server" || !corporateTag.MatchString(proof.Tag) {
		return nil, fmt.Errorf("invalid GeoIP receipt")
	}
	var assets map[string]json.RawMessage
	if e := json.Unmarshal(fields["assets"], &assets); e != nil {
		return nil, e
	}
	for name, data := range map[string][]byte{"geoip_RU_company_asn_core_bgp_prefixes.txt": prefix, "geoip_RU_company_asn_policy.tsv": policy} {
		if _, e := discoveryFields(assets[name], []string{"size", "sha256"}); e != nil {
			return nil, e
		}
		a, ok := proof.Assets[name]
		if !ok || a.Size != int64(len(data)) || a.SHA != common.SHA256Hex(data) {
			return nil, fmt.Errorf("corporate prefix digest mismatch")
		}
	}
	p, e := parseCorporatePolicy(policy)
	if e != nil {
		return nil, e
	}
	ps, e := parseCorporateCore(prefix, p)
	if e != nil {
		return nil, e
	}
	if len(ps) != proof.Count {
		return nil, fmt.Errorf("corporate prefix count mismatch")
	}
	return &corporateCoreInventory{json.RawMessage(raw), p, ps}, nil
}
func corporateCoreCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("corporate-core requires policy, prefixes, match or receipt")
	}
	var out any
	switch args[0] {
	case "policy":
		if len(args) != 2 {
			return fmt.Errorf("corporate-core policy FILE")
		}
		raw, e := os.ReadFile(args[1])
		if e != nil {
			return e
		}
		p, e := parseCorporatePolicy(raw)
		if e != nil {
			return e
		}
		out = p
	case "prefixes":
		if len(args) != 2 {
			return fmt.Errorf("corporate-core prefixes FILE")
		}
		var p corporatePolicy
		if e := ctDecode(os.Stdin, &p); e != nil {
			return e
		}
		raw, e := os.ReadFile(args[1])
		if e != nil {
			return e
		}
		ps, e := parseCorporateCore(raw, p)
		if e != nil {
			return e
		}
		out = ps
	case "match":
		if len(args) != 1 {
			return fmt.Errorf("corporate-core match")
		}
		var req struct {
			Policy   corporatePolicy       `json:"policy"`
			Prefixes []corporateCorePrefix `json:"prefixes"`
			Queries  map[string][]string   `json:"queries"`
		}
		if e := ctDecode(os.Stdin, &req); e != nil {
			return e
		}
		m, e := matchCorporateCore(req.Policy, req.Prefixes, req.Queries)
		if e != nil {
			return e
		}
		out = m
	case "receipt":
		if len(args) != 2 {
			return fmt.Errorf("corporate-core receipt FOLDER")
		}
		raw, e := os.ReadFile(filepath.Join(args[1], "geosite_RU_geoip_upstream.json"))
		if e != nil {
			return e
		}
		p, e := os.ReadFile(filepath.Join(args[1], "policy.tsv"))
		if e != nil {
			return e
		}
		ps, e := os.ReadFile(filepath.Join(args[1], "core.txt"))
		if e != nil {
			return e
		}
		proof, e := verifyCorporateCoreReceipt(raw, p, ps)
		if e != nil {
			return e
		}
		out = proof
	default:
		return fmt.Errorf("unknown corporate-core operation")
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
