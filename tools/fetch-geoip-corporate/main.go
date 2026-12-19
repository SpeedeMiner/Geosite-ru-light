// Fetch a coherent corporate ASN inventory from the rolling GeoIP release.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	repo         = "SpeedeMiner/Geoip-ru-server"
	rolling      = "latest-geoip-client-v"
	refsPath     = "git/matching-refs/tags/" + rolling
	limit        = 2 * 1024 * 1024
	registryName = "geoip_RU_company_asns.txt"
	policyName   = "geoip_RU_company_asn_policy.tsv"
	manifestName = "geoip_RU_company_asn_manifest.tsv"
	coreName     = "geoip_RU_company_asn_core_bgp_prefixes.txt"
	allName      = "geoip_RU_company_asn_bgp_prefixes.txt"
	coreClass    = "CORE_CORPORATE"
	sharedClass  = "SHARED_INFRA"
)

var names = map[string]string{
	registryName: "company-asns.txt", policyName: "policy.tsv", manifestName: "company-manifest.tsv",
	coreName: "core.txt", allName: "company-prefixes.txt",
}
var (
	tagPattern    = regexp.MustCompile(`^refs/tags/latest-geoip-client-v([1-9][0-9]*)$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	tokenPattern  = regexp.MustCompile(`^[A-Za-z0-9._~+/\-]+=*$`)
)

type asset struct {
	ID     int64  `json:"id"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	URL    string `json:"url"`
}
type snapshot struct {
	Repository        string           `json:"repository"`
	Tag               string           `json:"tag"`
	ReleaseID         int64            `json:"release_id"`
	Assets            map[string]asset `json:"assets"`
	PolicyASNs        int              `json:"validated_policy_asns"`
	CorePrefixes      int              `json:"validated_core_prefixes"`
	AllPrefixes       int              `json:"validated_all_prefixes"`
	CoreASNs          int              `json:"core_asns"`
	SharedASNs        int              `json:"shared_asns"`
	AmbiguousPrefixes int              `json:"ambiguous_origin_prefixes"`
}

type readFunc func(string) ([]byte, error)

// Keep curl's bounded retry/timeout behavior. API credentials go only to the
// fixed API origin, through stdin; asset requests never carry credentials.
func curlCommand(path, token string, api bool) (*exec.Cmd, error) {
	args := []string{"--disable", "-fsS", "--retry", "2", "--connect-timeout", "10"}
	if api {
		args = append(args, "--max-time", "20", "--max-filesize", "8388608", "--header", "Accept: application/vnd.github+json", "--header", "X-GitHub-Api-Version: 2022-11-28")
		if token != "" {
			if !tokenPattern.MatchString(token) {
				return nil, fmt.Errorf("invalid GitHub API token format")
			}
			args = append(args, "--header", "@-")
		}
		cmd := exec.Command("curl", append(args, "https://api.github.com/repos/"+repo+"/"+path)...)
		if token != "" {
			cmd.Stdin = strings.NewReader("Authorization: Bearer " + token + "\n")
		}
		return cmd, nil
	}
	return exec.Command("curl", append(args, "--location", "--proto", "=https", "--proto-redir", "=https", "--max-time", "30", "--max-filesize", strconv.Itoa(limit), path)...), nil
}

func readCurl(path, token string, api bool) ([]byte, error) {
	cmd, err := curlCommand(path, token, api)
	if err != nil {
		return nil, err
	}
	return cmd.Output()
}

func selectTag(data []byte) (string, error) {
	var refs []struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal(data, &refs); err != nil {
		return "", err
	}
	var max uint64
	for _, ref := range refs {
		if m := tagPattern.FindStringSubmatch(ref.Ref); m != nil {
			v, err := strconv.ParseUint(m[1], 10, 64)
			if err != nil {
				return "", err
			}
			if v > max {
				max = v
			}
		}
	}
	if max < 41 {
		return "", fmt.Errorf("no supported GeoIP rolling tag")
	}
	return rolling + strconv.FormatUint(max, 10), nil
}

func releaseAssets(data []byte, tag string) (snapshot, error) {
	var r struct {
		Tag        string `json:"tag_name"`
		ID         int64  `json:"id"`
		Draft      *bool  `json:"draft"`
		Prerelease *bool  `json:"prerelease"`
		Assets     []struct {
			Name   string `json:"name"`
			ID     int64  `json:"id"`
			Size   int    `json:"size"`
			Digest string `json:"digest"`
			URL    string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return snapshot{}, err
	}
	if r.Tag != tag || r.ID <= 0 || r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease {
		return snapshot{}, fmt.Errorf("upstream release identity mismatch")
	}
	s := snapshot{Repository: repo, Tag: tag, ReleaseID: r.ID, Assets: make(map[string]asset)}
	for _, a := range r.Assets {
		if _, ok := names[a.Name]; !ok {
			continue
		}
		url := "https://github.com/" + repo + "/releases/download/" + tag + "/" + a.Name
		if _, duplicate := s.Assets[a.Name]; duplicate || a.ID <= 0 || a.Size <= 0 || a.Size > limit || !digestPattern.MatchString(a.Digest) || a.URL != url {
			return snapshot{}, fmt.Errorf("invalid upstream asset metadata: %s", a.Name)
		}
		s.Assets[a.Name] = asset{a.ID, a.Digest[7:], a.Size, url}
	}
	if len(s.Assets) != len(names) {
		return snapshot{}, fmt.Errorf("missing required upstream corporate artifacts")
	}
	return s, nil
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func lines(data []byte) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return out
}

func validASN(s string) bool {
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "AS"), 10, 32)
	return err == nil && n > 0 && s == "AS"+strconv.FormatUint(n, 10)
}

// The upstream files are plain TSV, including unescaped quotes in entity names.
func rows(data []byte, header string, width int) (map[string][]string, error) {
	ls := lines(data)
	if header != "" {
		if len(ls) == 0 || ls[0] != header {
			return nil, fmt.Errorf("invalid corporate TSV header")
		}
		ls = ls[1:]
	}
	out := make(map[string][]string)
	for _, line := range ls {
		f := strings.Split(line, "\t")
		if len(f) != width || !validASN(f[0]) || out[f[0]] != nil {
			return nil, fmt.Errorf("invalid/duplicate corporate ASN row: %q", line)
		}
		out[f[0]] = f
	}
	return out, nil
}

func prefixes(data []byte, policy map[string][]string) (map[netip.Prefix][]string, error) {
	out := make(map[netip.Prefix][]string)
	for _, line := range lines(data) {
		cidr, origin, ok := strings.Cut(line, "#")
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if !ok || err != nil || p.Bits() == 0 || p != p.Masked() || out[p] != nil {
			return nil, fmt.Errorf("invalid/duplicate exact prefix: %q", line)
		}
		asns := strings.Split(strings.TrimSpace(origin), ",")
		seen := make(map[string]bool)
		for _, asn := range asns {
			if policy[asn] == nil || seen[asn] {
				return nil, fmt.Errorf("unknown/duplicate origin: %q", line)
			}
			seen[asn] = true
		}
		out[p] = asns
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty corporate prefix snapshot")
	}
	return out, nil
}

// Both upstream prefix files bind the registry, policy and selected-origin input.
func prefixBinding(data map[string][]byte, name string) (string, error) {
	wanted := map[string]string{
		"company_registry_sha256": digest(data[registryName]),
		"exception_policy_sha256": digest(data[policyName]),
	}
	seen := make(map[string]string)
	for _, line := range strings.Split(string(data[name]), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), "=")
		if !strings.HasPrefix(line, "#") || !ok {
			continue
		}
		if _, required := wanted[key]; !required && key != "selected_origin_input_sha256" {
			continue
		}
		if _, duplicate := seen[key]; duplicate {
			return "", fmt.Errorf("duplicate prefix binding: %s", name)
		}
		seen[key] = value
	}
	for key, value := range wanted {
		if seen[key] != value {
			return "", fmt.Errorf("prefix binding mismatch: %s %s", name, key)
		}
	}
	origin := seen["selected_origin_input_sha256"]
	if !digestPattern.MatchString("sha256:" + origin) {
		return "", fmt.Errorf("missing selected-origin binding: %s", name)
	}
	return origin, nil
}

// Bind the full registry, classifications, manifest and exact prefixes. Multi-
// origin prefixes retain all origins; they are not a unique corporate identity.
// This is inventory/provenance only, not a new DIRECT admission rule.
func validate(data map[string][]byte, s *snapshot) error {
	for name := range names {
		if !utf8.Valid(data[name]) {
			return fmt.Errorf("invalid UTF-8: %s", name)
		}
	}
	registry, err := rows(data[registryName], "", 4)
	if err != nil {
		return err
	}
	policy, err := rows(data[policyName], "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE", 4)
	if err != nil {
		return err
	}
	manifest, err := rows(data[manifestName], "ASN\tCOMPANY_GROUP\tLEGAL_ENTITY_OR_NOTE\tEVIDENCE\tACTIVE_IN_IPVERSE\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\tALSO_RIR_RU\tALSO_RIR_BY_KZ", 10)
	if err != nil {
		return err
	}
	if len(registry) != len(policy) || len(registry) != len(manifest) {
		return fmt.Errorf("incomplete corporate ASN inventory")
	}
	for asn, r := range registry {
		p, m := policy[asn], manifest[asn]
		if p == nil || m == nil || r[1] == "" || r[2] == "" || r[3] == "" || p[2] != r[1] || !reflect.DeepEqual(r, m[:4]) {
			return fmt.Errorf("inconsistent corporate inventory: %s", asn)
		}
		switch p[1] {
		case coreClass:
			s.CoreASNs++
		case sharedClass:
			s.SharedASNs++
		default:
			return fmt.Errorf("unknown ASN class: %s", asn)
		}
	}
	if s.CoreASNs < 10 {
		return fmt.Errorf("CORE_CORPORATE policy unexpectedly small")
	}
	allOrigin, err := prefixBinding(data, allName)
	if err != nil {
		return err
	}
	coreOrigin, err := prefixBinding(data, coreName)
	if err != nil {
		return err
	}
	if allOrigin != coreOrigin {
		return fmt.Errorf("different selected-origin inputs")
	}
	all, err := prefixes(data[allName], policy)
	if err != nil {
		return err
	}
	core, err := prefixes(data[coreName], policy)
	if err != nil {
		return err
	}
	counts := make(map[string][2]int)
	for p, asns := range all {
		if len(asns) > 1 {
			s.AmbiguousPrefixes++
		}
		hasCore := false
		for _, asn := range asns {
			c := counts[asn]
			if p.Addr().Is4() {
				c[0]++
			} else {
				c[1]++
			}
			counts[asn] = c
			hasCore = hasCore || policy[asn][1] == coreClass
		}
		if (core[p] != nil) != hasCore || (hasCore && !reflect.DeepEqual(core[p], asns)) {
			return fmt.Errorf("inconsistent CORE origin subset: %s", p)
		}
	}
	for p := range core {
		if all[p] == nil {
			return fmt.Errorf("CORE prefix missing from full inventory: %s", p)
		}
	}
	for asn, m := range manifest {
		c := counts[asn]
		if m[6] != strconv.Itoa(c[0]) || m[7] != strconv.Itoa(c[1]) || (m[4] != "yes" && m[4] != "no") || (m[4] == "no" && c != [2]int{}) {
			return fmt.Errorf("inconsistent manifest prefix counts: %s", asn)
		}
	}
	s.PolicyASNs, s.CorePrefixes, s.AllPrefixes = len(policy), len(core), len(all)
	return nil
}

func fetch(output, receipt string, get, retrieve readFunc) (snapshot, error) {
	if err := os.Remove(receipt); err != nil && !os.IsNotExist(err) {
		return snapshot{}, err
	}
	readTag := func() (string, error) {
		b, err := get(refsPath)
		if err != nil {
			return "", err
		}
		return selectTag(b)
	}
	tag, err := readTag()
	if err != nil {
		return snapshot{}, err
	}
	readRelease := func() (snapshot, error) {
		b, err := get("releases/tags/" + tag)
		if err != nil {
			return snapshot{}, err
		}
		return releaseAssets(b, tag)
	}
	first, err := readRelease()
	if err != nil {
		return snapshot{}, err
	}
	data := make(map[string][]byte)
	for name, a := range first.Assets {
		b, err := retrieve(a.URL)
		if err != nil {
			return snapshot{}, err
		}
		if len(b) != a.Size || digest(b) != a.SHA256 {
			return snapshot{}, fmt.Errorf("upstream digest/size mismatch: %s", name)
		}
		data[name] = b
	}
	last, err := readRelease()
	if err != nil {
		return snapshot{}, err
	}
	latest, err := readTag()
	if err != nil {
		return snapshot{}, err
	}
	if !reflect.DeepEqual(first, last) || latest != tag {
		return snapshot{}, fmt.Errorf("upstream release changed during download")
	}
	if err := validate(data, &first); err != nil {
		return snapshot{}, err
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return snapshot{}, err
	}
	for name, file := range names {
		if err := os.WriteFile(filepath.Join(output, file), data[name], 0644); err != nil {
			return snapshot{}, err
		}
	}
	b, err := json.MarshalIndent(first, "", "  ")
	if err != nil {
		return snapshot{}, err
	}
	if err := os.WriteFile(receipt, append(b, '\n'), 0644); err != nil {
		return snapshot{}, err
	}
	return first, nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: fetch-geoip-corporate OUTPUT RECEIPT")
		os.Exit(2)
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	s, err := fetch(os.Args[1], os.Args[2], func(path string) ([]byte, error) { return readCurl(path, token, true) }, func(url string) ([]byte, error) { return readCurl(url, "", false) })
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Verified %s: %d policy ASNs (%d CORE, %d shared); %d core / %d total prefixes (%d multi-origin)\n", s.Tag, s.PolicyASNs, s.CoreASNs, s.SharedASNs, s.CorePrefixes, s.AllPrefixes, s.AmbiguousPrefixes)
}
