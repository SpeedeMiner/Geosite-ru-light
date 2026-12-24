package vpntunnel

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const vpnPoolSkipCap = 10

type vpnPoolServer struct {
	IP     string  `json:"server_ip"`
	Host   string  `json:"hostname"`
	Score  float64 `json:"score"`
	Source string  `json:"source"`
}

type vpnPoolRequest struct {
	Servers     []vpnPoolServer `json:"servers"`
	MaxServers  int             `json:"max_servers"`
	MaxAttempts int             `json:"max_attempts"`
	Day         *string         `json:"day"`
	Batch       int             `json:"batch"`
	HintsPath   string          `json:"hints_path"`
}

type vpnPoolCandidate struct {
	index, hint                         int
	server                              vpnPoolServer
	broad, narrow                       string
	group, catalog, groupHash, hostHash string
}

var vpnPoolASN = regexp.MustCompile(`\bAS([1-9][0-9]*)\b`)
var vpnPoolShortHost = regexp.MustCompile(`^vpn[0-9]+$`)

func vpnPoolHints(path string) (map[netip.Prefix]int, error) {
	hints := map[netip.Prefix]int{}
	if path == "" {
		return hints, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, comment, _ := strings.Cut(line, "#")
		if strings.Contains(prefix, ":") {
			continue
		}
		p, e := netip.ParsePrefix(strings.TrimSpace(prefix))
		if e != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, fmt.Errorf("invalid VPN origin prefix")
		}
		origins := vpnPoolASN.FindAllStringSubmatch(comment, -1)
		value := 0
		for _, m := range origins {
			n, e := strconv.Atoi(m[1])
			if e != nil {
				return nil, e
			}
			if value != 0 && value != n {
				value = -1
				break
			}
			value = n
		}
		if old, ok := hints[p]; ok && old != value {
			value = -1
		}
		hints[p] = value
	}
	return hints, scan.Err()
}

func vpnPoolHint(ip netip.Addr, hints map[netip.Prefix]int) int {
	for bits := 32; bits >= 0; bits-- {
		if n, ok := hints[netip.PrefixFrom(ip, bits).Masked()]; ok {
			if n > 0 {
				return n
			}
			return 0
		}
	}
	return 0
}

func vpnPoolHash(day string, batch int, group string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", day, batch, group))))
}

func vpnSelectPool(r vpnPoolRequest) (map[string]any, error) {
	if r.MaxServers < 1 || r.MaxServers > r.MaxAttempts || r.MaxAttempts > 6 || r.Batch < 0 || r.Batch >= 256 || len(r.Servers) > 100000 {
		return nil, fmt.Errorf("invalid VPN pool budget")
	}
	day := "None"
	if r.Day != nil {
		if _, err := time.Parse(time.DateOnly, *r.Day); err != nil {
			return nil, err
		}
		day = *r.Day
	}
	hints, err := vpnPoolHints(r.HintsPath)
	if err != nil {
		return nil, err
	}
	order := make([]int, len(r.Servers))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := r.Servers[order[i]], r.Servers[order[j]]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.IP < b.IP
	})
	ips, hosts := map[netip.Addr]bool{}, map[string]bool{}
	candidates := []vpnPoolCandidate{}
	for _, i := range order {
		s := r.Servers[i]
		ip, e := netip.ParseAddr(s.IP)
		if e != nil || !ip.Is4() {
			return nil, fmt.Errorf("invalid VPN server IPv4")
		}
		host := strings.TrimRight(strings.ToLower(s.Host), ".")
		if vpnPoolShortHost.MatchString(host) {
			host += ".opengw.net"
		}
		if ips[ip] || hosts[host] {
			continue
		}
		ips[ip], hosts[host] = true, true
		broad := netip.PrefixFrom(ip, 16).Masked().String()
		narrow := netip.PrefixFrom(ip, 20).Masked().String()
		hint := vpnPoolHint(ip, hints)
		group := broad
		if hint != 0 {
			group = "AS" + strconv.Itoa(hint)
		}
		catalog := s.Source
		if catalog == "" {
			catalog = "VPN_GATE"
		}
		candidates = append(candidates, vpnPoolCandidate{i, hint, s, broad, narrow, group, catalog,
			vpnPoolHash(day, r.Batch, group), vpnPoolHash(day, r.Batch, s.Host)})
	}
	seenGroup, seenCatalog, seenPrefix := map[string]int{}, map[string]int{}, map[string]int{}
	selected := []map[string]int{}
	names := []string{}
	origins := map[int]bool{}
	hintCount := 0
	rankLess := func(a, b vpnPoolCandidate) bool {
		ar := []int{seenGroup[a.group], seenCatalog[a.catalog], seenPrefix[a.broad], seenPrefix[a.narrow], 0}
		br := []int{seenGroup[b.group], seenCatalog[b.catalog], seenPrefix[b.broad], seenPrefix[b.narrow], 0}
		if a.catalog != "VPNOBRATNO" {
			ar[4] = 1
		}
		if b.catalog != "VPNOBRATNO" {
			br[4] = 1
		}
		for i := range ar {
			if ar[i] != br[i] {
				return ar[i] < br[i]
			}
		}
		if a.server.Score != b.server.Score {
			return a.server.Score > b.server.Score
		}
		if a.groupHash != b.groupHash {
			return a.groupHash < b.groupHash
		}
		return a.hostHash < b.hostHash
	}
	for len(candidates) > 0 && len(selected) < r.MaxAttempts+vpnPoolSkipCap {
		best := 0
		for i := 1; i < len(candidates); i++ {
			if rankLess(candidates[i], candidates[best]) {
				best = i
			}
		}
		c := candidates[best]
		candidates = append(candidates[:best], candidates[best+1:]...)
		selected = append(selected, map[string]int{"index": c.index, "hint": c.hint})
		names = append(names, c.server.Host)
		if c.hint != 0 {
			origins[c.hint] = true
			hintCount++
		}
		seenGroup[c.group]++
		seenCatalog[c.catalog]++
		seenPrefix[c.broad]++
		seenPrefix[c.narrow]++
	}
	originList := make([]int, 0, len(origins))
	for n := range origins {
		originList = append(originList, n)
	}
	sort.Ints(originList)
	meta := map[string]any{"distinct_candidate_server_hosts": len(selected), "candidate_servers_inspected": len(r.Servers),
		"attempt_candidates_selected": len(selected), "max_connection_attempts": r.MaxAttempts,
		"server_asn_lookups": 0, "distinct_candidate_asns": 0, "selected_distinct_asns": 0, "selected_asns": []int{},
		"selected_server_hosts": names, "unverified_asn_candidates": len(selected), "origin_asn_hints": originList,
		"origin_asn_hint_candidates": hintCount, "selection_policy": "distinct_host_and_ip; dynamic /16,/20 diversity; pinned server-origin rotation; verified exit ASN only"}
	return map[string]any{"selected": selected, "metadata": meta}, nil
}

func vpnPoolCommand(raw []byte) error {
	var r vpnPoolRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN pool request")
	}
	result, err := vpnSelectPool(r)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// PoolCommand runs the pool selection JSON command.
func PoolCommand(raw []byte) error { return vpnPoolCommand(raw) }
