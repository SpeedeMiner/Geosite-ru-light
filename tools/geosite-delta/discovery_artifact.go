package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type discoveryNode struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Value string `json:"value"`
}
type discoveryEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Type   string `json:"type"`
}
type discoveryGraphData struct {
	Schema int             `json:"schema_version"`
	Mode   string          `json:"mode"`
	Max    int             `json:"max_depth"`
	Depth  map[string]*int `json:"depth"`
	Nodes  []discoveryNode `json:"nodes"`
	Edges  []discoveryEdge `json:"edges"`
}
type discoveryArtifactInput struct {
	Graph json.RawMessage `json:"graph"`
	Rows  []struct {
		Domain string `json:"domain"`
	} `json:"rows"`
	Seeds []string        `json:"seeds"`
	Deny  []string        `json:"denylist"`
	State json.RawMessage `json:"state"`
}

// encoding/json accepts case-insensitive struct keys; the artifact contracts
// use exact field names. Do not let an alias override a bound field.
func discoveryFields(raw []byte, required []string, optional ...string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, fmt.Errorf("invalid discovery object")
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, fmt.Errorf("missing discovery field: %s", k)
		}
	}
	for k := range m {
		for _, known := range append(append([]string{}, required...), optional...) {
			if k != known && strings.EqualFold(k, known) {
				return nil, fmt.Errorf("noncanonical discovery field: %s", k)
			}
		}
	}
	return m, nil
}
func discoveryObjects(raw json.RawMessage, required []string, optional ...string) error {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return fmt.Errorf("invalid discovery object list")
	}
	for _, row := range rows {
		if _, err := discoveryFields(row, required, optional...); err != nil {
			return err
		}
	}
	return nil
}

func discoveryShared(host string, deny []string) bool {
	for _, suffix := range deny {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
func discoveryDeny(path string) ([]string, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s != "" && !strings.HasPrefix(s, "#") {
			out = append(out, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), ".")))
		}
	}
	return out, nil
}
func discoveryHostNode(n discoveryNode) bool { return n.Type == "Domain" || n.Type == "Subdomain/API" }
func discoveryDocumentEdge(kind string) bool {
	switch kind {
	case "TLS_SAN", "CT_SAN", "HTTPS_REDIRECT", "HTML_CANONICAL", "ASSETLINKS", "MANIFEST", "HTML_PRECONNECT", "CSP", "CSP_REPORT_ONLY":
		return true
	}
	return false
}
func discoveryEdgeLess(a, b discoveryEdge) bool {
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Target != b.Target {
		return a.Target < b.Target
	}
	return a.Type < b.Type
}

// The graph is provenance only. The checker is intentionally independent of
// the graph producer; no graph observation can authorize a routing change.
func validateDiscoveryArtifact(in discoveryArtifactInput) (map[string]any, error) {
	fields, e := discoveryFields(in.Graph, []string{"schema_version", "mode", "max_depth", "depth", "nodes", "edges"})
	if e != nil {
		return nil, e
	}
	if e = discoveryObjects(fields["nodes"], []string{"id", "type", "value"}); e != nil {
		return nil, e
	}
	if e = discoveryObjects(fields["edges"], []string{"source", "target", "type"}); e != nil {
		return nil, e
	}
	var g discoveryGraphData
	if e = ctDecode(strings.NewReader(string(in.Graph)), &g); e != nil {
		return nil, e
	}
	seeds := map[string]bool{}
	for _, h := range in.Seeds {
		seeds[h] = true
	}
	if g.Schema != 1 || g.Mode != "PROVENANCE_ONLY" || g.Max != 2 || g.Depth == nil || g.Nodes == nil || g.Edges == nil {
		return nil, fmt.Errorf("invalid graph schema")
	}
	nodes := map[string]discoveryNode{}
	hosts := map[string]bool{}
	for i, n := range g.Nodes {
		if i > 0 && g.Nodes[i-1].ID >= n.ID {
			return nil, fmt.Errorf("duplicate or unordered nodes")
		}
		if n.ID != n.Type+":"+n.Value {
			return nil, fmt.Errorf("inconsistent node identity")
		}
		nodes[n.ID] = n
		if discoveryHostNode(n) {
			h := n.Value
			if !vpnValidHost(h) || (compactDiscoveryTarget(h) && !seeds[h]) || excludedDiscoveryPolicy(h) {
				return nil, fmt.Errorf("prohibited host node")
			}
			hosts[h] = true
		}
	}
	depth := map[string]int{}
	maxDepth := 0
	for h, n := range g.Depth {
		if n == nil || *n < 0 || *n > 2 || (*n == 0 && !seeds[h]) || (compactDiscoveryTarget(h) && !seeds[h]) {
			return nil, fmt.Errorf("invalid graph depth")
		}
		if !hosts[h] {
			return nil, fmt.Errorf("depth without host node")
		}
		depth[h] = *n
		if *n > maxDepth {
			maxDepth = *n
		}
	}
	for h := range seeds {
		if d, ok := depth[h]; !ok || d != 0 {
			return nil, fmt.Errorf("curated roots missing")
		}
	}
	traversable := func(n discoveryNode) bool {
		d, ok := depth[n.Value]
		return discoveryHostNode(n) && ok && d < 2 && !discoveryShared(n.Value, in.Deny)
	}
	incoming := map[string][]string{}
	dns := map[string]string{}
	for i, e := range g.Edges {
		if i > 0 && !discoveryEdgeLess(g.Edges[i-1], e) {
			return nil, fmt.Errorf("duplicate or unordered edges")
		}
		src, sok := nodes[e.Source]
		dst, dok := nodes[e.Target]
		if !sok || !dok {
			return nil, fmt.Errorf("dangling graph edge")
		}
		switch {
		case strings.HasPrefix(e.Type, "DNS_"):
			if !traversable(src) || dst.Type != "DNS Dependency" {
				return nil, fmt.Errorf("invalid DNS traversal")
			}
			if _, ok := dns[e.Target]; ok {
				return nil, fmt.Errorf("ambiguous DNS dependency")
			}
			dns[e.Target] = src.Value
		case discoveryDocumentEdge(e.Type):
			if !traversable(src) || !discoveryHostNode(dst) || compactDiscoveryTarget(dst.Value) {
				return nil, fmt.Errorf("invalid domain traversal")
			}
			incoming[dst.Value] = append(incoming[dst.Value], src.Value)
		case e.Type == "SHARED_IP" || e.Type == "ASN" || e.Type == "SHARED_INFRA":
			if !discoveryHostNode(src) || dst.Type != "Infrastructure" {
				return nil, fmt.Errorf("invalid terminal infrastructure")
			}
		case e.Type == "OPERATES":
			if src.Type != "Organization" || dst.Type != "Service" {
				return nil, fmt.Errorf("invalid organization edge")
			}
		case e.Type == "CURATED_SEED":
			if src.Type != "Service" || !seeds[dst.Value] {
				return nil, fmt.Errorf("uncurated root")
			}
		case e.Type == "TARGET":
		default:
			return nil, fmt.Errorf("unknown graph edge")
		}
	}
	for _, e := range g.Edges {
		if e.Type == "TARGET" {
			src, ok := dns[e.Source]
			dst := nodes[e.Target]
			if !ok || !discoveryHostNode(dst) || compactDiscoveryTarget(dst.Value) {
				return nil, fmt.Errorf("invalid DNS target")
			}
			incoming[dst.Value] = append(incoming[dst.Value], src)
		}
	}
	for h, d := range depth {
		if d == 0 {
			continue
		}
		reachable := false
		for _, src := range incoming[h] {
			if n, ok := depth[src]; ok && n+1 == d {
				reachable = true
				break
			}
		}
		if !reachable || discoveryShared(h, in.Deny) {
			return nil, fmt.Errorf("unreachable discovery host")
		}
	}
	for h := range incoming {
		if _, ok := depth[h]; !ok && !discoveryShared(h, in.Deny) {
			return nil, fmt.Errorf("unclassified terminal host")
		}
	}
	seen := map[string]bool{}
	for _, row := range in.Rows {
		h := row.Domain
		if !hosts[h] || seen[h] || compactDiscoveryTarget(h) || discoveryShared(h, in.Deny) || excludedDiscoveryPolicy(h) {
			return nil, fmt.Errorf("invalid research row")
		}
		seen[h] = true
	}
	state, e := cursorJSON(in.State)
	if e != nil {
		return nil, e
	}
	cursors, _ := state["ct_cursors"].(map[string]any)
	for h := range cursors {
		if !seeds[h] {
			return nil, fmt.Errorf("uncurated CT cursor")
		}
	}
	return map[string]any{"nodes": len(nodes), "edges": len(g.Edges), "rows": len(seen), "max_observed_depth": maxDepth, "ct_cursors": len(cursors), "authorization": false}, nil
}

func discoveryArtifactCommand(args []string) error {
	var in discoveryArtifactInput
	if len(args) == 0 {
		if e := ctDecode(os.Stdin, &in); e != nil {
			return e
		}
	} else if len(args) == 5 {
		raw, e := os.ReadFile(args[0])
		if e != nil {
			return e
		}
		in.Graph = raw
		f, e := os.Open(args[1])
		if e != nil {
			return e
		}
		defer f.Close()
		r := csv.NewReader(f)
		r.Comma = '\t'
		header, e := r.Read()
		if e != nil {
			return e
		}
		index := -1
		for i, h := range header {
			if h == "domain" {
				index = i
			}
		}
		if index < 0 {
			return fmt.Errorf("missing discovery domain header")
		}
		for {
			row, e := r.Read()
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			in.Rows = append(in.Rows, struct {
				Domain string `json:"domain"`
			}{row[index]})
		}
		seeds, e := cursorSeeds(args[2])
		if e != nil {
			return e
		}
		in.Seeds = ctSorted(seeds)
		in.Deny, e = discoveryDeny(args[3])
		if e != nil {
			return e
		}
		in.State, e = os.ReadFile(args[4])
		if e != nil {
			return e
		}
	} else {
		return fmt.Errorf("usage: discovery-artifact [GRAPH RAW_TSV SEEDS DENYLIST STATE]")
	}
	result, e := validateDiscoveryArtifact(in)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(result)
	if e != nil {
		return e
	}
	if len(args) > 0 {
		fmt.Print("DISCOVERY_GRAPH_ACCEPTANCE ")
	}
	fmt.Println(string(raw))
	return nil
}

// Native research intake: verified seed and CORE reasons remain separate
// from weak diagnostics. A CORE receipt is checked by the caller before use.
type corporateIntakeInput struct {
	Path   string               `json:"path"`
	Seeds  string               `json:"seeds"`
	Deny   string               `json:"denylist"`
	Core   bool                 `json:"core"`
	Policy map[string][2]string `json:"policy"`
	Stamp  string               `json:"stamp"`
}

func corporateSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, v := range strings.Split(s, ",") {
		if v != "" {
			out[v] = true
		}
	}
	return out
}
func corporateWeak(signals map[string]bool) bool {
	for _, s := range []string{"DNS_CNAME", "DNS_HTTPS", "DNS_SVCB", "HTTPS_REDIRECT", "HTML_CANONICAL", "ASSETLINKS", "MANIFEST"} {
		if signals[s] {
			return true
		}
	}
	return false
}
func truncateResearch(s string) string {
	r := []rune(s)
	if len(r) > 2048 {
		return string(r[:2048])
	}
	return s
}
func corporateIntake(in corporateIntakeInput) (map[string]map[string]any, error) {
	seeds, e := cursorSeeds(in.Seeds)
	if e != nil {
		return nil, e
	}
	deny, e := discoveryDeny(in.Deny)
	if e != nil {
		return nil, e
	}
	f, e := os.Open(in.Path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	header, e := r.Read()
	if e != nil {
		return nil, e
	}
	idx := map[string]int{}
	for i, h := range header {
		if _, ok := idx[h]; ok {
			return nil, fmt.Errorf("duplicate corporate TSV header")
		}
		idx[h] = i
	}
	for _, h := range []string{"domain", "review_priority", "other_dat_categories", "signals", "seeds", "evidence", "matched_core_asns", "dns_checked", "review_decision", "auto_direct"} {
		if _, ok := idx[h]; !ok {
			return nil, fmt.Errorf("missing corporate TSV field: %s", h)
		}
	}
	out := map[string]map[string]any{}
	for {
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		get := func(k string) string { return row[idx[k]] }
		h := get("domain")
		priority := get("review_priority")
		if !cursorValidSeed(h) || compactDiscoveryTarget(h) || excludedDiscoveryPolicy(h) || discoveryShared(h, deny) || get("other_dat_categories") != "" || get("review_decision") != "UNREVIEWED" || get("auto_direct") != "NO" || (priority != "PRIORITY_MANUAL_REVIEW" && priority != "WEAK_FOREIGN_DEPENDENCY") {
			continue
		}
		signals := corporateSet(get("signals"))
		verified := map[string]bool{}
		for _, cell := range strings.Split(get("seeds"), "; ") {
			s, _, _ := strings.Cut(cell, " (")
			if seeds[s] {
				verified[s] = true
			}
		}
		reasons := map[string]bool{}
		if len(verified) > 0 && (signals["TLS_SAN"] || signals["CT_SAN"]) {
			reasons["corporate_san_or_seed"] = true
		}
		asns := corporateSet(get("matched_core_asns"))
		core := in.Core && get("dns_checked") == "yes" && len(asns) > 0
		for a := range asns {
			if !strings.HasPrefix(a, "AS") || len(a) < 3 || a[2] == '0' || !vpnNumeric.MatchString(a[2:]) || in.Policy[a[2:]][0] != "CORE_CORPORATE" {
				core = false
			}
		}
		if core {
			reasons["ru_asn_ip"] = true
		}
		diag := ""
		if priority == "WEAK_FOREIGN_DEPENDENCY" {
			reasons = map[string]bool{}
			if len(verified) > 0 && corporateWeak(signals) {
				diag = "seed_dependency"
			} else if signals["EXTERNAL_INVENTORY"] && get("dns_checked") == "yes" {
				diag = "external_inventory"
			}
		}
		if len(reasons) == 0 && diag == "" {
			continue
		}
		entry := map[string]any{"reasons": ctSorted(reasons), "signals": ctSorted(signals), "seeds": ctSorted(verified), "evidence": truncateResearch(get("evidence")), "first_seen_at": in.Stamp, "first_source": "corporate_audit", "first_seen_quality": "observed", "last_seen_at": in.Stamp}
		if diag != "" {
			entry["diagnostic_kind"] = diag
			entry["dns_checked"] = get("dns_checked")
		}
		if core && reasons["ru_asn_ip"] {
			entry["matched_core_asns"] = ctSorted(asns)
		}
		if old := out[h]; old != nil {
			for _, k := range []string{"reasons", "signals", "seeds", "matched_core_asns"} {
				a, aok := old[k].([]string)
				b, bok := entry[k].([]string)
				if aok || bok {
					set := map[string]bool{}
					for _, v := range append(append([]string{}, a...), b...) {
						set[v] = true
					}
					entry[k] = ctSorted(set)
				}
			}
			a := old["evidence"].(string)
			b := entry["evidence"].(string)
			if a != "" && b != "" && a != b {
				entry["evidence"] = truncateResearch(a + "; " + b)
			} else if a != "" {
				entry["evidence"] = a
			}
			for k, v := range old {
				if _, ok := entry[k]; !ok {
					entry[k] = v
				}
			}
		}
		out[h] = entry
	}
	return out, nil
}

func corporateIntakeCommand(args []string) error {
	if len(args) == 1 && args[0] == "summary" {
		var queue map[string]struct {
			Reasons []string `json:"reasons"`
			Signals []string `json:"signals"`
			Seeds   []string `json:"seeds"`
			Kind    string   `json:"diagnostic_kind"`
			DNS     string   `json:"dns_checked"`
		}
		if err := ctDecode(os.Stdin, &queue); err != nil {
			return err
		}
		counts := map[string]int{}
		empty := 0
		for _, row := range queue {
			if row.Reasons == nil {
				return fmt.Errorf("missing corporate reasons")
			}
			if len(row.Reasons) == 0 {
				signals := map[string]bool{}
				for _, s := range row.Signals {
					signals[s] = true
				}
				if !(row.Kind == "seed_dependency" && len(row.Seeds) > 0 && corporateWeak(signals) || row.Kind == "external_inventory" && signals["EXTERNAL_INVENTORY"] && row.DNS == "yes") {
					return fmt.Errorf("empty reasons in admitted corporate queue without diagnostic evidence")
				}
				empty++
			}
			for _, reason := range row.Reasons {
				counts[reason]++
			}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"accepted": len(queue), "reasons": counts, "empty_reasons": empty})
	}
	if len(args) != 0 {
		return fmt.Errorf("corporate-intake expects JSON on stdin")
	}
	var in corporateIntakeInput
	if e := ctDecode(os.Stdin, &in); e != nil {
		return e
	}
	out, e := corporateIntake(in)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
