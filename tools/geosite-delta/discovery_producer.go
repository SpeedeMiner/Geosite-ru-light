package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Replay a bounded discovery phase in observation order. No graph input is
// trusted: curated roots are reconstructed for every replay. In particular,
// infrastructure and shared destinations never become traversal pivots.
type graphOperation struct {
	Op               string   `json:"op"`
	Source           string   `json:"source"`
	Target           string   `json:"target"`
	Kind             string   `json:"kind"`
	CertificateRoots int      `json:"certificate_roots"`
	IPs              []string `json:"ips"`
	ASNs             []string `json:"asns"`
}
type graphProducerInput struct {
	Seeds      [][2]string      `json:"seeds"`
	Deny       []string         `json:"denylist"`
	Operations []graphOperation `json:"operations"`
}
type graphProducerOutput struct {
	Graph    discoveryGraphData `json:"graph"`
	Accepted []bool             `json:"accepted"`
}

func produceDiscoveryGraph(in graphProducerInput) (graphProducerOutput, error) {
	g := discoveryGraphData{Schema: 1, Mode: "PROVENANCE_ONLY", Max: 2, Depth: map[string]*int{}, Nodes: []discoveryNode{}, Edges: []discoveryEdge{}}
	out := graphProducerOutput{Accepted: make([]bool, len(in.Operations))}
	nodes := map[string]discoveryNode{}
	edges := map[discoveryEdge]bool{}
	seeds := map[string]bool{}
	node := func(kind, value string) string {
		id := kind + ":" + value
		nodes[id] = discoveryNode{ID: id, Type: kind, Value: value}
		return id
	}
	hostNode := func(host string) string {
		kind := "Domain"
		if root, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && root != host {
			kind = "Subdomain/API"
		}
		return node(kind, host)
	}
	edge := func(source, target, kind string) {
		edges[discoveryEdge{Source: source, Target: target, Type: kind}] = true
	}
	shared := func(host string) bool { return discoveryShared(host, in.Deny) }
	eligible := func(host string) bool {
		return vpnValidHost(host) && !compactDiscoveryTarget(host) && !excludedDiscoveryPolicy(host)
	}
	for _, seed := range in.Seeds {
		group, host := seed[0], seed[1]
		if !vpnValidHost(host) || excludedDiscoveryPolicy(host) {
			return out, fmt.Errorf("invalid graph seed")
		}
		seeds[host] = true
		depth := 0
		g.Depth[host] = &depth
		org := node("Organization", group)
		service := node("Service", group+":"+host)
		edge(org, service, "OPERATES")
		edge(service, hostNode(host), "CURATED_SEED")
	}
	for i, op := range in.Operations {
		switch op.Op {
		case "inventory":
			if eligible(op.Target) && !shared(op.Target) {
				hostNode(op.Target)
			}
		case "infrastructure":
			host := op.Target
			if shared(host) {
				continue
			}
			if _, ok := nodes["Domain:"+host]; !ok {
				if _, ok := nodes["Subdomain/API:"+host]; !ok {
					continue
				}
			}
			source := hostNode(host)
			for _, ip := range op.IPs {
				edge(source, node("Infrastructure", "SHARED_IP:"+ip), "SHARED_IP")
			}
			for _, asn := range op.ASNs {
				edge(source, node("Infrastructure", "ASN:"+asn), "ASN")
			}
		case "observe":
			kind, source, target := op.Kind, op.Source, op.Target
			dns := kind == "DNS_CNAME" || kind == "DNS_HTTPS" || kind == "DNS_SVCB"
			if !dns && !discoveryDocumentEdge(kind) && kind != "SHARED_IP" && kind != "ASN" {
				return out, fmt.Errorf("unknown discovery edge")
			}
			depth, ok := g.Depth[source]
			if !ok || *depth >= g.Max || shared(source) || source == target || !eligible(target) || op.CertificateRoots > 50 || (compactDiscoveryTarget(source) && !seeds[source]) || kind == "SHARED_IP" || kind == "ASN" {
				continue
			}
			sourceID, targetID := hostNode(source), hostNode(target)
			if dns {
				dep := node("DNS Dependency", strings.Join([]string{source, kind, target}, ":"))
				edge(sourceID, dep, kind)
				edge(dep, targetID, "TARGET")
			} else {
				edge(sourceID, targetID, kind)
			}
			if shared(target) {
				edge(targetID, node("Infrastructure", target), "SHARED_INFRA")
				continue
			}
			next := *depth + 1
			if prior, ok := g.Depth[target]; !ok || next < *prior {
				g.Depth[target] = &next
			}
			out.Accepted[i] = !seeds[target]
		default:
			return out, fmt.Errorf("unknown graph operation")
		}
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	for e := range edges {
		g.Edges = append(g.Edges, e)
	}
	sort.Slice(g.Edges, func(i, j int) bool { return discoveryEdgeLess(g.Edges[i], g.Edges[j]) })
	out.Graph = g
	return out, nil
}

func discoveryProducerCommand(args []string) error {
	if len(args) == 1 && args[0] == "rotate" {
		var in struct {
			Names  []string
			Quota  int
			Cursor string
		}
		if err := ctDecode(os.Stdin, &in); err != nil {
			return err
		}
		names, cursor := rotateDiscoveryInventory(in.Names, in.Quota, in.Cursor)
		return json.NewEncoder(os.Stdout).Encode([]any{names, cursor})
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta discovery-graph (JSON stdin)")
	}
	var in graphProducerInput
	if err := ctDecode(io.LimitReader(os.Stdin, 16*1024*1024+1), &in); err != nil {
		return err
	}
	out, err := produceDiscoveryGraph(in)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
