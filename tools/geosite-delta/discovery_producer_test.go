package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestDiscoveryProducerReplay(t *testing.T) {
	observe := func(source, target, kind string) graphOperation {
		return graphOperation{Op: "observe", Source: source, Target: target, Kind: kind}
	}
	in := graphProducerInput{Seeds: [][2]string{{"A", "seed.ru"}, {"B", "other.ru"}}, Deny: []string{"shared.net"}, Operations: []graphOperation{
		observe("seed.ru", "api.example.co.uk", "TLS_SAN"),
		observe("api.example.co.uk", "tenant.github.io", "DNS_HTTPS"),
		observe("tenant.github.io", "third.net", "TLS_SAN"),
		observe("seed.ru", "edge.shared.net", "DNS_CNAME"),
		observe("edge.shared.net", "pivot.net", "CT_SAN"),
		observe("seed.ru", "x.ru", "TLS_SAN"),
		observe("seed.ru", "sub.showmyip.biz", "TLS_SAN"),
		{Op: "inventory", Target: "inventory.net"},
		{Op: "infrastructure", Target: "inventory.net", IPs: []string{"8.8.8.8"}, ASNs: []string{"AS100"}},
		observe("inventory.net", "pivot.net", "TLS_SAN"),
		{Op: "observe", Source: "seed.ru", Target: "large.net", Kind: "CT_SAN", CertificateRoots: 51},
		observe("seed.ru", "api.example.co.uk", "TLS_SAN"),
	}}
	got, err := produceDiscoveryGraph(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := []bool{true, true, false, false, false, false, false, false, false, false, false, true}; !reflect.DeepEqual(got.Accepted, want) {
		t.Fatalf("acceptance %v", got.Accepted)
	}
	if *got.Graph.Depth["tenant.github.io"] != 2 || got.Graph.Depth["inventory.net"] != nil || got.Graph.Depth["edge.shared.net"] != nil {
		t.Fatal("incorrect depth")
	}
	nodes := map[string]bool{}
	for _, node := range got.Graph.Nodes {
		nodes[node.ID] = true
	}
	for _, id := range []string{"Subdomain/API:api.example.co.uk", "Domain:tenant.github.io", "DNS Dependency:api.example.co.uk:DNS_HTTPS:tenant.github.io", "Infrastructure:SHARED_IP:8.8.8.8"} {
		if !nodes[id] {
			t.Fatalf("missing %s", id)
		}
	}
	raw, _ := json.Marshal(got.Graph)
	input := discoveryArtifactInput{Graph: raw, Seeds: []string{"seed.ru", "other.ru"}, Deny: in.Deny, State: json.RawMessage(`{"schema_version":1}`)}
	for _, h := range []string{"api.example.co.uk", "tenant.github.io", "inventory.net"} {
		input.Rows = append(input.Rows, struct {
			Domain string `json:"domain"`
		}{h})
	}
	if result, err := validateDiscoveryArtifact(input); err != nil || result["authorization"] != false {
		t.Fatalf("independent validation %v %v", result, err)
	}
	// A repeated observation is idempotent; order is deterministic.
	in.Operations = append(in.Operations, in.Operations[0])
	again, err := produceDiscoveryGraph(in)
	if err != nil || !reflect.DeepEqual(got.Graph, again.Graph) {
		t.Fatal("replay changed graph", err)
	}
	in.Operations = append(in.Operations, observe("seed.ru", "candidate.net", "UNKNOWN"))
	if _, err := produceDiscoveryGraph(in); err == nil {
		t.Fatal("unknown edge accepted")
	}
}

func TestDiscoveryProducerRotation(t *testing.T) {
	for _, n := range []int{0, 1, 24, 25, 26, 51, 103} {
		names := []string{}
		for i := n - 1; i >= 0; i-- {
			names = append(names, fmt.Sprintf("x%04d.com", i))
		}
		seen := map[string]bool{}
		cursor := ""
		for i := 0; i < (n+24)/25; i++ {
			var batch []string
			batch, cursor = rotateDiscoveryInventory(names, 25, cursor)
			for _, h := range batch {
				seen[h] = true
			}
		}
		if len(seen) != n {
			t.Fatalf("rotation %d: %d", n, len(seen))
		}
	}
	names, cursor := rotateDiscoveryInventory([]string{"b.net", "a.net", "b.net"}, 2, "aa.net")
	if !reflect.DeepEqual(names, []string{"b.net", "a.net"}) || cursor != "a.net" {
		t.Fatal(names, cursor)
	}
}
