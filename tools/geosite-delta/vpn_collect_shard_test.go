package main

import (
	"reflect"
	"testing"
)

func TestVPNShardReconciliation(t *testing.T) {
	a := vpnShardRecord{Host: "a.example", ASN: "1", IP: "1.1.1.1", Receipt: "r1"}
	b := vpnShardRecord{Host: "a.example", ASN: "2", IP: "8.8.8.8", Receipt: "r2"}
	c := a
	c.Host = "b.example"
	d := b
	d.Host = "b.example"
	base := vpnShardRequest{Records: []vpnShardRecord{a, b, c, d},
		Hosts: []string{"a.example", "b.example"}, Receipts: []string{"r1", "r2"}, Strict: true}
	check := func(name string, req vpnShardRequest, status string, accepted []int, errors []string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			got := reconcileVPNShard(req)
			if got.Status != status || !reflect.DeepEqual(got.Accepted, accepted) || !reflect.DeepEqual(got.Errors, errors) {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
	check("complete", base, "complete", []int{0, 1, 2, 3}, []string{})
	req := base
	req.Records, req.Receipts = []vpnShardRecord{a, c}, []string{"r1"}
	check("one exit", req, "incomplete", []int{}, []string{})
	req.StrictAll = true
	check("required second exit", req, "invalid", []int{}, []string{"incomplete or inconsistent exit pair"})
	req = base
	req.Records = []vpnShardRecord{a, b, c}
	check("missing host observation", req, "invalid", []int{}, []string{"incomplete or inconsistent exit pair"})
	req = base
	req.Records = []vpnShardRecord{a, b, a, {Host: "a.example", ASN: "3", IP: "8.8.8.8"}}
	check("conflicts", req, "invalid", []int{}, []string{"duplicate host/ASN observation", "exit IP shared by distinct ASNs", "incomplete or inconsistent exit pair"})
	req = base
	req.HadErrors = true
	check("independent validation failed", req, "invalid", []int{}, []string{})
	req = base
	req.Strict = false
	req.Records = []vpnShardRecord{a, a, b}
	check("legacy duplicate", req, "complete", []int{0, 2}, []string{"duplicate host/ASN observation"})
}
