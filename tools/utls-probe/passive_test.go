package main

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPassiveSANs(t *testing.T) {
	got := passiveSANs([]string{"*.EXAMPLE.com.", "example.com", "bücher.de", "*.*.bad.com", "127.0.0.1"})
	if !reflect.DeepEqual(got, []string{"example.com", "xn--bcher-kva.de"}) {
		t.Fatalf("%v", got)
	}
	var names []string
	for i := range 51 {
		names = append(names, fmt.Sprintf("tenant%d.com", i))
	}
	if len(passiveSANs(names[:50])) != 50 || len(passiveSANs(names)) != 0 {
		t.Fatal("multi-tenant certificate threshold")
	}
}

func TestPassiveCNAMEChain(t *testing.T) {
	n := dnsmessage.MustNewName
	rr := func(owner, target string) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n(owner), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeCNAME}, Body: &dnsmessage.CNAMEResource{CNAME: n(target)}}
	}
	msg := dnsmessage.Message{Answers: []dnsmessage.Resource{
		rr("edge.net.", "seed.com."), rr("unrelated.com.", "other.net."),
		rr("seed.com.", "cdn.net."),
	}}
	got := passiveCNAMEChain("seed.com", msg)
	if !reflect.DeepEqual(got, []string{"cdn.net"}) {
		t.Fatal(got)
	}
	msg.Answers = append(msg.Answers, rr("cdn.net.", "edge.net."))
	if got = passiveCNAMEChain("seed.com", msg); !reflect.DeepEqual(got, []string{"cdn.net", "edge.net"}) {
		t.Fatal(got)
	}
}

func TestPassiveRedirectAndNoExtraProbe(t *testing.T) {
	e := localEngine(t, true, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.net/path", 302)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	plain := e.probe(ctx, "example.com")
	e.discover = true
	found := e.probe(ctx, "example.com")
	if len(plain.DiscoveredSANs) != 0 || plain.DiscoveredRedirectHost != "" ||
		found.DiscoveredRedirectHost != "other.example.net" ||
		!reflect.DeepEqual(plain.OperationCounts, found.OperationCounts) {
		t.Fatalf("plain=%+v found=%+v", plain.OperationCounts, found)
	}
	r := Result{Host: "example.com", HTTP80: &HTTPDiagnostic{Status: 301, Location: "//other.net/path"}}
	collectPassive(&r, nil)
	if r.DiscoveredRedirectHost != "other.net" {
		t.Fatal(r)
	}
}
