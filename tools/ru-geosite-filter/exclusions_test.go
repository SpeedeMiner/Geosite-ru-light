package main

import (
	"os"
	"path/filepath"
	"fmt"
	"strings"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

// Independent reference retains the pre-index algorithm and priority.
func linearExclusion(names []string, typ router.Domain_Type, value string) string {
	name := normalizeName(value)
	for _, apex := range names {
		if name == apex || strings.HasSuffix(name, "."+apex) ||
			typ == router.Domain_RootDomain && strings.HasSuffix(apex, "."+name) {
			return apex
		}
	}
	return ""
}

func TestExclusionIndexMatchesReference(t *testing.T) {
	for _, names := range [][]string{
		forbiddenNames(),
		{"x.example.com", "example.com", "com", "example.com", "a.b.example.com"},
		{"com", "example.com", "x.example.com", "пример.com"},
	} {
		idx := newExclusionIndex(names)
		cases := []string{"", ".", "com", "unrelated.example", "EXAMPLE.COM", "x..example.com", "example.com.", "notexample.com"}
		for _, name := range names {
			cases = append(cases, name, "sub."+name, "a.b."+name, "not"+name, name+".other", " "+strings.ToUpper(name)+" ")
			for i := strings.IndexByte(name,'.'); i >= 0; i = strings.IndexByte(name,'.') {
				name = name[i+1:]
				cases = append(cases, name)
			}
		}
		for _, typ := range []router.Domain_Type{router.Domain_RootDomain,router.Domain_Full,router.Domain_Plain,router.Domain_Regex} {
			for _, name := range cases {
				if got,want := idx.match(typ,name),linearExclusion(names,typ,name); got != want {
					t.Fatalf("type=%v name=%q got=%q want=%q",typ,name,got,want)
				}
			}
		}
	}
}

func FuzzExclusionIndex(f *testing.F) {
	names := forbiddenNames()
	idx := newExclusionIndex(names)
	for _, name := range append(names,"", "x..example.com", "com") {
		f.Add(name,true)
		f.Add(name,false)
	}
	f.Fuzz(func(t *testing.T,name string,root bool) {
		typ := router.Domain_Full
		if root { typ=router.Domain_RootDomain }
		if got,want:=idx.match(typ,name),linearExclusion(names,typ,name);got!=want {
			t.Fatalf("name=%q got=%q want=%q",name,got,want)
		}
	})
}

var exclusionSink string

func BenchmarkExclusionIndex(b *testing.B) {
	names:=forbiddenNames()
	inputs:=make([]string,0,512)
	for i:=0;i<256;i++ {
		inputs=append(inputs,fmt.Sprintf("host%d.example.net",i))
	}
	for _,name:=range names {
		inputs=append(inputs,name,"a."+name)
	}
	b.Run("legacy",func(b *testing.B){
		b.ReportAllocs()
		for i:=0;i<b.N;i++ {
			// Include legacy concatenation/copy cost on every lookup.
			exclusionSink=linearExclusion(forbiddenNames(),router.Domain_RootDomain,inputs[i%len(inputs)])
		}
	})
	b.Run("indexed",func(b *testing.B){
		b.ReportAllocs()
		for i:=0;i<b.N;i++ {
			exclusionSink=forbiddenSubtreeInRU(router.Domain_RootDomain,inputs[i%len(inputs)])
		}
	})
}

func TestKickStreamExcludedFromRU(t *testing.T) {
	for _, tc := range []struct {
		typ  router.Domain_Type
		name string
	}{
		{router.Domain_RootDomain, "kick.com"},
		{router.Domain_RootDomain, "stream.kick.com"},
		{router.Domain_Full, "stream.kick.com"},
		{router.Domain_RootDomain, "sub.stream.kick.com"},
	} {
		if forbiddenSubtreeInRU(tc.typ, tc.name) == "" {
			t.Errorf("allowed %v:%s", tc.typ, tc.name)
		}
	}
}

func TestUpstreamDomainsExcludedFromRU(t *testing.T) {
	for _, name := range []string{
		"fcm-xmpp.googleapis.com",
		"api.beacondb.net",
		"terms.alicdn.com",
		"twc1.net",
	} {
		for _, candidate := range []string{name, "child." + name} {
			if got := forbiddenSubtreeInRU(router.Domain_RootDomain, candidate); got == "" {
				t.Errorf("allowed upstream domain %q", candidate)
			}
		}
	}
}

func TestNonRUCleanupDomainsExcludedFromRU(t *testing.T) {
	for _, name := range []string{
		"expressvpn.com",
		"torguard.net",
		"hideip.net",
		"404vpn.io",
		"vpnandprivacy.com",
		"proxyempire.io",
		"proxyhub.it",
		"webipv6tester.cern.ch",
		"talsec-dev.es.us-east-1.aws.found.io",
		"4ced22ca066d4ca4a7726c9afff8c039.us-east-1.aws.found.io",
		"drive-thirdparty.googleusercontent.com",
		"drive.google.com",
		"drive.usercontent.google.com",
		"drivefrontend-pa.clients6.google.com",
		"drivefrontend-pa.googleapis.com",
		"drivelabels.clients6.google.com",
		"drivelabels.googleapis.com",
		"googledrive.com",
	} {
		if got := forbiddenSubtreeInRU(router.Domain_RootDomain, name); got == "" {
			t.Errorf("allowed removed RU domain %q", name)
		}
	}
}

func TestLocalRUFullRulePreservesType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ru.txt")
	if err := os.WriteFile(path, []byte("full:unapproved.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := loadBlockDomainList(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	site := &router.GeoSite{CountryCode: "RU"}
	appendLocalRURules(site, rules, make(map[string]bool))
	if len(site.Domain) != 1 || site.Domain[0].Type != router.Domain_Full {
		t.Fatalf("rules: %v", site.Domain)
	}
}
