package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

// Synthetic permanent regression for the failure modes exercised by #515.
// This is not a reconstruction of the original upstream bytes or SHA.
func TestDurableReplay515Policy(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS","")
	dir:=t.TempDir()
	path:=func(name string)string{return filepath.Join(dir,name)}
	root:=func(host string)*router.Domain{return &router.Domain{Type:router.Domain_RootDomain,Value:host}}
	full:=func(host string)*router.Domain{return &router.Domain{Type:router.Domain_Full,Value:host}}
	order:=func(site *router.GeoSite){
		sort.Slice(site.Domain,func(i,j int)bool{
			a,b:=site.Domain[i],site.Domain[j]
			if a.Type!=b.Type{return a.Type<b.Type}
			return a.Value<b.Value
		})
	}
	write:=func(name,content string){
		t.Helper()
		if err:=os.WriteFile(path(name),[]byte(content),0600);err!=nil{t.Fatal(err)}
	}
	save:=func(name string,db *router.GeoSiteList)[]byte{
		t.Helper()
		for _,site:=range db.Entry{order(site)}
		raw,err:=proto.MarshalOptions{Deterministic:true}.Marshal(db)
		if err!=nil{t.Fatal(err)}
		if err=os.WriteFile(path(name),raw,0600);err!=nil{t.Fatal(err)}
		return raw
	}
	base:=&router.GeoSiteList{Entry:[]*router.GeoSite{
		{CountryCode:"RU",Domain:[]*router.Domain{root("geoip.nekudo.com"),root("keep.example"),full("api.hassle.online")}},
		{CountryCode:"BLOCK",Domain:[]*router.Domain{full(approvedCrashlyticsBlock),root("block.example")}},
		{CountryCode:"EPICGAMES",Domain:[]*router.Domain{root("artstation.com"),root("epic.example")}},
	}}
	for _,cat:=range []string{"APPLE","ESCAPEFROMTARKOV","FACEIT","GITHUB","GOOGLE-DEEPMIND","GOOGLE-PLAY","MICROSOFT","PINTEREST","RIOT","STEAM","TELEGRAM","TWITCH","TWITCH-ADS","YOUTUBE","WIN-SPY"} {
		base.Entry=append(base.Entry,&router.GeoSite{CountryCode:cat,Domain:[]*router.Domain{root("fixture.example")}})
	}
	rolling:=save("rolling.dat",base)
	save("floor.dat",base)
	live:=proto.Clone(base).(*router.GeoSiteList)
	// Model losses of the two historical local pins. A new parent masks
	// an existing exact rule; projection must restore the exact rule.
	live.Entry[0].Domain=[]*router.Domain{root("keep.example"),root("hassle.online")}
	live.Entry[2].Domain=[]*router.Domain{root("epic.example")}
	for _,name:=range []string{"1tv.com","2gis.io","band.link","fcm-xmpp.googleapis.com","fishki.net","kinopoisk.net","match.tv","nspk.com","ok.games","payzonaecom.com"} {
		live.Entry[0].Domain=append(live.Entry[0].Domain,root(name))
	}
	write("approved.txt","domain:geoip.nekudo.com\nfull:api.hassle.online\n")
	write("decisions.tsv","4pda.to\treject\tuser rule\nwww.4pda.to\treject\tuser rule\n2gis.io\thold\tfixture\nkinopoisk.net\thold\tfixture\nchild.hassle.online\treject\tfixture\n")
	check:=func(file string)error{
		return checkRelease([]string{path("rolling.dat"),path("floor.dat"),path(file),
			path("release.md"),path("approved.txt"),path("decisions.tsv")})
	}
	project:=func(input,output string)error{
		return projectRelease(path("rolling.dat"),path(input),path(output),path("research.md"),
			path("approved.txt"),path("decisions.tsv"))
	}
	save("unrepaired.dat",live)
	if err:=project("unrepaired.dat","unrepaired-projected.dat");err!=nil{t.Fatal(err)}
	if err:=check("unrepaired-projected.dat");err==nil{t.Fatal("missing local pins were silently restored or ignored")}
	// Assert the actual reviewed pin files still contain the two rules.
	for _,spec:=range []struct{file,host string}{
		{"../../local/ru.txt","geoip.nekudo.com"},
		{"../../local/categories/epicgames.txt","artstation.com"},
	}{
		raw,err:=os.ReadFile(spec.file)
		if err!=nil{t.Fatal(err)}
		found:=false
		for _,line:=range strings.Split(string(raw),"\n"){
			if strings.TrimSpace(line)=="domain:"+spec.host{found=true}
		}
		if !found{t.Fatal("missing reviewed local pin:",spec.host)}
	}
	live.Entry[0].Domain=append(live.Entry[0].Domain,root("geoip.nekudo.com"))
	live.Entry[2].Domain=append(live.Entry[2].Domain,root("artstation.com"))
	save("repaired.dat",live)
	old,err:=decode(path("rolling.dat"));if err!=nil{t.Fatal(err)}
	fresh,err:=decode(path("repaired.dat"));if err!=nil{t.Fatal(err)}
	if added:=differences(fresh["RU"],old["RU"]);len(added)!=11{
		t.Fatalf("want eleven effective research additions; got %v",added)
	}
	if err=check("repaired.dat");err==nil{t.Fatal("raw research candidate must not pass")}
	if err=project("repaired.dat","projected.dat");err!=nil{t.Fatal(err)}
	out,err:=os.ReadFile(path("projected.dat"));if err!=nil{t.Fatal(err)}
	if !bytes.Equal(rolling,out){t.Fatal("synthetic projection changed baseline bytes")}
	if err=check("projected.dat");err!=nil{t.Fatal(err)}
	cats,err:=decode(path("projected.dat"));if err!=nil{t.Fatal(err)}
	if len(cats)!=18 || !cats["RU"].full["api.hassle.online"] || cats["RU"].roots["hassle.online"]{
		t.Fatal("category or typed coverage regression")
	}
	t.Log(fmt.Sprintf("DURABLE_REPLAY515 synthetic categories=%d candidates=11 projected_bytes_identical=true",len(cats)))
}
