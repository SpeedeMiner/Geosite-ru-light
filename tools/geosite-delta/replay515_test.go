package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

// Explicit replay of the retained #515 DAT artifact, not a claim that the
// original ephemeral upstream source files can be fetched again.
func TestReplay515(t *testing.T) {
	dir:=os.Getenv("GEOSITE_REPLAY_DIR")
	if dir=="" {t.Skip("historical Actions artifact not supplied")}
	const want="945e9f451bfccb66a0f4a4d04f861e8ba494acdb507de051a418eb5344b83087"
	rolling:=filepath.Join(dir,"geosite_RU.dat")
	raw,err:=os.ReadFile(rolling);if err!=nil{t.Fatal(err)}
	if fmt.Sprintf("%x",sha256.Sum256(raw))!=want{t.Fatal("wrong #515 rolling anchor")}
	original:=filepath.Join(dir,"geosite_RU_live_candidate.dat")
	raw,err=os.ReadFile(original);if err!=nil{t.Fatal(err)}
	var db router.GeoSiteList
	if err=proto.Unmarshal(raw,&db);err!=nil{t.Fatal(err)}
	for _,spec:=range []struct{cat,host,path string}{
		{"EPICGAMES","artstation.com","../../local/categories/epicgames.txt"},
		{"RU","geoip.nekudo.com","../../local/ru.txt"},
	}{
		b,e:=os.ReadFile(spec.path);if e!=nil{t.Fatal(e)}
		found:=false
		for _,line:=range strings.Split(string(b),"\n"){if strings.TrimSpace(line)=="domain:"+spec.host{found=true}}
		if !found{t.Fatal("missing local pin",spec.host)}
		for _,site:=range db.Entry{
			if site.CountryCode!=spec.cat{continue}
			present:=false
			for _,d:=range site.Domain{if d.Value==spec.host&&d.Type==router.Domain_RootDomain{present=true}}
			if present{t.Fatal("expected historical loss",spec.host)}
			site.Domain=append(site.Domain,&router.Domain{Type:router.Domain_RootDomain,Value:spec.host})
			sort.Slice(site.Domain,func(i,j int)bool{
				if site.Domain[i].Type!=site.Domain[j].Type{return site.Domain[i].Type<site.Domain[j].Type}
				return site.Domain[i].Value<site.Domain[j].Value
			})
		}
	}
	research:=filepath.Join(dir,"research-with-pins.dat")
	raw,err=proto.MarshalOptions{Deterministic:true}.Marshal(&db);if err!=nil{t.Fatal(err)}
	if err=os.WriteFile(research,raw,0600);err!=nil{t.Fatal(err)}
	output,report:=filepath.Join(dir,"projected.dat"),filepath.Join(dir,"research.md")
	approvals,decisions:="../../data/v11-approved-effective-ru.txt","../../data/v11-external-domain-review.tsv"
	if err=projectRelease(rolling,research,output,report,approvals,decisions);err!=nil{t.Fatal(err)}
	old,err:=decode(rolling);if err!=nil{t.Fatal(err)}
	fresh,err:=decode(research);if err!=nil{t.Fatal(err)}
	if len(differences(fresh["RU"],old["RU"]))!=11{t.Fatal("expected eleven research candidates")}
	cats,err:=decode(output);if err!=nil{t.Fatal(err)}
	count:=func(c string)int{return len(cats[c].roots)+len(cats[c].full)+len(cats[c].opaque)}
	if len(cats)!=18||count("RU")!=4540||count("EPICGAMES")!=27||count("BLOCK")!=44{t.Fatal("category counts differ")}
	raw,err=os.ReadFile(output);if err!=nil{t.Fatal(err)}
	if fmt.Sprintf("%x",sha256.Sum256(raw))!=want{t.Fatalf("projected SHA: %x",sha256.Sum256(raw))}
	if err=checkRelease([]string{rolling,os.Getenv("GEOSITE_REPLAY_FLOOR"),output,filepath.Join(dir,"release.md"),approvals,decisions});err!=nil{t.Fatal(err)}
	t.Logf("REPLAY515 RU=4540 EPICGAMES=27 BLOCK=44 categories=18 research=11 SHA256=%s",want)
}
