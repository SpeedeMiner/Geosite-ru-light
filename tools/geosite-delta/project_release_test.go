package main

import (
	"testing"
	"strings"
	"fmt"
	"os"
	"path/filepath"
	"google.golang.org/protobuf/proto"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestProjectReleaseElevenPendingAndTypedCoverage(t *testing.T) {
	root:=func(s string)*router.Domain{return &router.Domain{Type:router.Domain_RootDomain,Value:s}}
	full:=func(s string)*router.Domain{return &router.Domain{Type:router.Domain_Full,Value:s}}
	old:=[]*router.Domain{root("geoip.nekudo.com"),full("api.hassle.online"),root("keep.example")}
	live:=[]*router.Domain{root("geoip.nekudo.com"),root("keep.example"),root("hassle.online")}
	for _,s:=range []string{"1tv.com","2gis.io","band.link","fcm-xmpp.googleapis.com","fishki.net","kinopoisk.net","match.tv","nspk.com","ok.games","payzonaecom.com","users.hassle.online"} {live=append(live,root(s))}
	reviews:=map[string]reviewDecision{"2gis.io":{status:"hold"},"kinopoisk.net":{status:"hold"},"ok.games":{status:"hold"},"child.hassle.online":{status:"reject"}}
	out,err:=projectRU(live,old,map[string]bool{"domain:2gis.io":true,"domain:hassle.online":true},reviews)
	if err!=nil{t.Fatal(err)}
	if len(out)!=len(old){t.Fatalf("unexpected projected rules: %v",out)}
	for _,d:=range out {if d.Value=="api.hassle.online"&&d.Type!=router.Domain_Full{t.Fatal("exact widened")}}
	for _,d:=range out {if d.Value=="hassle.online"||d.Value=="2gis.io"{t.Fatal("ledger conflict leaked")}}
	if len(live)!=14 {t.Fatal("research was altered")}
}

func TestProjectReleaseDoesNotMaskActualLossOrPromoteFull(t *testing.T) {
	old:=[]*router.Domain{{Type:router.Domain_RootDomain,Value:"lost.example"},{Type:router.Domain_Full,Value:"only.example"}}
	live:=[]*router.Domain{{Type:router.Domain_RootDomain,Value:"only.example"},{Type:router.Domain_Full,Value:"new.example"}}
	out,err:=projectRU(live,old,map[string]bool{"full:new.example":true},nil)
	if err!=nil{t.Fatal(err)}
	if len(out)!=2{t.Fatalf("unexpected: %v",out)}
	for _,d:=range out{if d.Type!=router.Domain_Full{t.Fatal("unexpected suffix")}}
}

func legacyProjectionAdmit(d *router.Domain,reviews map[string]reviewDecision) bool {
	for host,review:=range reviews {
		if review.status!="hold" && review.status!="reject" { continue }
		if d.Value==host || (d.Type==router.Domain_RootDomain && strings.HasSuffix(host,"."+d.Value)) {return false}
	}
	return true
}

func TestProjectionReviewIndexMatchesLegacy(t *testing.T) {
	reviews:=map[string]reviewDecision{
		"child.example.com":{status:"hold"},
		"x.other.net":{status:"reject"},
		"other.net":{status:"confirmed"},
		"пример.com":{status:"hold"},
		"trailing.example.":{status:"reject"},
	}
	idx:=indexProjectionReviews(reviews)
	values:=[]string{"","com","example.com","child.example.com","a.child.example.com","notexample.com","Example.com","пример.com","other.net","x.other.net","trailing.example.","trailing.example"}
	for host:=range reviews {
		values=append(values,host,"sub."+host,"not"+host)
		for i:=strings.IndexByte(host,'.');i>=0;i=strings.IndexByte(host,'.') {
			host=host[i+1:]
			values=append(values,host)
		}
	}
	for _,typ:=range []router.Domain_Type{router.Domain_RootDomain,router.Domain_Full,router.Domain_Plain,router.Domain_Regex} {
		for _,value:=range values {
			d:=&router.Domain{Type:typ,Value:value}
			if got,want:=idx.admit(d),legacyProjectionAdmit(d,reviews);got!=want {
				t.Fatalf("type=%v value=%q got=%v want=%v",typ,value,got,want)
			}
		}
	}
}

func TestDecodeWithProtoRetainsRawAndNormalizedViews(t *testing.T) {
	db:=&router.GeoSiteList{Entry:[]*router.GeoSite{{CountryCode:" RU ",Domain:[]*router.Domain{
		{Type:router.Domain_RootDomain,Value:"Example.COM."},
		{Type:router.Domain_Full,Value:"A.Example.COM"},
	}}}}
	raw,err:=proto.Marshal(db)
	if err!=nil {t.Fatal(err)}
	path:=filepath.Join(t.TempDir(),"input.dat")
	if err=os.WriteFile(path,raw,0600);err!=nil {t.Fatal(err)}
	indexed,original,err:=decodeWithProto(path)
	if err!=nil {t.Fatal(err)}
	if !indexed["RU"].roots["example.com"] || !indexed["RU"].full["a.example.com"] || !proto.Equal(original,db) {
		t.Fatal("raw or normalized view changed")
	}
	original.Entry[0].Domain[0].Value="changed"
	if !indexed["RU"].roots["example.com"] || indexed["RU"].roots["changed"] {
		t.Fatal("indexed view must not change with projection")
	}
}

var projectionSink bool

func BenchmarkProjectionReviewIndex(b *testing.B) {
	reviews:=map[string]reviewDecision{}
	for i:=0;i<512;i++ {
		reviews[fmt.Sprintf("hold%d.example.com",i)]=reviewDecision{status:"hold"}
	}
	idx:=indexProjectionReviews(reviews)
	inputs:=[]*router.Domain{
		{Type:router.Domain_RootDomain,Value:"example.com"},
		{Type:router.Domain_Full,Value:"hold123.example.com"},
		{Type:router.Domain_RootDomain,Value:"unrelated.net"},
		{Type:router.Domain_Full,Value:"a.hold123.example.com"},
	}
	b.Run("legacy",func(b *testing.B){
		b.ReportAllocs()
		for i:=0;i<b.N;i++ {projectionSink=legacyProjectionAdmit(inputs[i%len(inputs)],reviews)}
	})
	b.Run("indexed",func(b *testing.B){
		b.ReportAllocs()
		for i:=0;i<b.N;i++ {projectionSink=idx.admit(inputs[i%len(inputs)])}
	})
}
