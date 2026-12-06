package main

import (
	"testing"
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
