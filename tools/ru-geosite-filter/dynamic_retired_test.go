package main

import (
	"testing"
	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestTypedRetirementIndex(t *testing.T){
	idx:=newRetirementIndex(map[string]retirement.Entry{
		"old.example.net":{Rule:"full:old.example.net"},
		"park.example.org":{Rule:"domain:park.example.org"},
	})
	for _,c:=range []struct{typ router.Domain_Type;host,want string}{
		{router.Domain_Full,"old.example.net","old.example.net"},
		{router.Domain_Full,"api.old.example.net",""},
		{router.Domain_RootDomain,"api.old.example.net",""},
		{router.Domain_RootDomain,"old.example.net","old.example.net"},
		{router.Domain_RootDomain,"example.net","old.example.net"},
		{router.Domain_Full,"example.net",""},
		{router.Domain_Full,"api.park.example.org","park.example.org"},
		{router.Domain_RootDomain,"example.org","park.example.org"},
		{router.Domain_Full,"notold.example.net",""},
	}{
		if got:=idx.match(c.typ,c.host);got!=c.want{t.Errorf("%v %s got %q want %q",c.typ,c.host,got,c.want)}
	}
}
