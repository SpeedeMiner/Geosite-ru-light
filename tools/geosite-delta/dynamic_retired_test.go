package main

import (
 "testing"
 retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
 router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestDynamicRetirementSemanticGate(t *testing.T){
 oldRegistry:=dynamicRetirement
 t.Cleanup(func(){dynamicRetirement=oldRegistry})
 h:="old.example.net"
 dynamicRetirement=map[string]retirement.Entry{h:{Rule:"full:"+h}}
 old,now:=promotionFixture(),promotionFixture()
 oldRU,newRU:=old["RU"],now["RU"]
 oldRU.full[h]=true
 oldRU.full["api."+h]=true
 newRU.full["api."+h]=true
 m:=promotionManifest{Schema:1,Exclusions:[]promotionOperation{{h,"full:"+h}}}
 if err:=verifyPromotionTransition(old,now,m);err!=nil{t.Fatal(err)}
 if err:=verifyCategoryTransition(old,now,nil,[]string{"full:"+h},nil);err!=nil{t.Fatal(err)}
 if err:=verifyCategoryTransition(old,now,nil,[]string{"domain:"+h},nil);err==nil{t.Fatal("unreviewed suffix loss")}
 newRU.roots["example.net"]=true
 if err:=dynamicConflict(newRU,dynamicRetirement);err==nil{t.Fatal("covering parent")}
 if retirementAdmit(&router.Domain{Type:router.Domain_RootDomain,Value:"example.net"}){t.Fatal("projection restored parent")}
 if !retirementAdmit(&router.Domain{Type:router.Domain_Full,Value:"api."+h}){t.Fatal("full loss widened to child")}
 delete(newRU.roots,"example.net")
 delete(newRU.full,"api."+h)
 if err:=verifyPromotionTransition(old,now,m);err==nil{t.Fatal("unreceipted child loss")}
}
