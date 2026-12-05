package main

import "testing"

func promotionFixture()map[string]rules{
 out:=map[string]rules{}
 for _,cat:=range []string{"RU","BLOCK","APPLE","EPICGAMES","ESCAPEFROMTARKOV","FACEIT","GITHUB","GOOGLE-DEEPMIND","GOOGLE-PLAY","MICROSOFT","PINTEREST","RIOT","STEAM","TELEGRAM","TWITCH","TWITCH-ADS","WIN-SPY","YOUTUBE"}{
  out[cat]=rules{roots:map[string]bool{},full:map[string]bool{},opaque:map[string]bool{}}
 }
 out["RU"].roots["ru"]=true
 return out
}
func TestPromotionTypedGate(t *testing.T){
 old,now:=promotionFixture(),promotionFixture()
 m:=promotionManifest{Schema:1,Promotions:[]promotionOperation{{"api.example.net","full:api.example.net"}}}
 now["RU"].full["api.example.net"]=true
 if err:=verifyPromotionTransition(old,now,m);err!=nil{t.Fatal(err)}
 now["RU"].roots["api.example.net"]=true
 if err:=verifyPromotionTransition(old,now,m);err==nil{t.Fatal("suffix widening accepted")}
 delete(now["RU"].roots,"api.example.net")
 now["BLOCK"].full["bad.example.net"]=true
 if err:=verifyPromotionTransition(old,now,m);err==nil{t.Fatal("BLOCK change accepted")}
 delete(now["BLOCK"].full,"bad.example.net")
 now["RU"].full["extra.example.net"]=true
 if err:=verifyPromotionTransition(old,now,m);err==nil{t.Fatal("unapproved addition accepted")}
 delete(now["RU"].full,"extra.example.net")
 old["RU"].full["existing.example.net"]=true
 if err:=verifyPromotionTransition(old,now,m);err==nil{t.Fatal("unapproved loss accepted")}
}
