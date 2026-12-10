package main

import (
 "encoding/json"
 "fmt"
 "maps"
 "os"
 "strings"

 "github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"
)

type promotionOperation struct {
 Host string `json:"host"`
 Rule string `json:"rule"`
}
type promotionManifest struct {
 Schema int `json:"schema_version"`
 Blocked bool `json:"blocked_by_cap"`
 Promotions []promotionOperation `json:"promotions"`
 Exclusions []promotionOperation `json:"exclusions"`
}

func verifyPromotionTransition(old,now map[string]rules,m promotionManifest)error{
 if m.Schema!=1||m.Blocked||len(m.Promotions)>50||len(m.Exclusions)>20{return fmt.Errorf("invalid promotion manifest or safety cap")}
 if len(old)!=18||len(now)!=18||len(changedProtectedCategories(old,now))!=0{return fmt.Errorf("protected categories changed")}
 a,ok:=old["RU"];if !ok{return fmt.Errorf("old RU absent")}
 b,ok:=now["RU"];if !ok{return fmt.Errorf("new RU absent")}
 if len(a.opaque)!=0||len(b.opaque)!=0{return fmt.Errorf("opaque RU rules")}
 full,roots:=maps.Clone(a.full),maps.Clone(a.roots)
 seen:=map[string]bool{}
 for _,op:=range m.Promotions{
  if !validDiscoveryDomain(op.Host)||op.Rule!="full:"+op.Host||seen[op.Host]||covered(a,op.Host,false)||ruunregistered.Contains(op.Host){return fmt.Errorf("invalid exact promotion %s",op.Rule)}
  for cat,r:=range old{if cat!="RU"&&covered(r,op.Host,false){return fmt.Errorf("protected category conflict %s",op.Host)}}
  seen[op.Host]=true;full[op.Host]=true
 }
 for _,op:=range m.Exclusions{
  if !validDiscoveryDomain(op.Host)||seen[op.Host]||(!ruunregistered.Contains(op.Host)&&!dynamicLossAllowed(op.Rule)){return fmt.Errorf("invalid exclusion %s",op.Rule)}
  seen[op.Host]=true
  switch op.Rule{
   case "full:"+op.Host:if !full[op.Host]{return fmt.Errorf("missing full exclusion")};delete(full,op.Host)
   case "domain:"+op.Host:if !roots[op.Host]{return fmt.Errorf("missing root exclusion")};delete(roots,op.Host)
   default:return fmt.Errorf("invalid exclusion type")
  }
 }
 if !maps.Equal(full,b.full)||!maps.Equal(roots,b.roots){return fmt.Errorf("typed RU delta differs from validated promotion manifest")}
 for _,apex:=range append(ruunregistered.Names(),"habr.com","4pda.to"){
  if rejectedSubtreeConflict(b,apex)!=""{return fmt.Errorf("forbidden subtree %s",apex)}
 }
 if err:=dynamicConflict(b,dynamicRetirement);err!=nil{return err}
 if covered(b,"stream.kick.com",false){return fmt.Errorf("excluded stream.kick.com")}
 for _,op:=range m.Promotions{if strings.HasPrefix(op.Rule,"domain:"){return fmt.Errorf("suffix promotion forbidden")}}
 return nil
}
func checkPromotion(oldPath,newPath,manifestPath string)error{
 old,e:=decode(oldPath);if e!=nil{return e}
 now,e:=decodeCandidate(newPath);if e!=nil{return e}
 raw,e:=os.ReadFile(manifestPath);if e!=nil{return e}
 var m promotionManifest
 if e=json.Unmarshal(raw,&m);e!=nil{return e}
 if e=verifyPromotionTransition(old,now,m);e!=nil{return e}
 fmt.Printf("AUTO_PROMOTION_TYPED_GATE additions=%d exclusions=%d protected_identical=true\n",len(m.Promotions),len(m.Exclusions))
 return nil
}
