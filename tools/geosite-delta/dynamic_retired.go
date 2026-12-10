package main

import (
 "fmt"
 "strings"
 retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
 router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

var dynamicRetirement=func()map[string]retirement.Entry{
 entries,err:=retirement.Embedded()
 if err!=nil{panic(err)}
 return entries
}()

func dynamicConflict(r rules, entries map[string]retirement.Entry)error{
 for host,e:=range entries{
  if e.Rule=="full:"+host{
   if covered(r,host,false){return fmt.Errorf("retired exact host covered: %s",host)}
  }else if conflict:=rejectedSubtreeConflict(r,host);conflict!=""{
   return fmt.Errorf("retired subtree %s: %s",host,conflict)
  }
 }
 return nil
}

// The retirement authorization is exact and typed, never a generic
// "all descendants may be lost" exception to the release floor.
func dynamicLossAllowed(rule string)bool{
 _,h,ok:=strings.Cut(rule,":")
 return ok && dynamicRetirement[h].Rule==rule
}

func retirementAdmit(d *router.Domain)bool{
 h:=strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d.Value)),".")
 for host,e:=range dynamicRetirement{
  if h==host || (e.Rule=="domain:"+host && strings.HasSuffix(h,"."+host)) ||
     (d.Type==router.Domain_RootDomain && strings.HasSuffix(host,"."+h)){return false}
 }
 return true
}
