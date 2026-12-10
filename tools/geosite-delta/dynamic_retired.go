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
 m:=retirement.NewMatcher(entries)
 for host:=range r.full{
  if name:=m.Match(host,false);name!=""{return fmt.Errorf("retired exact/subtree %s covered by full:%s",name,host)}
 }
 for host:=range r.roots{
  if name:=m.Match(host,true);name!=""{return fmt.Errorf("retired exact/subtree %s covered by domain:%s",name,host)}
 }
 return nil
}

// The retirement authorization is exact and typed, never a generic
// "all descendants may be lost" exception to the release floor.
func dynamicLossAllowed(rule string)bool{
 kind,h,ok:=strings.Cut(rule,":")
 h=retirement.CanonicalName(h)
 entry:=dynamicRetirement[h]
 return ok && entry.Status!="restored" && entry.Rule==kind+":"+h
}

func retirementAdmit(d *router.Domain)bool{
 return retirement.NewMatcher(dynamicRetirement).Match(d.Value,d.Type==router.Domain_RootDomain)==""
}
