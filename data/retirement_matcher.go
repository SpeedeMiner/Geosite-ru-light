package data

import (
 "strings"
 "golang.org/x/net/idna"
)

// CanonicalName is used only for the dynamic registry policy. The legacy
// lists retain their original semantics. ASCII is the common fast path.
func CanonicalName(name string)string{
 name=strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)),".")
 for _,ch:=range name{
  if ch>127{
   ascii,err:=idna.Lookup.ToASCII(name)
   if err!=nil{return name}
   return strings.ToLower(ascii)
  }
 }
 return name
}

// Matcher performs O(number of labels) lookups instead of a scan over
// every retired name per imported rule.
type Matcher struct{
 full map[string]bool
 suffix map[string]bool
 ancestors map[string]string
}

func NewMatcher(entries map[string]Entry)Matcher{
 m:=Matcher{full:map[string]bool{},suffix:map[string]bool{},ancestors:map[string]string{}}
 for host,e:=range entries{
  if e.Status=="restored"{continue}
  if e.Rule=="full:"+host{m.full[host]=true}else{m.suffix[host]=true}
  for p:=host;strings.Contains(p,".");{
   p=p[strings.IndexByte(p,'.')+1:]
   if old:=m.ancestors[p];old==""||host<old{m.ancestors[p]=host}
  }
 }
 return m
}

func (m Matcher) Match(value string,root bool)string{
 name:=CanonicalName(value)
 if m.full[name]{return name}
 for p:=name;;{
  if m.suffix[p]{return p}
  i:=strings.IndexByte(p,'.')
  if i<0{break}
  p=p[i+1:]
 }
 if root{return m.ancestors[name]}
 return ""
}
