package data

import "testing"

func TestMatcherIDNAAndScope(t *testing.T){
 h:="xn--e1afmkfd.com"
 m:=NewMatcher(map[string]Entry{h:{Rule:"full:"+h},"park.example.net":{Rule:"domain:park.example.net"}})
 for _,x:=range []struct{name string;root bool;want string}{
  {"пример.com",false,h},{"ПРИМЕР.com.",false,h},{h,false,h},
  {"api.пример.com",false,""},{"api.пример.com",true,""},{"com",true,h},
  {"api.park.example.net",false,"park.example.net"},
  {"example.net",true,"park.example.net"},{"example.net",false,""},
 }{
  if got:=m.Match(x.name,x.root);got!=x.want{t.Errorf("%s root=%v got %q want %q",x.name,x.root,got,x.want)}
 }
}
