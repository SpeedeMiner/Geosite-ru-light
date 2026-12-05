package main

import (
 "context"
 "net"
 "testing"
 "time"

 "golang.org/x/net/dns/dnsmessage"
)
func TestNegativeRCODE(t *testing.T){
 for _,code:=range []dnsmessage.RCode{dnsmessage.RCodeNameError,dnsmessage.RCodeSuccess}{
  s,e:=net.ListenPacket("udp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
  go func(){defer s.Close();buf:=make([]byte,4096);n,addr,e:=s.ReadFrom(buf);if e!=nil{return}
   var q dnsmessage.Message;if q.Unpack(buf[:n])!=nil{return};q.Response=true;q.RCode=code
   wire,e:=q.Pack();if e==nil{s.WriteTo(wire,addr)}
  }()
  ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
  got,e:=negativeQuery(ctx,&net.Dialer{},s.LocalAddr().String(),"example.com",dnsmessage.TypeA)
  cancel();s.Close()
  if e!=nil||got!=code{t.Fatalf("want %v, got %v: %v",code,got,e)}
 }
 if classifyError("dns",&net.DNSError{IsNotFound:true})!="dns_no_answer"{t.Fatal("NODATA incorrectly called NXDOMAIN")}
 if classifyError("dns",errNXDOMAIN)!="dns_nxdomain"{t.Fatal("confirmed NXDOMAIN lost")}
}
