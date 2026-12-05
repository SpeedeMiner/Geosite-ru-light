package main

import (
 "bufio"
 "context"
 "crypto/rand"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "os"
 "strings"
 "time"

 "golang.org/x/net/dns/dnsmessage"
)

var errNXDOMAIN=errors.New("confirmed DNS NXDOMAIN")
func isNotFound(err error)bool{
 var d *net.DNSError
 return errors.As(err,&d)&&d.IsNotFound
}

// Use only nameservers already configured in this namespace. LookupNetIP
// conflates NXDOMAIN and NODATA; corroborate negative RCODE on both families.
// This is not registry proof. Registration checks use authoritative parent NS.
func configuredNameservers()[]string{
 f,e:=os.Open("/etc/resolv.conf");if e!=nil{return nil};defer f.Close()
 var out []string
 s:=bufio.NewScanner(io.LimitReader(f,65536))
 for s.Scan(){fields:=strings.Fields(s.Text());if len(fields)>=2&&fields[0]=="nameserver"&&net.ParseIP(fields[1])!=nil{out=append(out,net.JoinHostPort(fields[1],"53"))}}
 if len(out)>3{out=out[:3]};return out
}
func negativeQuery(ctx context.Context,d *net.Dialer,address,host string,kind dnsmessage.Type)(dnsmessage.RCode,error){
 name,e:=dnsmessage.NewName(host+".");if e!=nil{return 0,e}
 var id [2]byte;if _,e=rand.Read(id[:]);e!=nil{return 0,e}
 req:=dnsmessage.Message{Header:dnsmessage.Header{ID:binary.BigEndian.Uint16(id[:]),RecursionDesired:true},Questions:[]dnsmessage.Question{{Name:name,Type:kind,Class:dnsmessage.ClassINET}}}
 packet,e:=req.Pack();if e!=nil{return 0,e}
 exchange:=func(network string)(dnsmessage.Message,error){
  var res dnsmessage.Message
  c,e:=d.DialContext(ctx,network,address);if e!=nil{return res,e};defer c.Close()
  if dl,ok:=ctx.Deadline();ok{c.SetDeadline(dl)}
  wire:=packet
  if network=="tcp"{wire=binary.BigEndian.AppendUint16(nil,uint16(len(packet)));wire=append(wire,packet...)}
  if _,e=c.Write(wire);e!=nil{return res,e}
  buf:=make([]byte,65535)
  var n int
  if network=="tcp"{
   var length [2]byte;if _,e=io.ReadFull(c,length[:]);e!=nil{return res,e}
   n=int(binary.BigEndian.Uint16(length[:]));_,e=io.ReadFull(c,buf[:n])
  }else{n,e=c.Read(buf)}
  if e!=nil{return res,e};if e=res.Unpack(buf[:n]);e!=nil{return res,e}
  if res.ID!=req.ID||!res.Response||len(res.Questions)!=1||res.Questions[0]!=req.Questions[0]{return res,errors.New("DNS response mismatch")}
  return res,nil
 }
 response,e:=exchange("udp");if e!=nil{return 0,e}
 if response.Truncated{response,e=exchange("tcp");if e!=nil{return 0,e}}
 if response.Truncated||len(response.Answers)>0{return 0,errors.New("ambiguous negative DNS answer")}
 return response.RCode,nil
}
func confirmNXDOMAIN(ctx context.Context,d *net.Dialer,host string)bool{
 for _,ns:=range configuredNameservers(){
  qctx,cancel:=context.WithTimeout(ctx,2*time.Second)
  a,e:=negativeQuery(qctx,d,ns,host,dnsmessage.TypeA)
  b,f:=negativeQuery(qctx,d,ns,host,dnsmessage.TypeAAAA)
  cancel()
  if e==nil&&f==nil{
   return a==dnsmessage.RCodeNameError&&b==dnsmessage.RCodeNameError
  }
 }
 return false
}
