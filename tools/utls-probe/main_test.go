package main

import (
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "math/big"
 "net"
 "net/http"
 "net/http/httptest"
 "net/netip"
 "testing"
 "strings"
 "syscall"
 "time"
)

func localEngine(t *testing.T,h2 bool,handler http.HandlerFunc)engine{
 t.Helper()
 s:=httptest.NewUnstartedServer(handler);s.EnableHTTP2=h2;s.StartTLS();t.Cleanup(s.Close)
 roots:=x509.NewCertPool();roots.AddCert(s.Certificate())
 return engine{roots:roots,resolve:func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr("8.8.8.8")},nil},
 dial:func(ctx context.Context,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"tcp",s.Listener.Addr().String())}}
}
func TestALPNAndSAN(t *testing.T){
 for _,h2:=range []bool{true,false}{
  e:=localEngine(t,h2,func(w http.ResponseWriter,r *http.Request){w.Header().Set("Content-Type","text/html");w.Write([]byte("<title>Test</title>content"))})
  ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second)
  r:=e.probe(ctx,"example.com");cancel()
  if r.Error!=""||len(r.Hops)!=1||!r.Hops[0].Verified||r.Hops[0].TrustStore!="system"||r.Hops[0].Status!=200||r.Hops[0].Title!="Test"||len(r.Hops[0].SAN)==0{t.Fatalf("%+v",r)}
  if (r.Hops[0].ALPN=="h2")!=h2{t.Fatalf("ALPN: %s",r.Hops[0].ALPN)}
 }
}
func TestInvalidCertAndTimeout(t *testing.T){
 e:=localEngine(t,true,func(w http.ResponseWriter,r *http.Request){time.Sleep(200*time.Millisecond);w.Write([]byte("ok"))})
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
 r:=e.probe(ctx,"other.example.net");cancel()
 if r.Error!="tls_cert_invalid"{t.Fatalf("%+v",r)}
 ctx,cancel=context.WithTimeout(context.Background(),100*time.Millisecond)
 r=e.probe(ctx,"example.com");cancel()
 if r.Error!="http_timeout"{t.Fatalf("%+v",r)}
}
func TestRedirectAndBoundedBody(t *testing.T){
 e:=localEngine(t,true,func(w http.ResponseWriter,r *http.Request){if r.URL.Path=="/"{http.Redirect(w,r,"/next",302);return};w.Write(make([]byte,bodyLimit+100))})
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 r:=e.probe(ctx,"example.com")
 if r.Error!=""||len(r.Hops)!=2||!r.Hops[1].Truncated||len(r.Hops[1].Body)>bodyLimit{t.Fatalf("redirect/body: %s %d",r.Error,len(r.Hops))}
}
func TestScope(t *testing.T){
 for _,h:=range []string{"a.ru","a.xn--p1ai","a.su","a.kz","localhost","8.8.8.8"}{if validHost(h){t.Fatal(h)}}
 for _,s:=range []string{"127.0.0.1","10.0.0.1","198.18.0.1","::1","fc00::1"}{if public(netip.MustParseAddr(s)){t.Fatal(s)}}
}

func TestHTTPDiagnosticAndDowngrade(t *testing.T){
 s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(200)}));defer s.Close()
 e:=engine{resolve:func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr("8.8.8.8")},nil},
 dial:func(ctx context.Context,addr string)(net.Conn,error){_,port,_:=net.SplitHostPort(addr);if port=="443"{return nil,syscall.ECONNREFUSED};return (&net.Dialer{}).DialContext(ctx,"tcp",s.Listener.Addr().String())}}
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 result:=e.probe(ctx,"example.com")
 if result.Error!="tcp_refused"||result.HTTP80==nil||result.HTTP80.Status!=200{t.Fatalf("%+v",result)}
 e=localEngine(t,true,func(w http.ResponseWriter,r *http.Request){http.Redirect(w,r,"http://example.com/",302)})
 result=e.probe(ctx,"example.com")
 if result.Error!="https_to_http_downgrade"{t.Fatalf("%+v",result)}
}

func TestApprovedRedirectRuleBoundaries(t *testing.T){
 rules:=map[string]bool{"domain:ru":true,"full:api.example.net":true,"domain:service.example.com":true}
 for _,host:=range []string{"rutube.ru","api.example.net","cdn.service.example.com"}{
  if !redirectCovered(host,rules){t.Fatal(host)}
 }
 for _,host:=range []string{"notru.com","sub.api.example.net","service.example.com.evil.net"}{
  if redirectCovered(host,rules){t.Fatal(host)}
 }
}

func TestVerifiedCrossSiteRedirectFiveTransitions(t *testing.T){
 priv,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 pub:=&priv.PublicKey
 cert:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"test"},
  DNSNames:[]string{"example.com","service.example.net"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),
  KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},BasicConstraintsValid:true,IsCA:true}
 der,err:=x509.CreateCertificate(rand.Reader,cert,cert,pub,priv);if err!=nil{t.Fatal(err)}
 root,err:=x509.ParseCertificate(der);if err!=nil{t.Fatal(err)}
 s:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Host=="example.com"{http.Redirect(w,r,"https://service.example.net/one",301);return}
  next:=map[string]string{"/one":"/two","/two":"/three","/three":"/four","/four":"/final"}[r.URL.Path]
  if next!=""{http.Redirect(w,r,next,302);return}
  w.Write([]byte("verified content"))
 }))
 s.EnableHTTP2=true;s.TLS=&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:priv}}}
 s.StartTLS();defer s.Close()
 roots:=x509.NewCertPool();roots.AddCert(root)
 e:=engine{roots:roots,resolve:func(context.Context,string)([]netip.Addr,error){return []netip.Addr{netip.MustParseAddr("8.8.8.8")},nil},
 dial:func(ctx context.Context,_ string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,"tcp",s.Listener.Addr().String())}}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 if r:=e.probe(ctx,"example.com");r.Error!="redirect_unverified"{t.Fatalf("unexpected unapproved redirect: %+v",r)}
 e.redirectRules=map[string]bool{"domain:example.net":true}
 if r:=e.probe(ctx,"example.com");r.Error!=""||len(r.Hops)!=6||!r.RedirectVerified||r.Hops[5].Status!=200||!r.Hops[5].Verified{t.Fatalf("approved redirect: %+v",r)}
}

func TestFixedCanaryScope(t *testing.T) {
 if len(canaryHosts)!=5{t.Fatal("expected five controls")}
 for _,h:=range []string{"www.cbr.ru","www.rambler.ru","lenta.ru","www.interfax.ru","www.nalog.gov.ru"}{
  if !canaryHosts[h]{t.Fatal("missing control",h)}
 }
 for _,h:=range []string{"www.rbc.ru","mail.ru","www.rt.ru","rutube.ru","web.max.ru","ozon.ru","www.kommersant.ru","www.gismeteo.ru","www.vedomosti.ru","www.gazeta.ru","evil.ru","www.lenta.ru","127.0.0.1"}{
  if canaryHosts[h]{t.Fatal("unexpected control",h)}
 }
 if !canaryAliases["www.lenta.ru"]||!canaryAliases["nalog.gov.ru"]||canaryAliases["evil.ru"]{t.Fatal("alias scope")}
}

func TestRedirectInvalidLocationHeaders(t *testing.T) {
 for _, tc := range []struct{name string; locations []string}{
  {"oversized", []string{"/" + strings.Repeat("a", 2048)}},
  {"multiple", []string{"/first", "/second"}},
 } {
  t.Run(tc.name, func(t *testing.T) {
   e := localEngine(t, true, func(w http.ResponseWriter, r *http.Request) {
    for _, loc := range tc.locations { w.Header().Add("Location", loc) }
    w.WriteHeader(http.StatusFound)
   })
   ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
   defer cancel()
   result := e.probeHTTPS(ctx, "example.com")
   if result.Error != "redirect_invalid" || len(result.Hops) != 1 { t.Fatalf("%+v", result) }
   if len(result.Hops[0].Headers["location"]) > 2048 { t.Fatal("unbounded diagnostic") }
  })
 }
}
