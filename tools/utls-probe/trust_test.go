package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

type testCA struct { cert *x509.Certificate; key *ecdsa.PrivateKey }

func makeTestCA(t *testing.T, serial int64, parent *testCA) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	template := &x509.Certificate{SerialNumber:big.NewInt(serial), NotBefore:time.Now().Add(-time.Hour), NotAfter:time.Now().Add(time.Hour), IsCA:true, BasicConstraintsValid:true, KeyUsage:x509.KeyUsageCertSign}
	template.Subject.CommonName = "test CA " + big.NewInt(serial).String()
	signer, signerKey := template,key
	if parent != nil { signer,signerKey=parent.cert,parent.key }
	der, err := x509.CreateCertificate(rand.Reader,template,signer,&key.PublicKey,signerKey)
	if err != nil { t.Fatal(err) }
	cert, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	return testCA{cert,key}
}

func testLeaf(t *testing.T, ca testCA, host string, before, after time.Time, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
	if err != nil { t.Fatal(err) }
	leaf := &x509.Certificate{SerialNumber:big.NewInt(123), DNSNames:[]string{host}, NotBefore:before, NotAfter:after, KeyUsage:x509.KeyUsageDigitalSignature, ExtKeyUsage:[]x509.ExtKeyUsage{usage}}
	der,err:=x509.CreateCertificate(rand.Reader,leaf,ca.cert,&key.PublicKey,ca.key)
	if err!=nil { t.Fatal(err) }
	cert,err:=x509.ParseCertificate(der)
	if err!=nil { t.Fatal(err) }
	return cert,key
}

func TestPinnedRussianRoot(t *testing.T) {
	if _,err:=loadRussianRoots();err!=nil { t.Fatal(err) }
}

func TestStrictTrustStores(t *testing.T) {
	now:=time.Now()
	system,russian,foreign:=makeTestCA(t,1,nil),makeTestCA(t,2,nil),makeTestCA(t,3,nil)
	sub:=makeTestCA(t,4,&russian)
	sys,ru:=x509.NewCertPool(),x509.NewCertPool()
	sys.AddCert(system.cert);ru.AddCert(russian.cert)
	for _,tt:=range []struct{name string; ca testCA; chain []*x509.Certificate; host string; before,after time.Time; usage x509.ExtKeyUsage; want string}{
		{"system",system,nil,"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth,"system"},
		{"russian",sub,[]*x509.Certificate{sub.cert},"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth,"russian_trusted_ca"},
		{"expired",sub,[]*x509.Certificate{sub.cert},"example.com",now.Add(-2*time.Minute),now.Add(-time.Minute),x509.ExtKeyUsageServerAuth,""},
		{"not-yet-valid",sub,[]*x509.Certificate{sub.cert},"example.com",now.Add(time.Minute),now.Add(2*time.Minute),x509.ExtKeyUsageServerAuth,""},
		{"wrong-host",sub,[]*x509.Certificate{sub.cert},"other.example",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth,""},
		{"wrong-EKU",sub,[]*x509.Certificate{sub.cert},"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageClientAuth,""},
		{"foreign",foreign,[]*x509.Certificate{foreign.cert},"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth,""},
		{"missing-intermediate",sub,nil,"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth,""},
	}{
		t.Run(tt.name,func(t *testing.T){
			leaf,_:=testLeaf(t,tt.ca,tt.host,tt.before,tt.after,tt.usage)
			store,err:=verifyTLSChain(append([]*x509.Certificate{leaf},tt.chain...),"example.com",sys,ru,now)
			if store!=tt.want || (err==nil)!=(tt.want!="") { t.Fatalf("store=%q err=%v",store,err) }
		})
	}
	// Even a presented self-signed root is never a trust anchor.
	if _,err:=verifyTLSChain([]*x509.Certificate{foreign.cert},"example.com",sys,ru,now);err==nil { t.Fatal("untrusted self-signed cert accepted") }
	// A root present in both pools must be recorded as system.
	sys.AddCert(russian.cert)
	leaf,_:=testLeaf(t,russian,"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth)
	if store,err:=verifyTLSChain([]*x509.Certificate{leaf},"example.com",sys,ru,now);err!=nil||store!="system" { t.Fatalf("%q %v",store,err) }
}

func TestRussianTrustRedirectAndInvalidHandshake(t *testing.T) {
	now:=time.Now()
	system, russian:=makeTestCA(t,10,nil),makeTestCA(t,11,nil)
	sys,ru:=x509.NewCertPool(),x509.NewCertPool()
	sys.AddCert(system.cert);ru.AddCert(russian.cert)
	makeServer:=func(ca testCA,host string,before,after time.Time, handler http.HandlerFunc)*httptest.Server{
		leaf,key:=testLeaf(t,ca,host,before,after,x509.ExtKeyUsageServerAuth)
		s:=httptest.NewUnstartedServer(handler)
		s.TLS=&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{leaf.Raw},PrivateKey:key}}}
		s.StartTLS();t.Cleanup(s.Close);return s
	}
	start:=makeServer(system,"example.com",now.Add(-time.Minute),now.Add(time.Minute),func(w http.ResponseWriter,r *http.Request){http.Redirect(w,r,"https://service.example.net/",301)})
	end:=makeServer(russian,"service.example.net",now.Add(-time.Minute),now.Add(time.Minute),func(w http.ResponseWriter,r *http.Request){w.Write([]byte("verified content"))})
	e:=engine{roots:sys,russianRoots:ru,redirectRules:map[string]bool{"full:service.example.net":true},
		resolve:func(_ context.Context,h string)([]netip.Addr,error){if h=="example.com"{return []netip.Addr{netip.MustParseAddr("8.8.8.8")},nil};return []netip.Addr{netip.MustParseAddr("1.1.1.1")},nil},
		dial:func(ctx context.Context,addr string)(net.Conn,error){s:=end;if addr=="8.8.8.8:443"{s=start};return (&net.Dialer{}).DialContext(ctx,"tcp",s.Listener.Addr().String())}}
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
	res:=e.probe(ctx,"example.com")
	if res.Error!=""||len(res.Hops)!=2||res.Hops[0].TrustStore!="system"||res.Hops[1].TrustStore!="russian_trusted_ca"||!res.RedirectVerified||res.Hops[1].Status!=200{t.Fatalf("%+v",res)}
	end=makeServer(russian,"service.example.net",now.Add(-2*time.Minute),now.Add(-time.Minute),func(w http.ResponseWriter,r *http.Request){t.Error("HTTP sent despite invalid certificate")})
	res=e.probe(ctx,"example.com")
	if res.Error!="tls_cert_invalid"||len(res.Hops)!=2||res.Hops[1].Verified||res.Hops[1].TrustStore!=""{t.Fatalf("%+v",res)}
}

func TestPinnedRussianIntermediate(t *testing.T) {
 cert,err:=loadRussianIntermediate()
 if err!=nil||cert==nil||!cert.IsCA{t.Fatalf("intermediate: %v",err)}
 roots,err:=loadRussianRoots();if err!=nil{t.Fatal(err)}
 if _,err:=cert.Verify(x509.VerifyOptions{Roots:roots,CurrentTime:time.Date(2026,12,10,0,0,0,0,time.UTC),KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}});err!=nil{t.Fatal(err)}
}

func TestSupplementOnlyRussianFallback(t *testing.T) {
 now:=time.Now()
 root:=makeTestCA(t,20,nil)
 sub:=makeTestCA(t,21,&root)
 ru,sys:=x509.NewCertPool(),x509.NewCertPool()
 ru.AddCert(root.cert)
 leaf,_:=testLeaf(t,sub,"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageServerAuth)
 if store,err:=verifyTLSChain([]*x509.Certificate{leaf},"example.com",sys,ru,now,sub.cert);err!=nil||store!="russian_trusted_ca"{t.Fatalf("%q %v",store,err)}
 if _,err:=verifyTLSChain([]*x509.Certificate{leaf},"wrong.example",sys,ru,now,sub.cert);err==nil{t.Fatal("wrong hostname accepted")}
 if _,err:=verifyTLSChain([]*x509.Certificate{leaf},"example.com",sys,ru,now.Add(2*time.Minute),sub.cert);err==nil{t.Fatal("expired leaf accepted")}
 wrong,_:=testLeaf(t,sub,"example.com",now.Add(-time.Minute),now.Add(time.Minute),x509.ExtKeyUsageClientAuth)
 if _,err:=verifyTLSChain([]*x509.Certificate{wrong},"example.com",sys,ru,now,sub.cert);err==nil{t.Fatal("wrong EKU accepted")}
 sys.AddCert(root.cert)
 if _,err:=verifyTLSChain([]*x509.Certificate{leaf},"example.com",sys,nil,now,sub.cert);err==nil{t.Fatal("supplement leaked to system pool")}
 empty:=x509.NewCertPool()
 if _,err:=verifyTLSChain([]*x509.Certificate{leaf},"example.com",empty,empty,now,sub.cert);err==nil{t.Fatal("intermediate promoted to root")}
}
