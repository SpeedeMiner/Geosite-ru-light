package main

import (
 "bytes"
 "compress/gzip"
 "compress/flate"
 "compress/zlib"
 "strings"
 "testing"
 "golang.org/x/text/encoding/charmap"
)

func TestReadSampleCompressedLimit(t *testing.T){
 for _,enc:=range []string{"gzip","deflate"}{
  var b bytes.Buffer
  var w interface{Write([]byte)(int,error);Close()error}
  if enc=="gzip"{w=gzip.NewWriter(&b)}else{w=zlib.NewWriter(&b)}
  if _,err:=w.Write(bytes.Repeat([]byte("x"),4*1024*1024));err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  got,truncated,actual,_,err:=readSample(&b,enc,"text/html")
  if err!=nil||!truncated||len(got)!=bodyLimit||actual!=enc{t.Fatalf("encoding=%s length=%d truncated=%v err=%v",enc,len(got),truncated,err)}
 }
 if _,_,_,_,err:=readSample(strings.NewReader("bad"),"gzip","text/html");err==nil{t.Fatal("invalid gzip accepted")}
 if _,_,_,_,err:=readSample(strings.NewReader("bad"),"br","text/html");err==nil{t.Fatal("unsupported encoding accepted")}
}
func TestReadSampleCyrillic(t *testing.T){
 for _,item:=range []struct{name string; encoding *charmap.Charmap}{{"windows-1251",charmap.Windows1251},{"koi8-r",charmap.KOI8R}}{
  want:="Срок регистрации домена истёк"
  wire,err:=item.encoding.NewEncoder().Bytes([]byte(want));if err!=nil{t.Fatal(err)}
  got,truncated,_,_,err:=readSample(bytes.NewReader(wire),"identity","text/html; charset="+item.name)
  if err!=nil||truncated||got!=want{t.Fatalf("%s %q %v",item.name,got,err)}
 }
}

func TestReadSampleRawDeflateAndMetaCharset(t *testing.T){
 var wire bytes.Buffer
 w,err:=flate.NewWriter(&wire,flate.BestSpeed);if err!=nil{t.Fatal(err)}
 want:="<meta charset=windows-1251>Домен продаётся"
 data,err:=charmap.Windows1251.NewEncoder().Bytes([]byte(want));if err!=nil{t.Fatal(err)}
 if _,err=w.Write(data);err!=nil{t.Fatal(err)}
 if err=w.Close();err!=nil{t.Fatal(err)}
 got,truncated,enc,charset,err:=readSample(&wire,"deflate","text/html")
 if err!=nil||truncated||got!=want||enc!="deflate"||charset!="windows-1251"{t.Fatalf("%q %q %q %v",got,enc,charset,err)}
}
