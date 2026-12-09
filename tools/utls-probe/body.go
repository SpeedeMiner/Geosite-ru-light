package main

import (
 "bufio"
 "compress/flate"
 "compress/gzip"
 "compress/zlib"
 "fmt"
 "io"
 "mime"
 "regexp"
 "strings"
 "unicode/utf8"

 "golang.org/x/text/encoding/charmap"
)

var metaCharset = regexp.MustCompile(`(?i)<meta\b[^>]{0,1024}\bcharset\s*=\s*["']?([a-z0-9_-]+)`)

// readSample never requests more than bodyLimit decompressed bytes. An
// exactly full sample is conservatively marked truncated, without a further
// decompression read. Unknown or stacked encodings fail closed.
func readSample(source io.Reader, encoding, contentType string)(string,bool,string,string,error){
 enc:=strings.ToLower(strings.TrimSpace(encoding))
 var reader io.Reader=io.LimitReader(source,128*1024)
 var closer io.ReadCloser
 var err error
 switch enc{
 case "", "identity": enc=""
 case "gzip": closer,err=gzip.NewReader(reader)
 case "deflate":
  b:=bufio.NewReader(reader)
  header,e:=b.Peek(2)
  if e!=nil{return "",false,"","",e}
  if header[0]&15==8 && (int(header[0])*256+int(header[1]))%31==0{closer,err=zlib.NewReader(b)}else{closer=flate.NewReader(b)}
 default:return "",false,"","",fmt.Errorf("unsupported content encoding")
 }
 if err!=nil{return "",false,"","",err}
 if closer!=nil{defer closer.Close();reader=closer}
 data,err:=io.ReadAll(io.LimitReader(reader,bodyLimit))
 if err!=nil{return "",false,"","",err}
 truncated:=len(data)==bodyLimit
 _,params,_:=mime.ParseMediaType(contentType)
 charset:=strings.ToLower(params["charset"])
 if charset==""{
  sample:=data;if len(sample)>4096{sample=sample[:4096]}
  if m:=metaCharset.FindSubmatch(sample);len(m)>1{charset=strings.ToLower(string(m[1]))}
 }
 var decoded []byte
 switch charset{
 case "windows-1251","cp1251": decoded,err=charmap.Windows1251.NewDecoder().Bytes(data)
 case "koi8-r": decoded,err=charmap.KOI8R.NewDecoder().Bytes(data)
 default: decoded=data
 }
 if err!=nil{return "",false,"","",err}
 if len(decoded)>bodyLimit{decoded=decoded[:bodyLimit];truncated=true}
 // Avoid an incomplete UTF-8 codepoint at the sample boundary.
 for len(decoded)>0 && !utf8.Valid(decoded) && !utf8.RuneStart(decoded[len(decoded)-1]) {decoded=decoded[:len(decoded)-1]}
 return strings.ToValidUTF8(string(decoded),""),truncated,enc,charset,nil
}
