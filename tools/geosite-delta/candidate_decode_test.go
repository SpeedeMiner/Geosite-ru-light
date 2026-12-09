package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func wireBytes(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil,n,protowire.BytesType),b)
}

func wireNumber(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil,n,protowire.VarintType),v)
}

func typedRule(kind uint64,host string) []byte {
	return append(wireNumber(1,kind),wireBytes(2,[]byte(host))...)
}

func candidateSite(name string, items ...[]byte) []byte {
	raw:=wireBytes(1,[]byte(name))
	for _,item:=range items {raw=append(raw,wireBytes(2,item)...)}
	return wireBytes(1,raw)
}

func TestStrictCandidateWire(t *testing.T) {
	root:=typedRule(2,"example.com")
	full:=typedRule(3,"example.com")
	good:=candidateSite("RU",root,full)
	index,err:=decodeCandidateData(good)
	if err!=nil || !index["RU"].roots["example.com"] || !index["RU"].full["example.com"] {t.Fatalf("typed matches not preserved: %v",err)}
	for name,raw:=range map[string][]byte{
		"empty":nil,
		"empty category":candidateSite("RU"),
		"duplicate category":append(append([]byte{},good...),good...),
		"duplicate rule":candidateSite("RU",root,root),
		"unknown type":candidateSite("RU",typedRule(7,"example.com")),
		"plain":candidateSite("RU",typedRule(0,"example.com")),
		"empty host":candidateSite("RU",typedRule(2,"")),
		"noncanonical":candidateSite("RU",typedRule(2,"Example.com.")),
		"attribute":candidateSite("RU",append(append([]byte{},root...),wireBytes(3,nil)...)),
		"duplicate value":candidateSite("RU",append(append([]byte{},root...),wireBytes(2,[]byte("other.com"))...)),
		"duplicate type":candidateSite("RU",append(append([]byte{},root...),wireNumber(1,3)...)),
		"duplicate name field":wireBytes(1,append(append(wireBytes(1,[]byte("RU")),wireBytes(1,[]byte("RU"))...),wireBytes(2,root)...)),
		"unknown top field":append(append([]byte{},good...),wireBytes(2,nil)...),
		"truncated":good[:len(good)-1],
		"invalid UTF-8":candidateSite("RU",typedRule(2,string([]byte{0xff}))),
	} {
		t.Run(name,func(t *testing.T){if _,e:=decodeCandidateData(raw);e==nil{t.Fatal("malformed candidate accepted")}})
	}
}

func TestHistoricalDecoderStillToleratesDuplicateTypedRules(t *testing.T) {
	raw:=candidateSite("RU",typedRule(2,"example.com"),typedRule(2,"example.com"))
	path:=filepath.Join(t.TempDir(),"historical.dat")
	if err:=os.WriteFile(path,raw,0600);err!=nil {t.Fatal(err)}
	if r,err:=decode(path);err!=nil || len(r["RU"].roots)!=1 {t.Fatalf("historical behavior changed: %v",err)}
	if _,err:=decodeCandidate(path);err==nil {t.Fatal("candidate accepted historical duplicate")}
}

func TestGateOutcomeKeepsExitContract(t *testing.T) {
	for _,tc:=range []struct{err error;status string;code int}{
		{nil,"passed",0},
		{fmt.Errorf("broken"),"rejected",1},
		{&upstreamDrift{"strict drift"},"rejected",1},
		{fmt.Errorf("wrapped: %w",&pendingRUReview{[]string{"full:a.example"}}),"ru_review_required",3},
		{&liveReviewPending{"live drift"},"upstream_review_required",4},
	}{
		out:=gateOutcome("release-check-live",tc.err)
		if out.ExitCode!=tc.code || out.Status!=tc.status || out.Authorization || out.Schema!=1 {t.Fatalf("incorrect outcome: %+v",out)}
		if tc.code==3 && (len(out.PendingRules)!=1 || out.PendingRules[0]!="full:a.example"){t.Fatal("missing pending rule")}
	}
}
