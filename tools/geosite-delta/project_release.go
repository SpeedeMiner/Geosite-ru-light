package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

// Projection compares raw rule names, preserving the existing case and
// trailing-dot behavior. Full blocks only exact held/rejected hosts; a
// RootDomain also blocks their label-boundary ancestors.
type projectionReviews struct {
	exact map[string]bool
	roots map[string]bool
}

func indexProjectionReviews(reviews map[string]reviewDecision) projectionReviews {
	idx := projectionReviews{exact:make(map[string]bool), roots:make(map[string]bool)}
	for host, review := range reviews {
		if review.status != "hold" && review.status != "reject" { continue }
		idx.exact[host] = true
		idx.roots[host] = true
		for i:=strings.IndexByte(host,'.'); i>=0; i=strings.IndexByte(host,'.') {
			host=host[i+1:]
			idx.roots[host]=true
		}
	}
	return idx
}

func (idx projectionReviews) admit(d *router.Domain) bool {
	if d.Type == router.Domain_RootDomain { return !idx.roots[d.Value] }
	return !idx.exact[d.Value]
}

// Projection is not authorization. Every output must independently pass
// release-check against both rolling and the immutable release floor.
func projectRU(live, rolling []*router.Domain, approved map[string]bool, reviews map[string]reviewDecision) ([]*router.Domain, error) {
	asRules := func(items []*router.Domain) rules {
		r := rules{roots: map[string]bool{}, full: map[string]bool{}, opaque: map[string]bool{}}
		for _, d := range items {
			if d.Type == router.Domain_RootDomain {
				r.roots[d.Value] = true
			} else if d.Type == router.Domain_Full {
				r.full[d.Value] = true
			}
		}
		return r
	}
	old, fresh := asRules(rolling), asRules(live)
	kept := map[string]*router.Domain{}
	key := func(d *router.Domain) string {
		if d.Type == router.Domain_RootDomain { return "domain:"+d.Value }
		return "full:"+d.Value
	}
	reviewIndex := indexProjectionReviews(reviews)
	retired:=retirement.NewMatcher(dynamicRetirement)
	admit := func(d *router.Domain) bool {return reviewIndex.admit(d)&&retired.Match(d.Value,d.Type==router.Domain_RootDomain)==""}
	for _, d := range live {
		if d.Type != router.Domain_RootDomain && d.Type != router.Domain_Full {
			return nil, fmt.Errorf("unsupported RU rule in research DAT: %v", d)
		}
		if admit(d) && (covered(old, d.Value, d.Type == router.Domain_RootDomain) || approved[key(d)]) {
			kept[key(d)] = d
		}
	}
	// Restore typed rolling rules hidden by pruning under a newly proposed
	// parent. Do not invent missing coverage: real losses remain gate errors.
	for _, d := range rolling {
		if d.Type != router.Domain_RootDomain && d.Type != router.Domain_Full {
			return nil, fmt.Errorf("unsupported RU rule in rolling DAT: %v", d)
		}
		if admit(d) && covered(fresh, d.Value, d.Type == router.Domain_RootDomain) {
			kept[key(d)] = d
		}
	}
	var out []*router.Domain
	index := rules{roots: map[string]bool{}, full: map[string]bool{}, opaque: map[string]bool{}}
	for _, d := range kept {
		if d.Type == router.Domain_RootDomain { index.roots[d.Value] = true }
	}
	for _, d := range kept {
		name := d.Value
		if d.Type == router.Domain_RootDomain {
			delete(index.roots, name)
			hidden := covered(index, name, true)
			index.roots[name] = true
			if hidden { continue }
		} else if covered(index, name, true) { continue }
		out = append(out, d)
	}
	sort.Slice(out, func(i,j int) bool {
		if out[i].Type != out[j].Type { return out[i].Type < out[j].Type }
		return out[i].Value < out[j].Value
	})
	return out,nil
}

func projectRelease(rollingPath, researchPath, output, report, manifest, ledger string) error {
	old, base, err := decodeWithProto(rollingPath)
	if err != nil { return err }
	live, db, err := decodeWithProto(researchPath)
	if err != nil { return err }
	if len(old) != 18 || len(live) != len(old) { return fmt.Errorf("research category contract changed") }
	for cat := range old {
		if _, ok := live[cat]; !ok { return fmt.Errorf("research category missing: %s",cat) }
	}
	if _,_,_,err = writeSemanticDelta(report,old,live); err != nil { return err }
	reviews,err := loadReviewDecisions(ledger)
	if err != nil { return err }
	var conflicts []string
	for host, review := range reviews {
		if (review.status=="hold" || review.status=="reject") && covered(live["RU"],host,false) {
			conflicts=append(conflicts,strings.ToUpper(review.status)+" coverage: "+host)
		}
	}
	sort.Strings(conflicts)
	file,err := os.OpenFile(report,os.O_APPEND|os.O_WRONLY,0600)
	if err != nil { return err }
	_,err=fmt.Fprintf(file,"\n## Research candidate — review only\n\nThis DAT is never published. The independently projected release candidate must pass the original rolling and locked-floor gate.\n")
	if err==nil && len(conflicts)>0 { _,err=fmt.Fprintf(file,"\nLedger conflicts: %s.\n",strings.Join(conflicts,"; ")) }
	closeErr:=file.Close()
	if err!=nil {return err}; if closeErr!=nil {return closeErr}
	data,err:=os.ReadFile(manifest)
	if err!=nil{return err}
	approved:=map[string]bool{}
	for _,raw:=range strings.Split(string(data),"\n") {
		line:=strings.TrimSpace(raw)
		if line==""||strings.HasPrefix(line,"#"){continue}
		if (!strings.HasPrefix(line,"domain:")&&!strings.HasPrefix(line,"full:"))||approved[line]{return fmt.Errorf("invalid approval: %s",line)}
		approved[line]=true
	}
	if len(approved)==0{return fmt.Errorf("empty approval manifest")}
	var prior, candidate *router.GeoSite
	for _,s:=range base.Entry{if s.CountryCode=="RU"{prior=s}}
	for _,s:=range db.Entry{if s.CountryCode=="RU"{candidate=s}}
	if prior==nil||candidate==nil{return fmt.Errorf("missing RU")}
	candidate.Domain,err=projectRU(candidate.Domain,prior.Domain,approved,reviews)
	if err!=nil{return err}
	raw,err:=proto.MarshalOptions{Deterministic:true}.Marshal(db)
	if err!=nil{return err}
	fmt.Printf("PROJECTED_RELEASE RU=%d categories=%d\n",len(candidate.Domain),len(db.Entry))
	return os.WriteFile(output,raw,0644)
}
