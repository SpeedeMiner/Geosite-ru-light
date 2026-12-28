package main

import (
	"strings"
	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

// Rank is one-based; zero means absent. Preserve the first match in the
// original ordered deny list, even when ancestor and descendant rules overlap.
type exclusionIndex struct {
	names []string
	exact map[string]int
	ancestors map[string]int
}

func earlier(a,b int) int {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

func newExclusionIndex(names []string) exclusionIndex {
	idx := exclusionIndex{
		names: append([]string(nil), names...),
		exact: make(map[string]int,len(names)),
		ancestors: make(map[string]int),
	}
	for i, name := range idx.names {
		rank := i+1
		idx.exact[name] = earlier(idx.exact[name],rank)
		for j := strings.IndexByte(name,'.'); j >= 0; j = strings.IndexByte(name,'.') {
			name = name[j+1:]
			idx.ancestors[name] = earlier(idx.ancestors[name],rank)
		}
	}
	return idx
}

func (idx exclusionIndex) match(typ router.Domain_Type, name string) string {
	name = normalizeName(name)
	rank := idx.exact[name]
	if typ == router.Domain_RootDomain {
		rank = earlier(rank,idx.ancestors[name])
	}
	for j := strings.IndexByte(name,'.'); j >= 0; j = strings.IndexByte(name,'.') {
		name = name[j+1:]
		rank = earlier(rank,idx.exact[name])
	}
	if rank == 0 {
		return ""
	}
	return idx.names[rank-1]
}

func forbiddenNames() []string {
	names := []string{"4pda.to", "habr.com", "stream.kick.com"}
	names = append(names,
		"fcm-xmpp.googleapis.com",
		"api.beacondb.net",
		"terms.alicdn.com",
		"twc1.net",
	)
	names = append(names, ruunregistered.Names()...)
	return append(names, ruretired.ExcludedNames()...)
}

// Built once, read-only afterwards. No normalization of stored policy names:
// the old implementation compared them verbatim to normalized input.
var ruExclusions = newExclusionIndex(forbiddenNames())

// Separate exact retired names from suffix bans; a full loss must not
// block an independently valid child. A covering parent would still
// reintroduce the retired name and must be suppressed.
type retirementIndex struct { matcher retirement.Matcher }

func newRetirementIndex(entries map[string]retirement.Entry) retirementIndex {
 return retirementIndex{matcher:retirement.NewMatcher(entries)}
}

func (idx retirementIndex) match(typ router.Domain_Type,value string) string {
 return idx.matcher.Match(value,typ==router.Domain_RootDomain)
}

var retiredRU=func() retirementIndex {
	entries,err:=retirement.Embedded()
	if err!=nil{panic(err)}
	return newRetirementIndex(entries)
}()

func forbiddenSubtreeInRU(typ router.Domain_Type, value string) string {
	if name:=ruExclusions.match(typ,value);name!=""{return name}
	return retiredRU.match(typ,value)
}
