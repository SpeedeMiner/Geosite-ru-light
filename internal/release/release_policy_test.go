package release

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestApprovedIPGeoDetectPruneLoss(t *testing.T) {
	for _, rule := range []string{"domain:1ip.fr", "domain:ipip.net", "domain:test-ipv6.com"} {
		if !approvedIPGeoDetectPruneLoss(rule) {
			t.Errorf("approved pruned GeoIP domain %q was rejected", rule)
		}
	}
	for _, rule := range []string{"domain:unreviewed.example", "full:1ip.fr", "full:unreviewed.example"} {
		if approvedIPGeoDetectPruneLoss(rule) {
			t.Errorf("unexpectedly approved %q", rule)
		}
	}
}

func TestLockedReleaseGate(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS", "")
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	type T = router.Domain_Type
	const (
		suffix T = router.Domain_RootDomain
		exact  T = router.Domain_Full
	)
	rule := func(typ T, name string) *router.Domain {
		return &router.Domain{Type: typ, Value: name}
	}
	makeDat := func(file string, ru, apple []*router.Domain, keepApple bool) {
		t.Helper()
		sites := []*router.GeoSite{
			{CountryCode: "RU", Domain: ru},
			{CountryCode: "BLOCK", Domain: []*router.Domain{rule(suffix, "blocked.example")}},
		}
		if file == "candidate.dat" {
			sites[1].Domain = append(sites[1].Domain, rule(exact, approvedCrashlyticsBlock))
		}
		if keepApple {
			sites = append(sites, &router.GeoSite{CountryCode: "APPLE", Domain: apple})
		}
		raw, err := proto.Marshal(&router.GeoSiteList{Entry: sites})
		if err != nil {
			t.Fatal(err)
		}
		write(file, string(raw))
	}
	base := []*router.Domain{rule(suffix, "existing.example")}
	hydra := []*router.Domain{rule(suffix, "old.apple.example")}
	ledger := "4pda.to\treject\tuser rule\nwww.4pda.to\treject\tuser rule\n"
	makeDat("locked.dat", base, hydra, true)
	write("decisions.tsv", ledger)
	write("approvals.txt", "domain:existing.example\n")
	check := func() error {
		return checkRelease([]string{path("rolling.dat"), path("locked.dat"), path("candidate.dat"),
			path("delta.md"), path("approvals.txt"), path("decisions.tsv")})
	}
	for _, tc := range []struct {
		name, want, decisions string
		rolling, candidate    []*router.Domain
		apple                 []*router.Domain
		present, pending      bool
	}{
		{"unchanged", "", ledger, base, base, hydra, true, false},
		{"new RU goes to Draft", "unreviewed", ledger, base, append(base, rule(suffix, "new.example")), hydra, true, true},
		{"Hydra addition blocks", "APPLE", ledger, base, base, append(hydra, rule(suffix, "new.apple.example")), true, false},
		{"Hydra removal blocks", "APPLE", ledger, base, base, nil, true, false},
		{"P0 retirement cannot remove protected typed coverage", "APPLE", ledger, base, base, []*router.Domain{rule(exact, "old.apple.example")}, true, false},
		{"Hydra type change blocks", "APPLE", ledger, base, base, []*router.Domain{rule(exact, "old.apple.example")}, true, false},
		{"Hydra category disappears", "APPLE", ledger, base, base, nil, false, false},
		{"held domain masks pending state", "HOLD", ledger + "new.example\thold\tevidence\n", base, append(base, rule(suffix, "new.example")), hydra, true, false},
		{"rejected name covered by ancestor", "rejected", ledger + "a.new.example\treject\tevidence\n", base, append(base, rule(suffix, "new.example")), hydra, true, false},
		{"shared CDN child remains eligible", "unreviewed", ledger + "cdn.example\treject\tevidence\n", base, append(base, rule(exact, "a.cdn.example")), hydra, true, true},
		{"confirmed absent", "missing", ledger + "new.example\tconfirmed\tevidence\n", base, base, hydra, true, false},
		{"Kick parent not allowed", "stream.kick.com", ledger, base, append(base, rule(suffix, "kick.com")), hydra, true, false},
		{"4pda descendant not allowed", "4pda.to", ledger, base, append(base, rule(exact, "other.4pda.to")), hydra, true, false},
		{"rolling contamination no delta", "locked release policy", ledger, append(base, rule(suffix, "bad.example")), append(base, rule(suffix, "bad.example")), hydra, true, false},
		{"rolling contamination with fresh delta", "rolling baseline contains", ledger, append(base, rule(suffix, "bad.example")), append(base, rule(suffix, "bad.example"), rule(suffix, "new.example")), hydra, true, false},
		{"rolling missing locked RU", "locked release floor", ledger, []*router.Domain{rule(suffix, "other.example")}, []*router.Domain{rule(suffix, "other.example")}, hydra, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("decisions.tsv", tc.decisions)
			makeDat("rolling.dat", tc.rolling, hydra, true)
			makeDat("candidate.dat", tc.candidate, tc.apple, tc.present)
			err := check()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
			var pending *pendingRUReview
			if errors.As(err, &pending) != tc.pending {
				t.Fatalf("wrong schedule classification: %v", err)
			}
		})
	}
	t.Run("only the Habr suffix may be removed from both baselines", func(t *testing.T) {
		historical := append(base, rule(suffix, excludedHabrApex))
		makeDat("locked.dat", historical, hydra, true)
		makeDat("rolling.dat", historical, hydra, true)
		makeDat("candidate.dat", base, hydra, true)
		if err := check(); err != nil {
			t.Fatalf("explicit Habr removal failed: %v", err)
		}
		makeDat("rolling.dat", base, hydra, true)
		if err := check(); err != nil {
			t.Fatalf("next publication against the locked floor failed: %v", err)
		}
		for _, bad := range [][]*router.Domain{
			nil,
			historical,
			append(base, rule(exact, excludedHabrApex)),
			append(base, rule(exact, "api."+excludedHabrApex)),
			append(base, rule(suffix, "com")),
		} {
			makeDat("candidate.dat", bad, hydra, true)
			if err := check(); err == nil {
				t.Fatalf("gate accepted unrelated loss or restored Habr coverage: %v", bad)
			}
		}
		makeDat("locked.dat", base, hydra, true)
	})


	t.Run("owner-approved Steam RU suffix losses against rolling and floor", func(t *testing.T) {
		write("decisions.tsv", ledger)
		write("approvals.txt", "domain:existing.example\n")
		names := []string{
			"steamcdn-a.akamaihd.net",
			"steamcontent.com",
			"steamgames.com",
			"steampowered.com",
			"steamserver.net",
			"steamstatic.com",
			"steamusercontent.com",
			"valve.net",
		}
		historical := append([]*router.Domain{}, base...)
		for _, name := range names {
			historical = append(historical, rule(suffix, name))
		}
		// Retain a distinct, previously covered child; it is not approved for removal.
		historical = append(historical, rule(suffix, "test.steampowered.com"))
		candidate := append(append([]*router.Domain{}, base...), rule(suffix, "test.steampowered.com"))
		makeDat("locked.dat", historical, hydra, true)
		makeDat("rolling.dat", historical, hydra, true)
		makeDat("candidate.dat", candidate, hydra, true)
		if err := check(); err != nil {
			t.Fatalf("approved eight losses rejected: %v", err)
		}
		makeDat("rolling.dat", candidate, hydra, true)
		if err := check(); err != nil {
			t.Fatalf("post-publication floor check failed: %v", err)
		}
		makeDat("candidate.dat", base, hydra, true)
		if err := check(); err == nil {
			t.Fatal("unapproved child suffix loss accepted")
		}
		makeDat("candidate.dat", candidate, hydra, true)
		for _, extra := range []*router.Domain{
			rule(exact, names[0]),
			rule(suffix, "unrelated.example"),
			rule(suffix, "akamaihd.net"),
			rule(suffix, "other.steampowered.com"),
		} {
			bad := append(append([]*router.Domain{}, candidate...), extra)
			makeDat("rolling.dat", bad, hydra, true)
			if err := check(); err == nil {
				t.Fatalf("unapproved typed rolling loss accepted: %v", extra)
			}
			makeDat("rolling.dat", candidate, hydra, true)
			makeDat("locked.dat", bad, hydra, true)
			if err := check(); err == nil || !strings.Contains(err.Error(), "locked release floor") {
				t.Fatalf("unapproved floor loss accepted: %v (%v)", extra, err)
			}
		}
		makeDat("locked.dat", historical, hydra, true)
		makeDat("rolling.dat", historical, hydra, true)
		makeDat("candidate.dat", candidate, nil, true)
		if err := check(); err == nil {
			t.Fatal("protected category change accepted with approved RU losses")
		}
		makeDat("locked.dat", base, hydra, true)
	})

	t.Run("approved addition remains approved after publication", func(t *testing.T) {
		write("decisions.tsv", ledger)
		write("approvals.txt", "domain:existing.example\nfull:new.example\n")
		candidate := append(base, rule(exact, "new.example"))
		makeDat("rolling.dat", base, hydra, true)
		makeDat("candidate.dat", candidate, hydra, true)
		if err := check(); err != nil {
			t.Fatal(err)
		}
		makeDat("rolling.dat", candidate, hydra, true)
		if err := check(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestProtectedCategoryDetectsSameCoverageTypeChanges(t *testing.T) {
	old := map[string]rules{"APPLE": {
		roots: map[string]bool{"apple.example": true},
		full:  map[string]bool{"foo.apple.example": true},
	}}
	now := map[string]rules{"APPLE": {
		roots: map[string]bool{"apple.example": true},
		full:  map[string]bool{"bar.apple.example": true},
	}}
	if len(differences(old["APPLE"], now["APPLE"])) != 0 ||
		len(differences(now["APPLE"], old["APPLE"])) != 0 {
		t.Fatal("fixture must keep equal effective coverage")
	}
	if got := changedProtectedCategories(old, now); len(got) != 1 || got[0] != "APPLE" {
		t.Fatalf("typed rules changed without detection: %v", got)
	}
}

func TestApprovedCrashlyticsBlockTransition(t *testing.T) {
	block := func(roots, full []string) rules {
		r := rules{roots: map[string]bool{}, full: map[string]bool{}}
		for _, h := range roots {
			r.roots[h] = true
		}
		for _, h := range full {
			r.full[h] = true
		}
		return r
	}
	before := block([]string{"blocked.example"}, nil)
	after := block([]string{"blocked.example"}, []string{approvedCrashlyticsBlock})
	for _, tc := range []struct {
		name     string
		from, to rules
		reject   bool
	}{
		{"allow one exact addition", before, after, false},
		{"unchanged after publication", after, after, false},
		{"reject removal", after, before, true},
		{"reject sibling addition", before, block([]string{"blocked.example"}, []string{approvedCrashlyticsBlock, "other.googleapis.com"}), true},
		{"reject other removal", before, block(nil, []string{approvedCrashlyticsBlock}), true},
		{"reject suffix conversion", after, block([]string{"blocked.example", approvedCrashlyticsBlock}, nil), true},
		{"reject broad Google API suffix", before, block([]string{"blocked.example", "googleapis.com"}, []string{approvedCrashlyticsBlock}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := map[string]rules{"RU": {}, "BLOCK": tc.from}
			now := map[string]rules{"RU": {}, "BLOCK": tc.to}
			err := verifyCategoryTransition(old, now, nil, nil, changedProtectedCategories(old, now))
			if (err != nil) != tc.reject {
				t.Fatalf("reject=%v, got %v", tc.reject, err)
			}
		})
	}
	if !covered(after, approvedCrashlyticsBlock, false) {
		t.Fatal("expected Crashlytics host to match")
	}
	for _, h := range []string{"googleapis.com", "maps.googleapis.com", "sub." + approvedCrashlyticsBlock} {
		if covered(after, h, false) {
			t.Fatalf("exact Crashlytics rule unexpectedly covers %s", h)
		}
	}
}


func TestReviewedUnregisteredLossesDoNotRelaxOtherProtection(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS", "")
	makeRules := func() rules {
		return rules{roots: map[string]bool{}, full: map[string]bool{}, opaque: map[string]bool{}}
	}
	old := map[string]rules{"RU": makeRules(), "BLOCK": makeRules(), "APPLE": makeRules()}
	now := map[string]rules{"RU": makeRules(), "BLOCK": makeRules(), "APPLE": makeRules()}
	var lost []string
	for _, domain := range ruunregistered.Names() {
		old["RU"].roots[domain] = true
		lost = append(lost, "domain:"+domain)
	}
	if err := verifyCategoryTransition(old, now, nil, lost, nil); err != nil {
		t.Fatalf("reviewed losses rejected: %v", err)
	}
	for _, extra := range []string{"domain:unrelated.example", "full:" + ruunregistered.Names()[0]} {
		if err := verifyCategoryTransition(old, now, nil, append(append([]string{}, lost...), extra), nil); err == nil {
			t.Fatalf("unexpectedly allowed additional loss %s", extra)
		}
	}
	for _, restored := range []string{ruunregistered.Names()[0], "api." + ruunregistered.Names()[0], "com"} {
		now["RU"].roots[restored] = true
		if err := verifyCategoryTransition(old, now, nil, lost, nil); err == nil {
			t.Fatalf("restored excluded coverage %s was accepted", restored)
		}
		delete(now["RU"].roots, restored)
	}
	if err := verifyCategoryTransition(old, now, nil, lost, []string{"APPLE"}); err == nil {
		t.Fatal("unrelated protected-category change was accepted")
	}
}

func TestLiveReviewOnlyDrift(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS", "")
	dir:=t.TempDir()
	path:=func(n string) string { return filepath.Join(dir,n) }
	write:=func(n,s string) {t.Helper();if err:=os.WriteFile(path(n),[]byte(s),0600);err!=nil{t.Fatal(err)}}
	rule:=func(n string)*router.Domain{return &router.Domain{Type:router.Domain_Full,Value:n}}
	makeDat:=func(n string,ru []string,epic string,missing bool){
		t.Helper()
		sites:=[]*router.GeoSite{}
		for _,cat:=range []string{"RU","BLOCK","EPICGAMES","A","B","C","D","E","F","G","H","I","J","K","L","M","N","O"} {
			if missing && cat=="O" {continue}
			site:=&router.GeoSite{CountryCode:cat}
			switch cat {
			case "RU": for _,h:=range ru {site.Domain=append(site.Domain,rule(h))}
			case "BLOCK": site.Domain=[]*router.Domain{rule(approvedCrashlyticsBlock)}
			case "EPICGAMES": site.Domain=[]*router.Domain{rule(epic)}
			default: site.Domain=[]*router.Domain{rule("fixture.example")}
			}
			sites=append(sites,site)
		}
		raw,err:=proto.Marshal(&router.GeoSiteList{Entry:sites});if err!=nil{t.Fatal(err)}
		write(n,string(raw))
	}
	write("decisions.tsv","4pda.to\treject\tuser rule\nwww.4pda.to\treject\tuser rule\nheld.example\thold\tevidence\n")
	write("approved.txt","full:keep.example\n")
	makeDat("floor.dat",[]string{"keep.example","lost.example"},"old.example",false)
	makeDat("rolling.dat",[]string{"keep.example","lost.example"},"old.example",false)
	args:=[]string{path("rolling.dat"),path("floor.dat"),path("candidate.dat"),path("delta.md"),path("approved.txt"),path("decisions.tsv")}
	for _,tc:=range []struct{name string;ru []string;epic string;missing,review bool}{
		{"protected plus loss",[]string{"keep.example","new.example","held.example"},"new.example",false,true},
		{"hold only",[]string{"keep.example","lost.example","held.example"},"old.example",false,true},
		{"loss only",[]string{"keep.example"},"old.example",false,true},
		{"missing category",[]string{"keep.example"},"new.example",true,false},
		{"forbidden",[]string{"keep.example","4pda.to"},"new.example",false,false},
	}{
		t.Run(tc.name,func(t *testing.T){
			makeDat("candidate.dat",tc.ru,tc.epic,tc.missing)
			if err:=checkRelease(args);err==nil{t.Fatal("strict gate accepted drift")}
			err:=checkLiveRelease(args)
			var pending *liveReviewPending
			if err==nil||errors.As(err,&pending)!=tc.review{t.Fatalf("unexpected live classification: %v",err)}
			if tc.review {raw,e:=os.ReadFile(path("delta.md"));if e!=nil||!strings.Contains(string(raw),"Publication denied:"){t.Fatal("missing explicit review evidence")}}
		})
	}
	makeDat("rolling.dat",[]string{"keep.example","lost.example","unapproved.example"},"old.example",false)
	makeDat("candidate.dat",[]string{"keep.example"},"new.example",false)
	var pending *liveReviewPending
	if err:=checkLiveRelease(args);err==nil||errors.As(err,&pending){t.Fatalf("contaminated baseline accepted: %v",err)}
}


func TestReviewedBlockRemovals(t *testing.T) {
	removed := []string{
		"appmetrica.yandex.net", "external-api.mediabilling.yandex.ru",
		"external-api.pixel.plus.yandex.net", "firebaseinstallations.googleapis.com",
		"ipv4-internet.yandex.net", "ipv6-internet.yandex.net", "mc.yandex.com",
		"mc.yandex.ru", "mobile.yandex.net", "proxy.mob.maps.yandex.net",
		"tracking.ott.yandex.net", "api.lbs.yandex.net",
	}
	block := func(includeRemoved, crashlytics bool) rules {
		r := rules{roots: map[string]bool{"kept.example": true}, full: map[string]bool{}, opaque: map[string]bool{}}
		if includeRemoved {
			for _, name := range removed {
				r.roots[name] = true
			}
		}
		if crashlytics {
			r.full[approvedCrashlyticsBlock] = true
		}
		return r
	}
	rolling, floor, candidate := block(true, true), block(true, false), block(false, true)
	verify := func(from, to rules, otherChanged bool) error {
		old := map[string]rules{"RU": {}, "BLOCK": from, "APPLE": {}}
		now := map[string]rules{"RU": {}, "BLOCK": to, "APPLE": {}}
		if otherChanged {
			now["APPLE"] = rules{roots: map[string]bool{"new.example": true}}
		}
		return verifyCategoryTransition(old, now, nil, nil, changedProtectedCategories(old, now))
	}
	for _, tc := range []struct {
		name string
		from, to rules
	}{
		{"rolling", rolling, candidate},
		{"historical floor plus Crashlytics", floor, candidate},
		{"post-publication no-op", candidate, candidate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verify(tc.from, tc.to, false); err != nil {
				t.Fatal(err)
			}
		})
	}
	withIPify := block(true, true)
	withIPify.roots["ipify.org"] = true
	if err := verify(rolling, withIPify, false); err != nil {
		t.Fatalf("user-approved ipify.org addition rejected: %v", err)
	}
	for _, name := range removed {
		if covered(candidate, name, false) || covered(candidate, "sub."+name, false) {
			t.Fatalf("removed subtree still covered: %s", name)
		}
	}
	for _, tc := range []struct {
		name string
		mutate func(rules)
	}{
		{"unapproved removal", func(r rules) { delete(r.roots, "kept.example") }},
		{"unapproved addition", func(r rules) { r.roots["new.example"] = true }},
		{"change type", func(r rules) { r.full[removed[0]] = true }},
		{"remove Crashlytics", func(r rules) { delete(r.full, approvedCrashlyticsBlock) }},
		{"opaque change", func(r rules) { r.opaque["opaque"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := block(false, true)
			tc.mutate(bad)
			if err := verify(rolling, bad, false); err == nil {
				t.Fatal("unexpected approval")
			}
		})
	}
	// A removal approval never authorizes restoring the same typed rule.
	if err := verify(candidate, rolling, false); err == nil {
		t.Fatal("restoration approved")
	}
	if err := verify(rolling, candidate, true); err == nil {
		t.Fatal("unrelated Hydra change approved")
	}
	// An exact rule at the same name is not an approved suffix removal.
	wrongType := block(true, true)
	delete(wrongType.roots, removed[0])
	wrongType.full[removed[0]] = true
	if err := verify(wrongType, candidate, false); err == nil {
		t.Fatal("wrong-type removal approved")
	}
}
