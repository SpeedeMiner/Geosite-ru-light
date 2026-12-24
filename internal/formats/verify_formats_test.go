package formats

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestVerifyFormatsCommandRequiresDAT(t *testing.T) {
	t.Parallel()
	if err := verifyFormatsCommand([]string{}); err == nil {
		t.Fatalf("expected error when --dat is missing")
	}
	if err := verifyFormatsCommand([]string{"--dat", "a.dat", "extra"}); err == nil {
		t.Fatalf("expected error on unexpected positional arg")
	}
}

func TestVerifyFormatsBundleDATAssertionsOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustMatch := make([]string, 0, 30)
	mustNotMatch := make([]string, 0, 30)
	ruDomains := []*router.Domain{{Type: router.Domain_RootDomain, Value: "example.ru"}}
	for i := 0; i < 30; i++ {
		m := fmt.Sprintf("ru%02d.example.ru", i)
		mustMatch = append(mustMatch, m)
		ruDomains = append(ruDomains, &router.Domain{Type: router.Domain_RootDomain, Value: m})
		mustNotMatch = append(mustNotMatch, fmt.Sprintf("ext%02d.example.com", i))
	}
	list := &router.GeoSiteList{}
	for _, cat := range publishedCategoryNames {
		domains := []*router.Domain{{Type: router.Domain_RootDomain, Value: "example.ru"}}
		if cat == "RU" {
			domains = ruDomains
		}
		list.Entry = append(list.Entry, &router.GeoSite{CountryCode: cat, Domain: domains})
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	datPath := filepath.Join(dir, "geosite_RU.dat")
	if err := os.WriteFile(datPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	assertionsRaw, err := json.Marshal(map[string][]string{
		"must_match_ru":     mustMatch,
		"must_not_match_ru": mustNotMatch,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertionsPath := filepath.Join(dir, "assertions.yaml")
	if err := os.WriteFile(assertionsPath, assertionsRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyFormatsBundle(datPath, assertionsPath, "", "", dir, 2, false); err != nil {
		t.Fatalf("verifyFormatsBundle DAT-only failed: %v", err)
	}
}
