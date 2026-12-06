package main

import (
	"os"
	"path/filepath"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestLocalProtectedCategorySuffix(t *testing.T) {
	dir := t.TempDir()
	dst := &router.GeoSite{CountryCode: "EPICGAMES"}
	seen := map[string]bool{}
	for i := 0; i < 26; i++ {
		addRoot(dst, seen, "host"+string(rune('a'+i))+".example")
	}
	if n, err := appendLocalCategory(dir, "epicgames", dst, seen); n != 0 || err != nil {
		t.Fatalf("missing file: %d %v", n, err)
	}
	path := filepath.Join(dir, "epicgames.txt")
	if err := os.WriteFile(path, []byte("domain:ArtStation.COM\ndomain:artstation.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := appendLocalCategory(dir, "epicgames", dst, seen); n != 1 || err != nil || len(dst.Domain) != 27 {
		t.Fatalf("local restoration: %d %v, rules=%d", n, err, len(dst.Domain))
	}
	if n, err := appendLocalCategory(dir, "epicgames", dst, seen); n != 0 || err != nil {
		t.Fatalf("duplicate: %d %v", n, err)
	}
	if err := os.WriteFile(path, []byte("full:artstation.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := appendLocalCategory(dir, "epicgames", dst, seen); err == nil {
		t.Fatal("exact host must not be widened")
	}
}

func TestLocalNekudoRetention(t *testing.T) {
	entries, err := loadDomainList(filepath.Join("..", "..", "local", "ru.txt"), true, "local RU")
	if err != nil {
		t.Fatal(err)
	}
	dst := &router.GeoSite{CountryCode: "RU"}
	appendDomainStrings(dst, entries, map[string]bool{}, "local RU")
	for _, rule := range dst.Domain {
		if rule.Value == "geoip.nekudo.com" && rule.Type == router.Domain_RootDomain {
			return
		}
	}
	t.Fatal("local Nekudo suffix missing")
}
