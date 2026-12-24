package corporate

import (
	"reflect"
	"testing"
)

func TestCorporateObservedRetainsEmptyDNSRows(t *testing.T) {
	seeds := map[string][]string{"seed.ru": {"8.8.8.8"}, "both.net": {"1.1.1.1"}}
	rows := []corpDiscoveryRow{
		{domain: "empty.net", dnsChecked: "yes"},
		{domain: "unchecked.net", dnsChecked: "no"},
		{domain: "both.net"},
		{domain: "api.net", ips: "8.8.4.4,9.9.9.9"},
	}
	got := corporateObserved(seeds, rows)
	for _, host := range []string{"empty.net", "unchecked.net"} {
		if ips, ok := got[host]; !ok || len(ips) != 0 {
			t.Errorf("%s must remain observed without IPs: %v", host, got)
		}
	}
	if !reflect.DeepEqual(got["both.net"], []string{"1.1.1.1"}) || !reflect.DeepEqual(got["api.net"], []string{"8.8.4.4", "9.9.9.9"}) {
		t.Fatalf("incorrect merged observations: %v", got)
	}
	got["seed.ru"][0] = "changed"
	if seeds["seed.ru"][0] != "8.8.8.8" {
		t.Fatal("seed input mutated")
	}
}
