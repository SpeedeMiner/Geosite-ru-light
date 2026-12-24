package corporate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

type testOfficialFailure string

func (e testOfficialFailure) Error() string { return string(e) }

func TestMain(m *testing.M) {
	activeDeps = Deps{
		ValidDomain:  func(host string) bool { return common.IsValidHostname(host) && net.ParseIP(host) == nil },
		VPNValidHost: func(host string) bool { return common.IsValidHostname(host) && net.ParseIP(host) == nil },
		CompactTarget: func(host string) bool {
			for _, suffix := range []string{".ru", ".su", ".by", ".kz", ".xn--p1ai", ".moscow", ".tatar", ".yandex", ".sber"} {
				if strings.HasSuffix(host, suffix) {
					return true
				}
			}
			return false
		},
		ExcludedPolicy: func(host string) bool { return host == "ads.icq.com" || strings.HasSuffix(host, ".ads.icq.com") },
		OfficialBody: func(resp *http.Response, cap int) ([]byte, error) {
			encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
			if encoding != "" && encoding != "identity" {
				return nil, testOfficialFailure("unsupported_content_encoding")
			}
			if resp.ContentLength > int64(cap) {
				return nil, testOfficialFailure("size_cap")
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, int64(cap)+1))
			if err != nil {
				if errors.Is(err, io.ErrUnexpectedEOF) {
					return nil, testOfficialFailure("truncated_response")
				}
				return nil, err
			}
			if len(body) > cap {
				return nil, testOfficialFailure("size_cap")
			}
			if resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength {
				return nil, testOfficialFailure("truncated_response")
			}
			return body, nil
		},
		OfficialFailure: func(reason string) error { return testOfficialFailure(reason) },
	}
	os.Exit(m.Run())
}

func corporateCoreFixture() ([]byte, []byte, []byte) {
	policy := "\ufeffASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\r\n"
	for i := 100; i < 111; i++ {
		policy += fmt.Sprintf("AS%d\tCORE_CORPORATE\tGroup%d\tFirst-party\r\n", i, i%2)
	}
	policy += "AS201\tSHARED_INFRA\tShared\tNote\r\n"
	prefix := "# pinned origins\n8.8.8.0/24 # AS100,AS201\n8.8.8.8/32 # AS110,AS101\n2001:4860::/32 # AS102\n"
	assets := map[string]any{}
	for name, data := range map[string]string{"geoip_RU_company_asn_core_bgp_prefixes.txt": prefix, "geoip_RU_company_asn_policy.tsv": policy} {
		assets[name] = map[string]any{"size": len(data), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
	}
	proof, _ := json.Marshal(map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "tag": "latest-geoip-client-v41", "assets": assets, "validated_core_prefixes": 3, "release_id": 1234567890123456789})
	return []byte(policy), []byte(prefix), proof
}

func TestCorporateCoreInventoryAndMatch(t *testing.T) {
	policy, prefix, proof := corporateCoreFixture()
	inv, e := verifyCorporateCoreReceipt(proof, policy, prefix)
	if e != nil {
		t.Fatal(e)
	}
	if string(inv.Proof) != string(proof) || len(inv.Policy) != 12 || len(inv.Prefixes) != 3 || !reflect.DeepEqual(inv.Prefixes[0].Origins, []uint32{100}) {
		t.Fatalf("invalid CORE inventory: %+v", inv)
	}
	queries := map[string][]string{"a": {"8.8.8.8", "8.8.8.9", "2001:4860::1"}, "b": {"1.1.1.1"}, "empty": {}}
	got, e := matchCorporateCore(inv.Policy, inv.Prefixes, queries)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(got["a"], corporateCoreMatch{[]string{"AS100", "AS101", "AS102", "AS110"}, []string{"Group0", "Group1"}}) || !reflect.DeepEqual(got["b"], corporateCoreMatch{[]string{}, []string{}}) || !reflect.DeepEqual(got["empty"], got["b"]) {
		t.Fatalf("bad overlapping CORE results: %+v", got)
	}
	if _, e = matchCorporateCore(inv.Policy, inv.Prefixes, map[string][]string{"x": {"not-ip"}}); e == nil {
		t.Fatal("invalid address accepted")
	}
	// A supplied mixed origin cannot credit a shared-only policy entry.
	got, e = matchCorporateCore(inv.Policy, []corporateCorePrefix{{"8.8.8.0/24", []uint32{201}}}, map[string][]string{"x": {"8.8.8.8"}})
	if e != nil || len(got["x"].ASNs) != 0 {
		t.Fatalf("shared origin credited: %v %v", got, e)
	}
}

func TestCorporateCoreInvalidReceiptAndInventory(t *testing.T) {
	policy, prefix, proof := corporateCoreFixture()
	for _, raw := range []string{string(policy) + "AS100\tCORE_CORPORATE\tother\tdup\n", strings.ReplaceAll(string(policy), "CORE_CORPORATE", "SHARED_INFRA"), strings.Replace(string(policy), "AS100", "AS0100", 1), strings.Replace(string(policy), "AS100", "ZZ100", 1)} {
		if _, e := parseCorporatePolicy([]byte(raw)); e == nil {
			t.Fatalf("invalid policy accepted: %q", raw)
		}
	}
	p, e := parseCorporatePolicy(policy)
	if e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{"", "8.8.8.0/24", "8.8.8.1/24 # AS100", "0.0.0.0/0 # AS100", "8.8.8.0/24 # AS201", "8.8.8.0/24 # AS100,AS999", string(prefix) + "8.8.8.0/24 # AS101"} {
		if _, e := parseCorporateCore([]byte(raw), p); e == nil {
			t.Fatalf("invalid prefix accepted: %q", raw)
		}
	}
	for _, raw := range []string{strings.Replace(string(proof), "latest-geoip-client-v41", "unexpected", 1), strings.Replace(string(proof), `"validated_core_prefixes":3`, `"validated_core_prefixes":4`, 1), strings.Replace(string(proof), `"size":`, `"Size":`, 1), strings.Replace(string(proof), "SpeedeMiner/Geoip-ru-server", "other/repo", 1)} {
		if _, e := verifyCorporateCoreReceipt([]byte(raw), policy, prefix); e == nil {
			t.Fatalf("invalid receipt accepted: %q", raw)
		}
	}
	if _, e := verifyCorporateCoreReceipt(proof, policy, append(append([]byte{}, prefix...), '\n')); e == nil {
		t.Fatal("modified bytes accepted")
	}
}
