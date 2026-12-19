package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() map[string][]byte {
	registry := "# ASN registry\n"
	policy := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n"
	manifest := "ASN\tCOMPANY_GROUP\tLEGAL_ENTITY_OR_NOTE\tEVIDENCE\tACTIVE_IN_IPVERSE\tIPVERSE_COUNTRY_CODE\tIPV4_PREFIXES\tIPV6_PREFIXES\tALSO_RIR_RU\tALSO_RIR_BY_KZ\n"
	for i := 100; i <= 111; i++ {
		asn := fmt.Sprintf("AS%d", i)
		class, v4, v6, active := coreClass, 0, 0, "no"
		if i == 110 {
			class = sharedClass
			v4 = 2
			active = "yes"
		}
		if i == 111 {
			class = sharedClass
		}
		if i == 100 {
			v4 = 1
			v6 = 1
			active = "yes"
		}
		group := `Company "Example"`
		row := fmt.Sprintf("%s\t%s\tEntity\thttps://example.org/%s", asn, group, asn)
		registry += row + "\n"
		policy += fmt.Sprintf("%s\t%s\t%s\tNote\n", asn, class, group)
		manifest += fmt.Sprintf("%s\t%s\tRU\t%d\t%d\tyes\tno\n", row, active, v4, v6)
	}
	data := map[string][]byte{registryName: []byte(registry), policyName: []byte(policy), manifestName: []byte(manifest)}
	binding := fmt.Sprintf("# company_registry_sha256=%s\n# exception_policy_sha256=%s\n# selected_origin_input_sha256=%s\n", digest(data[registryName]), digest(data[policyName]), strings.Repeat("a", 64))
	core := binding + "8.8.8.0/24 # AS100,AS110\n2001:4860::/32 # AS100\n"
	data[coreName] = []byte(core)
	data[allName] = []byte(core + "9.9.9.0/24 # AS110\n")
	return data
}

func releaseFixture(tag string, data map[string][]byte) map[string]any {
	assets := []map[string]any{}
	for name, b := range data {
		assets = append(assets, map[string]any{"name": name, "id": len(assets) + 1, "size": len(b), "digest": "sha256:" + digest(b), "browser_download_url": "https://github.com/" + repo + "/releases/download/" + tag + "/" + name})
	}
	return map[string]any{"tag_name": tag, "draft": false, "prerelease": false, "id": 42, "assets": assets}
}

func TestSelectTag(t *testing.T) {
	b := []byte(`[{"ref":"refs/tags/latest-geoip-client-v39"},{"ref":"refs/tags/latest-geoip-client-v42"},{"ref":"refs/tags/latest-geoip-client-v100"},{"ref":"refs/tags/latest-geoip-client-v999-beta"}]`)
	if tag, err := selectTag(b); err != nil || tag != rolling+"100" {
		t.Fatalf("%q %v", tag, err)
	}
	if _, err := selectTag([]byte(`[{"ref":"refs/tags/latest-geoip-client-v39"}]`)); err == nil {
		t.Fatal("unsupported tag accepted")
	}
}

func TestFetch(t *testing.T) {
	for _, scenario := range []string{"ok", "digest", "missing", "release race", "tag race", "invalid metadata", "manifest mismatch", "core subset", "binding", "unknown origin"} {
		t.Run(scenario, func(t *testing.T) {
			data := fixture()
			if scenario == "manifest mismatch" {
				data[manifestName] = []byte(strings.Replace(string(data[manifestName]), "yes\tRU\t1\t1", "yes\tRU\t2\t1", 1))
			}
			if scenario == "core subset" {
				data[coreName] = []byte(strings.Replace(string(data[coreName]), "AS100,AS110", "AS100", 1))
			}
			if scenario == "binding" {
				data[allName] = []byte(strings.Replace(string(data[allName]), digest(data[registryName]), strings.Repeat("b", 64), 1))
			}
			if scenario == "unknown origin" {
				data[allName] = append(data[allName], []byte("1.1.1.0/24 # AS999\n")...)
			}
			tag := rolling + "42"
			release := releaseFixture(tag, data)
			if scenario == "missing" {
				a := release["assets"].([]map[string]any)
				release["assets"] = a[:len(a)-1]
			}
			if scenario == "invalid metadata" {
				release["assets"].([]map[string]any)[0]["digest"] = nil
			}
			get := func(path string) ([]byte, error) {
				if path == refsPath {
					return json.Marshal([]map[string]string{{"ref": "refs/tags/" + tag}})
				}
				return json.Marshal(release)
			}
			retrieve := func(url string) ([]byte, error) {
				if scenario == "release race" {
					release["id"] = 43
				}
				if scenario == "tag race" {
					tag = rolling + "43"
				}
				b := data[filepath.Base(url)]
				if scenario == "digest" {
					b = append([]byte("x"), b[1:]...)
				}
				return b, nil
			}
			dir := t.TempDir()
			output, receipt := filepath.Join(dir, "assets"), filepath.Join(dir, "receipt.json")
			if err := os.WriteFile(receipt, []byte("old receipt"), 0644); err != nil {
				t.Fatal(err)
			}
			s, err := fetch(output, receipt, get, retrieve)
			if scenario != "ok" {
				if err == nil {
					t.Fatal("invalid release accepted")
				}
				if _, err := os.Stat(receipt); !os.IsNotExist(err) {
					t.Fatal("failed fetch left receipt")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("failed fetch wrote unverified files")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.PolicyASNs != 12 || s.CoreASNs != 10 || s.SharedASNs != 2 || s.CorePrefixes != 2 || s.AllPrefixes != 3 || s.AmbiguousPrefixes != 1 || len(s.Assets) != 5 {
				t.Fatalf("bad counts: %+v", s)
			}
			for name, path := range names {
				b, err := os.ReadFile(filepath.Join(output, path))
				if err != nil || digest(b) != digest(data[name]) {
					t.Fatalf("wrong file %s: %v", name, err)
				}
			}
			if _, err := os.Stat(receipt); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCurlCredentials(t *testing.T) {
	const token = "v1.test-token"
	cmd, err := curlCommand(refsPath, token, true)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cmd.Args, " ")
	if strings.Contains(args, token) || strings.Contains(args, "--location") || !strings.HasSuffix(args, "https://api.github.com/repos/"+repo+"/"+refsPath) {
		t.Fatal("unsafe API arguments")
	}
	b, err := io.ReadAll(cmd.Stdin)
	if err != nil || string(b) != "Authorization: Bearer "+token+"\n" {
		t.Fatal("wrong API header")
	}
	if _, err := curlCommand(refsPath, "token\nInjected: yes", true); err == nil {
		t.Fatal("header injection accepted")
	}
	cmd, err = curlCommand("https://github.com/example/asset", token, false)
	if err != nil {
		t.Fatal(err)
	}
	args = strings.Join(cmd.Args, " ")
	if cmd.Stdin != nil || strings.Contains(args, token) || strings.Contains(args, "--header") || !strings.Contains(args, "--proto-redir =https") {
		t.Fatal("unsafe asset request")
	}
	cmd, err = curlCommand(refsPath, "", true)
	if err != nil || cmd.Stdin != nil {
		t.Fatal("unexpected credentials")
	}
}
