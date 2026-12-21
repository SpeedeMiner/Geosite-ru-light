package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestPromotionCASRehearsal(t *testing.T) {
	for _, mode := range []string{"passed", "duplicate", "upstream", "wrong-digest", "missing", "binary", "gate", "cleanup"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(path string, data []byte) { t.Helper(); must(os.WriteFile(path, data, 0600)) }
			tree := filepath.Join(root, "domain-list-community")
			must(os.MkdirAll(filepath.Join(tree, "data"), 0700))
			must(os.MkdirAll(filepath.Join(root, "data"), 0700))
			write(filepath.Join(tree, "LICENSE"), []byte("license"))
			write(filepath.Join(tree, "data/example"), []byte("example.test"))
			write(filepath.Join(root, "input.txt"), []byte("abc"))
			treeSHA, err := fingerprintDataTree(tree)
			must(err)
			rev := strings.Repeat("a", 40)
			sha := fingerprintSHA([]byte("abc"))
			raw, err := json.Marshal(map[string]any{"schema": 1, "sources": []any{map[string]any{"name": "fixture", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "asset": nil, "output": "input.txt", "size": 3, "sha256": sha}}, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": treeSHA}})
			must(err)
			write(filepath.Join(root, numberedLock), raw)
			var dat []byte
			categories := append([]string(nil), publishedCategoryNames...)
			sort.Strings(categories)
			for _, name := range categories {
				dat = append(dat, candidateSite(name, typedRule(3, "api.example.org"))...)
			}
			write(filepath.Join(root, numberedDAT), dat)
			write(filepath.Join(root, numberedCheck), []byte(fingerprintSHA(dat)+"  "+numberedDAT+"\n"))
			for _, name := range numberedNames[2:] {
				write(filepath.Join(root, name), []byte(name+"\n"))
			}
			for _, format := range []string{"srs", "mrs"} {
				var manifest strings.Builder
				for _, cat := range categories {
					name := "geosite_" + cat + "." + format
					payload := []byte(name)
					write(filepath.Join(root, name), payload)
					fmt.Fprintf(&manifest, "%s  %s\n", fingerprintSHA(payload), name)
				}
				write(filepath.Join(root, "geosite_"+format+".sha256sum"), []byte(manifest.String()))
			}
			var work string
			cleaned := false
			var output bytes.Buffer
			runner := func(_ context.Context, dir string, env []string, timeout time.Duration, _ io.Writer, args ...string) error {
				values := map[string]string{}
				for _, v := range env {
					k, val, _ := strings.Cut(v, "=")
					values[k] = val
				}
				for _, key := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GEOSITE_LOCKED_SNAPSHOT_DIR"} {
					if _, ok := values[key]; ok {
						t.Fatalf("leaked %s", key)
					}
				}
				if args[0] == "git" {
					if args[2] == "add" {
						work = args[4]
						if dir != root || args[5] != "HEAD" {
							t.Fatal(args)
						}
						return os.Mkdir(work, 0700)
					}
					cleaned = true
					if mode == "cleanup" {
						return errors.New("cleanup failure")
					}
					return os.RemoveAll(work)
				}
				if args[0] == "./.promotion-delta" && args[1] == "reviewed-tree" {
					store := values["GEOSITE_DURABLE_INPUT_DIR"]
					if args[len(args)-1] != "--require-durable" {
						t.Fatal(args)
					}
					if _, err := os.Stat(filepath.Join(filepath.Dir(store), "inputs.zip")); !os.IsNotExist(err) {
						t.Fatal("seed archive retained")
					}
					restored := filepath.Join(work, "restored")
					must(restoreReviewedStore(store, restored, raw))
					must(verifyReviewedSnapshot(restored, raw))
					receipt := func(name, digest, method string) string {
						b, _ := json.Marshal(map[string]any{"schema": 1, "mode": "locked", "source": name, "revision": rev, "expected_digest": digest, "fetch_method": method, "failure_reason": "verified"})
						return string(b) + "\n"
					}
					first := receipt("fixture", sha, "durable_storage")
					second := receipt("v2fly", treeSHA, "durable_storage")
					switch mode {
					case "duplicate":
						second = first
					case "upstream":
						second = receipt("v2fly", treeSHA, "upstream")
					case "wrong-digest":
						second = receipt("v2fly", sha, "durable_storage")
					case "missing":
						second = ""
					}
					write(values["GEOSITE_INPUT_DIAGNOSTICS"], []byte(first+second))
				}
				if args[0] == "./.promotion-delta" && args[1] == "release-check" && mode == "gate" {
					return errors.New("gate failure")
				}
				if args[0] == "bash" && args[1] == "tools/build_geosite_dat.sh" {
					names, err := releaseBundleNames(root)
					must(err)
					for _, name := range names {
						b, err := os.ReadFile(filepath.Join(root, name))
						must(err)
						write(filepath.Join(work, name), b)
					}
					if mode == "binary" {
						name := "geosite_RU.srs"
						payload := []byte("different")
						write(filepath.Join(work, name), payload)
						manifest, err := os.ReadFile(filepath.Join(work, srsChecksum))
						must(err)
						write(filepath.Join(work, srsChecksum), []byte(strings.Replace(string(manifest), fingerprintSHA([]byte(name))+"  "+name, fingerprintSHA(payload)+"  "+name, 1)))
					}
				}
				return nil
			}
			report := filepath.Join(root, "report.json")
			err = rehearseCurrentCAS(root, filepath.Join(root, numberedDAT), filepath.Join(root, numberedDAT), report, []string{"GH_TOKEN=fixture", "GITHUB_TOKEN=fixture", "GEOSITE_LOCKED_SNAPSHOT_DIR=/wrong", "GITHUB_SHA=" + rev}, runner, &output)
			if !cleaned {
				t.Fatal("cleanup skipped")
			}
			data, e := os.ReadFile(report)
			must(e)
			var evidence map[string]any
			must(json.Unmarshal(data, &evidence))
			if evidence["authorization"] != false || evidence["persistence_verified"] != false || evidence["lock_sha256"] != fingerprintSHA(raw) {
				t.Fatal(evidence)
			}
			if mode == "passed" {
				must(err)
				if evidence["status"] != "passed" || evidence["verified_sources"] != float64(2) || len(evidence["binaries"].(map[string]any)) != 37 || !strings.Contains(output.String(), "37/37") {
					t.Fatal(evidence)
				}
			} else if err == nil || evidence["status"] != "failed" || output.Len() != 0 {
				t.Fatalf("accepted %s: %v %v", mode, err, evidence)
			}
			// Existing output must not be overwritten, even on another valid request.
			if e := rehearseCurrentCAS(root, filepath.Join(root, numberedDAT), filepath.Join(root, numberedDAT), report, nil, func(context.Context, string, []string, time.Duration, io.Writer, ...string) error {
				t.Fatal("ran after existing report")
				return nil
			}, &output); e == nil {
				t.Fatal("existing report accepted")
			}
			after, e := os.ReadFile(report)
			must(e)
			if !bytes.Equal(after, data) {
				t.Fatal("report overwritten")
			}
		})
	}
}
