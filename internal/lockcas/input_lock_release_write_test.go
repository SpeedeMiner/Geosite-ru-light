package lockcas

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPlanReleaseUploads(t *testing.T) {
	work := t.TempDir()
	stage := func(name string, data []byte) releaseGCAsset {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		return releaseGCAsset{Name: name, Size: int64(len(data)), Digest: "sha256:" + fingerprintSHA(data), State: "uploaded", ID: 1}
	}
	payload := []byte("fixture")
	obj := stage("sha256-"+fingerprintSHA(payload), payload)
	tree := stage("sha256-"+strings.Repeat("a", 64), []byte("tree"))
	manifest := stage("lock-"+strings.Repeat("b", 64)+".json", []byte("manifest"))
	pending := []string{obj.Name, tree.Name, manifest.Name}
	for _, tc := range []struct {
		name    string
		assets  []releaseGCAsset
		pending []string
		want    []string
		reason  string
	}{
		{"new", nil, pending, pending, ""},
		{"reuse", []releaseGCAsset{obj}, pending, pending[1:], ""},
		{"corrupt", []releaseGCAsset{{Name: obj.Name, ID: 1, Size: obj.Size, State: "uploaded", Digest: "sha256:" + strings.Repeat("0", 64)}}, pending, nil, "refusing overwrite"},
		{"manifest first", nil, []string{manifest.Name, obj.Name}, nil, "invalid pending"},
		{"duplicate", nil, []string{obj.Name, obj.Name, manifest.Name}, nil, "invalid pending"},
		{"missing", nil, []string{"sha256-" + strings.Repeat("c", 64), manifest.Name}, nil, "invalid staged"},
		{"size limit", []releaseGCAsset{{Name: "sha256-" + strings.Repeat("d", 64), ID: 2, Size: storeMaxBytes}}, pending, nil, "capacity"},
		{"overflow", []releaseGCAsset{{Name: "sha256-" + strings.Repeat("d", 64), ID: 2, Size: math.MaxInt64}}, pending, nil, "capacity"},
		{"exact size", []releaseGCAsset{{Name: "sha256-" + strings.Repeat("d", 64), ID: 2, Size: storeMaxBytes - obj.Size - tree.Size - manifest.Size}}, pending, pending, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := planReleaseUploads(work, releaseUploadRequest{Assets: tc.assets, Pending: tc.pending})
			if tc.reason != "" {
				if err == nil || !strings.Contains(err.Error(), tc.reason) || got != nil {
					t.Fatalf("got %v, %v", got, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	assets := make([]releaseGCAsset, releaseCASMaxAssets-len(pending)+1)
	for i := range assets {
		assets[i] = releaseGCAsset{Name: fmt.Sprintf("sha256-%064x", i), ID: int64(i + 1)}
	}
	if _, err := planReleaseUploads(work, releaseUploadRequest{Assets: assets, Pending: pending}); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Fatalf("expected asset count limit, got %v", err)
	}
	if _, err := planReleaseUploads(work, releaseUploadRequest{Assets: assets[:len(assets)-1], Pending: pending}); err != nil {
		t.Fatal(err)
	}
}

func TestUploadReleaseAssets(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail string
		want []string
	}{
		{"success", "", []string{"read:object", "upload:tree", "read:tree", "upload:manifest", "read:manifest"}},
		{"reused corrupt", "object", []string{"read:object"}},
		{"upload failed", "upload", []string{"read:object", "upload:tree"}},
		{"tree corrupt", "tree", []string{"read:object", "upload:tree", "read:tree"}},
		{"tree transport failed", "transport", []string{"read:object", "upload:tree", "read:tree"}},
		{"manifest corrupt", "manifest", []string{"read:object", "upload:tree", "read:tree", "upload:manifest", "read:manifest"}},
		{"capacity", "capacity", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			payload := []byte("object")
			object := "sha256-" + fingerprintSHA(payload)
			tree := "sha256-" + fingerprintSHA([]byte("tree"))
			manifest := "lock-" + strings.Repeat("a", 64) + ".json"
			labels := map[string]string{object: "object", tree: "tree", manifest: "manifest"}
			for name, label := range labels {
				if err := os.WriteFile(filepath.Join(work, name), []byte(label), 0600); err != nil {
					t.Fatal(err)
				}
			}
			request := releaseUploadRequest{Pending: []string{object, tree, manifest}, Assets: []releaseGCAsset{{Name: object, ID: 1, Size: int64(len(payload)), Digest: "sha256:" + fingerprintSHA(payload), State: "uploaded"}}}
			if tc.fail == "capacity" {
				request.Assets = append(request.Assets, releaseGCAsset{Name: "sha256-" + strings.Repeat("b", 64), ID: 2, Size: storeMaxBytes})
			}
			var calls []string
			gh := func(args ...string) ([]byte, error) {
				name := filepath.Base(args[3])
				if !reflect.DeepEqual(args, []string{"release", "upload", releaseCASTag, filepath.Join(work, name), "--repo", releaseCASRepo}) {
					t.Fatalf("unexpected upload args %v", args)
				}
				calls = append(calls, "upload:"+labels[name])
				if tc.fail == "upload" {
					return nil, fmt.Errorf("upload failed")
				}
				return nil, nil
			}
			download := func(url, dest string, limit int64) error {
				name := strings.TrimPrefix(url, releaseCASURL)
				label := labels[name]
				if label == "" || limit != int64(len(label)) {
					t.Fatalf("unexpected download %q %d", url, limit)
				}
				calls = append(calls, "read:"+label)
				if tc.fail == "transport" && label == "tree" {
					return fmt.Errorf("download failed")
				}
				data := []byte(label)
				if tc.fail == label {
					data[0] ^= 1
				}
				return os.WriteFile(dest, data, 0600)
			}
			err := uploadReleaseAssets(work, request, download, gh)
			if (err != nil) != (tc.fail != "") || !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("got %v, %v; want %v", calls, err, tc.want)
			}
		})
	}
}

func TestReleaseUploadRejectsUntrustedContext(t *testing.T) {
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if err := releaseUploadCommand([]string{t.TempDir()}); err == nil || !strings.Contains(err.Error(), "trusted main") {
		t.Fatalf("expected writer rejection, got %v", err)
	}
}
