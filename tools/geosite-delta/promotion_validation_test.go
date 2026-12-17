package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPromotionValidationPipeline(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "geosite_RU.dat"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	inherited := []string{"GEOSITE_INPUT_DELTA=/wrong", "GEOSITE_ROUTING_ASSERTIONS=/wrong", "GEOSITE_EXPECTED_RU_ADDITIONS=full:production.example", "INPUT_FILE=/wrong", "HYDRA_INPUT_FILE=/wrong", "RU_APPROVED_MANIFEST=/wrong", "MIN_RU_RULES=800", "FULL_WEEKLY_RUN=true", "AUTOPROMOTION_MODE=apply", "NUMBERED_RELEASE=v11.21", "RELEASE_FLOOR_TAG=v11.5", "OUTPUT_FILE=/wrong", "GOTOOLCHAIN=auto", "GOWORK=/wrong", "SENTINEL=preserved"}
	expected := [][]string{
		{"./.promotion-delta", "reviewed-tree", "prepare-configured", "--require-durable"},
		{"python3", "-m", "unittest", "discover", "-s", "tools", "-p", "test_*.py"},
		{"go", "test", "./..."},
		{"go", "test", "-mod=readonly", "./..."},
		{"go", "build", "-o", ".promotion-filter", "./tools/ru-geosite-filter"},
		{"bash", "tools/build_geosite_dat.sh", "./.promotion-filter"},
		{"./.promotion-delta", "release-check", "rolling", "floor", "geosite_RU.dat", "promotion-semantic.md", promotionApproved, "data/v11-external-domain-review.tsv"},
		{"./.promotion-delta", "promotion-check", "rolling", "geosite_RU.dat", "receipt"},
		{"./.promotion-delta", "dat-assertions", "--dat", "geosite_RU.dat"},
		{"bash", "tools/build_geosite_srs.sh", "--delta", "./.promotion-delta", "--dat", "geosite_RU.dat"},
		{"bash", "tools/build_geosite_mrs.sh", "--delta", "./.promotion-delta", "--dat", "geosite_RU.dat"},
	}
	for fail := -1; fail < len(expected); fail++ {
		i := 0
		run := func(dir string, env []string, timeout time.Duration, args ...string) error {
			n := i
			i++
			if !reflect.DeepEqual(args, expected[n]) {
				t.Fatalf("step %d: %v", n, args)
			}
			wantedDir := root
			if n == 3 {
				wantedDir = filepath.Join(root, "tools/utls-probe")
			}
			if dir != wantedDir {
				t.Fatal(dir)
			}
			wantedTimeout := 300 * time.Second
			if n == 0 {
				wantedTimeout = 600 * time.Second
			}
			if timeout != wantedTimeout {
				t.Fatal(timeout)
			}
			values := map[string]string{}
			for _, v := range env {
				k, val, _ := strings.Cut(v, "=")
				if _, ok := values[k]; ok {
					t.Fatalf("duplicate env %s", k)
				}
				values[k] = val
			}
			if values["GOTOOLCHAIN"] != "local" || values["GOWORK"] != "off" || values["SENTINEL"] != "preserved" {
				t.Fatal(values)
			}
			if n >= 1 && n <= 3 {
				if len(values) != 3 {
					t.Fatalf("test env leaked: %v", values)
				}
			} else {
				if values["RU_APPROVED_MANIFEST"] != filepath.Join(root, promotionApproved) || values["GEOSITE_ROUTING_ASSERTIONS"] != filepath.Join(root, "tests/routing_assertions.yaml") || values["OUTPUT_FILE"] != "geosite_RU.dat" || values["AUTOPROMOTION_MODE"] != "apply" || values["FULL_WEEKLY_RUN"] != "true" || values["GEOSITE_EXPECTED_RU_ADDITIONS"] != "full:production.example" {
					t.Fatal(values)
				}
				if n == 5 && values["GEOSITE_CATEGORY_DELTA"] != filepath.Join(root, ".promotion-delta") {
					t.Fatal(values)
				}
			}
			if n == fail {
				return errors.New("injected failure")
			}
			return nil
		}
		sha, err := promotionValidate(root, "rolling", "floor", "receipt", true, inherited, run)
		if fail == -1 {
			if err != nil || sha != fingerprintSHA([]byte("fixture")) || i != len(expected) {
				t.Fatalf("%s %v %d", sha, err, i)
			}
		} else if err == nil || sha != "" || i != fail+1 {
			t.Fatalf("failure %d: %s %v %d", fail, sha, err, i)
		}
	}
}

func TestPromotionValidationNonDurable(t *testing.T) {
	_, err := promotionValidate(t.TempDir(), "r", "f", "m", false, nil, func(_ string, _ []string, _ time.Duration, args ...string) error {
		if !reflect.DeepEqual(args, []string{"./.promotion-delta", "reviewed-tree", "prepare-configured"}) {
			t.Fatal(args)
		}
		return errors.New("stop")
	})
	if err == nil {
		t.Fatal("expected stop")
	}
}
