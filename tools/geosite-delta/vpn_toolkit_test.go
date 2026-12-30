package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vpnToolkitFixture(t *testing.T) (string, string, map[string]string, vpnToolkitDependencies) {
	t.Helper()
	root := t.TempDir()
	for _, relative := range []string{
		"tools/geosite-delta",
		"tools",
		"data",
		".vpn-pilot/geoip-release",
	} {
		if err := os.MkdirAll(filepath.Join(root, relative), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.manifest": "psl manifest fixture",
		"tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt":                  "MPL-2.0 fixture",
		"data/parking-fingerprints.json":                                      "parking registry fixture",
		"tools/geosite-delta/parking_fingerprints.go":                         "parking matcher fixture",
		"tools/geosite-delta/vpn_state_parking.go":                            "parking lifecycle fixture",
		"data/retired-domains.json":                                           "retirement registry fixture",
		"tools/geosite-delta/vpn_state_monitor_archive.go":                    "retirement monitor fixture",
		"tools/geosite-delta/vpn_state_recovery.go":                           "retirement recovery fixture",
		".vpn-pilot/geoip-release/geoip_RU.dat":                               "geoip dat fixture",
		".vpn-pilot/geoip-release/geoip_RU.dat.sha256sum":                     "geoip dat sha fixture",
		".vpn-pilot/geoip-release/geoip_RU_company_asn_core_bgp_prefixes.txt": "core prefixes fixture",
		".vpn-pilot/geoip-release/geoip_RU_BY_KZ_asn_bgp_prefixes.txt":        "by kz prefixes fixture",
	}
	for path, content := range files {
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kit := filepath.Join(root, "kit")
	if err := os.MkdirAll(kit, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range vpnToolkitFiles {
		if err := os.WriteFile(filepath.Join(kit, name), []byte("binary fixture: "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := sha256.Sum256([]byte(files["tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.manifest"]))
	license := sha256.Sum256([]byte(files["tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt"]))
	vpnToolkitPSLSnapshotSHA256 = hex.EncodeToString(snapshot[:])
	vpnToolkitPSLLicenseSHA256 = hex.EncodeToString(license[:])
	env := map[string]string{
		"GITHUB_SHA":         strings.Repeat("a", 40),
		"GITHUB_RUN_ID":      "123",
		"GITHUB_RUN_ATTEMPT": "1",
		"GITHUB_EVENT_NAME":  "schedule",
	}
	dependencies := vpnToolkitDependencies{
		revision: func(path string) (string, error) {
			for pinnedPath, revision := range vpnToolkitPins {
				if strings.HasSuffix(path, filepath.FromSlash(pinnedPath)) {
					return revision, nil
				}
			}
			return env["GITHUB_SHA"], nil
		},
	}
	return root, kit, env, dependencies
}

func vpnToolkitSealFixture(t *testing.T) (string, string, map[string]string, vpnToolkitDependencies, string) {
	t.Helper()
	root, kit, env, dependencies := vpnToolkitFixture(t)
	digest, err := vpnToolkitCreate(root, kit, env, dependencies)
	if err != nil {
		t.Fatal(err)
	}
	return root, kit, env, dependencies, digest
}

func vpnToolkitMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestVPNToolkitManifestRoundTripRestoresOnlyVerifiedExecutables(t *testing.T) {
	root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
	if len(digest) != 64 {
		t.Fatalf("manifest digest length = %d", len(digest))
	}
	if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err != nil {
		t.Fatal(err)
	}
	for _, name := range vpnToolkitBins {
		if got := vpnToolkitMode(t, filepath.Join(kit, name)); got != 0o700 {
			t.Errorf("%s mode = %04o, want 0700", name, got)
		}
	}
}

func TestVPNToolkitBindsManifestToDynamicGeoIPReleaseHead(t *testing.T) {
	root, kit, env, dependencies := vpnToolkitFixture(t)
	geoipSHA := strings.Repeat("b", 40)
	dependencies.revision = func(path string) (string, error) {
		if strings.HasSuffix(path, filepath.FromSlash(".vpn-pilot/geoip-release")) {
			return geoipSHA, nil
		}
		for pinnedPath, revision := range vpnToolkitPins {
			if strings.HasSuffix(path, filepath.FromSlash(pinnedPath)) {
				return revision, nil
			}
		}
		return env["GITHUB_SHA"], nil
	}
	digest, err := vpnToolkitCreate(root, kit, env, dependencies)
	if err != nil {
		t.Fatal(err)
	}
	if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err != nil {
		t.Fatal(err)
	}
	dependencies.revision = func(path string) (string, error) {
		if strings.HasSuffix(path, filepath.FromSlash(".vpn-pilot/geoip-release")) {
			return strings.Repeat("c", 40), nil
		}
		for pinnedPath, revision := range vpnToolkitPins {
			if strings.HasSuffix(path, filepath.FromSlash(pinnedPath)) {
				return revision, nil
			}
		}
		return env["GITHUB_SHA"], nil
	}
	if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err == nil || !strings.Contains(err.Error(), "source mismatch") {
		t.Fatalf("verify error = %v, want dynamic GeoIP checkout mismatch", err)
	}
}

func TestVPNToolkitTamperingFailsBeforePermissionChanges(t *testing.T) {
	root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
	if err := os.WriteFile(filepath.Join(kit, "geosite-delta"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err == nil || !strings.Contains(err.Error(), "bytes mismatch") {
		t.Fatalf("verify error = %v, want bytes mismatch", err)
	}
	for _, name := range vpnToolkitBins {
		if mode := vpnToolkitMode(t, filepath.Join(kit, name)); mode&0o111 != 0 {
			t.Errorf("%s became executable after failed verification: %04o", name, mode)
		}
	}
}

func TestVPNToolkitRejectsUnexpectedPathsAndSymlinks(t *testing.T) {
	t.Run("extra path", func(t *testing.T) {
		root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
		if err := os.WriteFile(filepath.Join(kit, "wheelhouse"), []byte("must not be accepted"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err == nil || !strings.Contains(err.Error(), "unexpected toolkit contents") {
			t.Fatalf("verify error = %v, want unexpected contents", err)
		}
	})
	t.Run("file symlink", func(t *testing.T) {
		root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
		binary := filepath.Join(kit, "utls-probe")
		if err := os.Remove(binary); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("geosite-delta", binary); err != nil {
			t.Fatal(err)
		}
		if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err == nil || !strings.Contains(err.Error(), "invalid toolkit file") {
			t.Fatalf("verify error = %v, want invalid toolkit file", err)
		}
	})
	t.Run("directory symlink", func(t *testing.T) {
		_, kit, _, _ := vpnToolkitFixture(t)
		parent := filepath.Dir(kit)
		if err := os.Rename(kit, kit+"-real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(kit+"-real", kit); err != nil {
			t.Fatal(err)
		}
		if _, err := vpnToolkitInventory(kit, false); err == nil || !strings.Contains(err.Error(), "invalid toolkit directory") {
			t.Fatalf("inventory error = %v, want invalid toolkit directory", err)
		}
		if _, err := os.Lstat(parent); err != nil {
			t.Fatal(err)
		}
	})
}

func TestVPNToolkitRuntimeVerificationIsNonExecutingByDefault(t *testing.T) {
	root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
	if err := vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies); err != nil {
		t.Fatal(err)
	}
	for _, name := range vpnToolkitBins {
		if mode := vpnToolkitMode(t, filepath.Join(kit, name)); mode&0o111 != 0 {
			t.Errorf("%s became executable during non-executing verification", name)
		}
	}
}

func TestVPNToolkitRuntimeExecutionAdmitsOnlyNativeDeltaAfterChecks(t *testing.T) {
	root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
	if err := vpnToolkitVerifyRuntime(root, kit, digest, true, env, dependencies); err != nil {
		t.Fatal(err)
	}
	if got := vpnToolkitMode(t, filepath.Join(kit, "geosite-delta")); got != 0o700 {
		t.Fatalf("geosite-delta mode = %04o, want 0700", got)
	}
	for _, name := range []string{"utls-probe"} {
		if mode := vpnToolkitMode(t, filepath.Join(kit, name)); mode&0o111 != 0 {
			t.Errorf("%s became executable during delta-only admission", name)
		}
	}
}

func TestVPNToolkitRuntimeDoesNotRequireGeoIPCheckout(t *testing.T) {
	for _, executeDelta := range []bool{false, true} {
		t.Run(map[bool]string{false: "non-executing", true: "execute-delta"}[executeDelta], func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			if err := os.RemoveAll(filepath.Join(root, ".vpn-pilot/geoip-release")); err != nil {
				t.Fatal(err)
			}
			originalRevision := dependencies.revision
			dependencies.revision = func(path string) (string, error) {
				if strings.HasSuffix(path, filepath.FromSlash(".vpn-pilot/geoip-release")) {
					return "", os.ErrNotExist
				}
				return originalRevision(path)
			}
			if err := vpnToolkitVerifyRuntime(root, kit, digest, executeDelta, env, dependencies); err != nil {
				t.Fatalf("runtime verification with no GeoIP checkout failed: %v", err)
			}
		})
	}
}

func vpnToolkitRewriteManifest(t *testing.T, kit, digest string, mutate func(*vpnToolkitManifest)) string {
	t.Helper()
	manifest, err := vpnToolkitReadManifest(kit, digest)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&manifest)
	raw, err := vpnToolkitCanonical(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kit, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestVPNToolkitRuntimeChecksGeoIPPinAndInputIdentities(t *testing.T) {
	t.Run("environment pin mismatch", func(t *testing.T) {
		root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
		env["VPN_KIT_GEOIP_RELEASE_SHA"] = strings.Repeat("b", 40)
		if err := vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies); err == nil {
			t.Fatal("runtime verification accepted a mismatched GeoIP pin")
		}
	})
	for _, test := range []struct {
		name string
		pin  string
	}{
		{name: "missing GeoIP pin"},
		{name: "invalid GeoIP pin", pin: "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			digest = vpnToolkitRewriteManifest(t, kit, digest, func(manifest *vpnToolkitManifest) {
				if test.pin == "" {
					delete(manifest.Context.Pins, ".vpn-pilot/geoip-release")
				} else {
					manifest.Context.Pins[".vpn-pilot/geoip-release"] = test.pin
				}
			})
			if err := vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies); err == nil {
				t.Fatal("runtime verification accepted an invalid GeoIP pin")
			}
		})
	}
	for _, name := range vpnToolkitInputs {
		t.Run("missing input "+name, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			digest = vpnToolkitRewriteManifest(t, kit, digest, func(manifest *vpnToolkitManifest) {
				delete(manifest.Context.Inputs, name)
			})
			if err := vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies); err == nil {
				t.Fatal("runtime verification accepted an incomplete input set")
			}
		})
	}
}

func TestVPNToolkitRuntimeExecuteDeltaChecksAllLocalContextFiles(t *testing.T) {
	for _, path := range []string{
		"data/parking-fingerprints.json",
		"tools/geosite-delta/parking_fingerprints.go",
		"tools/geosite-delta/vpn_state_parking.go",
		"data/retired-domains.json",
		"tools/geosite-delta/vpn_state_monitor_archive.go",
		"tools/geosite-delta/vpn_state_recovery.go",
	} {
		t.Run(path, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), []byte("changed local context"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := vpnToolkitVerifyRuntime(root, kit, digest, true, env, dependencies); err == nil {
				t.Fatal("runtime verification accepted changed local context")
			}
		})
	}
}

func TestVPNToolkitRuntimeFailuresNeverAdmitDelta(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(string, map[string]string, vpnToolkitDependencies) (map[string]string, vpnToolkitDependencies)
	}{
		{
			name: "wrong attempt",
			mutate: func(_ string, env map[string]string, dependencies vpnToolkitDependencies) (map[string]string, vpnToolkitDependencies) {
				changed := cloneStringMap(env)
				changed["GITHUB_RUN_ATTEMPT"] = "2"
				return changed, dependencies
			},
		},
		{
			name: "changed parking matcher",
			mutate: func(root string, env map[string]string, dependencies vpnToolkitDependencies) (map[string]string, vpnToolkitDependencies) {
				if err := os.WriteFile(filepath.Join(root, "tools/geosite-delta/parking_fingerprints.go"), []byte("changed"), 0o600); err != nil {
					panic(err)
				}
				return env, dependencies
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			checkEnv, checkDependencies := test.mutate(root, env, dependencies)
			if err := vpnToolkitVerifyRuntime(root, kit, digest, true, checkEnv, checkDependencies); err == nil {
				t.Fatal("verification unexpectedly succeeded")
			}
			if mode := vpnToolkitMode(t, filepath.Join(kit, "geosite-delta")); mode&0o111 != 0 {
				t.Fatalf("delta became executable after failed verification: %04o", mode)
			}
		})
	}
}

func TestVPNToolkitRejectsNonCanonicalOrExtendedManifest(t *testing.T) {
	_, kit, _, _, digest := vpnToolkitSealFixture(t)
	path := filepath.Join(kit, "manifest.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mutated := append([]byte(" "), raw...)
	if err := os.WriteFile(path, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(mutated)
	if _, err := vpnToolkitReadManifest(kit, hex.EncodeToString(sum[:])); err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("non-canonical manifest error = %v", err)
	}
	if _, err := vpnToolkitReadManifest(kit, digest); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("manifest digest error = %v", err)
	}
}

func cloneStringMap(source map[string]string) map[string]string {
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func TestVPNToolkitProducerAttempt(t *testing.T) {
	cases := []struct {
		name     string
		producer string
		wantOK   bool
	}{
		{"partial rerun", "1", true},
		{"full rerun mismatch", "2", false},
		{"future", "3", false},
		{"zero", "0", false},
		{"non-numeric", "abc", false},
		{"negative", "-1", false},
		{"overflow", "18446744073709551616", false},
		{"default mismatch", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			env["GITHUB_RUN_ATTEMPT"] = "2"
			env["VPN_KIT_RUN_ATTEMPT"] = tc.producer
			checks := []struct {
				name   string
				verify func() error
			}{
				{"full", func() error { return vpnToolkitVerifyFull(root, kit, digest, env, dependencies) }},
				{"runtime", func() error { return vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies) }},
			}
			for _, check := range checks {
				t.Run(check.name, func(t *testing.T) {
					err := check.verify()
					if (err == nil) != tc.wantOK {
						t.Fatalf("verification error = %v, want success %v", err, tc.wantOK)
					}
				})
			}
		})
	}
}

func TestVPNToolkitRejectsInvalidCurrentAttemptWithProducer(t *testing.T) {
	for _, current := range []string{"", "0", "abc", "-1", "18446744073709551616"} {
		t.Run(current, func(t *testing.T) {
			root, kit, env, dependencies, digest := vpnToolkitSealFixture(t)
			env["GITHUB_RUN_ATTEMPT"] = current
			env["VPN_KIT_RUN_ATTEMPT"] = "1"
			if err := vpnToolkitVerifyFull(root, kit, digest, env, dependencies); err == nil {
				t.Fatal("full verification accepted invalid current attempt")
			}
			if err := vpnToolkitVerifyRuntime(root, kit, digest, false, env, dependencies); err == nil {
				t.Fatal("runtime verification accepted invalid current attempt")
			}
		})
	}
}
