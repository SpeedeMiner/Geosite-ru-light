package release

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const releaseSealName = "release-bundle.sha256sum"

// Preserve the order shared by the build and promotion publisher. The DAT
// contract and format checks remain independent of the outer SHA-256 seal.
func releaseBundleNames(folder string) ([]string, error) {
	dat := filepath.Join(folder, "geosite_RU.dat")
	categories, err := formatCategories(dat)
	if err != nil {
		return nil, err
	}
	if err := checkPublishedCategories(categories); err != nil {
		return nil, err
	}
	names := []string{"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
		"geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt"}
	for _, format := range []string{"srs", "mrs"} {
		assets, err := verifyFormatAssets(dat, folder, format)
		if err != nil {
			return nil, err
		}
		names = append(names, assets...)
	}
	if len(names) != 43 {
		return nil, fmt.Errorf("release artifact contract changed")
	}
	return names, nil
}

func releaseLocalSeal(folder string) (datSHA, sealSHA string, err error) {
	names, err := releaseBundleNames(folder)
	if err != nil {
		return "", "", err
	}
	var seal strings.Builder
	for _, name := range names {
		raw, err := formatBinary(filepath.Join(folder, name))
		if err != nil {
			return "", "", err
		}
		sha := fingerprintSHA(raw)
		if name == "geosite_RU.dat" {
			datSHA = sha
		}
		if name == "geosite_RU.dat.sha256sum" && string(raw) != datSHA+"  geosite_RU.dat\n" {
			return "", "", fmt.Errorf("DAT checksum mismatch")
		}
		fmt.Fprintf(&seal, "%s  %s\n", sha, name)
	}
	path := filepath.Join(folder, releaseSealName)
	// Never follow a pre-existing symlink when writing a seal.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("invalid release seal path")
	} else if err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	if err := os.WriteFile(path, []byte(seal.String()), 0644); err != nil {
		return "", "", err
	}
	sealSHA = fingerprintSHA([]byte(seal.String()))
	if _, err := deliveryManifest(path, sealSHA); err != nil {
		return "", "", err
	}
	return datSHA, sealSHA, nil
}

// The validated promotion worktree remains the source. Copy to a private
// staging directory and revalidate there before exposing the final bundle.
func releaseStageSeal(root, output, expected string) (string, error) {
	dat, err := formatBinary(filepath.Join(root, "geosite_RU.dat"))
	if err != nil {
		return "", err
	}
	if !liveSHA.MatchString(expected) || fingerprintSHA(dat) != expected {
		return "", fmt.Errorf("validated DAT changed before sealing")
	}
	checksum := filepath.Join(root, "geosite_RU.dat.sha256sum")
	if info, err := os.Lstat(checksum); err == nil && !info.Mode().IsRegular() {
		return "", fmt.Errorf("invalid DAT checksum path")
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err := os.WriteFile(checksum, []byte(expected+"  geosite_RU.dat\n"), 0644); err != nil {
		return "", err
	}
	names, err := releaseBundleNames(root)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(output, "validated-bundle")
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return "", fmt.Errorf("validated bundle already exists or inaccessible")
	}
	stage, err := os.MkdirTemp(output, ".validated-bundle-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	for _, name := range names {
		raw, err := formatBinary(filepath.Join(root, name))
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(stage, name), raw, 0644); err != nil {
			return "", err
		}
	}
	actual, seal, err := releaseLocalSeal(stage)
	if err != nil {
		return "", err
	}
	if actual != expected {
		return "", fmt.Errorf("validated DAT changed before sealing")
	}
	if err := os.Rename(stage, dest); err != nil {
		return "", err
	}
	return seal, nil
}
