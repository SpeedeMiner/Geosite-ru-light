package formats

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Verify the complete file set and manifest against the strictly decoded DAT.
// Used by build, promotion, publisher and exact recovery.
func verifyFormatAssets(dat, folder, format string) ([]string, error) {
	categories, err := formatCategories(dat)
	if err != nil {
		return nil, err
	}
	return verifyFormatAssetsWithCategories(categories, folder, format)
}

func verifyFormatAssetsWithCategories(categories map[string]rules, folder, format string) ([]string, error) {
	var manifest string
	switch format {
	case "srs":
		manifest = srsChecksum
	case "mrs":
		manifest = mrsChecksum
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}
	extension := "." + format
	// Match the exporter and legacy publisher: sort category names before
	// adding the extension (TWITCH precedes TWITCH-ADS).
	ordered := make([]string, 0, len(categories))
	for category := range categories {
		ordered = append(ordered, category)
	}
	sort.Strings(ordered)
	names := make([]string, 0, len(categories))
	allowed := make(map[string]bool, len(categories))
	for _, category := range ordered {
		name := "geosite_" + category + extension
		names = append(names, name)
		allowed[name] = true
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "geosite_") && strings.HasSuffix(name, extension) {
			if !allowed[name] {
				return nil, fmt.Errorf("%s files do not match GeoSite DAT categories", strings.ToUpper(format))
			}
			count++
		}
	}
	if count != len(names) {
		return nil, fmt.Errorf("%s files do not match GeoSite DAT categories", strings.ToUpper(format))
	}
	var expected strings.Builder
	for _, name := range names {
		data, err := formatBinary(filepath.Join(folder, name))
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&expected, "%x  %s\n", sha256.Sum256(data), name)
	}
	data, err := formatBinary(filepath.Join(folder, manifest))
	if err != nil {
		return nil, err
	}
	actual := string(data)
	if format == "srs" {
		// Python SRS uses text mode (universal newlines), MRS raw bytes.
		actual = strings.ReplaceAll(strings.ReplaceAll(actual, "\r\n", "\n"), "\r", "\n")
	}
	if actual != expected.String() {
		return nil, fmt.Errorf("%s checksum manifest does not match exported files", strings.ToUpper(format))
	}
	return append(names, manifest), nil
}

func formatVerifyCommand(args []string) error {
	flags := flag.NewFlagSet("format-verify-assets", flag.ContinueOnError)
	dat := flags.String("dat", "", "validated DAT")
	folder := flags.String("output-dir", ".", "output directory")
	format := flags.String("format", "", "srs or mrs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dat == "" || flags.NArg() != 0 {
		return fmt.Errorf("format-verify-assets requires --dat and --format")
	}
	names, err := verifyFormatAssets(*dat, *folder, *format)
	if err != nil {
		return err
	}
	for _, name := range names {
		fmt.Println(name)
	}
	return nil
}
func FormatVerifyCommand(args []string) error { return formatVerifyCommand(args) }

func VerifyFormatAssets(dat, folder, format string) ([]string, error) {
	return verifyFormatAssets(dat, folder, format)
}
func VerifyFormatAssetsWithCategories(categories map[string]Rules, folder, format string) ([]string, error) {
	return verifyFormatAssetsWithCategories(categories, folder, format)
}
