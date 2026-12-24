package formats

import (
	"flag"
	"fmt"
	"sync"
)

// verifyFormatsBundle decodes the validated DAT once in memory and runs
// golden DAT assertions plus optional parallel SRS/MRS compilation and
// format asset verification without redundant DAT decodes.
func verifyFormatsBundle(dat, assertions, singBox, mihomo, output string, workers int, compare bool) error {
	categories, err := formatCategories(dat)
	if err != nil {
		return err
	}
	if err := checkPublishedCategories(categories); err != nil {
		return err
	}
	if err := checkFormatAssertions(assertions, categories["RU"], "DAT"); err != nil {
		return err
	}
	if singBox == "" && mihomo == "" {
		return nil
	}

	var (
		wg       sync.WaitGroup
		srsErr   error
		mrsErr   error
		srsCheck error
		mrsCheck error
	)
	if singBox != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := buildFormat(categories, singBox, output, workers, compare, ".srs", srsChecksum, compileSRS); err != nil {
				srsErr = fmt.Errorf("GeoSite SRS: %w", err)
				return
			}
			if _, err := verifyFormatAssetsWithCategories(categories, output, "srs"); err != nil {
				srsCheck = fmt.Errorf("GeoSite SRS verify: %w", err)
			}
		}()
	}
	if mihomo != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := buildMRS(categories, mihomo, output, workers, compare); err != nil {
				mrsErr = fmt.Errorf("GeoSite MRS: %w", err)
				return
			}
			if _, err := verifyFormatAssetsWithCategories(categories, output, "mrs"); err != nil {
				mrsCheck = fmt.Errorf("GeoSite MRS verify: %w", err)
			}
		}()
	}
	wg.Wait()

	for _, e := range []error{srsErr, srsCheck, mrsErr, mrsCheck} {
		if e != nil {
			return e
		}
	}
	return nil
}

func verifyFormatsCommand(args []string) error {
	flags := flag.NewFlagSet("verify-formats", flag.ContinueOnError)
	dat := flags.String("dat", "", "validated DAT")
	assertions := flags.String("assertions", "tests/routing_assertions.yaml", "golden assertions")
	singBox := flags.String("sing-box", "", "pinned sing-box binary (optional)")
	mihomo := flags.String("mihomo", "", "pinned mihomo binary (optional)")
	output := flags.String("output-dir", ".", "output directory")
	workers := flags.Int("workers", 2, "parallel workers per format (1..4)")
	compare := flags.Bool("compare-sequential", false, "compare with sequential build")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dat == "" || flags.NArg() != 0 {
		return fmt.Errorf("verify-formats requires --dat")
	}
	return verifyFormatsBundle(*dat, *assertions, *singBox, *mihomo, *output, *workers, *compare)
}
func VerifyFormatsCommand(args []string) error { return verifyFormatsCommand(args) }
