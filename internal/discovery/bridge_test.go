package discovery

import (
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"
)

var testRetirementMatcher = func() retirement.Matcher {
	entries, err := retirement.Embedded()
	if err != nil {
		panic(err)
	}
	return retirement.NewMatcher(entries)
}()
var discoveryExcludedNames = append(append(ruretired.ExcludedNames(), ruunregistered.Names()...), "habr.com", "4pda.to", "stream.kick.com")

func testDeps() Deps {
	return Deps{Excluded: func(domain string) bool {
		if testRetirementMatcher.Match(domain, false) != "" {
			return true
		}
		for _, apex := range discoveryExcludedNames {
			if domain == apex || strings.HasSuffix(domain, "."+apex) {
				return true
			}
		}
		return false
	}}
}

var intakeBuild struct {
	sync.Once
	path, dir string
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if intakeBuild.dir != "" {
		os.RemoveAll(intakeBuild.dir)
	}
	os.Exit(code)
}

// Exercise the real candidate intake command across the package boundary.
func candidateIntakeCommand(command string, args []string) error {
	intakeBuild.Do(func() {
		intakeBuild.dir, intakeBuild.err = os.MkdirTemp("", "geosite-discovery-test-")
		if intakeBuild.err != nil {
			return
		}
		intakeBuild.path = filepath.Join(intakeBuild.dir, "geosite-delta.exe")
		out, err := exec.Command("go", "build", "-o", intakeBuild.path, "../../tools/geosite-delta").CombinedOutput()
		if err != nil {
			intakeBuild.err = fmt.Errorf("build intake: %w: %s", err, out)
		}
	})
	if intakeBuild.err != nil {
		return intakeBuild.err
	}
	out, err := exec.Command(intakeBuild.path, append([]string{command}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("intake: %w: %s", err, out)
	}
	return nil
}

type discoveredDomainRow struct {
	Domain, Signals, Seeds, Evidence, IPs, ASNs, Groups, DNSChecked string
}

func readDiscoveryTSV(path string) ([]discoveredDomainRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.Comma = '\t'
	reader.FieldsPerRecord = 8
	all, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	expected := []string{"domain", "signals", "seeds", "evidence", "public_dns_ips", "matched_core_asns", "matched_core_groups", "dns_checked"}
	if len(all) == 0 {
		return nil, fmt.Errorf("missing discovery header")
	}
	for i, name := range expected {
		if all[0][i] != name {
			return nil, fmt.Errorf("discovery header %d: got %q expected %q", i, all[0][i], name)
		}
	}
	var result []discoveredDomainRow
	seen := map[string]bool{}
	for n, parts := range all[1:] {
		domain := strings.ToLower(strings.TrimSpace(parts[0]))
		if !validDiscoveryDomain(domain) {
			return nil, fmt.Errorf("invalid discovery domain row %d: %q", n+2, domain)
		}
		if seen[domain] {
			return nil, fmt.Errorf("duplicate discovery domain: %s", domain)
		}
		if parts[7] != "yes" && parts[7] != "no" {
			return nil, fmt.Errorf("invalid DNS status for %s", domain)
		}
		seen[domain] = true
		result = append(result, discoveredDomainRow{domain, parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]})
	}
	return result, nil
}
func testDiscoverFeedsCommand(args []string) error   { return DiscoverFeedsCommand(args, testDeps()) }
func testDiscoverCruxCommand(args []string) error    { return DiscoverCruxCommand(args, testDeps()) }
func testDiscoverSanCommand(args []string) error     { return DiscoverSanCommand(args, testDeps()) }
func testDiscoverDepsCommand(args []string) error    { return DiscoverDepsCommand(args, testDeps()) }
func testDiscoverApkCommand(args []string) error     { return DiscoverApkCommand(args, testDeps()) }
func testDiscoverIpLeaksCommand(args []string) error { return DiscoverIpLeaksCommand(args, testDeps()) }
