package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"time"
)

var benchmarkPolicy = strings.Fields("local/ internal/ruunregistered/ internal/ruretired/ data/geosite-inputs.lock.json data/v11-approved-effective-ru.txt data/v11-external-domain-review.tsv tests/routing_assertions.yaml go.mod go.sum")
var benchmarkStages = strings.Fields("dat projection gate srs mrs attribution")
var benchmarkOutputs = strings.Fields("geosite_RU.dat geosite_RU_categories.txt geosite_RU_hydra_appended_categories.txt geosite_RU_new_sources.txt geosite_RU_suppressed_roots.tsv v2fly-corporate-extra-domains.txt projected.dat projection.md semantic.md attribution.json")

const benchmarkFloor = "9e13ae5da4122ea9567bb99c5c108503079083ed3eb5d7c97ca0f940ac9e068f"

func benchmarkSummary(values []float64) (map[string]float64, error) {
	if len(values) < 10 {
		return nil, fmt.Errorf("need ten positive finite observations")
	}
	sorted := append([]float64(nil), values...)
	for _, v := range sorted {
		if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("need ten positive finite observations")
		}
	}
	sort.Float64s(sorted)
	n := len(sorted)
	median := sorted[n/2]
	if n%2 == 0 {
		median = (sorted[n/2-1] + median) / 2
	}
	return map[string]float64{"n": float64(n), "p50": median, "p95": sorted[int(math.Ceil(.95*float64(n)))-1], "min": sorted[0], "max": sorted[n-1]}, nil
}
func benchmarkEqual(expected, actual map[string]string) error {
	if reflect.DeepEqual(expected, actual) {
		return nil
	}
	keys := map[string]bool{}
	for k, v := range expected {
		if a, ok := actual[k]; !ok || a != v {
			keys[k] = true
		}
	}
	for k, v := range actual {
		if a, ok := expected[k]; !ok || a != v {
			keys[k] = true
		}
	}
	names := []string{}
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	return fmt.Errorf("benchmark output mismatch: %s", strings.Join(names, ", "))
}
func benchmarkRun(root string, env []string, timeout time.Duration, args ...string) (float64, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir, cmd.Env = root, env
	start := time.Now()
	raw, err := cmd.CombinedOutput()
	elapsed := time.Since(start).Seconds()
	if err != nil {
		if len(raw) > 4000 {
			raw = raw[len(raw)-4000:]
		}
		return 0, nil, fmt.Errorf("%s failed: %w: %s", args[0], err, raw)
	}
	return elapsed, raw, nil
}
func benchmarkGit(root string, args ...string) (string, error) {
	_, raw, err := benchmarkRun(root, nil, 60*time.Second, append([]string{"git"}, args...)...)
	return strings.TrimSpace(string(raw)), err
}
func benchmarkBaseline(base, head string, git func(...string) (string, error)) error {
	if !lockedRevision.MatchString(base) {
		return fmt.Errorf("invalid benchmark base SHA")
	}
	actual, err := git("rev-parse", base+"^{commit}")
	if err != nil {
		return err
	}
	if actual != base {
		return fmt.Errorf("benchmark base object mismatch")
	}
	parents, err := git("show", "-s", "--format=%P", head)
	if err != nil {
		return err
	}
	p := strings.Fields(parents)
	if len(p) != 2 || p[0] != base {
		return fmt.Errorf("benchmark base is not PR merge first parent")
	}
	differences, err := git(append([]string{"diff", "--name-only", base, head, "--"}, benchmarkPolicy...)...)
	if err != nil {
		return err
	}
	if differences != "" {
		return fmt.Errorf("benchmark policy inputs differ: %s", differences)
	}
	return nil
}
func benchmarkDigest(path string) (string, error) {
	pin, err := fingerprintFile(path)
	if err != nil {
		return "", err
	}
	return pin["sha256"].(string), nil
}
func benchmarkManifest(root string) (map[string]string, error) {
	result := map[string]string{}
	add := func(name string) error {
		sha, err := benchmarkDigest(filepath.Join(root, name))
		if err == nil {
			result[name] = sha
		}
		return err
	}
	for _, name := range benchmarkOutputs {
		if err := add(name); err != nil {
			return nil, err
		}
	}
	for _, format := range []string{"srs", "mrs"} {
		entries, err := os.ReadDir(filepath.Join(root, format))
		if err != nil {
			return nil, err
		}
		count := 0
		sum := false
		for _, entry := range entries {
			name := entry.Name()
			if name == "geosite_"+format+".sha256sum" {
				sum = true
			} else if strings.HasPrefix(name, "geosite_") && strings.HasSuffix(name, "."+format) {
				count++
			} else {
				return nil, fmt.Errorf("unexpected format output: %s", name)
			}
			if err := add(filepath.Join(format, name)); err != nil {
				return nil, err
			}
		}
		if count != 18 || !sum {
			return nil, fmt.Errorf("expected eighteen %s categories and manifest", format)
		}
	}
	return result, nil
}

type benchmarkWork struct {
	root, filter, delta string
	env                 []string
	inProcess           bool
}

func benchmarkCommands(work benchmarkWork, rolling, floor, sing, mihomo string) map[string][]string {
	dat, approved, review := "geosite_RU.dat", "data/v11-approved-effective-ru.txt", "data/v11-external-domain-review.tsv"
	return map[string][]string{
		"dat":         {"bash", "tools/build_geosite_dat.sh", work.filter},
		"projection":  {work.delta, "project-release", rolling, dat, "projected.dat", "projection.md", approved, review},
		"gate":        {work.delta, "release-check", rolling, floor, dat, "semantic.md", approved, review},
		"srs":         {work.delta, "srs-build", "--dat", dat, "--sing-box", sing, "--output-dir", "srs"},
		"mrs":         {work.delta, "mrs-build", "--dat", dat, "--mihomo", mihomo, "--output-dir", "mrs"},
		"attribution": {work.delta, "attribution", "audit", work.filter, work.delta, dat, "locked", "attribution.json"},
	}
}
func benchmarkOne(work benchmarkWork, rolling, floor, sing, mihomo string) (map[string]float64, map[string]string, error) {
	for _, name := range benchmarkOutputs {
		if err := os.Remove(filepath.Join(work.root, name)); err != nil && !os.IsNotExist(err) {
			return nil, nil, err
		}
	}
	for _, format := range []string{"srs", "mrs"} {
		if err := os.RemoveAll(filepath.Join(work.root, format)); err != nil {
			return nil, nil, err
		}
	}
	commands := benchmarkCommands(work, rolling, floor, sing, mihomo)
	env := work.env
	if info, err := os.Stat(filepath.Join(work.root, "tools/geosite-delta/category_graph.go")); err == nil && info.Mode().IsRegular() {
		env = append(append([]string(nil), env...), "GEOSITE_CATEGORY_DELTA="+work.delta)
	}
	times := map[string]float64{}
	for _, stage := range benchmarkStages {
		if work.inProcess {
			if elapsed, ok, err := benchmarkRunInProcess(work, stage, rolling, floor, sing, mihomo); ok {
				if err != nil {
					return nil, nil, err
				}
				times[stage] = elapsed
				continue
			}
		}
		timeout := 60 * time.Second
		if stage == "attribution" {
			timeout = 120 * time.Second
		}
		elapsed, _, err := benchmarkRun(work.root, env, timeout, commands[stage]...)
		if err != nil {
			return nil, nil, err
		}
		times[stage] = elapsed
	}
	manifest, err := benchmarkManifest(work.root)
	return times, manifest, err
}

func benchmarkRunInProcess(work benchmarkWork, stage, rolling, floor, sing, mihomo string) (float64, bool, error) {
	dat := filepath.Join(work.root, "geosite_RU.dat")
	approved := filepath.Join(work.root, "data/v11-approved-effective-ru.txt")
	review := filepath.Join(work.root, "data/v11-external-domain-review.tsv")
	start := time.Now()
	var err error
	switch stage {
	case "projection":
		err = projectRelease(rolling, dat, filepath.Join(work.root, "projected.dat"), filepath.Join(work.root, "projection.md"), approved, review)
	case "gate":
		err = checkRelease([]string{rolling, floor, dat, filepath.Join(work.root, "semantic.md"), approved, review})
	case "srs":
		err = srsCommand([]string{"--dat", dat, "--sing-box", sing, "--output-dir", filepath.Join(work.root, "srs")})
	case "mrs":
		err = mrsCommand([]string{"--dat", dat, "--mihomo", mihomo, "--output-dir", filepath.Join(work.root, "mrs")})
	default:
		return 0, false, nil
	}
	return time.Since(start).Seconds(), true, err
}

// A benchmark must never execute a compiler from the other revision.
func benchmarkEnv(inherited []string) []string {
	var result []string
	for _, row := range inherited {
		key, _, _ := strings.Cut(row, "=")
		if key != "GEOSITE_INPUT_DELTA" && key != "GEOSITE_CATEGORY_DELTA" {
			result = append(result, row)
		}
	}
	return result
}
func benchmarkTree(tree string, lock proposalLock) (string, error) {
	if err := verifyReviewedCheckout(tree, lock.Tree.Revision); err != nil {
		return "", err
	}
	sha, err := fingerprintDataTree(tree)
	if err != nil {
		return "", err
	}
	if sha != lock.Tree.SHA {
		return "", fmt.Errorf("v2fly lock hash mismatch")
	}
	return sha, nil
}
func pairedBenchmark(root, base, rolling, floor, sing, mihomo, output string) (err error) {
	if os.Getenv("GITHUB_EVENT_NAME") != "pull_request" {
		return fmt.Errorf("PR only benchmark")
	}
	if err := storeDestinationAbsent(output); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(root, numberedLock))
	if err != nil {
		return err
	}
	if err = validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	var lock proposalLock
	if err = json.Unmarshal(raw, &lock); err != nil {
		return err
	}
	tree := filepath.Join(root, "domain-list-community")
	treeHash, err := benchmarkTree(tree, lock)
	if err != nil {
		return err
	}
	floorSHA, err := benchmarkDigest(floor)
	if err != nil {
		return err
	}
	if floorSHA != benchmarkFloor {
		return fmt.Errorf("floor hash mismatch")
	}
	git := func(args ...string) (string, error) { return benchmarkGit(root, args...) }
	head, err := git("rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if err = benchmarkBaseline(base, head, git); err != nil {
		return err
	}
	configured, err := configuredSources(os.LookupEnv)
	if err != nil {
		return err
	}
	if len(configured) != 9 || len(lock.Sources) != 9 {
		return fmt.Errorf("unexpected locked source inventory")
	}
	names := map[string]string{}
	for _, row := range configured {
		names[row.Name] = filepath.Clean(row.Output)
	}
	pins := map[string]string{}
	for _, row := range lock.Sources {
		if names[row.Name] != row.Output {
			return fmt.Errorf("unexpected locked source inventory")
		}
		sha, err := benchmarkDigest(filepath.Join(root, row.Output))
		if err != nil {
			return err
		}
		if sha != row.SHA {
			return fmt.Errorf("source hash mismatch: %s", row.Output)
		}
		pins[row.Output] = sha
	}
	context := map[string]any{"base": base, "head": head, "lock_sha256": fingerprintSHA(raw), "source_sha256": pins, "v2fly_revision": lock.Tree.Revision, "v2fly_tree_sha256": treeHash}
	refs := map[string]string{"rolling": rolling, "floor": floor, "sing_box": sing, "mihomo": mihomo}
	for key, path := range refs {
		sha, err := benchmarkDigest(path)
		if err != nil {
			return err
		}
		context[key+"_sha256"] = sha
	}
	context["python"] = "none"
	context["system"] = runtime.GOOS + "-" + runtime.GOARCH
	context["cpus"] = runtime.NumCPU()
	_, goVersion, err := benchmarkRun(root, nil, 30*time.Second, "go", "version")
	if err != nil {
		return err
	}
	context["go"] = strings.TrimSpace(string(goVersion))
	temp, err := os.MkdirTemp("", "geosite-paired-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	works := map[string]benchmarkWork{}
	defer func() {
		for _, work := range works {
			if _, e := git("worktree", "remove", "--force", work.root); e != nil && err == nil {
				err = e
			}
		}
	}()
	for _, label := range []string{"baseline", "optimized"} {
		revision := base
		if label == "optimized" {
			revision = head
		}
		work := benchmarkWork{root: filepath.Join(temp, label), filter: filepath.Join(temp, label+"-ru-geosite-filter"), delta: filepath.Join(temp, label+"-geosite-delta"), inProcess: label == "optimized"}
		if _, err = git("worktree", "add", "--detach", work.root, revision); err != nil {
			return err
		}
		works[label] = work
		for name := range pins {
			data, e := os.ReadFile(filepath.Join(root, name))
			if e != nil {
				return e
			}
			if e = os.WriteFile(filepath.Join(work.root, name), data, 0644); e != nil {
				return e
			}
		}
		if err = os.Symlink(tree, filepath.Join(work.root, "domain-list-community")); err != nil {
			return err
		}
		work.env = append(benchmarkEnv(os.Environ()), "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GIT_TERMINAL_PROMPT=0", "CATEGORY_FILE=geosite_RU_categories.txt", "HYDRA_APPEND_FILE=geosite_RU_hydra_appended_categories.txt", "RU_APPROVED_MANIFEST=data/v11-approved-effective-ru.txt", "RU_SUPPRESSED_ROOTS_REPORT=geosite_RU_suppressed_roots.tsv", "OUTPUT_FILE=geosite_RU.dat", "NEW_SOURCES_REPORT_FILE=geosite_RU_new_sources.txt", "LOCAL_RU_INPUT_FILE=local/ru.txt", "LOCAL_BLOCK_INPUT_FILE=local/block.txt", "GEOSITE_ROUTING_ASSERTIONS="+filepath.Join(work.root, "tests/routing_assertions.yaml"), "MIN_RU_RULES=800", "PYTHONDONTWRITEBYTECODE=1")
		works[label] = work
		for _, tool := range []struct{ name, bin string }{{"ru-geosite-filter", work.filter}, {"geosite-delta", work.delta}} {
			if _, _, err = benchmarkRun(work.root, work.env, 120*time.Second, "go", "build", "-mod=readonly", "-o", tool.bin, "./tools/"+tool.name); err != nil {
				return err
			}
		}
	}
	type sample struct {
		Pair      int                `json:"pair"`
		Baseline  map[string]float64 `json:"baseline"`
		Optimized map[string]float64 `json:"optimized"`
	}
	samples := []sample{}
	var expected map[string]string
	for index := -1; index < 10; index++ {
		row := sample{Pair: index + 1}
		order := []string{"baseline", "optimized"}
		if index%2 != 0 {
			order[0], order[1] = order[1], order[0]
		}
		for _, label := range order {
			times, actual, e := benchmarkOne(works[label], rolling, floor, sing, mihomo)
			if e != nil {
				return e
			}
			if expected == nil {
				expected = actual
			}
			if e = benchmarkEqual(expected, actual); e != nil {
				return e
			}
			if label == "baseline" {
				row.Baseline = times
			} else {
				row.Optimized = times
			}
		}
		if index >= 0 {
			samples = append(samples, row)
			b, _ := json.Marshal(row)
			fmt.Println("PAIRED_BENCHMARK " + string(b))
		}
	}
	for _, work := range works {
		for name, sha := range pins {
			actual, e := benchmarkDigest(filepath.Join(work.root, name))
			if e != nil {
				return e
			}
			if actual != sha {
				return fmt.Errorf("benchmark source mutated")
			}
		}
	}
	if _, err = benchmarkTree(tree, lock); err != nil {
		return err
	}
	for key, path := range refs {
		actual, e := benchmarkDigest(path)
		if e != nil {
			return e
		}
		if actual != context[key+"_sha256"] {
			return fmt.Errorf("benchmark reference mutated: %s", key)
		}
	}
	stats := map[string]any{}
	for _, stage := range append(append([]string(nil), benchmarkStages...), "total") {
		values := func(baseline bool) []float64 {
			v := []float64{}
			for _, row := range samples {
				m := row.Optimized
				if baseline {
					m = row.Baseline
				}
				value := m[stage]
				if stage == "total" {
					for _, s := range benchmarkStages {
						value += m[s]
					}
				}
				v = append(v, value)
			}
			return v
		}
		before, e := benchmarkSummary(values(true))
		if e != nil {
			return e
		}
		after, e := benchmarkSummary(values(false))
		if e != nil {
			return e
		}
		stats[stage] = map[string]any{"baseline": before, "optimized": after, "p50_speedup": before["p50"] / after["p50"], "p95_speedup": before["p95"] / after["p95"]}
	}
	result := map[string]any{"schema_version": 1, "context": context, "warmup_pairs": 1, "samples": samples, "statistics": stats, "outputs": expected, "authorization": false, "delivery_verified": false, "scope": "warm locked inputs; excludes setup, network, VPN, publication and recovery"}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(encoded, '\n'))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	b, _ := json.Marshal(stats)
	fmt.Println("PAIRED_BENCHMARK_RESULT " + string(b))
	return nil
}
func pairedBenchmarkCommand(args []string) error {
	f := flag.NewFlagSet("paired-benchmark", flag.ContinueOnError)
	base := f.String("base", "", "")
	rolling := f.String("rolling", "", "")
	floor := f.String("floor", "", "")
	sing := f.String("sing", "", "")
	mihomo := f.String("mihomo", "", "")
	output := f.String("output", "", "")
	if err := f.Parse(args); err == flag.ErrHelp {
		return nil
	} else if err != nil {
		return err
	}
	if *base == "" || f.NArg() != 0 {
		return fmt.Errorf("benchmark base required")
	}
	for _, p := range []*string{rolling, floor, sing, mihomo, output} {
		if *p == "" {
			return fmt.Errorf("benchmark paths required")
		}
		absolute, err := filepath.Abs(*p)
		if err != nil {
			return err
		}
		*p = absolute
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	return pairedBenchmark(root, *base, *rolling, *floor, *sing, *mihomo, *output)
}
