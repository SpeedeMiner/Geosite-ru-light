package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const (
	vpnToolkitSchema       = 3
	vpnToolkitMaxFileBytes = int64(64 << 20)
	vpnToolkitMaxManifest  = int64(64 << 10)
	vpnToolkitGoVersion    = "1.26.10"
)

var (
	vpnToolkitFiles  = []string{"utls-probe", "vpn-inventory", "geosite-delta", "inventory.tsv"}
	vpnToolkitBins   = []string{"utls-probe", "vpn-inventory", "geosite-delta"}
	vpnToolkitInputs = []string{
		"geoip_RU.dat",
		"geoip_RU.dat.sha256sum",
		"geoip_RU_company_asn_core_bgp_prefixes.txt",
		"geoip_RU_BY_KZ_asn_bgp_prefixes.txt",
	}
	vpnToolkitPins = map[string]string{
		".vpn-pilot/research":      "c84fc559733525194da3f899cc5b10bc8a1bdebf",
		".vpn-pilot/upstream":      "30e797f05ddb8e38ccc2c44938b64846b4fce2fb",
		".vpn-pilot/geoip-release": "7eef1efcaafbdbe259f3aa4e56a07c38979afbfb",
	}
	vpnToolkitSHA               = regexp.MustCompile(`^[0-9a-f]{64}$`)
	vpnToolkitGit               = regexp.MustCompile(`^[0-9a-f]{40}$`)
	vpnToolkitPositive          = regexp.MustCompile(`^[1-9][0-9]*$`)
	vpnToolkitPSLSnapshotSHA256 = "75aca956d1d450e93e268a7eca9c52a5f471fa6b6031cc121b952fcba18ea767"
	vpnToolkitPSLLicenseSHA256  = "f30f5c760b3e3a062142a8f012443702a3a5cdd41d0afa6afed50b0cb1803e58"
)

type vpnToolkitIdentity struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type vpnToolkitPython struct {
	ABI            string `json:"abi"`
	Implementation string `json:"implementation"`
	Platform       string `json:"platform"`
	Version        []int  `json:"version"`
}

type vpnToolkitRunContext struct {
	GitHubEventName    string                        `json:"GITHUB_EVENT_NAME"`
	GitHubRunAttempt   string                        `json:"GITHUB_RUN_ATTEMPT"`
	GitHubRunID        string                        `json:"GITHUB_RUN_ID"`
	GitHubSHA          string                        `json:"GITHUB_SHA"`
	Go                 string                        `json:"go"`
	Inputs             map[string]vpnToolkitIdentity `json:"inputs"`
	ParkingLifecycle   vpnToolkitIdentity            `json:"parking_lifecycle"`
	ParkingMatcher     vpnToolkitIdentity            `json:"parking_matcher"`
	ParkingRegistry    vpnToolkitIdentity            `json:"parking_registry"`
	Pins               map[string]string             `json:"pins"`
	Platform           string                        `json:"platform"`
	Python             vpnToolkitPython              `json:"python"`
	PSLLicense         vpnToolkitIdentity            `json:"psl_license"`
	PSLSnapshot        vpnToolkitIdentity            `json:"psl_snapshot"`
	RetirementMonitor  vpnToolkitIdentity            `json:"retirement_monitor"`
	RetirementRecovery vpnToolkitIdentity            `json:"retirement_recovery"`
	RetirementRegistry vpnToolkitIdentity            `json:"retirement_registry"`
}

type vpnToolkitManifest struct {
	Context vpnToolkitRunContext          `json:"context"`
	Files   map[string]vpnToolkitIdentity `json:"files"`
	Schema  int                           `json:"schema"`
}

type vpnToolkitDependencies struct {
	revision func(string) (string, error)
	python   func() (vpnToolkitPython, error)
}

func vpnToolkitDefaultDependencies() vpnToolkitDependencies {
	return vpnToolkitDependencies{revision: vpnToolkitGitRevision, python: vpnToolkitCurrentPython}
}

func vpnToolkitCanonical(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func vpnToolkitGitRevision(path string) (string, error) {
	command := exec.Command("git", "-C", path, "rev-parse", "HEAD")
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("read Git revision for %s: %w", path, err)
	}
	return strings.TrimSpace(string(output)), nil
}

func vpnToolkitCurrentPython() (vpnToolkitPython, error) {
	const script = `import json,sys,sysconfig; print(json.dumps({"abi":sys.implementation.cache_tag,"implementation":sys.implementation.name,"platform":sysconfig.get_platform(),"version":list(sys.version_info[:3])},separators=(",",":")))`
	command := exec.Command("python3", "-c", script)
	output, err := command.Output()
	if err != nil {
		return vpnToolkitPython{}, fmt.Errorf("read Python runtime identity: %w", err)
	}
	var result vpnToolkitPython
	if err := json.Unmarshal(bytes.TrimSpace(output), &result); err != nil {
		return vpnToolkitPython{}, fmt.Errorf("decode Python runtime identity: %w", err)
	}
	if result.Implementation == "" || result.ABI == "" || result.Platform == "" || len(result.Version) != 3 {
		return vpnToolkitPython{}, errors.New("incomplete Python runtime identity")
	}
	return result, nil
}

func vpnToolkitEnvironment(env map[string]string) (vpnToolkitRunContext, error) {
	result := vpnToolkitRunContext{
		GitHubEventName:  env["GITHUB_EVENT_NAME"],
		GitHubRunAttempt: env["GITHUB_RUN_ATTEMPT"],
		GitHubRunID:      env["GITHUB_RUN_ID"],
		GitHubSHA:        env["GITHUB_SHA"],
	}
	if !vpnToolkitGit.MatchString(result.GitHubSHA) {
		return vpnToolkitRunContext{}, errors.New("invalid source SHA")
	}
	if !vpnToolkitPositive.MatchString(result.GitHubRunID) || !vpnToolkitPositive.MatchString(result.GitHubRunAttempt) {
		return vpnToolkitRunContext{}, errors.New("invalid run identity")
	}
	switch result.GitHubEventName {
	case "pull_request", "schedule", "workflow_dispatch":
	default:
		return vpnToolkitRunContext{}, errors.New("unexpected event")
	}
	return result, nil
}

// The producer may belong to an earlier attempt of this same workflow run.
func vpnToolkitExpectedAttempt(env map[string]string) (string, error) {
	current := env["GITHUB_RUN_ATTEMPT"]
	if !vpnToolkitPositive.MatchString(current) {
		return "", errors.New("invalid current toolkit run attempt")
	}
	currentNumber, err := strconv.ParseUint(current, 10, 64)
	if err != nil {
		return "", errors.New("invalid current toolkit run attempt")
	}
	producer := env["VPN_KIT_RUN_ATTEMPT"]
	if producer == "" {
		return current, nil
	}
	if !vpnToolkitPositive.MatchString(producer) {
		return "", errors.New("invalid producer toolkit run attempt")
	}
	producerNumber, err := strconv.ParseUint(producer, 10, 64)
	if err != nil || producerNumber > currentNumber {
		return "", errors.New("invalid producer toolkit run attempt")
	}
	return producer, nil
}

func vpnToolkitFileIdentity(root, relative string) (vpnToolkitIdentity, error) {
	path := filepath.Join(root, filepath.FromSlash(relative))
	before, err := os.Lstat(path)
	if err != nil {
		return vpnToolkitIdentity{}, fmt.Errorf("stat %s: %w", relative, err)
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return vpnToolkitIdentity{}, fmt.Errorf("invalid toolkit file: %s", relative)
	}
	if before.Size() <= 0 || before.Size() > vpnToolkitMaxFileBytes {
		return vpnToolkitIdentity{}, fmt.Errorf("invalid toolkit file size: %s", relative)
	}
	file, err := os.Open(path)
	if err != nil {
		return vpnToolkitIdentity{}, fmt.Errorf("open %s: %w", relative, err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(hasher, io.LimitReader(file, vpnToolkitMaxFileBytes+1))
	closeErr := file.Close()
	if copyErr != nil {
		return vpnToolkitIdentity{}, fmt.Errorf("hash %s: %w", relative, copyErr)
	}
	if closeErr != nil {
		return vpnToolkitIdentity{}, fmt.Errorf("close %s: %w", relative, closeErr)
	}
	if written <= 0 || written > vpnToolkitMaxFileBytes {
		return vpnToolkitIdentity{}, fmt.Errorf("invalid toolkit file size: %s", relative)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || before.Size() != after.Size() || written != after.Size() {
		return vpnToolkitIdentity{}, fmt.Errorf("toolkit file changed while hashing: %s", relative)
	}
	return vpnToolkitIdentity{SHA256: hex.EncodeToString(hasher.Sum(nil)), Size: written}, nil
}

func vpnToolkitGitPath(root, relative string) string {
	return filepath.Join(root, filepath.FromSlash(relative))
}

func vpnToolkitBuildContext(root string, env map[string]string, dependencies vpnToolkitDependencies) (vpnToolkitRunContext, error) {
	result, err := vpnToolkitEnvironment(env)
	if err != nil {
		return vpnToolkitRunContext{}, err
	}
	head, err := dependencies.revision(root)
	if err != nil {
		return vpnToolkitRunContext{}, err
	}
	if head != result.GitHubSHA {
		return vpnToolkitRunContext{}, errors.New("toolkit checkout mismatch")
	}
	for path, expected := range vpnToolkitPins {
		revision, err := dependencies.revision(vpnToolkitGitPath(root, path))
		if err != nil {
			return vpnToolkitRunContext{}, err
		}
		if revision != expected {
			return vpnToolkitRunContext{}, errors.New("pinned checkout mismatch")
		}
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return vpnToolkitRunContext{}, errors.New("unsupported toolkit platform")
	}

	pslSnapshot, err := vpnToolkitFileIdentity(root, "tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.manifest")
	if err != nil {
		return vpnToolkitRunContext{}, err
	}
	pslLicense, err := vpnToolkitFileIdentity(root, "tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt")
	if err != nil {
		return vpnToolkitRunContext{}, err
	}
	if pslSnapshot.SHA256 != vpnToolkitPSLSnapshotSHA256 ||
		pslLicense.SHA256 != vpnToolkitPSLLicenseSHA256 {
		return vpnToolkitRunContext{}, errors.New("pinned PSL snapshot or license digest mismatch")
	}

	inputs := make(map[string]vpnToolkitIdentity, len(vpnToolkitInputs))
	for _, name := range vpnToolkitInputs {
		identity, err := vpnToolkitFileIdentity(vpnToolkitGitPath(root, ".vpn-pilot/geoip-release"), name)
		if err != nil {
			return vpnToolkitRunContext{}, err
		}
		inputs[name] = identity
	}
	python, err := dependencies.python()
	if err != nil {
		return vpnToolkitRunContext{}, err
	}
	if python.Implementation == "" || python.ABI == "" || python.Platform == "" || len(python.Version) != 3 {
		return vpnToolkitRunContext{}, errors.New("incomplete Python runtime identity")
	}

	identities := []struct {
		path string
		dest *vpnToolkitIdentity
	}{
		{"data/parking-fingerprints.json", &result.ParkingRegistry},
		{"tools/geosite-delta/parking_fingerprints.go", &result.ParkingMatcher},
		{"tools/geosite-delta/vpn_state_parking.go", &result.ParkingLifecycle},
		{"data/retired-domains.json", &result.RetirementRegistry},
		{"tools/geosite-delta/vpn_state_monitor_archive.go", &result.RetirementMonitor},
		{"tools/geosite-delta/vpn_state_recovery.go", &result.RetirementRecovery},
	}
	for _, item := range identities {
		identity, err := vpnToolkitFileIdentity(root, item.path)
		if err != nil {
			return vpnToolkitRunContext{}, err
		}
		*item.dest = identity
	}

	result.Go = vpnToolkitGoVersion
	result.Inputs = inputs
	result.Pins = vpnToolkitPins
	result.Platform = "linux-amd64"
	result.Python = python
	result.PSLLicense = pslLicense
	result.PSLSnapshot = pslSnapshot
	return result, nil
}

func vpnToolkitInventory(directory string, sealed bool) (map[string]vpnToolkitIdentity, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, fmt.Errorf("invalid toolkit directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid toolkit directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read toolkit directory: %w", err)
	}
	expected := make(map[string]bool, len(vpnToolkitFiles)+1)
	for _, name := range vpnToolkitFiles {
		expected[name] = true
	}
	if sealed {
		expected["manifest.json"] = true
	}
	if len(entries) != len(expected) {
		return nil, errors.New("unexpected toolkit contents")
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, fmt.Errorf("unexpected toolkit contents: %s", entry.Name())
		}
	}
	result := make(map[string]vpnToolkitIdentity, len(vpnToolkitFiles))
	for _, name := range vpnToolkitFiles {
		identity, err := vpnToolkitFileIdentity(directory, name)
		if err != nil {
			return nil, err
		}
		result[name] = identity
	}
	return result, nil
}

func vpnToolkitCreate(root, directory string, env map[string]string, dependencies vpnToolkitDependencies) (string, error) {
	context, err := vpnToolkitBuildContext(root, env, dependencies)
	if err != nil {
		return "", err
	}
	files, err := vpnToolkitInventory(directory, false)
	if err != nil {
		return "", err
	}
	manifest := vpnToolkitManifest{Context: context, Files: files, Schema: vpnToolkitSchema}
	raw, err := vpnToolkitCanonical(manifest)
	if err != nil {
		return "", err
	}
	path := filepath.Join(directory, "manifest.json")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create toolkit manifest: %w", err)
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write toolkit manifest: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("sync toolkit manifest: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close toolkit manifest: %w", err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func vpnToolkitReadManifest(directory, expected string) (vpnToolkitManifest, error) {
	if !vpnToolkitSHA.MatchString(expected) {
		return vpnToolkitManifest{}, errors.New("missing independent toolkit manifest digest")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return vpnToolkitManifest{}, errors.New("invalid toolkit directory")
	}
	manifestPath := filepath.Join(directory, "manifest.json")
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Mode()&os.ModeSymlink != 0 || manifestInfo.Size() <= 0 || manifestInfo.Size() >= vpnToolkitMaxManifest {
		return vpnToolkitManifest{}, errors.New("invalid toolkit manifest")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return vpnToolkitManifest{}, fmt.Errorf("read toolkit manifest: %w", err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expected {
		return vpnToolkitManifest{}, errors.New("toolkit manifest digest mismatch")
	}
	var manifest vpnToolkitManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return vpnToolkitManifest{}, fmt.Errorf("invalid toolkit schema: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return vpnToolkitManifest{}, errors.New("trailing data in toolkit manifest")
	}
	if manifest.Schema != vpnToolkitSchema || manifest.Context.GitHubSHA == "" || manifest.Files == nil {
		return vpnToolkitManifest{}, errors.New("invalid toolkit schema")
	}
	canonical, err := vpnToolkitCanonical(manifest)
	if err != nil {
		return vpnToolkitManifest{}, err
	}
	if !bytes.Equal(canonical, raw) {
		return vpnToolkitManifest{}, errors.New("non-canonical toolkit manifest")
	}
	return manifest, nil
}

func vpnToolkitVerifyFull(root, directory, expected string, env map[string]string, dependencies vpnToolkitDependencies) error {
	expectedAttempt, err := vpnToolkitExpectedAttempt(env)
	if err != nil {
		return err
	}
	manifest, err := vpnToolkitReadManifest(directory, expected)
	if err != nil {
		return err
	}
	context, err := vpnToolkitBuildContext(root, env, dependencies)
	if err != nil {
		return err
	}
	context.GitHubRunAttempt = expectedAttempt
	if !reflect.DeepEqual(manifest.Context, context) {
		return errors.New("toolkit run, platform or source mismatch")
	}
	files, err := vpnToolkitInventory(directory, true)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(manifest.Files, files) {
		return errors.New("toolkit bytes mismatch")
	}
	// Restore executable bits only after manifest, checkout, pinned inputs and
	// every file digest have been independently verified.
	for _, name := range vpnToolkitBins {
		if err := os.Chmod(filepath.Join(directory, name), 0o700); err != nil {
			return fmt.Errorf("restore executable permission for %s: %w", name, err)
		}
	}
	return nil
}

func vpnToolkitVerifyRuntime(root, directory, expected string, executeDelta bool, env map[string]string, dependencies vpnToolkitDependencies) error {
	expectedAttempt, err := vpnToolkitExpectedAttempt(env)
	if err != nil {
		return err
	}
	manifest, err := vpnToolkitReadManifest(directory, expected)
	if err != nil {
		return err
	}
	context, err := vpnToolkitEnvironment(env)
	if err != nil {
		return err
	}
	head, err := dependencies.revision(root)
	if err != nil {
		return err
	}
	if head != context.GitHubSHA || manifest.Context.GitHubSHA != context.GitHubSHA ||
		manifest.Context.GitHubRunID != context.GitHubRunID ||
		manifest.Context.GitHubRunAttempt != expectedAttempt ||
		manifest.Context.GitHubEventName != context.GitHubEventName ||
		!reflect.DeepEqual(manifest.Context.Pins, vpnToolkitPins) {
		return errors.New("toolkit run or source mismatch")
	}
	pslSnapshot, err := vpnToolkitFileIdentity(root, "tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.manifest")
	if err != nil {
		return err
	}
	pslLicense, err := vpnToolkitFileIdentity(root, "tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt")
	if err != nil {
		return err
	}
	if pslSnapshot.SHA256 != vpnToolkitPSLSnapshotSHA256 ||
		pslLicense.SHA256 != vpnToolkitPSLLicenseSHA256 ||
		manifest.Context.PSLSnapshot != pslSnapshot || manifest.Context.PSLLicense != pslLicense {
		return errors.New("toolkit pinned PSL snapshot or license mismatch")
	}
	python, err := dependencies.python()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(manifest.Context.Python, python) {
		return errors.New("toolkit Python runtime mismatch")
	}
	files, err := vpnToolkitInventory(directory, true)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(manifest.Files, files) {
		return errors.New("toolkit bytes mismatch")
	}
	if executeDelta {
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || manifest.Context.Platform != "linux-amd64" || manifest.Context.Go != vpnToolkitGoVersion {
			return errors.New("toolkit native classifier platform or Go version mismatch")
		}
		parkingRegistry, err := vpnToolkitFileIdentity(root, "data/parking-fingerprints.json")
		if err != nil {
			return err
		}
		parkingMatcher, err := vpnToolkitFileIdentity(root, "tools/geosite-delta/parking_fingerprints.go")
		if err != nil {
			return err
		}
		if manifest.Context.ParkingRegistry != parkingRegistry || manifest.Context.ParkingMatcher != parkingMatcher {
			return errors.New("toolkit native classifier context mismatch")
		}
		if err := os.Chmod(filepath.Join(directory, "geosite-delta"), 0o700); err != nil {
			return fmt.Errorf("restore native delta permission: %w", err)
		}
	}
	return nil
}

func vpnToolkitEnv() map[string]string {
	result := make(map[string]string)
	for _, name := range []string{"GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "VPN_KIT_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_OUTPUT"} {
		result[name] = os.Getenv(name)
	}
	return result
}

func vpnToolkitCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: geosite-delta vpn-toolkit create|verify|verify-runtime <directory> [manifest-sha256] [--execute-delta]")
	}
	root := "."
	dependencies := vpnToolkitDefaultDependencies()
	env := vpnToolkitEnv()
	switch args[0] {
	case "create":
		if len(args) != 2 {
			return errors.New("usage: geosite-delta vpn-toolkit create <directory>")
		}
		digest, err := vpnToolkitCreate(root, args[1], env, dependencies)
		if err != nil {
			return err
		}
		output := env["GITHUB_OUTPUT"]
		if output == "" {
			return errors.New("GITHUB_OUTPUT is required for toolkit creation")
		}
		file, err := os.OpenFile(output, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return fmt.Errorf("open GITHUB_OUTPUT: %w", err)
		}
		if _, err := fmt.Fprintf(file, "manifest_sha256=%s\n", digest); err != nil {
			_ = file.Close()
			return fmt.Errorf("write GITHUB_OUTPUT: %w", err)
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close GITHUB_OUTPUT: %w", err)
		}
		fmt.Println("VPN toolkit sealed; manifest SHA-256:", digest)
		return nil
	case "verify":
		if len(args) != 3 {
			return errors.New("usage: geosite-delta vpn-toolkit verify <directory> <manifest-sha256>")
		}
		if err := vpnToolkitVerifyFull(root, args[1], args[2], env, dependencies); err != nil {
			return err
		}
		fmt.Println("VPN toolkit verified: same run, attempt, pinned inputs and binaries")
		return nil
	case "verify-runtime":
		executeDelta := false
		if len(args) == 4 && args[3] == "--execute-delta" {
			executeDelta = true
		} else if len(args) != 3 {
			return errors.New("usage: geosite-delta vpn-toolkit verify-runtime <directory> <manifest-sha256> [--execute-delta]")
		}
		if err := vpnToolkitVerifyRuntime(root, args[1], args[2], executeDelta, env, dependencies); err != nil {
			return err
		}
		if executeDelta {
			fmt.Println("VPN toolkit verified; native delta admitted after exact context validation")
		} else {
			fmt.Println("VPN toolkit verified without executing toolkit binaries")
		}
		return nil
	default:
		return fmt.Errorf("unknown VPN toolkit command: %s", strconv.Quote(args[0]))
	}
}
