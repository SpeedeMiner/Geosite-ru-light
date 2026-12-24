package lockcas

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Independent, credential-free readback. Only the exact reviewed lock and
// public Release CAS objects may be fetched; no upstream fallback or writes.
func verifyPublicRelease(lockPath, candidate string, download func(string, string, int64) error, out io.Writer) error {
	if candidate != "" && !lockedRevision.MatchString(candidate) {
		return fmt.Errorf("candidate must be an exact commit SHA")
	}
	work, err := os.MkdirTemp("", "release-cas-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if candidate != "" {
		lockPath = filepath.Join(work, "lock.json")
		url := "https://raw.githubusercontent.com/" + releaseCASRepo + "/" + candidate + "/data/geosite-inputs.lock.json"
		if err := download(url, lockPath, storeMaxManifest); err != nil {
			return err
		}
		info, err := os.Lstat(lockPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > storeMaxManifest {
			return fmt.Errorf("invalid candidate lock size")
		}
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}
	if err := restoreReviewedRelease(filepath.Join(work, "snapshot"), raw, download); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "RELEASE_CAS public readback verified lock_sha256=%s sources=%d\n", fingerprintSHA(raw), len(lock["sources"].([]any))+1)
	return err
}

func releaseVerifyCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-verify REVIEWED_LOCK CANDIDATE_OR_EMPTY")
	}
	return verifyPublicRelease(args[0], args[1], liveCurlLimit, os.Stdout)
}
