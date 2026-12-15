package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

type lockedPayload struct {
	Name, Output, URL, Repository, Revision, SHA256 string
	Size                                            int64
}

type lockedMaterializeConfig struct {
	Sources                              []lockedPayload
	Snapshot, Method, Report, ReportJSON string
}

var lockedOutput = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]+\.(dat|txt)$`)
var lockedRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

func lockedMaterialize(c lockedMaterializeConfig, download func(string, string, int64) error, probe func(string) int) error {
	names, outputs := map[string]bool{}, map[string]bool{}
	if len(c.Sources) == 0 || c.Report == "" {
		return fmt.Errorf("empty locked input configuration")
	}
	for _, s := range c.Sources {
		if !liveName.MatchString(s.Name) || !lockedOutput.MatchString(s.Output) || names[s.Name] || outputs[s.Output] || !liveRepo.MatchString(s.Repository) || !lockedRevision.MatchString(s.Revision) || !liveSHA.MatchString(s.SHA256) || s.Size <= 0 || s.Size > liveMaxBytes {
			return fmt.Errorf("invalid or duplicate locked input")
		}
		names[s.Name], outputs[s.Output] = true, true
	}
	if c.Method == "" {
		c.Method = "pinned_upstream"
		if c.Snapshot != "" {
			c.Method = "local_snapshot"
		}
	}
	if c.Method != "pinned_upstream" && c.Method != "local_snapshot" && c.Method != "durable_storage" {
		return fmt.Errorf("invalid locked fetch method")
	}
	stage, err := os.MkdirTemp(".", ".geosite-locked-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var mu sync.Mutex
	diagnostic := func(s lockedPayload, reason string) error {
		raw, err := json.Marshal(map[string]any{"schema": 1, "mode": "locked", "source": s.Name, "revision": s.Revision, "expected_digest": s.SHA256, "fetch_method": c.Method, "failure_reason": reason})
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Println("GEOSITE_INPUT_DIAGNOSTIC " + string(raw))
		if path := os.Getenv("GEOSITE_INPUT_DIAGNOSTICS"); path != "" {
			return liveAppend(path, string(raw)+"\n")
		}
		return nil
	}
	retrieve := func(s lockedPayload) error {
		dest := filepath.Join(stage, s.Output)
		if c.Snapshot != "" {
			source := filepath.Join(c.Snapshot, s.Output)
			info, err := os.Lstat(source)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("%s: missing snapshot payload", s.Name)
			}
			if info.Size() != s.Size {
				return fmt.Errorf("%s: snapshot size mismatch", s.Name)
			}
			if err := liveCopy(source, dest); err != nil {
				return err
			}
		} else if err := download(s.URL, dest, s.Size); err != nil {
			return err
		}
		info, err := os.Lstat(dest)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() != s.Size {
			return fmt.Errorf("%s: locked bytes mismatch", s.Name)
		}
		sha, err := liveHash(dest)
		if err != nil {
			return err
		}
		if sha != s.SHA256 {
			return fmt.Errorf("%s: locked bytes mismatch", s.Name)
		}
		return nil
	}
	errs := make([]error, len(c.Sources))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for i, s := range c.Sources {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			err := retrieve(s)
			reason := "verified"
			if err != nil {
				reason = liveFailureReason(err, s.Repository, probe)
			}
			if diagErr := diagnostic(s, reason); diagErr != nil {
				err = diagErr
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	for _, s := range c.Sources {
		if err := os.Rename(filepath.Join(stage, s.Output), s.Output); err != nil {
			return err
		}
	}
	return os.WriteFile(c.Report, []byte(c.ReportJSON), 0644)
}

func lockedMaterializeCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta locked-materialize < validated-config.json")
	}
	var c lockedMaterializeConfig
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil {
		return err
	}
	return lockedMaterialize(c, liveCurlLimit, livePublicStatus)
}
