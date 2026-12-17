package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const discoveryCursorName = "geosite_RU_discovery_state.json"
const discoveryCursorMax = 2 * 1024 * 1024

// Cursor files are advisory, not State. Reject duplicate keys at every depth
// before interpreting any cursor field, preserving unknown legacy fields.
func cursorJSON(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > discoveryCursorMax || !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid discovery cursor size or encoding")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 256 {
			return nil, fmt.Errorf("discovery cursor nesting exceeds limit")
		}
		t, e := d.Token()
		if e != nil {
			return nil, e
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				key, ok := k.(string)
				if !ok {
					return nil, fmt.Errorf("invalid cursor key")
				}
				if _, ok = m[key]; ok {
					return nil, fmt.Errorf("duplicate cursor key")
				}
				v, e := read(depth + 1)
				if e != nil {
					return nil, e
				}
				m[key] = v
			}
			_, e = d.Token()
			return m, e
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, e := read(depth + 1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			_, e = d.Token()
			return a, e
		default:
			return t, nil
		}
	}
	v, e := read(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, fmt.Errorf("invalid trailing cursor JSON")
	}
	m, ok := v.(map[string]any)
	if !ok || m["schema_version"] != json.Number("1") {
		return nil, fmt.Errorf("invalid discovery cursor schema")
	}
	for _, k := range []string{"ct_cursors", "documents", "ct_schedule"} {
		if v, ok := m[k]; ok {
			if _, ok = v.(map[string]any); !ok {
				return nil, fmt.Errorf("invalid discovery cursor map")
			}
		}
	}
	return m, nil
}

func cursorValidSeed(host string) bool {
	if !vpnValidHost(host) {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	switch last {
	case "invalid", "test", "example", "onion":
		return false
	}
	for _, b := range []string{"habr.com", "4pda.to", "stream.kick.com"} {
		if host == b || strings.HasSuffix(host, "."+b) {
			return false
		}
	}
	return true
}

func cursorSeeds(path string) (map[string]bool, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	out := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		p := strings.Split(line, "\t")
		if len(p) != 2 || strings.TrimSpace(p[0]) == "" {
			return nil, fmt.Errorf("invalid seed row %d", i+1)
		}
		host := ctNormalize(p[1])
		if !cursorValidSeed(host) || out[host] {
			return nil, fmt.Errorf("duplicate/invalid seed host at line %d", i+1)
		}
		out[host] = true
	}
	if len(out) == 0 || len(out) > 42 {
		return nil, fmt.Errorf("expected 1-42 curated seed hosts")
	}
	return out, nil
}

func cursorPrune(m map[string]any, seeds map[string]bool) error {
	if v, ok := m["inventory_cursor"]; ok {
		h, ok := v.(string)
		if !ok || (h != "" && !cursorValidSeed(h)) {
			return fmt.Errorf("invalid inventory cursor")
		}
	}
	schedule, _ := m["ct_schedule"].(map[string]any)
	for k, v := range schedule {
		h, ok := v.(string)
		if !ok || !cursorValidSeed(h) || !(k == "all" || (len(k) == 1 && k[0] >= '0' && k[0] <= '6')) {
			return fmt.Errorf("invalid CT scheduling cursor")
		}
	}
	cursors, _ := m["ct_cursors"].(map[string]any)
	kept := map[string]any{}
	for k, v := range cursors {
		c, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid CT watermark")
		}
		if id, ok := c["entry_id"]; ok {
			n, ok := ctInt(id)
			if !ok || n < 0 {
				return fmt.Errorf("invalid CT watermark")
			}
		}
		if seeds[k] {
			kept[k] = c
		}
	}
	docs, _ := m["documents"].(map[string]any)
	keptDocs := map[string]any{}
	for h := range seeds {
		for _, suffix := range []string{"/.well-known/assetlinks.json", "/manifest.json"} {
			k := h + suffix
			if v, ok := docs[k]; ok {
				keptDocs[k] = v
			}
		}
	}
	m["ct_cursors"] = kept
	m["documents"] = keptDocs
	return nil
}

func cursorWrite(path string, state map[string]any) error {
	raw, e := fingerprintJSON(state)
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	if e = os.MkdirAll(dir, 0755); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, filepath.Base(path)+".")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(append(raw, '\n'))
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func cursorRestore(archivePath, destination string) error {
	archive, z, e := openReviewedZIP(archivePath)
	if e != nil {
		return e
	}
	defer archive.Close()
	if len(z.File) != 1 {
		return fmt.Errorf("invalid discovery cursor artifact")
	}
	f := z.File[0]
	if f.Name != discoveryCursorName || f.UncompressedSize64 == 0 || f.UncompressedSize64 > discoveryCursorMax || !f.Mode().IsRegular() {
		return fmt.Errorf("invalid discovery cursor artifact")
	}
	r, e := f.Open()
	if e != nil {
		return e
	}
	defer r.Close()
	raw, e := io.ReadAll(io.LimitReader(r, discoveryCursorMax+1))
	if e != nil {
		return e
	}
	if uint64(len(raw)) != f.UncompressedSize64 {
		return fmt.Errorf("invalid discovery cursor artifact size")
	}
	state, e := cursorJSON(raw)
	if e != nil {
		return e
	}
	return cursorWrite(destination, state)
}

type cursorRun struct {
	ID      int64  `json:"id"`
	Attempt int64  `json:"run_attempt"`
	Head    string `json:"head_sha"`
}
type cursorJob struct {
	ID         int64  `json:"run_id"`
	Attempt    int64  `json:"run_attempt"`
	Head       string `json:"head_sha"`
	Name       string `json:"name"`
	Conclusion string `json:"conclusion"`
	Started    string `json:"started_at"`
	Completed  string `json:"completed_at"`
}

// Never use a successful legacy quarantine as a substitute for a failed or
// skipped reserve in the same attempt. A cursor may advance only after the
// research backlog was durably saved by the corresponding writer.
func cursorCommitted(run cursorRun, jobs []cursorJob, created string) bool {
	if run.ID <= 0 || run.Attempt <= 0 || run.Head == "" || created == "" {
		return false
	}
	var audit, reserve, legacy []cursorJob
	for _, j := range jobs {
		if j.ID != run.ID || j.Attempt != run.Attempt || j.Head != run.Head {
			continue
		}
		switch j.Name {
		case "corporate-audit":
			audit = append(audit, j)
		case "weekly-vpn-reserve":
			reserve = append(reserve, j)
		case "weekly-vpn-quarantine":
			legacy = append(legacy, j)
		}
	}
	if len(reserve) == 0 {
		reserve = legacy
	}
	return len(audit) == 1 && len(reserve) == 1 && audit[0].Conclusion == "success" && reserve[0].Conclusion == "success" && audit[0].Started != "" && audit[0].Completed != "" && audit[0].Started <= created && created <= audit[0].Completed
}

func discoveryCursorCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing discovery cursor operation")
	}
	switch args[0] {
	case "decode", "write", "prune":
		raw, e := io.ReadAll(io.LimitReader(os.Stdin, discoveryCursorMax+1))
		if e != nil {
			return e
		}
		m, e := cursorJSON(raw)
		if e != nil {
			return e
		}
		switch args[0] {
		case "write":
			if len(args) != 2 {
				return fmt.Errorf("expected destination")
			}
			return cursorWrite(args[1], m)
		case "prune":
			if len(args) != 2 {
				return fmt.Errorf("expected seed file")
			}
			seeds, e := cursorSeeds(args[1])
			if e != nil {
				return e
			}
			if e = cursorPrune(m, seeds); e != nil {
				return e
			}
		default:
			if len(args) != 1 {
				return fmt.Errorf("unexpected cursor arguments")
			}
		}
		return json.NewEncoder(os.Stdout).Encode(m)
	case "restore":
		if len(args) == 3 {
			return cursorRestore(args[1], args[2])
		}
	case "committed":
		if len(args) == 1 {
			var in struct {
				Run     cursorRun   `json:"run"`
				Jobs    []cursorJob `json:"jobs"`
				Created string      `json:"created"`
			}
			if err := ctDecode(os.Stdin, &in); err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(cursorCommitted(in.Run, in.Jobs, in.Created))
		}
		if len(args) == 4 {
			var run cursorRun
			var jobs struct {
				Jobs []cursorJob `json:"jobs"`
			}
			for _, item := range []struct {
				path string
				out  any
			}{{args[1], &run}, {args[2], &jobs}} {
				raw, e := os.ReadFile(item.path)
				if e != nil {
					return e
				}
				if e = json.Unmarshal(raw, item.out); e != nil {
					return e
				}
			}
			if cursorCommitted(run, jobs.Jobs, args[3]) {
				return nil
			}
			return fmt.Errorf("discovery cursor not committed")
		}
	}
	return fmt.Errorf("invalid discovery cursor arguments")
}
