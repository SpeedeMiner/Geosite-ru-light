package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type promotionReceiptFile struct {
	Path    string `json:"path"`
	Commit  string `json:"commit"`
	Content string `json:"content"`
}

var promotionReceiptOID = regexp.MustCompile(`^[0-9a-f]{40}$`)

func promotionReceiptList(base, prefix string) ([]promotionReceiptFile, error) {
	if base == "" || strings.HasPrefix(base, "-") || prefix == "" || strings.HasPrefix(prefix, "-") {
		return nil, fmt.Errorf("invalid base or prefix")
	}
	git := func(args ...string) ([]byte, error) {
		c := exec.Command("git", args...)
		b, e := c.Output()
		if e != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], e)
		}
		return b, nil
	}
	wanted := map[string]string{}
	tree, err := git("ls-tree", "-rz", "--full-tree", base, "--", prefix)
	if err != nil {
		return nil, err
	}
	type entry struct{ path, oid string }
	var entries []entry
	for _, row := range bytes.Split(tree, []byte{0}) {
		if len(row) == 0 {
			continue
		}
		parts := bytes.SplitN(row, []byte{'\t'}, 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid tree record")
		}
		fields := strings.Fields(string(parts[0]))
		if len(fields) != 3 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") || !promotionReceiptOID.MatchString(fields[2]) {
			return nil, fmt.Errorf("invalid receipt blob")
		}
		path := string(parts[1])
		wanted[path] = fields[0] + ":" + fields[2]
		entries = append(entries, entry{path, fields[2]})
	}
	// Full history with sparse output keeps even unchanged commits and
	// their original parents. Raw first-parent diffs suffice to
	// reconstruct each snapshot, including merges with empty diffs.
	log, err := git("log", "--full-history", "--sparse", "--reverse", "--topo-order", "--format=C%H %P", "--raw", "--root", "--diff-merges=first-parent", "--no-renames", "--no-abbrev", "--no-color", "--no-notes", "-z", base, "--", prefix)
	if err != nil {
		return nil, err
	}
	commits, err := receiptHistory(log, wanted)
	if err != nil {
		return nil, err
	}
	result := make([]promotionReceiptFile, 0, len(entries))
	if len(entries) == 0 {
		return result, nil
	}
	var input strings.Builder
	for _, e := range entries {
		input.WriteString(e.oid + "\n")
	}
	cmd := exec.Command("git", "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(input.String())
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	reader := bufio.NewReader(bytes.NewReader(output))
	for _, e := range entries {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != e.oid || fields[1] != "blob" {
			return nil, fmt.Errorf("invalid cat-file header")
		}
		n, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || n < 0 || n > 100*1024*1024 {
			return nil, fmt.Errorf("invalid receipt size")
		}
		b := make([]byte, n)
		if _, err = io.ReadFull(reader, b); err != nil {
			return nil, err
		}
		if c, err := reader.ReadByte(); err != nil || c != '\n' {
			return nil, fmt.Errorf("invalid cat-file delimiter")
		}
		if !utf8.Valid(b) {
			return nil, fmt.Errorf("receipt is not UTF-8: %s", e.path)
		}
		result = append(result, promotionReceiptFile{e.path, commits[e.path], string(b)})
	}
	if _, err = reader.ReadByte(); err != io.EOF {
		return nil, fmt.Errorf("unexpected cat-file output")
	}
	return result, nil
}
func promotionReceiptsCommand(args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return fmt.Errorf("usage: promotion-receipts list --base REF --prefix PATH")
	}
	flags := flag.NewFlagSet("promotion-receipts list", flag.ContinueOnError)
	base := flags.String("base", "", "base ref")
	prefix := flags.String("prefix", "", "receipt directory")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	rows, err := promotionReceiptList(*base, *prefix)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(rows)
}

// For a present file, log -1 follows the first TREESAME parent, or
// displays this commit if none matches. Carry both mode and object ID.
// Snapshots are immutable and shared until a relevant first-parent change.
func receiptHistory(log []byte, wanted map[string]string) (map[string]string, error) {
	type version struct{ key, commit string }
	type snapshot map[string]version
	history := map[string]snapshot{}
	var current snapshot
	records := bytes.Split(log, []byte{0})
	for len(records) > 0 {
		header := strings.Fields(string(records[0]))
		records = records[1:]
		if len(header) == 0 && len(records) == 0 {
			break
		}
		if len(header) == 0 || !strings.HasPrefix(header[0], "C") || !promotionReceiptOID.MatchString(header[0][1:]) {
			return nil, fmt.Errorf("invalid history header")
		}
		sha := header[0][1:]
		parents := header[1:]
		current = snapshot{}
		for i, parent := range parents {
			state, ok := history[parent]
			if !ok {
				return nil, fmt.Errorf("missing history parent %s", parent)
			}
			if i == 0 {
				current = state
			}
		}
		copied := false
		for len(records) > 0 && bytes.HasPrefix(bytes.TrimPrefix(records[0], []byte("\n")), []byte(":")) {
			fields := strings.Fields(string(records[0]))
			if len(records) < 2 || len(fields) != 5 || !promotionReceiptOID.MatchString(fields[3]) {
				return nil, fmt.Errorf("invalid raw diff")
			}
			path := string(records[1])
			records = records[2:]
			if _, ok := wanted[path]; !ok {
				continue
			}
			if !copied {
				current = maps.Clone(current)
				copied = true
			}
			if fields[4] == "D" {
				delete(current, path)
				continue
			}
			v := version{fields[1] + ":" + fields[3], sha}
			// The first parent differs by construction.
			for i := 1; i < len(parents); i++ {
				if prior := history[parents[i]][path]; prior.key == v.key {
					v = prior
					break
				}
			}
			current[path] = v
		}
		history[sha] = current
	}
	commits := map[string]string{}
	for path, key := range wanted {
		if current[path].key != key {
			return nil, fmt.Errorf("missing or inconsistent receipt history: %s", path)
		}
		commits[path] = current[path].commit
	}
	return commits, nil
}
