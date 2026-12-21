package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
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
	log, err := git("log", "--full-history", "--topo-order", "--format=COMMIT:%H %P", "--name-only", base, "--", prefix)
	if err != nil {
		return nil, err
	}
	commits := map[string]string{}
	safe := map[string]bool{}
	current := ""
	hasMerge := false
	for _, line := range strings.Split(string(log), "\n") {
		if strings.HasPrefix(line, "COMMIT:") {
			fields := strings.Fields(strings.TrimPrefix(line, "COMMIT:"))
			if len(fields) == 0 {
				return nil, fmt.Errorf("invalid commit")
			}
			current = fields[0]
			if len(fields) > 2 {
				hasMerge = true
			}
			if !promotionReceiptOID.MatchString(current) {
				return nil, fmt.Errorf("invalid commit")
			}
			continue
		}
		if line != "" {
			if current == "" {
				return nil, fmt.Errorf("missing commit")
			}
			if _, ok := commits[line]; !ok {
				commits[line] = current
				safe[line] = !hasMerge
			}
		}
	}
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
		if commits[path] == "" && !hasMerge {
			return nil, fmt.Errorf("missing receipt history: %s", path)
		}
		entries = append(entries, entry{path, fields[2]})
	}
	// Git history simplification is path-dependent at merges. A single log for
	// the directory may select a different commit than log -1 for one path.
	// Preserve the original semantics in that case, at the cost of extra calls.
	if hasMerge {
		for _, e := range entries {
			if safe[e.path] {
				continue
			}
			raw, err := git("log", "-1", "--format=%H", base, "--", e.path)
			if err != nil {
				return nil, err
			}
			sha := strings.TrimSpace(string(raw))
			if !promotionReceiptOID.MatchString(sha) {
				return nil, fmt.Errorf("missing receipt history: %s", e.path)
			}
			commits[e.path] = sha
		}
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
