package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// Resolve existing explicit inputs just as the compatibility CLI did. The
// batch still inventories regular files and rechecks them after measurement.
func attributionCLIPath(path string) (string, error) {
	if path == "" {
		path = "."
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(resolved)
}

func attributionAuditCommand(args []string) error {
	if len(args) < 5 {
		return fmt.Errorf("usage: attribution audit FILTER DELTA BASELINE MODE OUTPUT [--workers N] [--compare-sequential] [--no-reuse]")
	}
	c := attributionBatchConfig{Mode: args[3], Inputs: map[string]string{}}
	flags := flag.NewFlagSet("attribution audit", flag.ContinueOnError)
	flags.IntVar(&c.Workers, "workers", 2, "parallel workers (1..4)")
	flags.BoolVar(&c.CompareSequential, "compare-sequential", false, "compare with serial reference")
	noReuse := flags.Bool("no-reuse", false, "disable identical build reuse")
	if err := flags.Parse(args[5:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || c.Workers < 1 || c.Workers > 4 || (c.Mode != "locked" && c.Mode != "live") {
		return fmt.Errorf("invalid attribution mode, workers or arguments")
	}
	c.Reuse = !*noReuse
	inventory, err := configuredSources(os.LookupEnv)
	if err != nil {
		return err
	}
	for _, source := range inventory {
		path, err := attributionCLIPath(source.Output)
		if err != nil {
			return err
		}
		c.Inputs[source.Name] = path
	}
	for _, entry := range []struct {
		value string
		dest  *string
	}{
		{args[0], &c.Filter}, {args[1], &c.Delta}, {args[2], &c.Baseline},
		{"v2fly-corporate-extra-domains.txt", &c.V2fly},
	} {
		*entry.dest, err = attributionCLIPath(entry.value)
		if err != nil {
			return err
		}
	}
	for _, entry := range []struct {
		key  string
		dest *string
	}{
		{"CATEGORY_FILE", &c.Manifest}, {"HYDRA_APPEND_FILE", &c.Hydra},
		{"LOCAL_RU_INPUT_FILE", &c.Local}, {"LOCAL_BLOCK_INPUT_FILE", &c.Block},
		{"RU_APPROVED_MANIFEST", &c.Approved},
	} {
		value, ok := os.LookupEnv(entry.key)
		if !ok {
			return fmt.Errorf("missing attribution environment variable %s", entry.key)
		}
		*entry.dest, err = attributionCLIPath(value)
		if err != nil {
			return err
		}
	}
	return writeAttributionBatch(c, args[4])
}
