package corporate

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

const ctScheduleQueries = 6
const ctScheduleBudget = 22 * time.Second
const ctScheduleReserve = 11 * time.Second
const ctScheduleParallelism = 2

type ctScheduleInput struct {
	Seeds         []string                  `json:"seeds"`
	Cursor        string                    `json:"cursor"`
	Cursors       map[string]map[string]any `json:"cursors"`
	Incremental   bool                      `json:"incremental"`
	Limit         int                       `json:"limit"`
	PageQuota     int                       `json:"page_quota"`
	BudgetSeconds float64                   `json:"budget_seconds"`
}
type ctSchedulePage struct {
	Seed  string   `json:"seed"`
	Names []string `json:"names"`
}
type ctScheduleWarning struct {
	Seed  string `json:"seed"`
	Error string `json:"error"`
}
type ctScheduleResult struct {
	Cursor    string                    `json:"cursor"`
	Cursors   map[string]map[string]any `json:"cursors"`
	Pages     []ctSchedulePage          `json:"pages"`
	Warnings  []ctScheduleWarning       `json:"warnings"`
	Attempted []string                  `json:"attempted"`
}

// Keyset rotation advances on an attempted query, never on an unattempted
// seed. Certificate watermarks advance only after a complete parsed page.
func rotateDiscoveryInventory(names []string, quota int, cursor string) ([]string, string) {
	set := map[string]bool{}
	for _, name := range names {
		set[name] = true
	}
	names = ctSorted(set)
	if len(names) == 0 || quota <= 0 {
		return []string{}, cursor
	}
	start := sort.Search(len(names), func(i int) bool { return names[i] > cursor }) % len(names)
	selected := make([]string, 0, min(quota, len(names)))
	for i := 0; i < min(quota, len(names)); i++ {
		selected = append(selected, names[(start+i)%len(names)])
	}
	return selected, selected[len(selected)-1]
}

func runCTSchedule(in ctScheduleInput, budget time.Duration, now func() time.Time, query func(string) ([]any, error)) (ctScheduleResult, error) {
	result := ctScheduleResult{Cursor: in.Cursor, Cursors: map[string]map[string]any{}, Pages: []ctSchedulePage{}, Warnings: []ctScheduleWarning{}, Attempted: []string{}}
	if in.Limit < 0 || in.Limit > ctScheduleQueries || in.PageQuota < 1 || in.PageQuota > ctMaxNames || len(in.Seeds) > 42 || budget < 0 {
		return result, fmt.Errorf("invalid CT scheduling bounds")
	}
	for _, seed := range in.Seeds {
		if !cursorValidSeed(seed) {
			return result, fmt.Errorf("invalid exact CT seed")
		}
	}
	for h, c := range in.Cursors {
		result.Cursors[h] = c
	}
	chosen, _ := rotateDiscoveryInventory(in.Seeds, in.Limit, in.Cursor)
	deadline := now().Add(budget)
	failures := 0
	for offset := 0; offset < len(chosen); {
		if failures >= 3 {
			for _, seed := range chosen[offset:] {
				result.Warnings = append(result.Warnings, ctScheduleWarning{seed, "CT: circuit open; live SAN fallback"})
			}
			break
		}
		if deadline.Sub(now()) < ctScheduleReserve {
			result.Warnings = append(result.Warnings, ctScheduleWarning{"daily-shard", "CT: budget exhausted"})
			break
		}

		// Run a small wave concurrently. Process every response in keyset order
		// below so warnings, cursor commits and circuit-breaker decisions remain
		// deterministic. If the breaker opens during a wave, only the already
		// in-flight peer can still complete; no further wave is started.
		batchSize := min(ctScheduleParallelism, len(chosen)-offset, 3-failures)
		seeds := chosen[offset : offset+batchSize]
		for _, seed := range seeds {
			result.Cursor = seed
			result.Attempted = append(result.Attempted, seed)
		}
		type response struct {
			rows []any
			err  error
		}
		responses := make([]response, batchSize)
		var workers sync.WaitGroup
		workers.Add(batchSize)
		for i, seed := range seeds {
			go func(i int, seed string) {
				defer workers.Done()
				responses[i].rows, responses[i].err = query(seed)
			}(i, seed)
		}
		workers.Wait()

		for i, seed := range seeds {
			rows, err := responses[i].rows, responses[i].err
			var names []string
			var cursor map[string]any
			if err == nil {
				if rows == nil {
					err = fmt.Errorf("invalid CT response")
				} else if in.Incremental {
					names, cursor, err = ctIncremental(rows, seed, result.Cursors[seed], in.PageQuota)
				} else {
					names = ctParse(rows, seed)
				}
			}
			if err != nil {
				failures++
				result.Warnings = append(result.Warnings, ctScheduleWarning{seed, "CT: " + err.Error()})
				continue
			}
			failures = 0
			if cursor != nil {
				result.Cursors[seed] = cursor
			}
			result.Pages = append(result.Pages, ctSchedulePage{seed, names})
		}
		offset += batchSize
	}
	return result, nil
}

func corporateCTScheduleCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: corporate-ct schedule|schedule-replay")
	}
	// Replay is explicitly offline and cannot fall back to the network. Used
	// only by the existing isolated cursor rehearsal and offline integration tests.
	var input struct {
		ctScheduleInput
		Fixtures map[string]struct {
			Rows  []any  `json:"rows"`
			Error string `json:"error"`
		} `json:"fixtures"`
	}
	if err := ctDecode(io.LimitReader(os.Stdin, 16*1024*1024+1), &input); err != nil {
		return err
	}
	if input.BudgetSeconds < 0 || input.BudgetSeconds > 360 {
		return fmt.Errorf("invalid CT schedule budget")
	}
	budget := time.Duration(input.BudgetSeconds * float64(time.Second))
	var now func() time.Time
	var query func(string) ([]any, error)
	switch args[0] {
	case "schedule":
		if input.Fixtures != nil || budget > ctScheduleBudget {
			return fmt.Errorf("invalid live CT schedule")
		}
		client := ctClient()
		defer client.CloseIdleConnections()
		now = time.Now
		query = func(seed string) ([]any, error) { return ctQuery(client, seed) }
	case "schedule-replay":
		if input.Fixtures == nil {
			return fmt.Errorf("missing offline CT fixtures")
		}
		now = func() time.Time { return time.Unix(0, 0) }
		query = func(seed string) ([]any, error) {
			row, ok := input.Fixtures[seed]
			if !ok {
				return nil, fmt.Errorf("missing offline CT fixture")
			}
			if row.Error != "" {
				return nil, fmt.Errorf("%s", row.Error)
			}
			return row.Rows, nil
		}
	default:
		return fmt.Errorf("unknown CT scheduling operation")
	}
	result, err := runCTSchedule(input.ctScheduleInput, budget, now, query)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
