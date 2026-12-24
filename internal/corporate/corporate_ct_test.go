package corporate

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func ctFixture(t *testing.T, raw string) []any {
	t.Helper()
	var rows []any
	if err := ctDecode(strings.NewReader(raw), &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCorporateCTExactSAN(t *testing.T) {
	rows := ctFixture(t, `[{"name_value":"seed.example.com\napi.example.net\n*.wild.example.net\nbad.local\nБанк.example.net"},{"name_value":"*.seed.example.com\nnot-proven.example.net"}]`)
	want := []string{"api.example.net", "bad.local", "xn--80ab2al.example.net"}
	if got := ctParse(rows, "seed.example.com"); !reflect.DeepEqual(got, want) {
		t.Fatalf("names %v", got)
	}
	same, distinct := []string{"seed.example.co.uk"}, []string{"seed.example.co.uk", "candidate.example.net"}
	for i := range 60 {
		same = append(same, fmt.Sprintf("s%d.example.co.uk", i))
		distinct = append(distinct, fmt.Sprintf("*.tenant%d.co.uk", i))
	}
	if ctOversized(same) || !ctOversized(distinct) || ctOversized(distinct[:50]) {
		t.Fatal("incorrect co-tenancy bounds")
	}
	private := []string{}
	for i := range 51 {
		private = append(private, fmt.Sprintf("tenant%d.github.io", i))
	}
	if !ctOversized(private) {
		t.Fatal("private hosting suffix ignored")
	}
}

func TestCorporateCTCursor(t *testing.T) {
	names := []string{"seed.ru"}
	for i := range 125 {
		names = append(names, fmt.Sprintf("s%03d.example.net", i))
	}
	row := map[string]any{"id": json.Number("11"), "not_before": "2026-12-02T00:00:00", "name_value": strings.Join(names, "\n")}
	previous := map[string]any{"entry_id": json.Number("10")}
	first, cursor, err := ctIncremental([]any{row}, "seed.ru", previous, 100)
	if err != nil || len(first) != 100 || cursor["pending_id"] != int64(11) || cursor["entry_id"] != json.Number("10") {
		t.Fatalf("first %v %v %v", first, cursor, err)
	}
	// Re-read the actual durable JSON representation rather than Go internal types.
	raw, _ := json.Marshal(cursor)
	if err := ctDecode(strings.NewReader(string(raw)), &cursor); err != nil {
		t.Fatal(err)
	}
	second, done, err := ctIncremental([]any{row}, "seed.ru", cursor, 100)
	if err != nil || len(second) != 25 || done["entry_id"] != int64(11) || !reflect.DeepEqual(append(first, second...), names[1:]) {
		t.Fatalf("resume %v %v %v", second, done, err)
	}
	for label, rows := range map[string][]any{"missing": {}, "malformed": {row, map[string]any{"id": json.Number("12")}}, "conflict": {row, map[string]any{"id": json.Number("11"), "not_before": row["not_before"], "name_value": "seed.ru\nother.example.net"}}, "changed": {map[string]any{"id": json.Number("11"), "not_before": row["not_before"], "name_value": "seed.ru\nother.example.net"}}} {
		t.Run(label, func(t *testing.T) {
			if _, _, err := ctIncremental(rows, "seed.ru", cursor, 100); err == nil {
				t.Fatal("invalid page accepted")
			}
		})
	}
	if previous["entry_id"] != json.Number("10") || len(previous) != 1 {
		t.Fatal("mutated prior cursor")
	}
}

type ctRoundTrip func(*http.Request) (*http.Response, error)

func (f ctRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCorporateCTScheduleResumesPendingCursorAfterTransientFailure(t *testing.T) {
	rows := ctFixture(t, `[{"id":11,"not_before":"2026-12-02T00:00:00","name_value":"seed.ru\none.example.net\ntwo.example.net\nthree.example.net"}]`)
	serialize := func(t *testing.T, cursors map[string]map[string]any) map[string]map[string]any {
		t.Helper()
		raw, err := json.Marshal(cursors)
		if err != nil {
			t.Fatal(err)
		}
		var restored map[string]map[string]any
		if err := ctDecode(strings.NewReader(string(raw)), &restored); err != nil {
			t.Fatal(err)
		}
		return restored
	}
	input := ctScheduleInput{
		Seeds:       []string{"seed.ru"},
		Cursors:     map[string]map[string]any{"seed.ru": {"entry_id": json.Number("10")}},
		Incremental: true,
		Limit:       1,
		PageQuota:   2,
	}
	query := func(seed string) ([]any, error) {
		if seed != "seed.ru" {
			t.Fatalf("unexpected CT seed %q", seed)
		}
		return rows, nil
	}
	now := func() time.Time { return time.Unix(0, 0) }

	first, err := runCTSchedule(input, time.Minute, now, query)
	if err != nil || len(first.Pages) != 1 || !reflect.DeepEqual(first.Pages[0].Names, []string{"one.example.net", "three.example.net"}) {
		t.Fatalf("first page %v, err %v", first, err)
	}
	pending := serialize(t, first.Cursors)
	seedCursor := pending["seed.ru"]
	if seedCursor["entry_id"] != json.Number("10") || seedCursor["pending_id"] != json.Number("11") || seedCursor["pending_offset"] != json.Number("2") {
		t.Fatalf("incomplete pending cursor was not durably represented: %#v", seedCursor)
	}

	input.Cursors = pending
	failed, err := runCTSchedule(input, time.Minute, now, func(string) ([]any, error) {
		return nil, fmt.Errorf("HTTP 502")
	})
	if err != nil || len(failed.Pages) != 0 || len(failed.Warnings) != 1 || failed.Warnings[0].Error != "CT: HTTP 502" {
		t.Fatalf("transient failure %v, err %v", failed, err)
	}
	afterFailure := serialize(t, failed.Cursors)
	if !reflect.DeepEqual(afterFailure, pending) {
		t.Fatalf("transient failure changed durable pending cursor: before %#v after %#v", pending, afterFailure)
	}

	input.Cursors = afterFailure
	resumed, err := runCTSchedule(input, time.Minute, now, query)
	if err != nil || len(resumed.Warnings) != 0 || len(resumed.Pages) != 1 || !reflect.DeepEqual(resumed.Pages[0].Names, []string{"two.example.net"}) {
		t.Fatalf("resumed page %v, err %v", resumed, err)
	}
	completed := resumed.Cursors["seed.ru"]
	if completed["entry_id"] != int64(11) || completed["not_before"] != "2026-12-02T00:00:00" {
		t.Fatalf("completed cursor not committed: %#v", completed)
	}
	for _, key := range []string{"pending_id", "pending_offset", "pending_sha256"} {
		if _, exists := completed[key]; exists {
			t.Fatalf("completed cursor retained %s: %#v", key, completed)
		}
	}
}

func TestCorporateCTTransport(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
		want string
	}{
		{200, `[]`, ""}, {429, "remote secret", "HTTP 429"}, {302, "remote secret", "HTTP 302"}, {200, `{}`, "invalid CT response"}, {200, `[] {}`, "invalid CT response"}, {200, strings.Repeat("a", ctMaxBytes+1), "response too large"}, {200, "\xff", "invalid CT response encoding"},
	} {
		client := ctClient()
		client.Transport = ctRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Host != "crt.sh" || r.URL.Query().Get("q") != "seed.ru" || r.URL.Query().Get("output") != "json" {
				t.Fatal("unexpected query", r.URL)
			}
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Location": {"https://other.example.net"}}, Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: -1}, nil
		})
		_, err := ctQuery(client, "seed.ru")
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Fatalf("status %d: %v", tc.code, err)
		}
	}
	if _, err := ctQuery(ctClient(), "*.seed.ru"); err == nil {
		t.Fatal("wildcard query accepted")
	}
	c := ctClient()
	tr := c.Transport.(*http.Transport)
	if c.Timeout != 8*time.Second || tr.Proxy != nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unexpected transport guard")
	}
}

func TestCorporateCTSchedule(t *testing.T) {
	now := time.Unix(0, 0)
	clock := func() time.Time { return now }
	seeds := []string{"s5.ru", "s1.ru", "s0.ru", "s4.ru", "s3.ru", "s2.ru"}
	in := ctScheduleInput{Seeds: seeds, Limit: 6, PageQuota: 2, Incremental: true, Cursors: map[string]map[string]any{"s0.ru": {"entry_id": json.Number("10")}}}
	fail := func(string) ([]any, error) { return nil, fmt.Errorf("HTTP 503") }
	first, err := runCTSchedule(in, 100*time.Second, clock, fail)
	if err != nil || !reflect.DeepEqual(first.Attempted, []string{"s0.ru", "s1.ru", "s2.ru"}) || first.Cursor != "s2.ru" || len(first.Warnings) != 6 || first.Cursors["s0.ru"]["entry_id"] != json.Number("10") {
		t.Fatal(first, err)
	}
	in.Cursor = first.Cursor
	second, err := runCTSchedule(in, 100*time.Second, clock, fail)
	if err != nil || !reflect.DeepEqual(second.Attempted, []string{"s3.ru", "s4.ru", "s5.ru"}) {
		t.Fatal(second, err)
	}
	// Elapsed time leaves insufficient reserved wall time for the next request.
	in.Cursor = ""
	var slowMu sync.Mutex
	slow := func(seed string) ([]any, error) {
		slowMu.Lock()
		now = time.Unix(0, 0).Add(12 * time.Second)
		slowMu.Unlock()
		return []any{}, nil
	}
	result, err := runCTSchedule(in, 22*time.Second, clock, slow)
	if err != nil || !reflect.DeepEqual(result.Attempted, []string{"s0.ru", "s1.ru"}) || result.Cursor != "s1.ru" || len(result.Warnings) != 1 || result.Warnings[0].Error != "CT: budget exhausted" {
		t.Fatal(result, err)
	}
	// The scheduler starts at most two queries in one wave and waits for both.
	in.Seeds = []string{"s1.ru", "s2.ru"}
	in.Limit = 2
	in.Cursor = ""
	started := make(chan string, 2)
	release := make(chan struct{})
	var active, maximum int32
	parallel := func(seed string) ([]any, error) {
		n := atomic.AddInt32(&active, 1)
		for old := atomic.LoadInt32(&maximum); n > old && !atomic.CompareAndSwapInt32(&maximum, old, n); old = atomic.LoadInt32(&maximum) {
		}
		started <- seed
		<-release
		atomic.AddInt32(&active, -1)
		return []any{}, nil
	}
	type scheduleOutcome struct {
		result ctScheduleResult
		err    error
	}
	done := make(chan scheduleOutcome, 1)
	go func() {
		got, err := runCTSchedule(in, 22*time.Second, clock, parallel)
		done <- scheduleOutcome{got, err}
	}()
	startedOne, startedTwo := <-started, <-started
	close(release)
	outcome := <-done
	if outcome.err != nil || maximum != 2 || !reflect.DeepEqual(outcome.result.Attempted, []string{"s1.ru", "s2.ru"}) || startedOne == startedTwo {
		t.Fatal(outcome, startedOne, startedTwo, maximum)
	}

	// A successful query resets the breaker; a malformed page counts as failure.
	in.Seeds = seeds
	in.Limit = 6
	in.Cursor = ""
	in.Incremental = true
	in.Cursors = map[string]map[string]any{}
	mixed := func(seed string) ([]any, error) {
		if seed == "s2.ru" {
			return []any{}, nil
		}
		if seed == "s3.ru" {
			return []any{map[string]any{"id": json.Number("12")}}, nil
		}
		return fail(seed)
	}
	result, err = runCTSchedule(in, 100*time.Second, clock, mixed)
	if err != nil || len(result.Attempted) != 6 || len(result.Pages) != 1 || result.Pages[0].Seed != "s2.ru" || result.Cursors["s3.ru"] != nil {
		t.Fatal(result, err)
	}
}
