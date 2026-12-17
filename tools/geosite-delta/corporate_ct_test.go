package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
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

func TestCorporateCTTransport(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
		want string
	}{
		{200, `[]`, ""}, {429, "remote secret", "HTTP 429"}, {302, "remote secret", "HTTP 302"}, {200, `{}`, "invalid CT response"}, {200, `[] {}`, "invalid CT response"}, {200, strings.Repeat("a", ctMaxBytes+1), "incomplete or oversized CT response"}, {200, "\xff", "incomplete or oversized CT response"},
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
