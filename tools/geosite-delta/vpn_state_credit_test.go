package main

import "testing"

func TestCreditWindows(t *testing.T) {
	base := creditRequest{Host: "example.com", Source: "external_candidate", Rule: "full", Checked: "2026-12-09T12:00:00Z", Day: "2026-12-09", Run: "2", Daily: true, Values: []string{"ALIVE_RU"}, Prior: &creditCycle{Cycle: "2026-12-08", Checked: "2026-12-08T12:00:00Z", Source: "external_candidate", Rule: "full:", Good: 1}}
	tests := []struct {
		name             string
		modify           func(*creditRequest)
		skip, continuous bool
		good, bad        int
		verdict          string
	}{
		{"next day", func(r *creditRequest) {}, false, true, 2, 0, "ALIVE_RU"},
		{"short interval", func(r *creditRequest) { r.Checked = "2026-12-08T11:00:00Z"; r.Day = "2026-12-08" }, true, false, 0, 0, ""},
		{"less than twenty hours", func(r *creditRequest) { r.Checked = "2026-12-09T07:00:00Z" }, true, false, 0, 0, ""},
		{"same day replacement", func(r *creditRequest) {
			r.Prior.Cycle = r.Day
			r.Prior.Checked = "2026-12-09T10:00:00Z"
			r.Prior.Previous = &creditCycle{Cycle: "2026-12-08", Checked: "2026-12-08T12:00:00Z", Source: r.Source, Rule: "full:", Good: 1}
		}, false, true, 2, 0, "ALIVE_RU"},
		{"changed source", func(r *creditRequest) { r.Source = "corporate_audit" }, false, false, 1, 0, "ALIVE_RU"},
		{"failure", func(r *creditRequest) { r.Values = []string{"DEAD"} }, false, true, 0, 1, "DEAD"},
		{"conflict", func(r *creditRequest) { r.Values = []string{"ALIVE_RU", "PARKED"} }, false, true, 0, 0, "PARKED"},
		{"published interval", func(r *creditRequest) { r.Published = true; r.Prior.Published = true }, false, false, 1, 0, "ALIVE_RU"},
		{"published nine days", func(r *creditRequest) {
			r.Published = true
			r.Prior.Published = true
			r.Prior.Cycle = "2026-11-30"
			r.Prior.Checked = "2026-11-30T12:00:00Z"
		}, false, true, 2, 0, "ALIVE_RU"},
		{"published ten days", func(r *creditRequest) {
			r.Published = true
			r.Prior.Published = true
			r.Prior.Cycle = "2026-11-29"
			r.Prior.Checked = "2026-11-29T12:00:00Z"
		}, false, true, 2, 0, "ALIVE_RU"},
		{"weekly", func(r *creditRequest) {
			r.Daily = false
			r.Day = "2026-12-14"
			r.Checked = "2026-12-14T12:00:00Z"
			r.Prior.Week = "2026-12-07"
		}, false, true, 2, 0, "ALIVE_RU"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			p := *base.Prior
			r.Prior = &p
			tc.modify(&r)
			got, err := decideCredit(r)
			if err != nil || got.Skip != tc.skip || got.Continuous != tc.continuous || got.Good != tc.good || got.Bad != tc.bad || got.Verdict != tc.verdict {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

func TestCreditRejectsInvalidDate(t *testing.T) {
	_, err := decideCredit(creditRequest{Day: "2026-12-09", Checked: "2026-12-10T00:00:00Z", Daily: true})
	if err == nil {
		t.Fatal("accepted observation outside cycle")
	}
}

func TestCreditUsesBoundRotationPeriod(t *testing.T) {
	for _, tc := range []struct {
		prior      string
		continuous bool
	}{{"2026-11-27", false}, {"2026-11-28", true}, {"2026-11-30", true}, {"2026-12-01", false}} {
		r := creditRequest{Source: "unknown_rotation", Rule: "full", Published: true, Daily: true,
			Day: "2026-12-09", Checked: "2026-12-09T12:00:00Z", RotationDays: 10, Values: []string{"ALIVE_RU"},
			Prior: &creditCycle{Cycle: tc.prior, Checked: tc.prior + "T12:00:00Z", Source: "unknown_rotation", Rule: "full:", Good: 1}}
		got, err := decideCredit(r)
		if err != nil || got.Continuous != tc.continuous {
			t.Fatalf("prior %s: %+v %v", tc.prior, got, err)
		}
	}
}
