package main

import (
	"testing"
	"time"
)

func TestAutoPromoManualWeekAllowedAcrossUTCMidnight(t *testing.T) {
	now := time.Date(2026, 5, 18, 0, 10, 0, 0, time.UTC)
	cases := []struct {
		name        string
		week        string
		manualFull  bool
		effective   bool
		wantAllowed bool
	}{
		{name: "current cycle", week: "2026-05-18", manualFull: true, effective: true, wantAllowed: true},
		{name: "previous cycle full apply at rollover", week: "2026-05-17", manualFull: true, effective: true, wantAllowed: true},
		{name: "previous cycle dry run", week: "2026-05-17", manualFull: true, effective: false},
		{name: "previous cycle not full run", week: "2026-05-17", manualFull: false, effective: true},
		{name: "older cycle", week: "2026-05-16", manualFull: true, effective: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := autoPromoManualWeekAllowed(tc.week, now, tc.manualFull, tc.effective); got != tc.wantAllowed {
				t.Fatalf("autoPromoManualWeekAllowed(%q) = %t, want %t", tc.week, got, tc.wantAllowed)
			}
		})
	}
}
