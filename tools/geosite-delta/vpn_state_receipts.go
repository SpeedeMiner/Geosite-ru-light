package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Receipt retention is diagnostic. Promotion and retirement still require
// independent proof validation in the caller.
type vpnReceiptRequest struct {
	Previous   vpnAdmissionRow `json:"previous"`
	Prior      vpnAdmissionRow `json:"prior"`
	Cycle      vpnAdmissionRow `json:"cycle"`
	Daily      bool            `json:"daily"`
	Continuous bool            `json:"continuous"`
	Day        string          `json:"day"`
	Published  bool            `json:"published"`
	Prohibited bool            `json:"prohibited"`
	Good       int             `json:"good"`
	Bad        int             `json:"bad"`
}

func vpnReceiptPatch(r vpnReceiptRequest) vpnAdmissionRow {
	out := vpnAdmissionRow{}
	history := vpnAdmissionList(r.Previous["prohibited_receipts"])
	if !r.Daily {
		history = vpnAdmissionList(r.Prior["prohibited_receipts"])
	} else if len(r.Prior) > 0 && r.Prior["cycle_key"] != r.Day {
		if v, ok := r.Prior["prohibited_receipts"]; ok {
			history = vpnAdmissionList(v)
		}
	}
	count := 0
	if r.Prohibited {
		if r.Continuous {
			if n, ok := vpnEvidenceInt(r.Previous["consecutive_prohibited_cycles"]); ok {
				count = int(n)
			}
		}
		count++
	}
	out["consecutive_prohibited_cycles"] = count
	appendReceipt := func(old []any, limit int) []any {
		result := append(append([]any{}, old...), r.Cycle)
		if len(result) > limit {
			result = result[len(result)-limit:]
		}
		return result
	}
	if len(history) > 0 || r.Prohibited {
		if r.Prohibited {
			out["prohibited_receipts"] = appendReceipt(history, 3)
		} else {
			out["prohibited_receipts"] = history
		}
	}
	if r.Good > 0 {
		var old []any
		if r.Continuous {
			old = vpnAdmissionList(r.Previous["success_receipts"])
		}
		out["success_receipts"] = appendReceipt(old, 2)
	} else if r.Bad == 0 && !r.Prohibited {
		out["last_cycle_evidence"] = r.Cycle
	}
	if r.Bad > 0 {
		var old []any
		if r.Continuous {
			old = vpnAdmissionList(r.Previous["failure_receipts"])
		}
		limit := 3
		if r.Daily && r.Published {
			limit = 4
		}
		out["failure_receipts"] = appendReceipt(old, limit)
	}
	return out
}

func vpnReceiptsCommand(raw []byte) error {
	var requests []vpnReceiptRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&requests); err != nil || d.Decode(new(any)) != io.EOF || requests == nil || len(requests) > 512 {
		return fmt.Errorf("invalid VPN receipt batch")
	}
	result := make([]vpnAdmissionRow, 0, len(requests))
	for _, r := range requests {
		if r.Cycle == nil || r.Good < 0 || r.Bad < 0 {
			return fmt.Errorf("invalid VPN receipt")
		}
		result = append(result, vpnReceiptPatch(r))
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
