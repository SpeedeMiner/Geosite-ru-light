package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Reuse the same legacy evidence classification used by promotion planning.
func vpnLegacyBatchCommand(raw []byte) error {
	var q struct {
		Rows []struct {
			Row    map[string]any `json:"row"`
			Public []string       `json:"public_ips"`
		} `json:"rows"`
		Seeds   any `json:"seeds"`
		Traffic any `json:"traffic"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&q); err != nil || d.Decode(new(any)) != io.EOF || len(q.Rows) > 64 {
		return fmt.Errorf("invalid legacy State batch")
	}
	result := make([]map[string]any, 0, len(q.Rows))
	for _, r := range q.Rows {
		if r.Row == nil {
			return fmt.Errorf("invalid legacy State row")
		}
		result = append(result, journalLegacyRow(r.Row, vpnAdmissionSet(r.Public), q.Seeds, q.Traffic))
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
