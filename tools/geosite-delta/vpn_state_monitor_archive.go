package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"time"
)

type vpnMonitorArchiveRequest struct {
	Host    string          `json:"host"`
	Row     vpnAdmissionRow `json:"row"`
	Entry   vpnAdmissionRow `json:"entry"`
	Applied vpnAdmissionRow `json:"applied"`
	Day     string          `json:"day"`
	Exists  bool            `json:"exists"`
}

// A new monitor generation can archive only a completed prior generation.
// The caller supplies the independently validated retirement registry entry.
func vpnMonitorArchive(r vpnMonitorArchiveRequest) (string, error) {
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil {
		return "", fmt.Errorf("invalid monitor archive day")
	}
	action := ""
	switch r.Row["quarantine_status"] {
	case "excluded":
		oid := journalString(r.Row["retirement_operation_id"])
		history := vpnAdmissionList(r.Entry["history"])
		if oid == "" || r.Entry["status"] != "restored" || r.Entry["operation_id"] != oid ||
			len(history) == 0 || r.Applied["host"] != r.Host ||
			!reflect.DeepEqual(r.Applied["recovery_event"], history[0]) {
			return "", nil
		}
		restored, err := time.Parse(vpnDayLayout, journalString(journalObject(history[0])["restored_on"]))
		if err != nil || !day.After(restored) {
			return "", nil
		}
		action = "retirement"
	case "promoted":
		if r.Row["rule_type"] != "full:" || !officialOID.MatchString(journalString(r.Row["applied_commit"])) {
			return "", nil
		}
		var applied time.Time
		var err error
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00"} {
			applied, err = time.Parse(layout, journalString(r.Row["applied_at"]))
			if err == nil {
				break
			}
		}
		if err != nil || day.Format(vpnDayLayout) <= applied.UTC().Format(vpnDayLayout) {
			return "", nil
		}
		action = "promotion"
	}
	if action != "" && r.Exists {
		return "", fmt.Errorf("duplicate archived %s", action)
	}
	return action, nil
}

func vpnMonitorArchiveCommand(raw []byte) error {
	var request vpnMonitorArchiveRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid monitor archive request")
	}
	action, err := vpnMonitorArchive(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(action)
}
