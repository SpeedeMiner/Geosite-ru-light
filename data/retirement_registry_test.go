package data

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestRetirementRegistry(t *testing.T) {
	if _, err := Embedded(); err != nil {
		t.Fatal(err)
	}
	h := "old.example.net"
	evidence := strings.Repeat("a", 64)
	identity := fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"excluded_on\":\"2026-12-01\",\"host\":\"%s\",\"rule\":\"full:%s\"}", evidence, h, h)
	hash := sha256.Sum256([]byte(identity))
	raw := fmt.Sprintf("{\"schema_version\":1,\"domains\":{\"%s\":{\"rule\":\"full:%s\",\"reason\":\"confirmed_parked\",\"status\":\"retired\",\"excluded_on\":\"2026-12-01\",\"next_review_on\":\"2026-12-15\",\"evidence_sha256\":\"%s\",\"operation_id\":\"%s\",\"original_sources\":[\"test\"],\"history\":[]}}}", h, h, evidence, hex.EncodeToString(hash[:]))
	if _, err := Parse([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	oid := hex.EncodeToString(hash[:])
	recoveryEvidence := strings.Repeat("c", 64)
	identity = fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"operation_id\":\"%s\",\"restored_on\":\"2026-12-15\"}", recoveryEvidence, oid)
	hash = sha256.Sum256([]byte(identity))
	event := fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"operation_id\":\"%s\",\"restored_on\":\"2026-12-15\",\"recovery_id\":\"%s\"}", recoveryEvidence, oid, hex.EncodeToString(hash[:]))
	recovered := strings.Replace(strings.Replace(raw, "\"status\":\"retired\"", "\"status\":\"restored\"", 1), "\"history\":[]", "\"history\":["+event+"]", 1)
	entries, err := Parse([]byte(recovered))
	if err != nil {
		t.Fatal(err)
	}
	if NewMatcher(entries).Match(h, false) != "" {
		t.Fatal("restored name still blocked")
	}
	var generations map[string]json.RawMessage
	if err := json.Unmarshal([]byte(recovered), &generations); err != nil {
		t.Fatal(err)
	}
	var old map[string]Entry
	if err := json.Unmarshal(generations["domains"], &old); err != nil {
		t.Fatal(err)
	}
	second := old[h]
	second.Status = "retired"
	second.Reason = "confirmed_service_closed"
	second.ExcludedOn = "2026-12-16"
	second.NextReviewOn = "2026-12-30"
	second.History = []json.RawMessage{}
	identity = fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"excluded_on\":\"%s\",\"host\":\"%s\",\"rule\":\"%s\"}", second.EvidenceSHA, second.ExcludedOn, h, second.Rule)
	secondHash := sha256.Sum256([]byte(identity))
	second.OperationID = hex.EncodeToString(secondHash[:])
	rawSecond, err := json.Marshal(registry{Schema: 1, Domains: map[string]Entry{h: second}, Completed: map[string][]Entry{h: {old[h]}}})
	if err != nil {
		t.Fatal(err)
	}
	entries, err = Parse(rawSecond)
	if err != nil {
		t.Fatal(err)
	}
	if NewMatcher(entries).Match(h, false) != h {
		t.Fatal("second generation not blocked")
	}
	if NewMatcher(entries).Match("api."+h, false) != "" {
		t.Fatal("exact closure blocked child")
	}
	sameDay := second
	sameDay.ExcludedOn = "2026-12-15"
	identity = fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"excluded_on\":\"%s\",\"host\":\"%s\",\"rule\":\"%s\"}", sameDay.EvidenceSHA, sameDay.ExcludedOn, h, sameDay.Rule)
	sameHash := sha256.Sum256([]byte(identity))
	sameDay.OperationID = hex.EncodeToString(sameHash[:])
	sameRaw, _ := json.Marshal(registry{Schema: 1, Domains: map[string]Entry{h: sameDay}, Completed: map[string][]Entry{h: {old[h]}}})
	if _, err := Parse(sameRaw); err == nil {
		t.Fatal("accepted retirement on restoration day")
	}
	// An unrestored previous generation is never a legal predecessor.
	oldEntry := old[h]
	oldEntry.Status = "retired"
	oldEntry.History = []json.RawMessage{}
	badSecond, _ := json.Marshal(registry{Schema: 1, Domains: map[string]Entry{h: second}, Completed: map[string][]Entry{h: {oldEntry}}})
	if _, err := Parse(badSecond); err == nil {
		t.Fatal("accepted overlapping active generations")
	}
	for _, bad := range []string{strings.Replace(recovered, "2026-12-15\",\"recovery_id", "2026-12-14\",\"recovery_id", 1), strings.Replace(recovered, hex.EncodeToString(hash[:]), strings.Repeat("d", 64), 1)} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatal("accepted forged recovery event")
		}
	}

	for _, bad := range []string{
		"{\"schema_version\":1,\"domains\":{},\"domains\":{}}",
		raw + "{}",
		strings.Replace(raw, "confirmed_parked", "generic_landing", 1),
		strings.Replace(raw, "2026-12-15", "2026-12-14", 1),
		strings.Replace(raw, "\"history\":[]", "\"history\":null", 1),
		strings.Replace(raw, "old.example.net", "old.example.ru", -1),
		strings.Replace(raw, "\"status\":\"retired\"", "\"status\":\"restored\"", 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted invalid registry %s", bad)
		}
	}
}
