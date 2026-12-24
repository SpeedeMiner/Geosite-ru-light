package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"time"
)

// Prepared State writes use datetime.isoformat() with UTC and at most
// microsecond precision. Accept that historical representation and UTC Z;
// reject malformed timestamps that Go's relaxed time parser can accept.
var journalAppliedStamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-]00:00)$`)

// Promotion receipt digests use canonical logical JSON without a newline,
// unlike the storage-envelope digest. Never hash compact State bytes here.
func JournalLogicalDigest(v any) (string, error) {
	raw, err := fingerprintJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func journalTransitionUsage(receipt, actual map[string]any) error {
	if receipt["blocked_by_cap"] != false {
		return fmt.Errorf("promotion cap blocks transaction")
	}
	usage := JournalObject(receipt["previous_cycle_usage"])
	if !JournalExactFields(usage, "promotions", "exclusions") {
		return fmt.Errorf("invalid previous cycle usage")
	}
	for _, key := range []string{"promotions", "exclusions"} {
		n, ok := usage[key].(json.Number)
		if !ok {
			return fmt.Errorf("invalid previous cycle usage")
		}
		v, err := n.Int64()
		if err != nil || v < 0 {
			return fmt.Errorf("invalid previous cycle usage")
		}
	}
	if !reflect.DeepEqual(usage, actual) {
		return fmt.Errorf("previous cycle usage mismatch")
	}
	return nil
}

// The caller independently validates logical State, parking/recovery evidence,
// immutable source policy and historical registry. This shared transformation
// is not an authorization to publish or update refs. Replay uses the timestamps
// from the target, never the current time or newly measured evidence.
func JournalReceiptTransition(q map[string]any) (any, error) {
	state, receipt := JournalObject(q["state"]), JournalObject(q["receipt"])
	domains, stamps := JournalObject(state["domains"]), JournalObject(q["stamps"])
	commit := JournalString(q["commit"])
	if domains == nil || receipt == nil || stamps == nil || !officialOID.MatchString(commit) {
		return nil, fmt.Errorf("invalid promotion transition request")
	}
	record, replay := JournalObject(q["record"]), q["record"] != nil
	if replay {
		if record == nil || record["target_main"] != commit {
			return nil, fmt.Errorf("invalid promotion transition record")
		}
		d, err := JournalLogicalDigest(state)
		if err != nil || receipt["state_sha256"] != d {
			return nil, fmt.Errorf("promotion source State digest mismatch")
		}
		if err := journalTransitionUsage(receipt, JournalObject(q["usage"])); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for _, spec := range []struct {
		key, status, ready, special, field string
		cap                                int64
	}{
		{"promotions", "promoted", "ready_for_promotion", "parking_recovery", "recovery_event", 50},
		{"exclusions", "excluded", "ready_for_unregistered_exclusion", "parking_retirement", "registry_entry", 20},
	} {
		ops, ok := receipt[spec.key].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid promotion operations")
		}
		if replay {
			used, _ := JournalObject(receipt["previous_cycle_usage"])[spec.key].(json.Number).Int64()
			if int64(len(ops)) > spec.cap || used > spec.cap-int64(len(ops)) {
				return nil, fmt.Errorf("promotion transaction cap exceeded")
			}
		}
		for _, v := range ops {
			op := JournalObject(v)
			if op == nil {
				return nil, fmt.Errorf("invalid promotion operation")
			}
			host := JournalString(op["host"])
			row := JournalObject(domains[host])
			if host == "" || seen[host] || row == nil {
				return nil, fmt.Errorf("duplicate or missing promotion source row")
			}
			seen[host] = true
			kind, hasKind := op["kind"]
			_, hasSpecial := op[spec.field]
			_, hasDecision := op["decision"]
			special := kind == spec.special
			if !special && (hasKind || hasSpecial || hasDecision) {
				return nil, fmt.Errorf("unrecognized or shadow-only %s operation", spec.key)
			}
			if replay && special && record["event"] != "schedule" {
				if spec.key == "promotions" {
					return nil, fmt.Errorf("recovery requires scheduled evidence")
				}
				return nil, fmt.Errorf("parking transaction requires scheduled evidence")
			}
			stamp := JournalString(stamps[host])
			if stamp == "" {
				return nil, fmt.Errorf("missing applied timestamp")
			}
			parsed, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || parsed.Year() < 1 || !journalAppliedStamp.MatchString(stamp) {
				return nil, fmt.Errorf("invalid applied timestamp")
			}
			if _, offset := parsed.Zone(); offset != 0 {
				return nil, fmt.Errorf("invalid applied timestamp")
			}
			digest, err := JournalLogicalDigest(row)
			ready := spec.ready
			if special && spec.key == "exclusions" {
				ready = "ready_for_parked_exclusion"
			}
			if special && spec.key == "promotions" {
				ready = "excluded"
			}
			if err != nil || op["state_row_sha256"] != digest || row["quarantine_status"] != ready {
				return nil, fmt.Errorf("promotion source row digest/status mismatch")
			}
			ruleType := JournalString(row["rule_type"])
			if spec.key == "promotions" {
				ruleType = "full:"
			}
			if (ruleType != "full:" && ruleType != "domain:") || op["rule"] != ruleType+host {
				return nil, fmt.Errorf("promotion operation rule mismatch")
			}
			if special && spec.key == "promotions" {
				id := JournalString(op["operation_id"])
				observations := JournalObject(state["recovery_observations"])
				obs := JournalObject(observations[host])
				applied := JournalObject(state["recovery_applied"])
				if applied == nil {
					if _, exists := state["recovery_applied"]; exists {
						return nil, fmt.Errorf("invalid recovery history")
					}
					applied = map[string]any{}
					state["recovery_applied"] = applied
				}
				_, exists := applied[id]
				d, e := JournalLogicalDigest(obs)
				if obs == nil || e != nil || !liveSHA.MatchString(id) || exists || row["retirement_operation_id"] != id || obs["operation_id"] != id || op["recovery_state_sha256"] != d {
					return nil, fmt.Errorf("missing current recovery proof")
				}
				applied[id] = map[string]any{"host": host, "rule": op["rule"], "operation_id": id, "recovery_event": op["recovery_event"], "observation": obs, "reasons": op["reasons"], "applied_commit": commit, "applied_at": stamp}
				delete(observations, host)
				continue
			}
			if special {
				id := JournalString(JournalObject(op["registry_entry"])["operation_id"])
				if !liveSHA.MatchString(id) {
					return nil, fmt.Errorf("invalid retirement operation identity")
				}
				row["parking_shadow_only"] = false
				row["retirement_operation_id"] = id
			}
			row["quarantine_status"] = spec.status
			row["applied_commit"] = commit
			row["applied_at"] = stamp
		}
	}
	if len(seen) != len(stamps) {
		return nil, fmt.Errorf("unexpected transition timestamp")
	}
	return state, nil
}
