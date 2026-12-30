package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// sourceLockReview compares a rebuilt source-lock candidate with the currently
// published DAT. Only additions beneath the protected Russian TLDs are emitted
// for automatic approval; other additions become research-only queue inputs.
func sourceLockReview(args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("usage: geosite-delta source-lock-review CURRENT.dat CANDIDATE.dat SAFE_RULES.txt EXTERNAL.jsonl")
	}
	current, err := decode(args[0])
	if err != nil {
		return err
	}
	candidate, err := decode(args[1])
	if err != nil {
		return err
	}
	oldRU, ok := current["RU"]
	if !ok {
		return fmt.Errorf("current DAT has no RU category")
	}
	newRU, ok := candidate["RU"]
	if !ok {
		return fmt.Errorf("candidate DAT has no RU category")
	}
	lost := differences(oldRU, newRU)
	added := differences(newRU, oldRU)
	var safe []string
	var external []map[string]string
	var unsupported []string
	for _, rule := range added {
		if strings.HasPrefix(rule, "domain:") || strings.HasPrefix(rule, "full:") {
			domain := strings.TrimPrefix(strings.TrimPrefix(rule, "domain:"), "full:")
			if protectedRUTLD(domain) {
				safe = append(safe, rule)
				continue
			}
			external = append(external, map[string]string{
				"domain":   domain,
				"source":   "source_lock_update",
				"evidence": "new effective RU rule observed in rebuilt candidate from data/geosite-inputs.lock.json; VPN verification required",
			})
		} else {
			unsupported = append(unsupported, rule)
		}
	}
	sort.Strings(safe)
	sort.Slice(external, func(i, j int) bool { return external[i]["domain"] < external[j]["domain"] })
	if err := os.WriteFile(args[2], []byte(strings.Join(safe, "\n")+func() string {
		if len(safe) > 0 {
			return "\n"
		}
		return ""
	}()), 0644); err != nil {
		return err
	}
	f, err := os.Create(args[3])
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, row := range external {
		if err := enc.Encode(row); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("SOURCE_LOCK_REVIEW lost=%d safe_ru=%d vpn_queue=%d\n", len(lost), len(safe), len(external))
	if len(lost) > 0 {
		return fmt.Errorf("candidate loses existing RU coverage: %s", strings.Join(lost, ", "))
	}
	if len(unsupported) > 0 {
		return fmt.Errorf("candidate has unsupported new RU rule types: %s", strings.Join(unsupported, ", "))
	}
	return nil
}

func protectedRUTLD(domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	return domain == "ru" || domain == "su" || domain == "xn--p1ai" ||
		strings.HasSuffix(domain, ".ru") || strings.HasSuffix(domain, ".su") ||
		strings.HasSuffix(domain, ".рф") || strings.HasSuffix(domain, ".xn--p1ai")
}
