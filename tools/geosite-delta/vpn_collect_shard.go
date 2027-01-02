package main

import ()

// Shard reconciliation operates on identities from independently validated
// records. It cannot turn an incomplete shard into evidence.
type vpnShardRecord struct {
	Host    string `json:"host"`
	ASN     string `json:"asn"`
	IP      string `json:"ip"`
	Receipt string `json:"receipt"`
}

type vpnShardRequest struct {
	Records         []vpnShardRecord `json:"records"`
	Hosts           []string         `json:"hosts"`
	Receipts        []string         `json:"receipts"`
	Strict          bool             `json:"strict"`
	StrictAll       bool             `json:"strict_all"`
	AllowSingleExit bool             `json:"allow_single_exit,omitempty"`
	HadErrors       bool             `json:"had_errors"`
}

type vpnShardResult struct {
	Accepted   []int    `json:"accepted"`
	Errors     []string `json:"errors"`
	Status     string   `json:"status"`
	QuorumMode string   `json:"quorum_mode,omitempty"`
}

func reconcileVPNShard(req vpnShardRequest) vpnShardResult {
	out := vpnShardResult{Accepted: []int{}, Errors: []string{}, Status: "complete"}
	exits, canaries := map[string]string{}, map[string]string{}
	addresses := map[string]string{}
	seen := map[string]map[string]bool{}
	for i, r := range req.Records {
		var problem string
		if req.Strict {
			if ip, ok := exits[r.ASN]; ok && ip != r.IP {
				problem = "ASN maps to different exit IPs within batch"
			} else if a, ok := addresses[r.IP]; ok && a != r.ASN {
				problem = "exit IP shared by distinct ASNs"
			} else if _, ok := exits[r.ASN]; !ok && len(exits) >= 2 {
				problem = "more than two exits in batch"
			} else if digest, ok := canaries[r.ASN]; ok && digest != r.Receipt {
				problem = "inconsistent canary receipt within exit"
			}
		}
		if problem == "" && seen[r.Host][r.ASN] {
			problem = "duplicate host/ASN observation"
		}
		if problem != "" {
			out.Errors = append(out.Errors, problem)
			continue
		}
		if seen[r.Host] == nil {
			seen[r.Host] = map[string]bool{}
		}
		seen[r.Host][r.ASN] = true
		out.Accepted = append(out.Accepted, i)
		if req.Strict {
			exits[r.ASN], addresses[r.IP], canaries[r.ASN] = r.IP, r.ASN, r.Receipt
		}
	}
	if !req.Strict {
		return out
	}
	usedReceipts := map[string]bool{}
	for _, digest := range canaries {
		usedReceipts[digest] = true
	}
	consistent := len(usedReceipts) == len(req.Receipts)
	for _, digest := range req.Receipts {
		consistent = consistent && usedReceipts[digest]
	}
	for _, host := range req.Hosts {
		if len(seen[host]) != len(exits) {
			consistent = false
		}
	}
	if !req.HadErrors && len(out.Errors) == 0 && len(exits) == 1 && consistent {
		if req.AllowSingleExit {
			out.Status, out.QuorumMode = "complete", "single_ru_asn"
			return out
		}
		if !req.StrictAll {
			out.Status, out.Accepted = "incomplete", []int{}
			return out
		}
	}
	if len(exits) != 2 || !consistent {
		out.Errors = append(out.Errors, "incomplete or inconsistent exit pair")
	}
	if req.HadErrors || len(out.Errors) > 0 {
		out.Status, out.Accepted = "invalid", []int{}
	} else if len(exits) == 2 && consistent {
		out.QuorumMode = "dual_ru_asn"
	}
	return out
}
