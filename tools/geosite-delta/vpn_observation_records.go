package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
)

type vpnObservationRecordRequest struct {
	Targets      []vpnAdmissionRow `json:"targets"`
	Observations []vpnAdmissionRow `json:"observations"`
	Binding      vpnAdmissionRow   `json:"binding"`
	Identity     vpnAdmissionRow   `json:"identity"`
	ASN          int               `json:"asn"`
	Address      string            `json:"address"`
	Sources      any               `json:"sources"`
	Receipt      string            `json:"receipt"`
}

// Classify raw probe results and construct the producer envelope together.
// The collector independently verifies the receipt and all plan bindings.
func vpnObservationRecords(r vpnObservationRecordRequest, registry *parkingRegistry) (map[string]any, error) {
	ip, err := netip.ParseAddr(r.Address)
	if err != nil || !ip.Is4() || r.ASN <= 0 || !liveSHA.MatchString(r.Receipt) ||
		len(r.Targets) == 0 || len(r.Targets) > 128 || len(r.Targets) != len(r.Observations) {
		return nil, fmt.Errorf("invalid VPN observation batch")
	}
	bindingKeys := []string{"evidence_contract", "batch_index", "plan_sha256", "batch_sha256"}
	identityKeys := []string{"source_run", "source_sha", "source_attempt"}
	if len(r.Binding) != len(bindingKeys) || len(r.Identity) != len(identityKeys) {
		return nil, fmt.Errorf("invalid VPN observation identity")
	}
	for _, key := range bindingKeys {
		if _, ok := r.Binding[key]; !ok {
			return nil, fmt.Errorf("missing VPN observation binding")
		}
	}
	for _, key := range identityKeys {
		if _, ok := r.Identity[key]; !ok {
			return nil, fmt.Errorf("missing VPN observation identity")
		}
	}
	records := make([]vpnAdmissionRow, 0, len(r.Targets))
	seen := map[string]bool{}
	answered := 0
	for i, target := range r.Targets {
		host := vpnText(target, "host")
		obs := r.Observations[i]
		_, hasTime := obs["observed_at"]
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || seen[host] ||
			target["url"] != "https://"+host+"/" || obs["host"] != host || !hasTime {
			return nil, fmt.Errorf("invalid VPN observation partition")
		}
		seen[host] = true
		classified := vpnClassify(registry.annotate(vpnClassificationInput{Evidence: obs}))
		hop := vpnAdmissionLast(obs["hops"])
		status := hop["http"]
		var tls any
		if hop["tls_verified"] == true {
			tls = 0
		}
		ok := vpnAdmissionTruthy(status) && tls != nil
		if ok {
			answered++
		}
		state := classified.Verdict
		if state == "ALIVE_RU" {
			state = "available"
		}
		curl := -1
		if ok {
			curl = 0
		}
		record := vpnAdmissionRow{
			"host": host, "url": target["url"], "rule": target["rule"], "type": target["type"],
			"vpn_country": "RU", "vpn_asn": r.ASN, "vpn_exit_ip": r.Address, "asn_conflict": false,
			"verified_by_sources": r.Sources, "engine": "utls-chrome", "state": state,
			"http": status, "tls_verify_result": tls, "curl_exit": curl, "observed_at": obs["observed_at"],
			"http_method": "GET", "verdict": classified.Verdict, "reason": classified.Reason,
			"reason_code": classified.Code, "tls_trust_store": hop["tls_trust_store"], "evidence": obs,
			"exit_receipt_sha256": r.Receipt,
		}
		for k, v := range r.Identity {
			record[k] = v
		}
		for k, v := range r.Binding {
			record[k] = v
		}
		records = append(records, record)
	}
	return map[string]any{"records": records, "answered": answered}, nil
}

func vpnObservationRecordsCommand(path string) error {
	registry, err := readParkingRegistry(path)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, (16<<20)+1))
	if err != nil || len(raw) > 16<<20 {
		return fmt.Errorf("invalid VPN observation input size")
	}
	var request vpnObservationRecordRequest
	if err := ctDecode(bytes.NewReader(raw), &request); err != nil {
		return err
	}
	result, err := vpnObservationRecords(request, registry)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
