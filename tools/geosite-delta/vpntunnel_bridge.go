package main

import (
	"fmt"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/vpntunnel"
)

type vpnPrescreenRequest = vpntunnel.PrescreenRequest

var vpnPrescreenFields = vpntunnel.PrescreenFields()

func vpnParseProbeResults(raw string, names []string) (map[string]map[string]any, map[string]any, error) {
	return vpntunnel.ParseProbeResults(raw, names)
}

func vpnBudgetCommand(raw []byte) error { return vpntunnel.BudgetCommand(raw) }
func vpnPoolCommand(raw []byte) error   { return vpntunnel.PoolCommand(raw) }
func vpnPrescreen(r vpnPrescreenRequest) ([]vpntunnel.PrescreenObservation, error) {
	return vpntunnel.Prescreen(r, vpntunnel.RuntimeDeps{ValidHost: vpnValidHost, CompactTarget: compactDiscoveryTarget})
}
func vpnRequireDNSProbe(disabled bool, targets []vpnAdmissionRow, probe string) error {
	return vpntunnel.RequireDNSProbe(disabled, targets, probe)
}
func vpnDNSPrefilter(targets []vpnAdmissionRow, binary string) ([]vpnAdmissionRow, map[string]string, error) {
	return vpntunnel.DNSPrefilter(targets, binary)
}

func vpnReceiptEvaluate(registry *parkingRegistry, raw map[string]any) (map[string]any, error) {
	if registry == nil || len(raw) != len(vpnCanaryHosts) {
		return nil, fmt.Errorf("incomplete raw canary partition")
	}
	controls := make(map[string]vpnClassificationInput, len(vpnCanaryHosts))
	for _, host := range vpnCanaryHosts {
		obs, ok := raw[host].(map[string]any)
		if !ok || obs["host"] != host {
			return nil, fmt.Errorf("incomplete raw canary partition")
		}
		controls[host] = registry.annotate(vpnClassificationInput{Evidence: obs})
	}
	return vpnCanaryEvaluate(controls), nil
}

func vpnReceiptRead(path string, registry *parkingRegistry) (string, map[string]any, error) {
	return vpntunnel.ReceiptRead(path, func(raw map[string]any) (map[string]any, error) {
		return vpnReceiptEvaluate(registry, raw)
	})
}

func vpnReceiptCommand(args []string) error {
	return vpntunnel.ReceiptCommand(args, func(path string) (func(map[string]any) (map[string]any, error), error) {
		registry, err := readParkingRegistry(path)
		if err != nil {
			return nil, err
		}
		return func(raw map[string]any) (map[string]any, error) { return vpnReceiptEvaluate(registry, raw) }, nil
	})
}

func vpnMeasureRun(args []string) error {
	return vpntunnel.MeasureRun(args, vpnMeasureRuntimeDeps())
}

func vpnReadTunnelEvidencePlan(dir string, current bool) (vpntunnel.EvidencePlan, error) {
	plan, err := vpnReadEvidencePlan(dir, current)
	if err != nil {
		return vpntunnel.EvidencePlan{}, err
	}
	out := vpntunnel.EvidencePlan{SHA: plan.SHA, Batches: make([]vpntunnel.EvidenceBatch, 0, len(plan.Batches))}
	for _, batch := range plan.Batches {
		b := vpntunnel.EvidenceBatch{Rows: make([]vpntunnel.MeasureTarget, 0, len(batch.Rows)), Binding: vpntunnel.EvidenceBinding{
			Version: batch.Binding.Version, Batch: batch.Binding.Batch, PlanSHA: batch.Binding.PlanSHA, BatchSHA: batch.Binding.BatchSHA,
		}}
		for _, row := range batch.Rows {
			b.Rows = append(b.Rows, vpntunnel.MeasureTarget{Host: row.Host, URL: row.URL, Rule: row.Rule, Type: row.Type})
		}
		out.Batches = append(out.Batches, b)
	}
	return out, nil
}

func vpnMeasureRuntimeDeps() vpntunnel.MeasureDeps {
	deps := vpntunnel.DefaultMeasureDeps()
	deps.Runtime.ValidHost = vpnValidHost
	deps.Runtime.CompactTarget = compactDiscoveryTarget
	deps.Runtime.CanaryHosts = append([]string(nil), vpnCanaryHosts...)
	deps.ReadEvidencePlan = vpnReadTunnelEvidencePlan
	deps.EvaluateCanary = func(raw map[string]any) (map[string]any, error) {
		registry, err := readParkingRegistry("data/parking-fingerprints.json")
		if err != nil {
			return nil, err
		}
		return vpnReceiptEvaluate(registry, raw)
	}
	deps.BuildObservationRecords = func(input map[string]any) (map[string]any, error) {
		rows := func(key string) []vpnAdmissionRow {
			values, _ := input[key].([]map[string]any)
			out := make([]vpnAdmissionRow, len(values))
			for i, value := range values {
				out[i] = value
			}
			return out
		}
		binding, _ := input["binding"].(map[string]any)
		identity, _ := input["identity"].(map[string]any)
		asn, _ := input["asn"].(int)
		address, _ := input["address"].(string)
		sources := input["sources"]
		receipt, _ := input["receipt"].(string)
		registry, err := readParkingRegistry("data/parking-fingerprints.json")
		if err != nil {
			return nil, err
		}
		return vpnObservationRecords(vpnObservationRecordRequest{Targets: rows("targets"), Observations: rows("observations"), Binding: binding, Identity: identity, ASN: asn, Address: address, Sources: sources, Receipt: receipt}, registry)
	}
	return deps
}
