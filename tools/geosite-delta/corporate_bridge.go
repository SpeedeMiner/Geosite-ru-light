package main

import (
	"encoding/json"
	"net/netip"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/corporate"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
)

func corporateDeps() corporate.Deps {
	return corporate.Deps{
		ValidDomain:     validDiscoveryDomain,
		VPNValidHost:    vpnValidHost,
		CompactTarget:   compactDiscoveryTarget,
		ExcludedPolicy:  excludedDiscoveryPolicy,
		DiscoveryShared: discoveryShared,
		DiscoveryFields: discoveryFields,
		CursorValidSeed: cursorValidSeed,
		CursorJSON:      cursorJSON,
		CursorSeeds:     cursorSeeds,
		CursorPrune:     cursorPrune,
		CursorWrite:     cursorWrite,
		ProduceDiscoveryGraph: func(raw json.RawMessage) (json.RawMessage, error) {
			var in graphProducerInput
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			out, err := produceDiscoveryGraph(in)
			if err != nil {
				return nil, err
			}
			return json.Marshal(out)
		},
		Decode: formats.Decode,
		LoadReviewDecisions: func(path string) (map[string]string, error) {
			reviews, err := loadReviewDecisions(path)
			if err != nil {
				return nil, err
			}
			out := make(map[string]string, len(reviews))
			for host, review := range reviews {
				out[host] = review.status
			}
			return out, nil
		},
		Covered:                   formats.Covered,
		LoadMaintenanceExclusions: loadMaintenanceExclusions,
		LoadOfficialClassifier: func(rolling, reviews, root string) (func(string) string, error) {
			policy, err := loadOfficialPolicy(rolling, reviews, root)
			if err != nil {
				return nil, err
			}
			return officialLevel0(policy)
		},
		AtomicWriteFile: atomicWriteFile,
		OfficialBody:    officialBody,
		OfficialFailure: func(reason string) error { return officialFailure(reason) },
		CorporateIntake: func(raw json.RawMessage) (json.RawMessage, error) {
			var in corporateIntakeInput
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			out, err := corporateIntake(in)
			if err != nil {
				return nil, err
			}
			return json.Marshal(out)
		},
	}
}

func corporateCoreCommand(args []string) error {
	return corporate.CorporateCoreCommand(args, corporateDeps())
}
func corporateSourceCommand(args []string) error {
	return corporate.CorporateSourceCommand(args, corporateDeps())
}
func corporateCTCommand(args []string) error {
	return corporate.CorporateCTCommand(args, corporateDeps())
}
func corporateShodanCommand(args []string) error {
	return corporate.CorporateShodanCommand(args, corporateDeps())
}
func corporateDiscoverCommand(args []string) error {
	return corporate.CorporateDiscoverCommand(args, corporateDeps())
}
func corporateAuditReportCommand(args []string) error {
	return corporate.CorporateAuditReportCommand(args, corporateDeps())
}
func asnDiscoveryCommand(args []string) error {
	return corporate.ASNDiscoveryCommand(args, corporateDeps())
}
func corporateCTScheduleCommand(args []string) error {
	return corporate.CorporateCTScheduleCommand(args, corporateDeps())
}
func corporateObservationCommand(operation string) error {
	return corporate.CorporateObservationCommand(operation, corporateDeps())
}

type asnPrefix = corporate.ASNPrefix
type corporateCoreInventory = corporate.CorporateCoreInventory
type corporateCorePrefix = corporate.CorporateCorePrefix
type corporateCoreMatch = corporate.CorporateCoreMatch
type corporatePolicy = corporate.CorporatePolicy
type corpOpCounters = corporate.OpCounters

func verifyCorporateCoreReceipt(raw, policy, prefix []byte) (*corporateCoreInventory, error) {
	return corporate.VerifyCorporateCoreReceipt(raw, policy, prefix)
}
func matchCorporateCore(p corporatePolicy, rows []corporateCorePrefix, queries map[string][]string) (map[string]corporateCoreMatch, error) {
	return corporate.MatchCorporateCore(p, rows, queries)
}
func readASNInventory(policy, prefixes string) (map[string][2]string, []asnPrefix, error) {
	return corporate.ReadASNInventory(policy, prefixes)
}
func originFor(ip netip.Addr, prefixes []asnPrefix) asnPrefix {
	return corporate.OriginFor(ip, prefixes)
}
func asnDenylist(raw string) []string           { return corporate.ASNDenylist(raw) }
func asnDenied(host string, deny []string) bool { return corporate.ASNDenied(host, deny) }
func newCorpOpCounters() *corpOpCounters        { return corporate.NewOpCounters() }
func rotateDiscoveryInventory(names []string, quota int, cursor string) ([]string, string) {
	return corporate.RotateDiscoveryInventory(names, quota, cursor)
}
func ctSorted(set map[string]bool) []string { return corporate.CTSorted(set) }
func ctInt(v any) (int64, bool)             { return corporate.CTInt(v) }
func ctNormalize(s string) string           { return corporate.CTNormalize(s) }

var ctIDNA = corporate.CTIDNA

func sortedMapKeys(m map[string]bool) []string       { return corporate.SortedMapKeys(m) }
func corpLoadSeeds(path string) ([][2]string, error) { return corporate.LoadSeeds(path) }
