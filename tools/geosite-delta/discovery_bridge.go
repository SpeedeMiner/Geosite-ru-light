package main

import (
	"github.com/SpeedeMiner/Geosite-ru-light/internal/discovery"
)

func discoveryDeps() discovery.Deps { return discovery.Deps{Excluded: excludedDiscoveryPolicy} }
func discoverFeedsCommand(args []string) error {
	return discovery.DiscoverFeedsCommand(args, discoveryDeps())
}
func discoverCruxCommand(args []string) error {
	return discovery.DiscoverCruxCommand(args, discoveryDeps())
}
func discoverSanCommand(args []string) error {
	return discovery.DiscoverSanCommand(args, discoveryDeps())
}
func discoverDepsCommand(args []string) error {
	return discovery.DiscoverDepsCommand(args, discoveryDeps())
}
func discoverApkCommand(args []string) error {
	return discovery.DiscoverApkCommand(args, discoveryDeps())
}
func discoverIpLeaksCommand(args []string) error {
	return discovery.DiscoverIpLeaksCommand(args, discoveryDeps())
}
