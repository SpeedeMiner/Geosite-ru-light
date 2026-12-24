package main

import (
	"context"
	"testing"
)

func TestProbeOperationCountsComplete(t *testing.T) {
	r := (engine{}).probe(context.Background(), "invalid")
	for _, key := range []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary", "cache_hits", "cache_lookups"} {
		if _, ok := r.OperationCounts[key]; !ok {
			t.Fatalf("missing operation count %q: %v", key, r.OperationCounts)
		}
	}
}
