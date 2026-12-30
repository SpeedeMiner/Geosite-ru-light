//go:build linux

package vpntunnel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestVPNMeasureSignalCancelsRun(t *testing.T) {
	if os.Getenv("VPN_MEASURE_SIGNAL_HELPER") == "1" {
		_, batch, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
		t.Setenv("UTLS_PROBE", "/mock/probe")
		t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes")
		caught := make(chan os.Signal, 1)
		signal.Notify(caught, syscall.SIGTERM)
		defer signal.Stop(caught)
		cancelled := false
		deps := testMeasureDeps(vpnMeasureDeps{requireNamespace: func() error { return nil }, now: time.Now,
			fetchCatalog: func(ctx context.Context) (string, error) {
				_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
				<-caught
				select {
				case <-ctx.Done():
					cancelled = true
				case <-time.After(500 * time.Millisecond):
				}
				return "", errors.New("stopped")
			}})
		_ = vpnMeasureRun([]string{batch, "unused", "unused", filepath.Join(t.TempDir(), "out")}, deps)
		if !cancelled {
			t.Fatal("SIGTERM did not cancel measurement context")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestVPNMeasureSignalCancelsRun$")
	cmd.Env = append(os.Environ(), "VPN_MEASURE_SIGNAL_HELPER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("signal helper: %v\n%s", err, out)
	}
}
