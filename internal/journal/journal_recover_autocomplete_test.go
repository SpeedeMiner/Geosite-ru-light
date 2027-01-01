package journal

import (
	"testing"
)

func TestJournalRecoverScheduledAutoCompleteSingleCycle(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, _ := f.activateRecoveryFixture(metadata)
	base := JournalString(f.record["base_main"])
	target := JournalString(f.record["target_main"])

	f.mustGit("checkout", "--detach", base)
	f.orch.env = f.scheduledEnv(base)
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	snap := map[string]any{"release_id": metadata["id"], "release_commit": raw, "tag_commit": target}
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return snap, nil }
	f.orch.recoveryCheckFn = func(string, string, map[string]string) (map[string]any, error) {
		f.mustGit("push", "--force", "origin", target+":"+JournalRollingRef)
		return map[string]any{"origin_ready": true, "release_id": metadata["id"], "release_commit": raw, "tag_commit": target}, nil
	}
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 37}, nil
	}

	disp, err := f.orch.RecoverScheduledAutoComplete()
	if err != nil || disp != "delivery_verified" {
		t.Fatalf("expected single-cycle delivery_verified, got %q %v", disp, err)
	}
	if _, active, _ := f.orch.RemoteSHA(JournalActiveRef); active {
		t.Fatal("active ref should be cleared after auto-complete")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); !ok {
		t.Fatal("completed ref missing after auto-complete")
	}
	f.mustGit("checkout", "--detach", target)
	f.orch.env = f.scheduledEnv(target)
	disp, err = f.orch.RecoverScheduledAutoComplete()
	if err != nil || disp != "idle" {
		t.Fatalf("expected idle on second call, got %q %v", disp, err)
	}
}
