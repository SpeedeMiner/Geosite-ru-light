package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVPNPlanRotation(t *testing.T) {
	var hosts []string
	published := rules{full: map[string]bool{}, roots: map[string]bool{}}
	for i := 0; i < 327; i++ {
		h := fmt.Sprintf("host%d.example.com", i)
		hosts = append(hosts, h)
		if i < 100 {
			published.full[h] = true
		} else {
			published.roots[h] = true
		}
	}
	anchor := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	seen := map[string]bool{}
	for day := 0; day < 9; day++ {
		rows, _, info, err := vpnRotation(strings.Join(hosts, "\n"), published, anchor.AddDate(0, 0, day))
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) < 20 || len(rows) > 40 || info.Partitions != 9 || info.Partition != day {
			t.Fatalf("bad partition: %+v", info)
		}
		for _, r := range rows {
			if seen[r.Host] || ((r.Type == "full") != published.full[r.Host]) {
				t.Fatalf("bad rotation: %+v", r)
			}
			seen[r.Host] = true
		}
	}
	if len(seen) != 327 {
		t.Fatal("rotation lost targets")
	}
	for _, snapshot := range []string{"example.ru", "bad.local", "host.example.net\nhost.example.net"} {
		if _, _, _, err := vpnRotation(snapshot, published, anchor); err == nil {
			t.Fatalf("accepted %q", snapshot)
		}
	}
	_, _, info, err := vpnRotation(strings.Join(hosts, "\n"), published, anchor.AddDate(0, 0, -1))
	if err != nil || info.Partition != 8 {
		t.Fatalf("pre-anchor: %+v %v", info, err)
	}
	delete(published.full, hosts[0])
	_, _, info, err = vpnRotation(strings.Join(hosts, "\n"), published, anchor)
	if err != nil || info.ActiveUnknown != 326 {
		t.Fatalf("missing published rule: %+v %v", info, err)
	}
}

func TestVPNPublishedRotationUsesCurrentRulesAndArchivesOnlySelected(t *testing.T) {
	published := rules{full: map[string]bool{}, roots: map[string]bool{}}
	for i := 0; i < 81; i++ {
		published.full[fmt.Sprintf("host%d.example.com", i)] = true
	}
	published.roots["new.example.net"] = true
	day := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		rows, archive, info, err := vpnRotation("", published, day.AddDate(0, 0, i))
		if err != nil || info.Partitions != 3 || len(rows) != len(archive) || len(rows) > vpnRotationMax {
			t.Fatalf("published rotation: %+v %v", info, err)
		}
		for _, row := range rows {
			seen[row.Host] = true
		}
	}
	if len(seen) != 82 || !seen["new.example.net"] {
		t.Fatalf("rotation omitted current rules: %d", len(seen))
	}
}

func TestVPNPublishedRotationDeduplicatesCompactRoots(t *testing.T) {
	published := rules{
		full: map[string]bool{
			"api.parent.example.net": true,
			"standalone.example.net": true,
		},
		roots: map[string]bool{
			"parent.example.net":     true,
			"sub.parent.example.net": true,
		},
	}
	day := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	_, archive, info, err := vpnRotation("", published, day)
	if err != nil {
		t.Fatal(err)
	}
	if info.SnapshotSize != 2 || len(archive) != 2 {
		t.Fatalf("expected deduplicated snapshot of 2, got size=%d archive=%v", info.SnapshotSize, archive)
	}
	if archive[0] != "parent.example.net" || archive[1] != "standalone.example.net" {
		t.Fatalf("unexpected deduplicated archive=%v", archive)
	}
}

func TestVPNPlanMembership(t *testing.T) {
	now := time.Date(2026, 12, 7, 1, 2, 3, 123456000, time.UTC)
	env := map[string]string{"GITHUB_EVENT_NAME": "pull_request"}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	report := "## RU — added effective rules (2)\n- `full:example.com`\n- `domain:ru`\n## RU — other\n"
	held, err := vpnHeldRoots("var reviewedWeeklyHeldRoots = map[string]bool{\n\"held.example.net\": true,\n}")
	if err != nil {
		t.Fatal(err)
	}
	unknown := []vpnTarget{vpnRow("api.example.net", "full", "weekly_unknown", "archived UNKNOWN rotation")}
	m, err := vpnMakePlan(report, held, unknown, nil, nil, "", nil, now, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Targets) != 3 || m.Targets[0] != unknown[0] || m.BatchCount != 1 || len(m.Skipped) != 1 {
		t.Fatalf("wrong membership %+v", m)
	}
	out := filepath.Join(t.TempDir(), "plan")
	if err = vpnWritePlan(out, m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil || !strings.Contains(string(raw), "api.example.net") {
		t.Fatalf("manifest %q %v", raw, err)
	}
	if _, err := os.Stat(filepath.Join(out, "batch-000.tsv")); !os.IsNotExist(err) {
		t.Fatalf("base plan unexpectedly contains a batch: %v", err)
	}
	if err = vpnWritePlan(out, m); err == nil {
		t.Fatal("overwrite")
	}
	pilot := 1
	m, err = vpnMakePlan(report, held, unknown, nil, nil, "", &pilot, now, lookup)
	if err != nil || len(m.Targets) != 1 || len(m.PilotOmitted) != 2 {
		t.Fatalf("pilot %+v %v", m, err)
	}
	env["GITHUB_EVENT_NAME"] = "schedule"
	if _, err = vpnMakePlan(report, held, unknown, nil, nil, "", &pilot, now, lookup); err == nil {
		t.Fatal("production pilot accepted")
	}
	for _, bad := range []string{"## RU — added effective rules (1)\n", "## RU — added effective rules (2)\n- `full:example.com`\n- `domain:example.com`\n"} {
		if _, err = vpnMakePlan(bad, nil, nil, nil, nil, "", nil, now, lookup); err == nil {
			t.Fatal("invalid delta accepted")
		}
	}
	var lines []string
	for i := 0; i < 193; i++ {
		lines = append(lines, fmt.Sprintf("- `full:h%03d.example.net`", i))
	}
	report = "## RU — added effective rules (193)\n" + strings.Join(lines, "\n")
	m, err = vpnMakePlan(report, nil, nil, nil, nil, "", nil, now, lookup)
	if err != nil || m.BatchCount != 10 || len(m.Targets) != 193 {
		t.Fatalf("matrix %+v %v", m, err)
	}
	m, err = vpnMakePlan(report, nil, unknown, []string{"h000.example.net", "api.example.net"}, nil, "2026-12-07", nil, now, lookup)
	if err != nil || len(m.Targets) != 160 || len(m.BaseCandidates) != 192 || m.Targets[0] != unknown[0] || m.BatchCount != 8 {
		t.Fatalf("daily %+v %v", m, err)
	}
	for _, r := range m.Targets {
		if r.Host == "h000.example.net" {
			t.Fatal("non-selected archive host reopened")
		}
	}
}

func TestResearchQueueEvidenceOnly(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, "audit.md")
	out := filepath.Join(dir, "queue.tsv")
	row := func(host, coverage, decision string) string {
		return fmt.Sprintf("| `%s` | %s | %s | src | warning | rationale |\n", host, coverage, decision)
	}
	raw := row("z.example.net", "uncovered_with_upstream_warning", "unreviewed") + row("b.example.net", "manual_review_uncovered", "unreviewed") + row("a.example.net", "manual_review_uncovered", "unreviewed") + row("x.ru", "manual_review_uncovered", "unreviewed") + row("sub.habr.com", "manual_review_uncovered", "unreviewed") + row("sub.xn--d1abkf4ap.fun", "manual_review_uncovered", "unreviewed") + row("held.example.net", "manual_review_uncovered", "hold")
	if err := os.WriteFile(report, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}
	if err := researchQueue(report, out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "a.example.net\tP1\t") || !strings.HasPrefix(lines[2], "b.example.net\tP1\t") || !strings.HasPrefix(lines[3], "z.example.net\tP2\t") {
		t.Fatalf("queue %s", data)
	}
	if err = os.WriteFile(report, []byte("| `bad.example.net` | missing |\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = researchQueue(report, out); err == nil {
		t.Fatal("malformed audit accepted")
	}
	if err = os.WriteFile(report, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err = researchQueue(report, out); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(out)
	if strings.Count(string(data), "\n") != 1 {
		t.Fatalf("empty queue %s", data)
	}
}
