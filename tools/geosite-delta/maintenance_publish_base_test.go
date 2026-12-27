package main

import (
	"os"
	"strings"
	"testing"
)

func TestMaintenanceResolvePublishBase(t *testing.T) {
	workflowSHA := strings.Repeat("a", 40)
	overrideSHA := strings.Repeat("b", 40)
	ancestorCalls := 0
	ancestor := func(ancestor, descendant string) error {
		ancestorCalls++
		if ancestor != workflowSHA || descendant != overrideSHA {
			t.Fatalf("isAncestor(%q, %q) called with unexpected SHAs", ancestor, descendant)
		}
		return nil
	}

	tests := []struct {
		name        string
		workflowSHA string
		overrideSHA string
		isAncestor  func(string, string) error
		want        string
		wantError   bool
		calls       int
	}{
		{name: "empty override", workflowSHA: workflowSHA, want: workflowSHA},
		{name: "same override", workflowSHA: workflowSHA, overrideSHA: workflowSHA, want: workflowSHA},
		{name: "descendant override", workflowSHA: workflowSHA, overrideSHA: overrideSHA, isAncestor: ancestor, want: overrideSHA, calls: 1},
		{name: "not descendant", workflowSHA: workflowSHA, overrideSHA: overrideSHA, isAncestor: func(string, string) error {
			ancestorCalls++
			return os.ErrInvalid
		}, wantError: true, calls: 1},
		{name: "invalid workflow SHA", workflowSHA: "bad", wantError: true},
		{name: "invalid override SHA", workflowSHA: workflowSHA, overrideSHA: "bad", wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := ancestorCalls
			base, err := maintenanceResolvePublishBase(tt.workflowSHA, tt.overrideSHA, tt.isAncestor)
			if (err != nil) != tt.wantError {
				t.Fatalf("maintenanceResolvePublishBase() error = %v, wantError %v", err, tt.wantError)
			}
			if err == nil && base != tt.want {
				t.Fatalf("maintenanceResolvePublishBase() = %q, want %q", base, tt.want)
			}
			if got := ancestorCalls - before; got != tt.calls {
				t.Fatalf("isAncestor calls = %d, want %d", got, tt.calls)
			}
		})
	}
}

func TestMaintenanceDraftWorkflowContract(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/blank.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(workflow)
	checks := []string{
		"  auto-promotion:\n",
		"      main_sha: ${{ steps.plan_promotion.outputs.main_sha }}",
		"      - name: Plan and validate exact promotion\n        id: plan_promotion",
		`.publication == "verified"`,
		`test("^[0-9a-f]{40}$")`,
		`echo "main_sha=$main_sha" >> "$GITHUB_OUTPUT"`,
		"  maintenance-draft:\n",
		"    needs: [auto-promotion, maintenance-dossier]",
		"needs.auto-promotion.result == 'success'",
		"ref: ${{ needs.auto-promotion.outputs.main_sha || github.sha }}",
		"MAINTENANCE_BASE_SHA: ${{ needs.auto-promotion.outputs.main_sha || github.sha }}",
	}
	for _, check := range checks {
		if !strings.Contains(s, check) {
			t.Errorf("workflow is missing contract text %q", check)
		}
	}
}
