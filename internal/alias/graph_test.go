package alias

import (
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestDeduplicateMergesTrivyCVEAndGovulncheckGOIDPreservingRelatedKEV(t *testing.T) {
	trivyFinding := model.Finding{
		CanonicalID:      "CVE-2023-39325",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityHigh,
		Package:          "golang.org/x/net",
		InstalledVersion: "0.16.0",
		FixedVersion:     "0.17.0",
		Sources:          []string{"trivy"},
		Reachability:     model.ReachabilityUnknown,
	}
	govulnFinding := model.Finding{
		CanonicalID:     "GO-2023-2102",
		Category:        model.CategoryVuln,
		Severity:        model.SeverityUnknown,
		Package:         "golang.org/x/net",
		Aliases:         []string{"CVE-2023-39325", "GHSA-4374-p667-p6c8"},
		Sources:         []string{"govulncheck"},
		Reachability:    model.ReachabilityReachable,
		CallStackSample: "cmd/api.main -> x/net/http2.ServeConn",
	}

	external := map[string]Entry{
		"GO-2023-2102": {
			Aliases: []string{"CVE-2023-39325", "GHSA-4374-p667-p6c8"},
			Related: []string{"CVE-2023-44487"},
		},
	}

	merged := Deduplicate([]model.Finding{trivyFinding, govulnFinding}, external)
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged finding across Trivy + govulncheck, got %d: %+v", len(merged), merged)
	}

	got := merged[0]
	if got.CanonicalID != "CVE-2023-39325" {
		t.Fatalf("expected canonical CVE-2023-39325, got %s", got.CanonicalID)
	}
	if got.Reachability != model.ReachabilityReachable {
		t.Fatalf("expected merged reachability REACHABLE, got %s", got.Reachability)
	}
	if got.FixedVersion != "0.17.0" {
		t.Fatalf("expected preserved FixedVersion 0.17.0, got %q", got.FixedVersion)
	}
	if got.Severity != model.SeverityHigh {
		t.Fatalf("expected preserved Severity HIGH, got %s", got.Severity)
	}
	if len(got.Sources) != 2 {
		t.Fatalf("expected 2 merged sources [govulncheck trivy], got %v", got.Sources)
	}
	if len(got.RelatedIDs) != 1 || got.RelatedIDs[0] != "CVE-2023-44487" {
		t.Fatalf("expected RelatedIDs=[CVE-2023-44487] separate from exact aliases, got %v", got.RelatedIDs)
	}
	for _, a := range got.Aliases {
		if a == "CVE-2023-44487" {
			t.Fatal("related CVE-2023-44487 must NOT be merged as an exact alias of CVE-2023-39325")
		}
	}
}
