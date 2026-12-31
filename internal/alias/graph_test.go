package alias

import (
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestDeduplicateMergesSameTargetAndPreservesRelatedKEV(t *testing.T) {
	trivyFinding := model.Finding{
		CanonicalID:      "CVE-2023-39325",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityHigh,
		Target:           "go.mod",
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
		Target:          "go.mod",
		Package:         "golang.org/x/net",
		Aliases:         []string{"CVE-2023-39325", "GHSA-4374-P667-P6C8"},
		Sources:         []string{"govulncheck"},
		Reachability:    model.ReachabilityReachable,
		CallStackSample: "cmd/api.main -> x/net/http2.ServeConn",
	}

	external := map[string]Entry{
		"GO-2023-2102": {
			Aliases: []string{"CVE-2023-39325", "GHSA-4374-P667-P6C8"},
			Related: []string{"CVE-2023-44487"},
		},
	}

	merged := Deduplicate([]model.Finding{trivyFinding, govulnFinding}, external)
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged finding across Trivy + govulncheck on same go.mod, got %d", len(merged))
	}
	got := merged[0]
	if got.CanonicalID != "CVE-2023-39325" || got.Reachability != model.ReachabilityReachable || got.FixedVersion != "0.17.0" {
		t.Fatalf("unexpected merged finding: %+v", got)
	}
	if len(got.RelatedIDs) != 1 || got.RelatedIDs[0] != "CVE-2023-44487" {
		t.Fatalf("expected RelatedIDs=[CVE-2023-44487], got %v", got.RelatedIDs)
	}
}

func TestDeduplicateDoesNotBleedRootNotReachableIntoSubmoduleOrDistinctVersions(t *testing.T) {
	rootGovuln := model.Finding{
		CanonicalID:  "GO-2026-33186",
		Aliases:      []string{"CVE-2026-33186"},
		Category:     model.CategoryVuln,
		Target:       "go.mod",
		Package:      "google.golang.org/grpc",
		Sources:      []string{"govulncheck"},
		Reachability: model.ReachabilityNotReachable,
	}
	submodTrivy := model.Finding{
		CanonicalID:      "CVE-2026-33186",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityCritical,
		Target:           "svc/go.mod",
		Package:          "google.golang.org/grpc",
		InstalledVersion: "1.60.0",
		FixedVersion:     "1.65.0",
		Sources:          []string{"trivy"},
		Reachability:     model.ReachabilityUnknown,
	}
	secondVerTrivy := model.Finding{
		CanonicalID:      "CVE-2026-33186",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityCritical,
		Target:           "svc/go.mod",
		Package:          "google.golang.org/grpc",
		InstalledVersion: "1.59.0",
		FixedVersion:     "1.65.0",
		Sources:          []string{"trivy"},
		Reachability:     model.ReachabilityUnknown,
	}

	merged := Deduplicate([]model.Finding{rootGovuln, submodTrivy, secondVerTrivy}, nil)
	if len(merged) != 3 {
		t.Fatalf("expected 3 separate findings (distinct target go.mod vs svc/go.mod and distinct installed versions), got %d: %+v", len(merged), merged)
	}
	for _, f := range merged {
		if f.Target == "svc/go.mod" && f.Reachability != model.ReachabilityUnknown {
			t.Fatalf("root go.mod NOT_REACHABLE bled into svc/go.mod: %+v", f)
		}
	}
}

// TestDeduplicatePreservesDistinctVersionsAcrossAllPermutationsWithVersionlessObservation covers ChatGPT 3.C:
// a version-less govulncheck observation on the same target must never transitively collapse two distinct
// installed versions (1.59.0 and 1.60.0), regardless of input ordering.
func TestDeduplicatePreservesDistinctVersionsAcrossAllPermutationsWithVersionlessObservation(t *testing.T) {
	v159 := model.Finding{
		CanonicalID:      "CVE-2026-33186",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityCritical,
		Target:           "svc/go.mod",
		Package:          "google.golang.org/grpc",
		InstalledVersion: "1.59.0",
		FixedVersion:     "1.65.0",
		Sources:          []string{"trivy"},
		Reachability:     model.ReachabilityUnknown,
	}
	v160 := model.Finding{
		CanonicalID:      "CVE-2026-33186",
		Category:         model.CategoryVuln,
		Severity:         model.SeverityCritical,
		Target:           "svc/go.mod",
		Package:          "google.golang.org/grpc",
		InstalledVersion: "1.60.0",
		FixedVersion:     "1.65.0",
		Sources:          []string{"trivy"},
		Reachability:     model.ReachabilityUnknown,
	}
	vless := model.Finding{
		CanonicalID:  "GO-2026-33186",
		Aliases:      []string{"CVE-2026-33186"},
		Category:     model.CategoryVuln,
		Target:       "svc/go.mod",
		Package:      "google.golang.org/grpc",
		Sources:      []string{"govulncheck"},
		Reachability: model.ReachabilityReachable,
	}

	perms := [][]model.Finding{
		{v159, v160, vless},
		{v159, vless, v160},
		{v160, v159, vless},
		{v160, vless, v159},
		{vless, v159, v160},
		{vless, v160, v159},
	}

	for idx, p := range perms {
		got := Deduplicate(p, nil)
		if len(got) != 3 {
			t.Fatalf("perm %d: expected 3 separate findings (1.59.0, 1.60.0, ambiguous versionless), got %d: %+v", idx, len(got), got)
		}
		versions := map[string]bool{}
		fps := map[string]bool{}
		for _, f := range got {
			versions[f.InstalledVersion] = true
			fps[f.Fingerprint] = true
		}
		if !versions["1.59.0"] || !versions["1.60.0"] || !versions[""] {
			t.Fatalf("perm %d: lost distinct version identity: %+v", idx, versions)
		}
		if len(fps) != 3 {
			t.Fatalf("perm %d: expected 3 distinct fingerprints across installations, got %d", idx, len(fps))
		}
	}
}
