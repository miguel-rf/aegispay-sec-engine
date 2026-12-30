package ingest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestParseAllScannerFixtures(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	t.Run("TrivyJSONPreservesFixedVersionAndSkipsPassingMisconfig", func(t *testing.T) {
		findings, err := ParseTrivyJSON(filepath.Join(fixturesDir, "trivy_vuln_mix.json"))
		if err != nil {
			t.Fatalf("ParseTrivyJSON failed: %v", err)
		}
		if len(findings) != 9 {
			t.Fatalf("expected 9 vulnerabilities (passing misconfig skipped), got %d", len(findings))
		}
		var foundNet bool
		for _, f := range findings {
			if f.CanonicalID == "CVE-2023-39325" {
				foundNet = true
				if f.FixedVersion != "0.17.0" {
					t.Fatalf("expected structured FixedVersion=0.17.0, got %q", f.FixedVersion)
				}
				if f.Package != "golang.org/x/net" {
					t.Fatalf("expected package golang.org/x/net, got %q", f.Package)
				}
				if f.Reachability != model.ReachabilityUnknown {
					t.Fatalf("expected Trivy reachability UNKNOWN, got %s", f.Reachability)
				}
			}
		}
		if !foundNet {
			t.Fatal("expected CVE-2023-39325 in parsed Trivy findings")
		}
	})

	t.Run("GovulncheckSARIFSeparatesReachableErrorFromWarning", func(t *testing.T) {
		findings, err := ParseGovulncheckSARIF(filepath.Join(fixturesDir, "govulncheck_reachability.sarif"))
		if err != nil {
			t.Fatalf("ParseGovulncheckSARIF failed: %v", err)
		}
		if len(findings) != 6 {
			t.Fatalf("expected 6 govulncheck findings, got %d", len(findings))
		}
		byID := make(map[string]model.Finding, len(findings))
		for _, f := range findings {
			byID[f.CanonicalID] = f
		}
		if byID["GO-2023-2102"].Reachability != model.ReachabilityReachable {
			t.Fatalf("expected GO-2023-2102 REACHABLE, got %s", byID["GO-2023-2102"].Reachability)
		}
		if byID["GO-2023-2102"].CallStackSample == "" {
			t.Fatal("expected non-empty CallStackSample for GO-2023-2102")
		}
		if byID["GO-2024-9006"].Reachability != model.ReachabilityNotReachable {
			t.Fatalf("expected GO-2024-9006 NOT_REACHABLE, got %s", byID["GO-2024-9006"].Reachability)
		}
	})

	t.Run("SemgrepSARIFMapsSeveritiesAndLocations", func(t *testing.T) {
		findings, err := ParseSemgrepSARIF(filepath.Join(fixturesDir, "semgrep_sast.sarif"))
		if err != nil {
			t.Fatalf("ParseSemgrepSARIF failed: %v", err)
		}
		if len(findings) != 2 {
			t.Fatalf("expected 2 Semgrep findings, got %d", len(findings))
		}
		if findings[0].Category != model.CategorySAST || findings[1].Severity != model.SeverityHigh {
			t.Fatalf("unexpected Semgrep mapping: %+v", findings)
		}
	})

	t.Run("BetterleaksV2JSONEnvelopeRedactsAndClassifiesSecret", func(t *testing.T) {
		findings, err := ParseBetterleaksJSON(filepath.Join(fixturesDir, "betterleaks_v2_secret.json"))
		if err != nil {
			t.Fatalf("ParseBetterleaksJSON failed: %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("expected 1 secret finding, got %d", len(findings))
		}
		if findings[0].Category != model.CategorySecret || findings[0].Location != "config/leaked.env" || findings[0].StartLine != 3 {
			t.Fatalf("unexpected Betterleaks finding: %+v", findings[0])
		}
	})

	t.Run("BetterleaksV2EmptyFindingsPassesCleanly", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "clean.json")
		if err := os.WriteFile(tmp, []byte(`{"schema_version":"1","findings":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, err := ParseBetterleaksJSON(tmp)
		if err != nil {
			t.Fatalf("expected clean Betterleaks JSON to parse, got %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %d", len(findings))
		}
	})

	t.Run("MalformedFilesAndStrictManifestFailClosed", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(badFile, []byte(`{"unknown_field": true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseTrivyJSON(badFile); err == nil {
			t.Fatal("expected ParseTrivyJSON to reject invalid schema")
		}
		if _, err := ParseBetterleaksJSON(badFile); err == nil {
			t.Fatal("expected ParseBetterleaksJSON to reject invalid schema")
		}
		if _, err := ParseScannerManifest(badFile); err == nil {
			t.Fatal("expected ParseScannerManifest to reject unknown top-level field")
		}
	})
}
