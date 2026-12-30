package ingest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestParseAllScannerFixturesAndHardening(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	t.Run("TrivyJSONPreservesFixedVersionTargetAndDeterministicCVSSv3OverV2", func(t *testing.T) {
		findings, err := ParseTrivyJSON(filepath.Join(fixturesDir, "trivy_vuln_mix.json"))
		if err != nil {
			t.Fatalf("ParseTrivyJSON failed: %v", err)
		}
		if len(findings) != 9 {
			t.Fatalf("expected 9 vulnerabilities (passing misconfig skipped), got %d", len(findings))
		}
		for _, f := range findings {
			if f.CanonicalID == "CVE-2023-39325" {
				if f.FixedVersion != "0.17.0" || f.Target != "go.mod" || f.Package != "golang.org/x/net" {
					t.Fatalf("unexpected CVE-2023-39325 fields: %+v", f)
				}
			}
		}

		// Deterministic CVSS v3-over-v2 priority independent of map order.
		score := pickDeterministicCVSS(map[string]trivyCVSSVectorSet{
			"nvd":    {V2Score: 9.5, V3Score: 0},
			"redhat": {V2Score: 5.0, V3Score: 7.5},
		})
		if score != 7.5 {
			t.Fatalf("expected V3Score 7.5 to take deterministic precedence over V2Score 9.5, got %.1f", score)
		}
	})

	t.Run("GovulncheckSARIFPreservesGHSAWithoutOSVAndReadsTags", func(t *testing.T) {
		findings, err := ParseGovulncheckSARIF(filepath.Join(fixturesDir, "govulncheck_reachability.sarif"))
		if err != nil {
			t.Fatalf("ParseGovulncheckSARIF failed: %v", err)
		}
		if len(findings) != 6 {
			t.Fatalf("expected 6 govulncheck findings, got %d", len(findings))
		}
		var foundGHSA bool
		for _, f := range findings {
			if f.CanonicalID == "GO-2023-2102" {
				for _, a := range f.Aliases {
					if a == "GHSA-4374-P667-P6C8" {
						foundGHSA = true
					}
				}
			}
		}
		if !foundGHSA {
			t.Fatal("expected GHSA-4374-P667-P6C8 to be extracted directly from govulncheck SARIF without OSV")
		}

		// Also verify real govulncheck SARIF layout where aliases live in rule.properties.tags.
		realLayout := filepath.Join(t.TempDir(), "real-govuln.sarif")
		sarifBody := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"govulncheck","rules":[{"id":"GO-2026-0001","shortDescription":{"text":"stdlib net/http vuln"},"properties":{"tags":["CVE-2026-78669","GHSA-mh63-6h87-95cp"]}}]}},"results":[{"ruleId":"GO-2026-0001","level":"error","message":{"text":"vulnerable symbol called"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go.mod"},"region":{"startLine":1}}}]}]}]}`
		if err := os.WriteFile(realLayout, []byte(sarifBody), 0o600); err != nil {
			t.Fatal(err)
		}
		realFindings, err := ParseGovulncheckSARIF(realLayout)
		if err != nil {
			t.Fatalf("ParseGovulncheckSARIF real layout: %v", err)
		}
		if len(realFindings) != 1 || realFindings[0].Reachability != model.ReachabilityReachable || realFindings[0].Target != "go.mod" {
			t.Fatalf("unexpected real govulncheck parse: %+v", realFindings)
		}
		if len(realFindings[0].Aliases) != 2 {
			t.Fatalf("expected 2 aliases [CVE-2026-78669 GHSA-MH63-6H87-95CP], got %v", realFindings[0].Aliases)
		}
	})

	t.Run("SemgrepSARIFNormalizesContainerPathsChecksExecutionSuccessfulAndStableFingerprint", func(t *testing.T) {
		tmpDir := t.TempDir()
		s1 := filepath.Join(tmpDir, "s1.sarif")
		s2 := filepath.Join(tmpDir, "s2.sarif")
		failed := filepath.Join(tmpDir, "failed.sarif")

		_ = os.WriteFile(s1, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[{"id":"r1","properties":{"severity":"HIGH"}}]}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"r1","level":"error","message":{"text":"sqli"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/internal/db.go"},"region":{"startLine":10,"snippet":{"text":"db.Query(ctx, q)"}}}}]}]}]}`), 0o600)
		_ = os.WriteFile(s2, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[{"id":"r1","properties":{"severity":"HIGH"}}]}},"invocations":[{"executionSuccessful":true}],"results":[{"ruleId":"r1","level":"error","message":{"text":"sqli"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"internal/db.go"},"region":{"startLine":42,"snippet":{"text":"db.Query(ctx,   q)"}}}}]}]}]}`), 0o600)
		_ = os.WriteFile(failed, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep","rules":[]}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`), 0o600)

		f1, err := ParseSemgrepSARIF(s1)
		if err != nil {
			t.Fatalf("s1 failed: %v", err)
		}
		f2, err := ParseSemgrepSARIF(s2)
		if err != nil {
			t.Fatalf("s2 failed: %v", err)
		}
		if f1[0].Location != "internal/db.go" {
			t.Fatalf("expected stripped /src/ prefix -> internal/db.go, got %q", f1[0].Location)
		}
		if f1[0].Fingerprint != f2[0].Fingerprint {
			t.Fatalf("expected line-independent SAST fingerprint for identical snippet, got %s vs %s", f1[0].Fingerprint, f2[0].Fingerprint)
		}
		if _, err := ParseSemgrepSARIF(failed); err == nil {
			t.Fatal("expected Semgrep executionSuccessful=false to fail closed")
		}
	})

	t.Run("BetterleaksSchemaVersionAndStrictManifestValidation", func(t *testing.T) {
		tmpDir := t.TempDir()
		badBL := filepath.Join(tmpDir, "bl-v2.json")
		_ = os.WriteFile(badBL, []byte(`{"schema_version":"2","findings":[]}`), 0o600)
		if _, err := ParseBetterleaksJSON(badBL); err == nil {
			t.Fatal("expected unknown Betterleaks schema_version=2 to fail closed")
		}

		badTrivy := filepath.Join(tmpDir, "trivy-no-results.json")
		_ = os.WriteFile(badTrivy, []byte(`{"SchemaVersion":2,"ArtifactName":"."}`), 0o600)
		if _, err := ParseTrivyJSON(badTrivy); err == nil {
			t.Fatal("expected Trivy JSON missing Results field to fail closed")
		}

		badManifest := filepath.Join(tmpDir, "manifest-bad-code.json")
		_ = os.WriteFile(badManifest, []byte(`{"scanners":[{"name":"trivy","mandatory":true,"status":"ok","exit_code":2}]}`), 0o600)
		if _, err := ParseScannerManifest(badManifest); err == nil {
			t.Fatal("expected manifest with status=ok and exit_code=2 to fail validation")
		}

		dupManifest := filepath.Join(tmpDir, "manifest-dup.json")
		_ = os.WriteFile(dupManifest, []byte(`{"scanners":[{"name":"trivy","mandatory":true,"status":"ok","exit_code":0},{"name":"trivy","mandatory":true,"status":"ok","exit_code":0}]}`), 0o600)
		if _, err := ParseScannerManifest(dupManifest); err == nil {
			t.Fatal("expected duplicate scanner name in manifest to fail validation")
		}
	})
}
