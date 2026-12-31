package policy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/alias"
	"github.com/miguel-rf/aegispay-sec-engine/internal/ingest"
	"github.com/miguel-rf/aegispay-sec-engine/internal/intel"
	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// TestAuditRelatedKEVCannotWeakenBlock exhaustively checks all 90 combinations of
// (5 severities x 3 reachabilities x 2 patch states x 3 EPSS values) verifying that
// adding RelatedKEV can NEVER downgrade a BLOCK to REVIEW or REVIEW to ALLOW_INFO.
func TestAuditRelatedKEVCannotWeakenBlock(t *testing.T) {
	cfg := DefaultConfig()
	severities := []model.Severity{
		model.SeverityUnknown,
		model.SeverityLow,
		model.SeverityMedium,
		model.SeverityHigh,
		model.SeverityCritical,
	}
	reachabilities := []model.Reachability{
		model.ReachabilityUnknown,
		model.ReachabilityNotReachable,
		model.ReachabilityReachable,
	}
	patches := []string{"", "1.2.3"}
	epssCases := []struct {
		known bool
		score float64
	}{
		{false, 0},
		{true, 0.02},
		{true, 0.10},
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	pairCount := 0
	for _, sev := range severities {
		for _, reach := range reachabilities {
			for _, fix := range patches {
				for _, ep := range epssCases {
					pairCount++
					baseFinding := model.Finding{
						CanonicalID:  "CVE-2026-0001",
						Category:     model.CategoryVuln,
						Severity:     sev,
						Package:      "example.com/lib",
						FixedVersion: fix,
						Reachability: reach,
						EPSSKnown:    ep.known,
						EPSS:         ep.score,
					}
					withRel := baseFinding
					withRel.RelatedKEV = true
					withRel.RelatedKEVIDs = []string{"CVE-2023-44487"}

					rBase := Evaluate(EvaluateInput{Now: now, Config: cfg, Findings: []model.Finding{baseFinding}, OfflineMode: true})
					rRel := Evaluate(EvaluateInput{Now: now, Config: cfg, Findings: []model.Finding{withRel}, OfflineMode: true})

					dBase := rBase.Findings[0].Decision
					dRel := rRel.Findings[0].Decision
					if model.DecisionRank(dRel) < model.DecisionRank(dBase) {
						t.Fatalf("monotonicity violation (sev=%s reach=%s fix=%q epss=%v/%v): base=%s downgraded to relatedKEV=%s",
							sev, reach, fix, ep.known, ep.score, dBase, dRel)
					}
				}
			}
		}
	}
	if pairCount != 90 {
		t.Fatalf("expected 90 exhaustive pairs, ran %d", pairCount)
	}

	// Verify RelatedKEV still actively escalates HIGH + REACHABLE + unpatched from REVIEW -> BLOCK.
	unpatchedHigh := model.Finding{
		CanonicalID:   "CVE-2026-0002",
		Category:      model.CategoryVuln,
		Severity:      model.SeverityHigh,
		Reachability:  model.ReachabilityReachable,
		RelatedKEV:    true,
		RelatedKEVIDs: []string{"CVE-2023-44487"},
	}
	res := Evaluate(EvaluateInput{Now: now, Config: cfg, Findings: []model.Finding{unpatchedHigh}, OfflineMode: true})
	if res.Findings[0].Decision != model.DecisionBlock {
		t.Fatalf("expected RelatedKEV to escalate reachable unpatched HIGH to BLOCK, got %s", res.Findings[0].Decision)
	}
}

// TestGoStdlibReachableUnknownSeverityAndEPSSAndHighUnknownPatched kills H-1, H-8, and H-9.
func TestGoStdlibReachableUnknownSeverityAndEPSSAndHighUnknownPatched(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	findings := []model.Finding{
		{
			CanonicalID:  "GO-2026-9999",
			Category:     model.CategoryVuln,
			Severity:     model.SeverityUnknown,
			Package:      "stdlib",
			Reachability: model.ReachabilityReachable, // H-1: Go stdlib reachable without CVSS MUST BLOCK
		},
		{
			CanonicalID:  "CVE-2026-8888",
			Category:     model.CategoryVuln,
			Severity:     model.SeverityMedium,
			Package:      "example.com/mid",
			Reachability: model.ReachabilityReachable, // H-8: EPSS >= 10% on REACHABLE MEDIUM MUST REVIEW
			EPSSKnown:    true,
			EPSS:         0.25,
		},
		{
			CanonicalID:  "CVE-2026-7777",
			Category:     model.CategoryVuln,
			Severity:     model.SeverityHigh,
			Package:      "cryptography",
			FixedVersion: "43.0.0",
			Reachability: model.ReachabilityUnknown, // H-9: Patched HIGH with UNKNOWN reachability MUST REVIEW
		},
	}

	rep := Evaluate(EvaluateInput{Now: now, Config: cfg, Findings: findings, OfflineMode: true})
	if rep.Findings[0].Decision != model.DecisionBlock {
		t.Fatalf("H-1 regression: reachable unknown-severity stdlib vuln must BLOCK, got %s", rep.Findings[0].Decision)
	}
	if rep.Findings[1].Decision != model.DecisionReview {
		t.Fatalf("H-8 regression: reachable MEDIUM with EPSS 25%% must REVIEW, got %s", rep.Findings[1].Decision)
	}
	if rep.Findings[2].Decision != model.DecisionReview {
		t.Fatalf("H-9 regression: patched HIGH with UNKNOWN reachability must REVIEW, got %s", rep.Findings[2].Decision)
	}
}

// TestOpenVEXProductBindingLatestTimestampAndAntiContradiction kills ChatGPT #04 and H-10.
func TestOpenVEXProductBindingLatestTimestampAndAntiContradiction(t *testing.T) {
	tmpDir := t.TempDir()
	vexPath := filepath.Join(tmpDir, "vex.json")
	vexJSON := `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://aegispay.invalid/vex/test",
  "author": "Security",
  "timestamp": "2026-12-30T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": { "name": "CVE-2026-1111" },
      "timestamp": "2026-12-20T00:00:00Z",
      "products": [{ "@id": "pkg:golang/github.com/miguel-rf/aegispay-api" }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    },
    {
      "vulnerability": { "name": "CVE-2026-2222" },
      "timestamp": "2026-12-20T00:00:00Z",
      "products": [{ "@id": "pkg:golang/github.com/miguel-rf/aegispay-api" }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    },
    {
      "vulnerability": { "name": "CVE-2026-2222" },
      "timestamp": "2026-12-29T00:00:00Z",
      "products": [{ "@id": "pkg:golang/github.com/miguel-rf/aegispay-api" }],
      "status": "affected",
      "action_statement": "Re-opened after confirming exploit path"
    },
    {
      "vulnerability": { "name": "CVE-2026-3333" },
      "timestamp": "2026-12-29T00:00:00Z",
      "products": [{ "@id": "pkg:golang/github.com/miguel-rf/aegispay-api" }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    }
  ]
}`
	if err := os.WriteFile(vexPath, []byte(vexJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	stmts, err := LoadOpenVEX(vexPath)
	if err != nil {
		t.Fatalf("LoadOpenVEX failed: %v", err)
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	f1 := model.Finding{CanonicalID: "CVE-2026-1111", Category: model.CategoryVuln, Severity: model.SeverityCritical, FixedVersion: "1.1.0", Reachability: model.ReachabilityUnknown}
	f2 := model.Finding{CanonicalID: "CVE-2026-2222", Category: model.CategoryVuln, Severity: model.SeverityCritical, FixedVersion: "1.1.0", Reachability: model.ReachabilityUnknown}
	f3 := model.Finding{CanonicalID: "CVE-2026-3333", Category: model.CategoryVuln, Severity: model.SeverityCritical, FixedVersion: "1.1.0", Reachability: model.ReachabilityReachable}
	fKEV := model.Finding{CanonicalID: "CVE-2026-1111", Category: model.CategoryVuln, Severity: model.SeverityCritical, InKEV: true, Reachability: model.ReachabilityUnknown}

	// 1) Wrong or missing product -> MUST NOT waive f1.
	repWrongProd := Evaluate(EvaluateInput{Now: now, Provenance: model.Provenance{Product: "pkg:golang/other/app"}, Config: cfg, Findings: []model.Finding{f1}, VEXStatements: stmts, OfflineMode: true})
	if repWrongProd.Findings[0].Decision != model.DecisionBlock {
		t.Fatalf("wrong product must not apply VEX, got %s", repWrongProd.Findings[0].Decision)
	}
	repNoProd := Evaluate(EvaluateInput{Now: now, Config: cfg, Findings: []model.Finding{f1}, VEXStatements: stmts, OfflineMode: true})
	if repNoProd.Findings[0].Decision != model.DecisionBlock {
		t.Fatalf("missing product must not apply VEX, got %s", repNoProd.Findings[0].Decision)
	}

	// 2) Correct product: f1 waived, f2 re-opened by newer `affected`, f3 rejected due to REACHABLE contradiction, fKEV not waived by VEX.
	rep := Evaluate(EvaluateInput{
		Now:           now,
		Provenance:    model.Provenance{Product: "pkg:golang/github.com/miguel-rf/aegispay-api"},
		Config:        cfg,
		Findings:      []model.Finding{f1, f2, f3, fKEV},
		VEXStatements: stmts,
		OfflineMode:   true,
	})
	if rep.Findings[0].Decision != model.DecisionAllowVEX {
		t.Fatalf("f1 with matching product should be ALLOW_VEX, got %s", rep.Findings[0].Decision)
	}
	if rep.Findings[1].Decision != model.DecisionBlock {
		t.Fatalf("f2 with newer `affected` timestamp must BLOCK, got %s", rep.Findings[1].Decision)
	}
	if rep.Findings[2].Decision != model.DecisionBlock {
		t.Fatalf("f3 REACHABLE contradicts vulnerable_code_not_in_execute_path and must BLOCK, got %s", rep.Findings[2].Decision)
	}
	if rep.Findings[3].Decision != model.DecisionBlock {
		t.Fatalf("direct KEV must not be waived by VEX when allow_vex_on_kev=false, got %s", rep.Findings[3].Decision)
	}

	// 3) Invalid justification label and unknown OpenVEX keys rejected fail-closed.
	badJust := filepath.Join(tmpDir, "bad-vex.json")
	_ = os.WriteFile(badJust, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","timestamp":"2026-12-30T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"p"}],"status":"not_affected","justification":"porque si"}]}`), 0o600)
	if _, err := LoadOpenVEX(badJust); err == nil {
		t.Fatal("expected arbitrary OpenVEX justification text to be rejected")
	}
}

// TestExceptionsExclusiveExpiryMax90DaysAndSecretFingerprintOnly checks exception governance bounds.
func TestExceptionsExclusiveExpiryMax90DaysAndSecretFingerprintOnly(t *testing.T) {
	tmpDir := t.TempDir()
	secFinding := model.Finding{
		CanonicalID: "SECRET:generic-api-key",
		Category:    model.CategorySecret,
		RuleID:      "generic-api-key",
		Location:    "config/a.env",
		StartLine:   2,
	}
	secFinding.Fingerprint = secFinding.ComputeFingerprint()

	exPath := filepath.Join(tmpDir, "exceptions.json")
	exJSON := `{
  "schema_version": "1",
  "exceptions": [
    {
      "id": "EXC-BOUNDARY",
      "target_id": "CVE-2026-0010",
      "owner": "sec@aegispay.invalid",
      "justification": "Expires at exact evaluation timestamp",
      "expires_at": "2026-12-30T12:00:00Z"
    },
    {
      "id": "EXC-YEAR-9999",
      "target_id": "CVE-2026-0011",
      "owner": "sec@aegispay.invalid",
      "justification": "Excessive horizon must be rejected",
      "expires_at": "9999-01-01T00:00:00Z"
    },
    {
      "id": "EXC-SECRET-RULE-BROAD",
      "target_id": "generic-api-key",
      "owner": "sec@aegispay.invalid",
      "justification": "Broad rule waiver must NOT waive secrets",
      "expires_at": "2027-01-15T00:00:00Z",
      "allow_secret": true
    },
    {
      "id": "EXC-KEV-WITHOUT-FLAG",
      "target_id": "CVE-2026-0012",
      "owner": "sec@aegispay.invalid",
      "justification": "Generic waiver without allow_kev must NOT waive KEV",
      "expires_at": "2027-01-15T00:00:00Z"
    }
  ]
}`
	if err := os.WriteFile(exPath, []byte(exJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	exceptions, err := LoadExceptions(exPath)
	if err != nil {
		t.Fatalf("LoadExceptions failed: %v", err)
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	findings := []model.Finding{
		{CanonicalID: "CVE-2026-0010", Category: model.CategoryVuln, Severity: model.SeverityCritical, Reachability: model.ReachabilityReachable},
		{CanonicalID: "CVE-2026-0011", Category: model.CategoryVuln, Severity: model.SeverityCritical, Reachability: model.ReachabilityReachable},
		secFinding,
		{CanonicalID: "CVE-2026-0012", Category: model.CategoryVuln, Severity: model.SeverityHigh, InKEV: true, Reachability: model.ReachabilityUnknown},
	}

	rep := Evaluate(EvaluateInput{Now: now, Config: DefaultConfig(), Findings: findings, Exceptions: exceptions, OfflineMode: true})
	for i, f := range rep.Findings {
		if f.Decision != model.DecisionBlock {
			t.Fatalf("finding %d (%s) should have BLOCKED, got %s (%s)", i, f.CanonicalID, f.Decision, f.DecisionReason)
		}
	}
	if rep.Summary.ExpiredExceptionsCount != 1 || rep.Summary.RejectedExceptionsCount != 1 {
		t.Fatalf("expected 1 expired (boundary) and 1 rejected (>90d) exception, got %+v", rep.Summary)
	}
}

// TestFailClosedRequiredScannersMissingArtifactsAndKEVUnavailable kills ChatGPT #03, #05 and H-4.
func TestFailClosedRequiredScannersMissingArtifactsAndKEVUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("MandatoryScannerOKButArtifactNotLoadedBlocks", func(t *testing.T) {
		rep := Evaluate(EvaluateInput{
			Now:    now,
			Config: DefaultConfig(),
			ScannerStatuses: []model.ScannerStatus{
				{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 0},
			},
			LoadedScanners: map[string]bool{}, // artifact missing!
			OfflineMode:    true,
		})
		if rep.Summary.Verdict != "BLOCK" || !rep.Summary.MandatoryScannerFailure {
			t.Fatalf("expected fail-closed BLOCK when mandatory scanner artifact not loaded, got %+v", rep.Summary)
		}
	})

	t.Run("MissingRequiredScannerInManifestBlocks", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.RequiredScanners = []string{"betterleaks", "govulncheck", "trivy", "semgrep"}
		rep := Evaluate(EvaluateInput{
			Now:    now,
			Config: cfg,
			ScannerStatuses: []model.ScannerStatus{
				{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 0},
				{Name: "trivy", Mandatory: true, Status: "ok", ExitCode: 0},
			},
			LoadedScanners: map[string]bool{"betterleaks": true, "trivy": true},
			OfflineMode:    true,
		})
		if rep.Summary.Verdict != "BLOCK" || !rep.Summary.MandatoryScannerFailure {
			t.Fatalf("expected BLOCK when required_scanners omits govulncheck/semgrep, got %+v", rep.Summary)
		}
	})

	t.Run("OnlineModeKEVUnavailableWithVulnsBlocksFailClosed", func(t *testing.T) {
		rep := Evaluate(EvaluateInput{
			Now:          now,
			Config:       DefaultConfig(),
			Findings:     []model.Finding{{CanonicalID: "CVE-2023-28434", Category: model.CategoryVuln, Severity: model.SeverityLow, Reachability: model.ReachabilityUnknown}},
			OfflineMode:  false,
			KEVAvailable: false,
		})
		if rep.Summary.Verdict != "BLOCK" || !rep.Summary.KEVUnavailableFailure {
			t.Fatalf("expected fail-closed BLOCK when online KEV feed unavailable, got %+v", rep.Summary)
		}
	})
}

func TestStrictSingleJSONDocumentValidation(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "trailing.json")
	_ = os.WriteFile(tmp, []byte(`{"schema_version":"1"}{"extra":true}`), 0o600)
	if _, err := LoadConfig(tmp); err == nil {
		t.Fatal("expected trailing JSON document in policy to fail closed")
	}
	badVer := filepath.Join(t.TempDir(), "badver.json")
	_ = os.WriteFile(badVer, []byte(`{"schema_version":"99"}`), 0o600)
	if _, err := LoadConfig(badVer); err == nil {
		t.Fatal("expected unknown schema_version=99 to fail closed")
	}
}

// TestPolicyConformanceSuite validates all 12 labeled conformance cases from the versioned fixture suite.
func TestPolicyConformanceSuite(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	var raw []model.Finding
	for _, loader := range []struct {
		file string
		fn   func(string) ([]model.Finding, error)
	}{
		{"trivy_vuln_mix.json", ingest.ParseTrivyJSON},
		{"govulncheck_reachability.sarif", ingest.ParseGovulncheckSARIF},
		{"semgrep_sast.sarif", ingest.ParseSemgrepSARIF},
		{"betterleaks_v2_secret.json", ingest.ParseBetterleaksJSON},
	} {
		items, err := loader.fn(filepath.Join(fixturesDir, loader.file))
		if err != nil {
			t.Fatalf("load %s: %v", loader.file, err)
		}
		raw = append(raw, items...)
	}

	if len(raw) != 18 {
		t.Fatalf("expected 18 raw fixture inputs, got %d", len(raw))
	}

	legacySAST := model.Finding{
		Category: model.CategorySAST,
		RuleID:   "aegispay.go.security.legacy-math-rand",
		Location: "internal/legacy/id.go",
	}
	leakedSecret := model.Finding{
		Category:  model.CategorySecret,
		RuleID:    "synthetic-api-key",
		Location:  "config/leaked.env",
		StartLine: 3,
	}
	directKEV := model.Finding{
		Category:         model.CategoryVuln,
		CanonicalID:      "CVE-2024-9001",
		Package:          "github.com/example/direct-kev-lib",
		InstalledVersion: "1.0.0",
		Target:           "go.mod",
	}
	baseline := map[string]struct{}{
		legacySAST.ComputeFingerprint():   {},
		leakedSecret.ComputeFingerprint(): {},
		directKEV.ComputeFingerprint():    {},
	}

	evalTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	provider := intel.NewProvider("", true)
	if err := provider.LoadSnapshot(filepath.Join(fixturesDir, "intel_snapshot.json"), evalTime); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}

	deduped := alias.Deduplicate(raw, provider.AliasEntries())
	if err := provider.Enrich(context.Background(), deduped); err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	cfg, err := LoadConfig(filepath.Join(fixturesDir, "policy_default.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	exceptions, err := LoadExceptions(filepath.Join(fixturesDir, "exceptions.json"))
	if err != nil {
		t.Fatalf("LoadExceptions: %v", err)
	}
	vex, err := LoadOpenVEX(filepath.Join(fixturesDir, "vex.openvex.json"))
	if err != nil {
		t.Fatalf("LoadOpenVEX: %v", err)
	}

	rep := Evaluate(EvaluateInput{
		EngineVersion: "0.1.2-test",
		Now:           evalTime,
		Provenance:    model.Provenance{Product: "pkg:golang/github.com/miguel-rf/aegispay-api"},
		Config:        cfg,
		Findings:      deduped,
		ScannerStatuses: []model.ScannerStatus{
			{Name: "trivy", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "govulncheck", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "semgrep", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 10},
		},
		LoadedScanners: map[string]bool{"trivy": true, "govulncheck": true, "semgrep": true, "betterleaks": true},
		IntelStatuses:  provider.Statuses(),
		OfflineMode:    true,
		KEVAvailable:   provider.KEVAvailable(),
		Exceptions:     exceptions,
		VEXStatements:  vex,
		Baseline:       baseline,
	})

	expected := map[string]model.Decision{
		"SECRET:synthetic-api-key":               model.DecisionBlock,
		"CVE-2023-39325":                         model.DecisionBlock,
		"CVE-2024-9001":                          model.DecisionBlock,
		"CVE-2024-9002":                          model.DecisionBlock,
		"CVE-2024-9003":                          model.DecisionAllowException,
		"CVE-2024-9004":                          model.DecisionBlock,
		"CVE-2024-9005":                          model.DecisionBlock,
		"CVE-2024-9006":                          model.DecisionAllowInfo,
		"CVE-2024-9007":                          model.DecisionAllowVEX,
		"CVE-2024-9008":                          model.DecisionReview,
		"aegispay.go.security.sql-string-format": model.DecisionBlock,
		"aegispay.go.security.legacy-math-rand":  model.DecisionAllowBaseline,
	}

	seen := make(map[string]int, len(expected))
	for _, f := range rep.Findings {
		seen[f.CanonicalID]++
		want, ok := expected[f.CanonicalID]
		if !ok {
			t.Fatalf("unexpected finding %q", f.CanonicalID)
		}
		if f.Decision != want {
			t.Errorf("finding %s: got %s (%s), want %s", f.CanonicalID, f.Decision, f.DecisionReason, want)
		}
	}
	if len(seen) != len(expected) || len(rep.Findings) != len(expected) {
		t.Fatalf("expected exact 12 unique canonical identities, got %d unique / %d total", len(seen), len(rep.Findings))
	}
	if rep.Summary.BlockedCount != 7 || rep.Summary.Verdict != "BLOCK" || rep.Summary.ExpiredExceptionsCount != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	t.Logf("Policy Conformance Suite -> raw=%d deduplicated=%d matched=12/12 blocked=7 verdict=%s",
		len(raw), len(rep.Findings), rep.Summary.Verdict)
}
