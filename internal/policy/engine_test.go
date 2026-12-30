package policy

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/alias"
	"github.com/miguel-rf/aegispay-sec-engine/internal/ingest"
	"github.com/miguel-rf/aegispay-sec-engine/internal/intel"
	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// TestGateBenchmarkPrecisionAndFalseNegatives runs the versioned ground-truth suite covering every
// policy rule and computes real Precision, Recall, and False Negative Rate for the ASPM engine.
func TestGateBenchmarkPrecisionAndFalseNegatives(t *testing.T) {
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

	// Build a baseline containing ONLY the pre-existing medium SAST debt AND attempt to baseline a secret + KEV
	// to prove secrets and KEV are NEVER grandfathered by baseline.
	legacySAST := model.Finding{
		Category:  model.CategorySAST,
		RuleID:    "aegispay.go.security.legacy-math-rand",
		Location:  "internal/legacy/id.go",
		StartLine: 14,
	}
	leakedSecret := model.Finding{
		Category:  model.CategorySecret,
		RuleID:    "synthetic-api-key",
		Location:  "config/leaked.env",
		StartLine: 3,
	}
	directKEV := model.Finding{
		Category:    model.CategoryVuln,
		CanonicalID: "CVE-2024-9001",
		Package:     "github.com/example/direct-kev-lib",
	}
	baseline := map[string]struct{}{
		legacySAST.ComputeFingerprint():   {},
		leakedSecret.ComputeFingerprint(): {},
		directKEV.ComputeFingerprint():    {},
	}

	provider := intel.NewProvider("", true)
	if err := provider.LoadSnapshot(filepath.Join(fixturesDir, "intel_snapshot.json")); err != nil {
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

	evalTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	report := Evaluate(EvaluateInput{
		EngineVersion: "0.1.0-test",
		Now:           evalTime,
		Config:        cfg,
		Findings:      deduped,
		ScannerStatuses: []model.ScannerStatus{
			{Name: "trivy", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "govulncheck", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "semgrep", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 10},
		},
		Exceptions:    exceptions,
		VEXStatements: vex,
		Baseline:      baseline,
	})

	// Ground truth expected decisions for all 12 deduplicated benchmark findings.
	expected := map[string]model.Decision{
		"SECRET:synthetic-api-key":               model.DecisionBlock,          // Confirmed secret (never baselined)
		"CVE-2023-39325":                         model.DecisionBlock,          // Reachable + linked to KEV CVE-2023-44487 via OSV related + fixed in 0.17.0
		"CVE-2024-9001":                          model.DecisionBlock,          // Direct CISA KEV (never baselined)
		"CVE-2024-9002":                          model.DecisionBlock,          // Reachable CRITICAL without patch
		"CVE-2024-9003":                          model.DecisionAllowException, // Active unexpired exception EXC-2026-001
		"CVE-2024-9004":                          model.DecisionBlock,          // Expired exception EXC-2026-002 MUST NOT waive
		"CVE-2024-9005":                          model.DecisionBlock,          // Reachable HIGH with patch available
		"CVE-2024-9006":                          model.DecisionAllowInfo,      // Unreachable HIGH (deprioritized with static caveat)
		"CVE-2024-9007":                          model.DecisionAllowVEX,       // OpenVEX not_affected with valid justification
		"CVE-2024-9008":                          model.DecisionReview,         // High EPSS (31%) with UNKNOWN reachability -> human REVIEW
		"aegispay.go.security.sql-string-format": model.DecisionBlock,          // New HIGH SAST in PR
		"aegispay.go.security.legacy-math-rand":  model.DecisionAllowBaseline,  // Pre-existing MEDIUM SAST on main baseline
	}

	if len(report.Findings) != len(expected) {
		t.Fatalf("expected %d deduplicated findings (18 raw -> 12 canonical), got %d", len(expected), len(report.Findings))
	}

	var tp, fp, fn, tn int
	for _, f := range report.Findings {
		want, ok := expected[f.CanonicalID]
		if !ok {
			t.Fatalf("unexpected finding %q in benchmark output", f.CanonicalID)
		}
		if f.Decision != want {
			t.Errorf("finding %s: got decision %s (%s), want %s", f.CanonicalID, f.Decision, f.DecisionReason, want)
		}
		wantBlock := want == model.DecisionBlock
		gotBlock := f.Decision == model.DecisionBlock
		switch {
		case wantBlock && gotBlock:
			tp++
		case !wantBlock && gotBlock:
			fp++
		case wantBlock && !gotBlock:
			fn++
		default:
			tn++
		}
	}

	precision := float64(tp) / float64(tp+fp)
	recall := float64(tp) / float64(tp+fn)
	t.Logf("ASPM Benchmark -> raw=%d deduplicated=%d TP=%d FP=%d FN=%d TN=%d Precision=%.1f%% Recall=%.1f%%",
		len(raw), len(report.Findings), tp, fp, fn, tn, precision*100, recall*100)

	if fn != 0 || fp != 0 {
		t.Fatalf("expected zero false negatives and zero false positives, got FN=%d FP=%d", fn, fp)
	}
	if report.Summary.Verdict != "BLOCK" {
		t.Fatalf("expected overall verdict BLOCK, got %s", report.Summary.Verdict)
	}
	if report.Summary.ExpiredExceptionsCount != 1 {
		t.Fatalf("expected 1 expired exception reported, got %d", report.Summary.ExpiredExceptionsCount)
	}
}

func TestFailClosedOnMandatoryScannerFailure(t *testing.T) {
	report := Evaluate(EvaluateInput{
		EngineVersion: "0.1.0-test",
		Now:           time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		Config:        DefaultConfig(),
		Findings:      nil,
		ScannerStatuses: []model.ScannerStatus{
			{Name: "trivy", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "govulncheck", Mandatory: true, Status: "failed", ExitCode: 2, Error: "network timeout"},
		},
	})
	if report.Summary.Verdict != "BLOCK" || !report.Summary.MandatoryScannerFailure {
		t.Fatalf("expected fail-closed BLOCK when mandatory scanner fails, got %+v", report.Summary)
	}
}

func TestCleanPassWithZeroFindingsAndHealthyScanners(t *testing.T) {
	report := Evaluate(EvaluateInput{
		EngineVersion: "0.1.0-test",
		Now:           time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		Config:        DefaultConfig(),
		Findings:      nil,
		ScannerStatuses: []model.ScannerStatus{
			{Name: "trivy", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "govulncheck", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "semgrep", Mandatory: true, Status: "ok", ExitCode: 0},
			{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 0},
		},
	})
	if report.Summary.Verdict != "PASS" {
		t.Fatalf("expected PASS for clean scan, got %+v", report.Summary)
	}
}
