package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// TestDecisionMatrix covers every published rule row (H-13 mutation hardening).
func TestDecisionMatrix(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	const (
		V, S, M = model.CategoryVuln, model.CategorySAST, model.CategoryMisconfig
		R, N, U = model.ReachabilityReachable, model.ReachabilityNotReachable, model.ReachabilityUnknown
	)
	for name, tc := range map[string]struct {
		f    model.Finding
		want model.Decision
	}{
		"misconfig HIGH":             {model.Finding{Category: M, Severity: model.SeverityHigh}, model.DecisionBlock},
		"misconfig CRITICAL":         {model.Finding{Category: M, Severity: model.SeverityCritical}, model.DecisionBlock},
		"misconfig MEDIUM":           {model.Finding{Category: M, Severity: model.SeverityMedium}, model.DecisionReview},
		"misconfig LOW":              {model.Finding{Category: M, Severity: model.SeverityLow}, model.DecisionAllowInfo},
		"sast CRITICAL":              {model.Finding{Category: S, Severity: model.SeverityCritical}, model.DecisionBlock},
		"sast HIGH":                  {model.Finding{Category: S, Severity: model.SeverityHigh}, model.DecisionBlock},
		"sast MEDIUM":                {model.Finding{Category: S, Severity: model.SeverityMedium}, model.DecisionReview},
		"reachable HIGH, no fix":     {model.Finding{Category: V, Severity: model.SeverityHigh, Reachability: R}, model.DecisionReview},
		"unknown CRITICAL, no fix":   {model.Finding{Category: V, Severity: model.SeverityCritical, Reachability: U}, model.DecisionReview},
		"unreachable CRITICAL":       {model.Finding{Category: V, Severity: model.SeverityCritical, Reachability: N, FixedVersion: "1"}, model.DecisionAllowInfo},
		"related KEV, unknown reach": {model.Finding{Category: V, Severity: model.SeverityLow, Reachability: U, RelatedKEV: true}, model.DecisionReview},
		"direct KEV, unreachable":    {model.Finding{Category: V, Severity: model.SeverityLow, Reachability: N, InKEV: true}, model.DecisionBlock},
		"high EPSS, unreachable":     {model.Finding{Category: V, Severity: model.SeverityLow, Reachability: N, EPSSKnown: true, EPSS: 0.10}, model.DecisionReview},
	} {
		tc.f.CanonicalID, tc.f.RuleID = "X-1", "X-1"
		got := Evaluate(EvaluateInput{Now: now, Config: DefaultConfig(), Findings: []model.Finding{tc.f}, OfflineMode: true}).Findings[0]
		if got.Decision != tc.want {
			t.Errorf("%s: got %s, want %s", name, got.Decision, tc.want)
		}
	}
}

func TestGovernanceFilesAreStrict(t *testing.T) {
	w := func(s string) string {
		p := filepath.Join(t.TempDir(), "f.json")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, s := range []string{`{"schema_version":"1","typo_key":true}`, `{"schema_version":"1","epss_review_threshold":1.5}`} {
		if _, err := LoadConfig(w(s)); err == nil {
			t.Errorf("policy accepted: %s", s)
		}
	}
	for _, s := range []string{
		`{"schema_version":"1","exceptions":[{"id":"E","target_id":"X","owner":"","justification":"j","expires_at":"2027-01-01T00:00:00Z"}]}`,
		`{"schema_version":"1","exceptions":[{"id":"E","target_id":"X","owner":"o","justification":"j","expires_at":"tomorrow"}]}`,
	} {
		if _, err := LoadExceptions(w(s)); err == nil {
			t.Errorf("exception accepted: %s", s)
		}
	}
	ex, err := LoadExceptions(w(`{"schema_version":"1","exceptions":[{"id":"E","target_id":"CVE-1","package":"a","owner":"o","justification":"j","expires_at":"2027-01-01T00:00:00Z"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f := model.Finding{CanonicalID: "CVE-1", Package: "b", Category: model.CategoryVuln, Severity: model.SeverityCritical, Reachability: model.ReachabilityReachable}
	if d := Evaluate(EvaluateInput{Now: time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC), Config: DefaultConfig(), Findings: []model.Finding{f}, Exceptions: ex, OfflineMode: true}).Findings[0].Decision; d != model.DecisionBlock {
		t.Errorf("exception for another package applied: %s", d)
	}
}

// TestV012Regressions covers H-20, H-21, H-25, ChatGPT 3.D (Betterleaks exit_code=10 coherence),
// and ChatGPT 4 (OpenVEX same-timestamp tie fail-closed).
func TestV012Regressions(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	eval := func(cfg Config, f model.Finding, ex []Exception, inBase bool) model.Decision {
		f.Fingerprint = f.ComputeFingerprint()
		in := EvaluateInput{Now: now, Config: cfg, Findings: []model.Finding{f}, Exceptions: ex, OfflineMode: true}
		if inBase {
			in.Baseline = map[string]struct{}{f.Fingerprint: {}}
		}
		return Evaluate(in).Findings[0].Decision
	}

	// H-20: reachable related KEV must NOT be waived by baseline when never_baseline_kev=true.
	rapid := model.Finding{CanonicalID: "CVE-2023-39325", Category: model.CategoryVuln, Severity: model.SeverityHigh, Reachability: model.ReachabilityReachable, FixedVersion: "0.17.0", RelatedKEV: true}
	if d := eval(DefaultConfig(), rapid, nil, true); d != model.DecisionBlock {
		t.Errorf("H-20: reachable related KEV accepted by baseline: %s", d)
	}

	// H-25: turning off a block toggle downgrades to REVIEW, never silent ALLOW_INFO.
	off := DefaultConfig()
	off.BlockOnCriticalReachable = false
	off.BlockOnSASTHighOrCritical = false
	crit := model.Finding{CanonicalID: "CVE-2", Category: model.CategoryVuln, Severity: model.SeverityCritical, Reachability: model.ReachabilityReachable, FixedVersion: "1"}
	if d := eval(off, crit, nil, false); d != model.DecisionReview {
		t.Errorf("H-25: vuln block switched off got %s, want REVIEW", d)
	}
	sastOff := model.Finding{CanonicalID: "sqli", RuleID: "sqli", Category: model.CategorySAST, Severity: model.SeverityHigh, Location: "a.go"}
	if d := eval(off, sastOff, nil, false); d != model.DecisionReview {
		t.Errorf("H-25: SAST block switched off got %s, want REVIEW", d)
	}

	// H-21: secret value hash binding & SAST/misconfig path scoping.
	a := model.Finding{CanonicalID: "SECRET:x", RuleID: "x", Category: model.CategorySecret, Location: "a.go", StartLine: 4, ValueHash: "aaa"}
	b := a
	b.ValueHash = "bbb"
	if a.ComputeFingerprint() == b.ComputeFingerprint() {
		t.Error("H-21: two different secrets on the same line share a fingerprint")
	}
	noFlag := Exception{ID: "E", TargetID: a.ComputeFingerprint(), Owner: "o", Justification: "j", ExpiresAt: "2027-01-31T00:00:00Z", parsedExpiry: now.AddDate(0, 0, 31)}
	if d := eval(DefaultConfig(), a, []Exception{noFlag}, false); d != model.DecisionBlock {
		t.Errorf("H-21: secret waived without allow_secret: %s", d)
	}
	ex := Exception{ID: "E", TargetID: "sqli", Owner: "o", Justification: "j", ExpiresAt: "2027-01-31T00:00:00Z", parsedExpiry: now.AddDate(0, 0, 31)}
	sast := model.Finding{CanonicalID: "sqli", RuleID: "sqli", Category: model.CategorySAST, Severity: model.SeverityCritical, Location: "internal/ledger/new.go"}
	if d := eval(DefaultConfig(), sast, []Exception{ex}, false); d != model.DecisionBlock {
		t.Errorf("H-21: rule-level waiver without path applied repo-wide: %s", d)
	}
	ex.Path = "internal/ledger/new.go"
	if d := eval(DefaultConfig(), sast, []Exception{ex}, false); d != model.DecisionAllowException {
		t.Errorf("H-21: rule+path waiver not applied: %s", d)
	}

	// ChatGPT 3.D: Betterleaks exit_code=10 (detection) with 0 parsed findings must fail closed.
	repBL := Evaluate(EvaluateInput{
		Now:    now,
		Config: DefaultConfig(),
		ScannerStatuses: []model.ScannerStatus{
			{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 10},
		},
		LoadedScanners:   map[string]bool{"betterleaks": true},
		ScannerRawCounts: map[string]int{"betterleaks": 0},
		OfflineMode:      true,
	})
	if repBL.Summary.Verdict != "BLOCK" || !repBL.Summary.MandatoryScannerFailure {
		t.Fatalf("ChatGPT 3.D: Betterleaks exit_code=10 with 0 raw findings must BLOCK, got %+v", repBL.Summary)
	}

	// ChatGPT 4: OpenVEX same-timestamp tie between affected and not_affected must refuse waiver in BOTH orders.
	ts := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	stNotAff := VEXStatement{
		Vulnerability:   VEXVulnerability{Name: "CVE-2026-5555"},
		Products:        []VEXProduct{{ID: "pkg:golang/github.com/miguel-rf/aegispay-api"}},
		Status:          "not_affected",
		Justification:   "vulnerable_code_not_in_execute_path",
		parsedTimestamp: ts,
	}
	stAff := VEXStatement{
		Vulnerability:   VEXVulnerability{Name: "CVE-2026-5555"},
		Products:        []VEXProduct{{ID: "pkg:golang/github.com/miguel-rf/aegispay-api"}},
		Status:          "affected",
		parsedTimestamp: ts,
	}
	tieFinding := model.Finding{CanonicalID: "CVE-2026-5555", Category: model.CategoryVuln, Severity: model.SeverityCritical, FixedVersion: "1.1.0", Reachability: model.ReachabilityUnknown}
	for idx, order := range [][]VEXStatement{{stNotAff, stAff}, {stAff, stNotAff}} {
		r := Evaluate(EvaluateInput{
			Now:           now,
			Provenance:    model.Provenance{Product: "pkg:golang/github.com/miguel-rf/aegispay-api"},
			Config:        DefaultConfig(),
			Findings:      []model.Finding{tieFinding},
			VEXStatements: order,
			OfflineMode:   true,
		})
		if r.Findings[0].Decision != model.DecisionBlock {
			t.Fatalf("ChatGPT 4: VEX same-timestamp tie (order %d) granted waiver %s instead of BLOCK", idx, r.Findings[0].Decision)
		}
	}
}
