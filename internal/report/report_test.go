package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestRenderMarkdownAndSARIF(t *testing.T) {
	rep := model.GateReport{
		SchemaVersion: "1",
		EngineVersion: "0.1.0",
		EvaluatedAt:   "2026-12-30T12:00:00Z",
		Summary: model.GateSummary{
			Verdict:       "BLOCK",
			TotalFindings: 2,
			BlockedCount:  1,
			ReviewCount:   1,
		},
		ScannerStatuses: []model.ScannerStatus{
			{Name: "betterleaks", Mandatory: true, Status: "ok", ExitCode: 10},
		},
		Findings: []model.Finding{
			{
				CanonicalID:    "SECRET:generic-api-key",
				Fingerprint:    "abc123",
				Category:       model.CategorySecret,
				Severity:       model.SeverityCritical,
				Title:          "Hardcoded API key",
				Location:       "config/dev.env",
				StartLine:      4,
				Reachability:   model.ReachabilityReachable,
				Decision:       model.DecisionBlock,
				DecisionReason: "confirmed secret detected by Betterleaks v2",
			},
			{
				CanonicalID:    "CVE-2024-9008",
				Fingerprint:    "def456",
				Category:       model.CategoryVuln,
				Severity:       model.SeverityMedium,
				Title:          "Elevated EPSS OS pkg",
				Package:        "libssl3",
				Reachability:   model.ReachabilityUnknown,
				EPSS:           0.31,
				EPSSKnown:      true,
				Decision:       model.DecisionReview,
				DecisionReason: "elevated EPSS (31.0% >= 10.0%) with unknown reachability",
			},
		},
	}

	md := RenderMarkdown(rep)
	for _, want := range []string{"🔴 BLOCK", "SECRET:generic-api-key", "EPSS 31.0%", "betterleaks"} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected Markdown output to contain %q, got:\n%s", want, md)
		}
	}

	sarifBytes, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("RenderSARIF produced invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", parsed["version"])
	}
}
