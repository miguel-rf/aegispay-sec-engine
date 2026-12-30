package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestRenderMarkdownEscapesSpoofingAndSARIFIncludesPartialFingerprints(t *testing.T) {
	rep := model.GateReport{
		SchemaVersion: "1",
		EngineVersion: "0.1.1",
		EvaluatedAt:   "2026-12-30T12:00:00Z",
		Provenance: model.Provenance{
			Repository:   "miguel-rf/aegispay-api",
			CommitSHA:    "abcdef1234567890",
			Product:      "pkg:golang/github.com/miguel-rf/aegispay-api",
			PolicySHA256: "0123456789abcdef0123456789abcdef",
		},
		Summary: model.GateSummary{
			Verdict:                "BLOCK",
			TotalFindings:          2,
			BlockedCount:           1,
			AllowedInfoCount:       1,
			ExpiredExceptionsCount: 1,
		},
		IntelStatuses: []model.IntelStatus{
			{Source: "cisa_kev", Status: "ok", Entries: 1874, UpdatedAt: "2026-12-30T00:00:00Z"},
		},
		ExpiredExceptions: []string{
			"EXC-1\n## 🟢 PASS fake [click](https://evil.invalid) ![img](https://evil.invalid/x.png)",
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
				DecisionReason: "confirmed secret | [fake](https://evil.invalid)",
			},
			{
				CanonicalID:    "AVD-DS-0026",
				Fingerprint:    "low999",
				Category:       model.CategoryMisconfig,
				Severity:       model.SeverityLow,
				Title:          "Missing HEALTHCHECK",
				Location:       "Dockerfile",
				Reachability:   model.ReachabilityUnknown,
				Decision:       model.DecisionAllowInfo,
				DecisionReason: "informational LOW misconfiguration",
			},
		},
	}

	md := RenderMarkdown(rep)
	if strings.Contains(md, "\n## 🟢 PASS") {
		t.Fatalf("Markdown spoofing breakout detected:\n%s", md)
	}
	if strings.Contains(md, "[click](https://evil.invalid)") || strings.Contains(md, "![img](") {
		t.Fatalf("Unescaped Markdown link/image detected:\n%s", md)
	}
	for _, want := range []string{"🔴 BLOCK", "cisa_kev", "AVD-DS-0026", "Provenance"} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected Markdown to contain %q, got:\n%s", want, md)
		}
	}

	sarifBytes, err := RenderSARIF(rep)
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF structure: %+v", parsed)
	}
	if parsed.Runs[0].Results[0].Level != "error" || parsed.Runs[0].Results[0].PartialFingerprints["aegispay/v1"] != "abc123" {
		t.Fatalf("expected error level and partialFingerprints on blocking SARIF result: %+v", parsed.Runs[0].Results[0])
	}
}
