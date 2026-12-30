package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// ParseSemgrepSARIF parses `semgrep scan --sarif --metrics=off` SARIF 2.1.0 output.
func ParseSemgrepSARIF(path string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read semgrep sarif %s: %w", path, err)
	}
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse semgrep sarif %s: %w", path, err)
	}
	if doc.Version == "" || len(doc.Runs) == 0 {
		return nil, fmt.Errorf("semgrep sarif %s missing version or runs", path)
	}

	findings := make([]model.Finding, 0)
	for _, run := range doc.Runs {
		ruleMap := make(map[string]sarifRule, len(run.Tool.Driver.Rules))
		for _, r := range run.Tool.Driver.Rules {
			ruleMap[r.ID] = r
		}

		for _, res := range run.Results {
			ruleID := strings.TrimSpace(res.RuleID)
			if ruleID == "" {
				continue
			}
			rule := ruleMap[res.RuleID]
			sev := resolveSemgrepSeverity(rule, res)

			var locPath string
			var startLine int
			if len(res.Locations) > 0 {
				locPath = strings.TrimSpace(res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
				startLine = res.Locations[0].PhysicalLocation.Region.StartLine
			}

			f := model.Finding{
				CanonicalID:  ruleID,
				Category:     model.CategorySAST,
				Severity:     sev,
				Title:        firstNonEmpty(rule.ShortDescription.Text, ruleID),
				Description:  firstNonEmpty(res.Message.Text, rule.FullDescription.Text),
				Location:     locPath,
				StartLine:    startLine,
				RuleID:       ruleID,
				Sources:      []string{"semgrep"},
				Reachability: model.ReachabilityReachable, // First-party source code finding
			}
			f.Fingerprint = f.ComputeFingerprint()
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func resolveSemgrepSeverity(rule sarifRule, res sarifResult) model.Severity {
	if rule.Properties != nil {
		if raw, ok := rule.Properties["security-severity"].(string); ok {
			switch {
			case strings.HasPrefix(raw, "9"), strings.HasPrefix(raw, "10"):
				return model.SeverityCritical
			case strings.HasPrefix(raw, "7"), strings.HasPrefix(raw, "8"):
				return model.SeverityHigh
			case strings.HasPrefix(raw, "4"), strings.HasPrefix(raw, "5"), strings.HasPrefix(raw, "6"):
				return model.SeverityMedium
			default:
				return model.SeverityLow
			}
		}
		if raw, ok := rule.Properties["severity"].(string); ok {
			if sev := model.NormalizeSeverity(raw); sev != model.SeverityUnknown {
				return sev
			}
		}
	}
	level := firstNonEmpty(res.Level, rule.DefaultConfig.Level)
	switch strings.ToLower(level) {
	case "error":
		return model.SeverityHigh
	case "warning":
		return model.SeverityMedium
	case "note":
		return model.SeverityLow
	default:
		return model.SeverityMedium
	}
}
