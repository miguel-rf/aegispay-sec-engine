package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// ParseSemgrepSARIF parses `semgrep scan --sarif --metrics=off` SARIF 2.1.0 output.
// Fails closed if any SARIF invocation reports executionSuccessful == false.
func ParseSemgrepSARIF(path string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read semgrep sarif %s: %w", path, err)
	}
	var doc sarifLog
	if err := decodeSingleJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse semgrep sarif %s: %w", path, err)
	}
	if strings.TrimSpace(doc.Version) != "2.1.0" || len(doc.Runs) == 0 {
		return nil, fmt.Errorf("semgrep sarif %s missing SARIF 2.1.0 version or runs", path)
	}

	findings := make([]model.Finding, 0)
	for _, run := range doc.Runs {
		for _, inv := range run.Invocations {
			if inv.ExecutionSuccessful != nil && !*inv.ExecutionSuccessful {
				return nil, fmt.Errorf("semgrep sarif %s reports executionSuccessful=false", path)
			}
		}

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
			var snippetHash string
			if len(res.Locations) > 0 {
				locPath = normalizePath(res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
				startLine = res.Locations[0].PhysicalLocation.Region.StartLine
				if snippet := strings.TrimSpace(res.Locations[0].PhysicalLocation.Region.Snippet.Text); snippet != "" {
					sum := sha256.Sum256([]byte(collapseWhitespace(snippet)))
					snippetHash = hex.EncodeToString(sum[:8])
				}
			}

			f := model.Finding{
				CanonicalID:  ruleID,
				Category:     model.CategorySAST,
				Severity:     sev,
				Title:        firstNonEmpty(rule.ShortDescription.Text, ruleID),
				Description:  firstNonEmpty(res.Message.Text, rule.FullDescription.Text),
				Target:       locPath,
				Location:     locPath,
				StartLine:    startLine,
				SnippetHash:  snippetHash,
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

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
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
