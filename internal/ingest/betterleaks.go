package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// betterleaksV2Report models the Betterleaks v2 JSON output envelope (`betterleaks fs . -o report.json --redact`).
type betterleaksV2Report struct {
	SchemaVersion string                 `json:"schema_version"`
	Findings      []betterleaksV2Finding `json:"findings"`
}

type betterleaksV2Finding struct {
	RuleID      string `json:"rule_id"`
	Description string `json:"description"`
	Confidence  string `json:"confidence"`
	Fingerprint string `json:"fingerprint"`
	StartLine   int    `json:"start_line"`
	Location    struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		Line      int    `json:"line"`
	} `json:"location"`
}

// ParseBetterleaksJSON parses Betterleaks v2 JSON output (`{"schema_version":"1","findings":[...]}`).
// Never copies raw secret values into findings (defense against accidental secret re-disclosure).
func ParseBetterleaksJSON(path string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read betterleaks json %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("betterleaks json %s is empty", path)
	}

	var doc betterleaksV2Report
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse betterleaks v2 json %s: %w", path, err)
	}
	if doc.SchemaVersion == "" && doc.Findings == nil {
		return nil, fmt.Errorf("betterleaks json %s missing v2 schema_version and findings fields", path)
	}

	findings := make([]model.Finding, 0, len(doc.Findings))
	for _, bf := range doc.Findings {
		ruleID := strings.TrimSpace(bf.RuleID)
		if ruleID == "" {
			ruleID = "unknown-secret-rule"
		}
		line := bf.Location.StartLine
		if line == 0 {
			line = bf.Location.Line
		}
		if line == 0 {
			line = bf.StartLine
		}
		loc := strings.TrimSpace(bf.Location.Path)

		f := model.Finding{
			CanonicalID:  "SECRET:" + ruleID,
			Category:     model.CategorySecret,
			Severity:     model.SeverityCritical,
			Title:        firstNonEmpty(bf.Description, "Potential secret detected: "+ruleID),
			Description:  fmt.Sprintf("Betterleaks v2 rule %q matched in %s (secret value redacted)", ruleID, loc),
			Location:     loc,
			StartLine:    line,
			RuleID:       ruleID,
			Sources:      []string{"betterleaks"},
			Reachability: model.ReachabilityReachable,
		}
		f.Fingerprint = f.ComputeFingerprint()
		findings = append(findings, f)
	}
	return findings, nil
}
