package ingest

import (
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

	Match struct {
		Fingerprint string `json:"fingerprint"` // secret value fingerprint (Betterleaks v2)
	} `json:"match"`

	Location struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		Line      int    `json:"line"`
	} `json:"location"`
}

// ParseBetterleaksJSON parses Betterleaks v2 JSON output (`{"schema_version":"1","findings":[...]}`).
// Strictly validates schema_version == "1" and never copies raw secret values into findings.
func ParseBetterleaksJSON(path string) ([]model.Finding, error) {
	return parseBetterleaksWithSource(path, "betterleaks")
}

// ParseBetterleaksGitJSON parses Betterleaks v2 commit-range JSON output preserving distinct provenance.
func ParseBetterleaksGitJSON(path string) ([]model.Finding, error) {
	return parseBetterleaksWithSource(path, "betterleaks-git")
}

func parseBetterleaksWithSource(path, sourceName string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read betterleaks json %s: %w", path, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil, fmt.Errorf("betterleaks json %s is empty", path)
	}

	var doc betterleaksV2Report
	if err := decodeSingleJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse betterleaks v2 json %s: %w", path, err)
	}
	if doc.SchemaVersion != "1" {
		return nil, fmt.Errorf("betterleaks json %s has unsupported schema_version %q (expected \"1\")", path, doc.SchemaVersion)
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
		loc := normalizePath(bf.Location.Path)

		f := model.Finding{
			CanonicalID:  "SECRET:" + ruleID,
			Category:     model.CategorySecret,
			Severity:     model.SeverityCritical,
			Title:        firstNonEmpty(bf.Description, "Potential secret detected: "+ruleID),
			Description:  fmt.Sprintf("Betterleaks v2 rule %q matched in %s (secret value redacted)", ruleID, loc),
			Target:       loc,
			Location:     loc,
			StartLine:    line,
			ValueHash:    firstNonEmpty(bf.Match.Fingerprint, bf.Fingerprint),
			RuleID:       ruleID,
			Sources:      []string{sourceName},
			Reachability: model.ReachabilityReachable,
		}
		f.Fingerprint = f.ComputeFingerprint()
		findings = append(findings, f)
	}
	return findings, nil
}
