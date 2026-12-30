package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name  string      `json:"name"`
			Rules []sarifRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription sarifMessage           `json:"shortDescription"`
	FullDescription  sarifMessage           `json:"fullDescription"`
	Help             sarifMessage           `json:"help"`
	Properties       map[string]any         `json:"properties"`
	DefaultConfig    sarifRuleDefaultConfig `json:"defaultConfiguration"`
}

type sarifRuleDefaultConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	CodeFlows  []sarifCodeFlow `json:"codeFlows"`
	Stacks     []sarifStack    `json:"stacks"`
	Properties map[string]any  `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

type sarifCodeFlow struct {
	ThreadFlows []struct {
		Locations []struct {
			Location struct {
				Message sarifMessage `json:"message"`
			} `json:"location"`
		} `json:"locations"`
	} `json:"threadFlows"`
}

type sarifStack struct {
	Message sarifMessage `json:"message"`
	Frames  []struct {
		Location struct {
			Message sarifMessage `json:"message"`
		} `json:"location"`
	} `json:"frames"`
}

var (
	reCVE   = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	reGHSA  = regexp.MustCompile(`GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}`)
	reGoID  = regexp.MustCompile(`GO-\d{4}-\d{4,6}`)
	reFixed = regexp.MustCompile(`(?i)fixed\s+in\s+(v?[0-9][0-9A-Za-z.\-+_]*)`)
)

// ParseGovulncheckSARIF parses `govulncheck -format sarif` (SARIF 2.1.0).
// In govulncheck SARIF:
//   - level == "error" (or non-empty codeFlows/stacks at symbol scan level) => REACHABLE
//   - level == "warning" / "note" without symbol call stack => NOT_REACHABLE (imported/required only)
func ParseGovulncheckSARIF(path string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read govulncheck sarif %s: %w", path, err)
	}
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse govulncheck sarif %s: %w", path, err)
	}
	if doc.Version == "" || len(doc.Runs) == 0 {
		return nil, fmt.Errorf("govulncheck sarif %s missing version or runs", path)
	}

	findings := make([]model.Finding, 0)
	for _, run := range doc.Runs {
		ruleMap := make(map[string]sarifRule, len(run.Tool.Driver.Rules))
		for _, r := range run.Tool.Driver.Rules {
			ruleMap[r.ID] = r
		}

		for _, res := range run.Results {
			ruleID := strings.ToUpper(strings.TrimSpace(res.RuleID))
			if ruleID == "" {
				continue
			}
			rule := ruleMap[res.RuleID]
			aliases := extractVulnIDsFromRuleAndResult(rule, res)

			reach := model.ReachabilityNotReachable
			if strings.EqualFold(strings.TrimSpace(res.Level), "error") || len(res.CodeFlows) > 0 || len(res.Stacks) > 0 {
				reach = model.ReachabilityReachable
			}

			var locPath string
			var startLine int
			if len(res.Locations) > 0 {
				locPath = strings.TrimSpace(res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
				startLine = res.Locations[0].PhysicalLocation.Region.StartLine
			}

			callSample := extractCallStackSample(res)
			pkgName := extractGoPackageHint(rule, res)
			fixedVer := extractFixedVersionHint(rule, res)

			f := model.Finding{
				CanonicalID:     ruleID,
				Category:        model.CategoryVuln,
				Severity:        model.SeverityUnknown, // Enriched when merged with Trivy/OSV CVSS
				Title:           firstNonEmpty(rule.ShortDescription.Text, res.Message.Text, ruleID),
				Description:     firstNonEmpty(rule.FullDescription.Text, res.Message.Text),
				Package:         pkgName,
				FixedVersion:    fixedVer,
				Location:        locPath,
				StartLine:       startLine,
				RuleID:          ruleID,
				Sources:         []string{"govulncheck"},
				Aliases:         aliases,
				Reachability:    reach,
				CallStackSample: callSample,
			}
			f.Fingerprint = f.ComputeFingerprint()
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func extractVulnIDsFromRuleAndResult(rule sarifRule, res sarifResult) []string {
	seen := make(map[string]struct{})
	addFromText := func(txt string) {
		for _, m := range reCVE.FindAllString(strings.ToUpper(txt), -1) {
			seen[m] = struct{}{}
		}
		for _, m := range reGHSA.FindAllString(strings.ToLower(txt), -1) {
			seen[strings.ToUpper(m)] = struct{}{}
		}
		for _, m := range reGoID.FindAllString(strings.ToUpper(txt), -1) {
			seen[m] = struct{}{}
		}
	}

	addFromText(rule.ID)
	addFromText(rule.Name)
	addFromText(rule.ShortDescription.Text)
	addFromText(rule.FullDescription.Text)
	addFromText(rule.Help.Text)
	addFromText(res.Message.Text)

	if rule.Properties != nil {
		if raw, err := json.Marshal(rule.Properties); err == nil {
			addFromText(string(raw))
		}
	}
	if res.Properties != nil {
		if raw, err := json.Marshal(res.Properties); err == nil {
			addFromText(string(raw))
		}
	}

	delete(seen, strings.ToUpper(strings.TrimSpace(res.RuleID)))
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	return out
}

func extractCallStackSample(res sarifResult) string {
	for _, cf := range res.CodeFlows {
		for _, tf := range cf.ThreadFlows {
			parts := make([]string, 0, len(tf.Locations))
			for _, l := range tf.Locations {
				if msg := strings.TrimSpace(l.Location.Message.Text); msg != "" {
					parts = append(parts, msg)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " -> ")
			}
		}
	}
	for _, st := range res.Stacks {
		if msg := strings.TrimSpace(st.Message.Text); msg != "" {
			return msg
		}
		parts := make([]string, 0, len(st.Frames))
		for _, fr := range st.Frames {
			if msg := strings.TrimSpace(fr.Location.Message.Text); msg != "" {
				parts = append(parts, msg)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, " -> ")
		}
	}
	return ""
}

func extractGoPackageHint(rule sarifRule, res sarifResult) string {
	for _, props := range []map[string]any{res.Properties, rule.Properties} {
		if props == nil {
			continue
		}
		for _, key := range []string{"module", "package", "pkg", "affected_module"} {
			if v, ok := props[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func extractFixedVersionHint(rule sarifRule, res sarifResult) string {
	for _, props := range []map[string]any{res.Properties, rule.Properties} {
		if props == nil {
			continue
		}
		for _, key := range []string{"fixed_version", "fixedVersion", "fixed"} {
			if v, ok := props[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	for _, txt := range []string{res.Message.Text, rule.Help.Text, rule.FullDescription.Text} {
		if m := reFixed.FindStringSubmatch(txt); len(m) == 2 {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}
