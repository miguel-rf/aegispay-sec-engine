package ingest

import (
	"fmt"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

type trivyReport struct {
	SchemaVersion int           `json:"SchemaVersion"`
	ArtifactName  string        `json:"ArtifactName"`
	Results       []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target            string               `json:"Target"`
	Class             string               `json:"Class"`
	Type              string               `json:"Type"`
	Vulnerabilities   []trivyVulnerability `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconfig     `json:"Misconfigurations"`
}

type trivyVulnerability struct {
	VulnerabilityID  string                        `json:"VulnerabilityID"`
	PkgName          string                        `json:"PkgName"`
	InstalledVersion string                        `json:"InstalledVersion"`
	FixedVersion     string                        `json:"FixedVersion"`
	Title            string                        `json:"Title"`
	Description      string                        `json:"Description"`
	Severity         string                        `json:"Severity"`
	CVSS             map[string]trivyCVSSVectorSet `json:"CVSS"`
	References       []string                      `json:"References"`
}

type trivyCVSSVectorSet struct {
	V3Score float64 `json:"V3Score"`
	V2Score float64 `json:"V2Score"`
}

type trivyMisconfig struct {
	ID            string `json:"ID"`
	AVDID         string `json:"AVDID"`
	Title         string `json:"Title"`
	Description   string `json:"Description"`
	Resolution    string `json:"Resolution"`
	Severity      string `json:"Severity"`
	Status        string `json:"Status"`
	CauseMetadata struct {
		StartLine int `json:"StartLine"`
	} `json:"CauseMetadata"`
}

// ParseTrivyJSON parses Trivy's native JSON output (`trivy fs --format json` / `trivy image --format json`),
// preserving structured FixedVersion, deterministic CVSS v3-over-v2 scores, target scope, and misconfigurations.
func ParseTrivyJSON(path string) ([]model.Finding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trivy json %s: %w", path, err)
	}
	var doc trivyReport
	if err := decodeSingleJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse trivy json %s: %w", path, err)
	}
	if doc.SchemaVersion < 1 || doc.Results == nil {
		return nil, fmt.Errorf("trivy json %s missing valid SchemaVersion or Results", path)
	}

	findings := make([]model.Finding, 0)
	for _, res := range doc.Results {
		target := normalizePath(res.Target)
		for _, v := range res.Vulnerabilities {
			id := strings.ToUpper(strings.TrimSpace(v.VulnerabilityID))
			if id == "" {
				continue
			}
			score := pickDeterministicCVSS(v.CVSS)
			f := model.Finding{
				CanonicalID:      id,
				Category:         model.CategoryVuln,
				Severity:         model.NormalizeSeverity(v.Severity),
				Title:            firstNonEmpty(v.Title, id),
				Description:      strings.TrimSpace(v.Description),
				Target:           target,
				Package:          strings.TrimSpace(v.PkgName),
				InstalledVersion: strings.TrimSpace(v.InstalledVersion),
				FixedVersion:     strings.TrimSpace(v.FixedVersion),
				Location:         target,
				RuleID:           id,
				Sources:          []string{"trivy"},
				Reachability:     model.ReachabilityUnknown,
				CVSSScore:        score,
			}
			f.Fingerprint = f.ComputeFingerprint()
			findings = append(findings, f)
		}

		for _, m := range res.Misconfigurations {
			if strings.EqualFold(strings.TrimSpace(m.Status), "PASS") {
				continue
			}
			id := strings.ToUpper(strings.TrimSpace(firstNonEmpty(m.AVDID, m.ID)))
			if id == "" {
				continue
			}
			f := model.Finding{
				CanonicalID:  id,
				Category:     model.CategoryMisconfig,
				Severity:     model.NormalizeSeverity(m.Severity),
				Title:        firstNonEmpty(m.Title, id),
				Description:  strings.TrimSpace(m.Description),
				Target:       target,
				Location:     target,
				StartLine:    m.CauseMetadata.StartLine,
				RuleID:       id,
				Sources:      []string{"trivy-misconfig"},
				Reachability: model.ReachabilityUnknown,
			}
			f.Fingerprint = f.ComputeFingerprint()
			findings = append(findings, f)
		}
	}

	return findings, nil
}

// pickDeterministicCVSS always prefers the highest CVSS v3 score across all providers,
// falling back to CVSS v2 only when no v3 score is present (independent of map iteration order).
func pickDeterministicCVSS(cvssMap map[string]trivyCVSSVectorSet) float64 {
	var maxV3, maxV2 float64
	for _, c := range cvssMap {
		if c.V3Score > maxV3 {
			maxV3 = c.V3Score
		}
		if c.V2Score > maxV2 {
			maxV2 = c.V2Score
		}
	}
	if maxV3 > 0 {
		return maxV3
	}
	return maxV2
}

func normalizePath(p string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	clean = strings.TrimPrefix(clean, "/src/")
	clean = strings.TrimPrefix(clean, "./")
	return clean
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
