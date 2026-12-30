package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// sarifDocument emits valid SARIF 2.1.0 for GitHub Code Scanning (including converted Betterleaks v2 JSON findings).
type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifText struct {
	Text string `json:"text"`
}

// RenderSARIF exports a GateReport (including Betterleaks v2 findings, which lack native SARIF) to SARIF 2.1.0 JSON.
func RenderSARIF(r model.GateReport) ([]byte, error) {
	ruleSeen := make(map[string]struct{})
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		if _, exists := ruleSeen[f.CanonicalID]; !exists {
			ruleSeen[f.CanonicalID] = struct{}{}
			rules = append(rules, sarifRule{
				ID:               f.CanonicalID,
				ShortDescription: sarifText{Text: f.Title},
				Properties: map[string]string{
					"category": string(f.Category),
					"severity": string(f.Severity),
				},
			})
		}

		level := "note"
		switch f.Decision {
		case model.DecisionBlock:
			level = "error"
		case model.DecisionReview:
			level = "warning"
		}

		var locations []sarifLocation
		uri := strings.TrimSpace(f.Location)
		if uri == "" {
			uri = strings.TrimSpace(f.Target)
		}
		if uri != "" {
			phys := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			}
			if f.StartLine > 0 {
				phys.Region = &sarifRegion{StartLine: f.StartLine}
			}
			locations = []sarifLocation{{PhysicalLocation: phys}}
		}

		var partialFP map[string]string
		if f.Fingerprint != "" {
			partialFP = map[string]string{"aegispay/v1": f.Fingerprint}
		}

		results = append(results, sarifResult{
			RuleID: f.CanonicalID,
			Level:  level,
			Message: sarifText{
				Text: fmt.Sprintf("[%s] %s — %s", f.Decision, f.Title, f.DecisionReason),
			},
			Locations:           locations,
			PartialFingerprints: partialFP,
			Properties: map[string]any{
				"decision":     f.Decision,
				"reachability": f.Reachability,
				"in_kev":       f.InKEV,
				"related_kev":  f.RelatedKEV,
				"fingerprint":  f.Fingerprint,
			},
		})
	}

	doc := sarifDocument{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "aegispay-sec-engine",
						Version:        r.EngineVersion,
						InformationURI: "https://github.com/miguel-rf/aegispay-sec-engine",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}
