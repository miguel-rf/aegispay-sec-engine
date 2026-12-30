package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// Config defines the configurable ASPM decision thresholds and fail-closed controls.
type Config struct {
	SchemaVersion                  string  `json:"schema_version"`
	BlockOnSecrets                 bool    `json:"block_on_secrets"`
	BlockOnKEV                     bool    `json:"block_on_kev"`
	BlockOnRelatedKEVReachable     bool    `json:"block_on_related_kev_reachable"`
	BlockOnCriticalReachable       bool    `json:"block_on_critical_reachable"`
	BlockOnCriticalUnknownPatched  bool    `json:"block_on_critical_unknown_patched"`
	BlockOnHighReachablePatched    bool    `json:"block_on_high_reachable_patched"`
	BlockOnHighReachableUnpatched  bool    `json:"block_on_high_reachable_unpatched"`
	BlockOnSASTHighOrCritical      bool    `json:"block_on_sast_high_or_critical"`
	BlockOnMisconfigHighOrCritical bool    `json:"block_on_misconfig_high_or_critical"`
	FailClosedOnMandatoryScanner   bool    `json:"fail_closed_on_mandatory_scanner"`
	NeverBaselineSecrets           bool    `json:"never_baseline_secrets"`
	NeverBaselineKEV               bool    `json:"never_baseline_kev"`
	EPSSReviewThreshold            float64 `json:"epss_review_threshold"`
}

// DefaultConfig returns the Blueprint v2.1 hardened baseline policy.
func DefaultConfig() Config {
	return Config{
		SchemaVersion:                  "1",
		BlockOnSecrets:                 true,
		BlockOnKEV:                     true,
		BlockOnRelatedKEVReachable:     true,
		BlockOnCriticalReachable:       true,
		BlockOnCriticalUnknownPatched:  true,
		BlockOnHighReachablePatched:    true,
		BlockOnHighReachableUnpatched:  false,
		BlockOnSASTHighOrCritical:      true,
		BlockOnMisconfigHighOrCritical: true,
		FailClosedOnMandatoryScanner:   true,
		NeverBaselineSecrets:           true,
		NeverBaselineKEV:               true,
		EPSSReviewThreshold:            0.10,
	}
}

// LoadConfig reads and strictly validates a JSON policy file (rejecting unknown keys).
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultConfig(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read policy %s: %w", path, err)
	}
	cfg := DefaultConfig()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if cfg.EPSSReviewThreshold < 0 || cfg.EPSSReviewThreshold > 1 {
		return Config{}, fmt.Errorf("invalid epss_review_threshold %.4f (must be within [0, 1])", cfg.EPSSReviewThreshold)
	}
	return cfg, nil
}

// Exception grants a time-boxed, accountable waiver for a specific vulnerability or rule.
type Exception struct {
	ID            string `json:"id"`
	TargetID      string `json:"target_id"` // Vulnerability ID (CVE/GHSA/GO), rule_id, or fingerprint
	Package       string `json:"package,omitempty"`
	Owner         string `json:"owner"`
	Justification string `json:"justification"`
	ExpiresAt     string `json:"expires_at"` // RFC3339 timestamp
	AllowSecret   bool   `json:"allow_secret,omitempty"`

	parsedExpiry time.Time
}

// ExceptionsFile wraps versioned exceptions.
type ExceptionsFile struct {
	SchemaVersion string      `json:"schema_version"`
	Exceptions    []Exception `json:"exceptions"`
}

// LoadExceptions reads and strictly validates an exceptions JSON file.
func LoadExceptions(path string) ([]Exception, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read exceptions %s: %w", path, err)
	}
	var doc ExceptionsFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse exceptions %s: %w", path, err)
	}
	for i := range doc.Exceptions {
		ex := &doc.Exceptions[i]
		ex.ID = strings.TrimSpace(ex.ID)
		ex.TargetID = strings.TrimSpace(ex.TargetID)
		ex.Owner = strings.TrimSpace(ex.Owner)
		ex.Justification = strings.TrimSpace(ex.Justification)
		if ex.ID == "" || ex.TargetID == "" || ex.Owner == "" || ex.Justification == "" {
			return nil, fmt.Errorf("exception index %d requires non-empty id, target_id, owner, and justification", i)
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(ex.ExpiresAt))
		if err != nil {
			return nil, fmt.Errorf("exception %q has invalid RFC3339 expires_at %q: %w", ex.ID, ex.ExpiresAt, err)
		}
		ex.parsedExpiry = t.UTC()
	}
	return doc.Exceptions, nil
}

// OpenVEXDocument models the OpenVEX v0.2.0 statement envelope.
type OpenVEXDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Statements []VEXStatement `json:"statements"`
}

// VEXStatement captures a vulnerability exploitability statement.
type VEXStatement struct {
	Vulnerability struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases,omitempty"`
	} `json:"vulnerability"`
	Products []struct {
		ID string `json:"@id"`
	} `json:"products,omitempty"`
	Status          string `json:"status"` // "not_affected", "affected", "fixed", "under_investigation"
	Justification   string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
}

// LoadOpenVEX parses an OpenVEX JSON document.
func LoadOpenVEX(path string) ([]VEXStatement, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read OpenVEX %s: %w", path, err)
	}
	var doc OpenVEXDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse OpenVEX %s: %w", path, err)
	}
	for i, st := range doc.Statements {
		if strings.EqualFold(strings.TrimSpace(st.Status), "not_affected") {
			if strings.TrimSpace(st.Justification) == "" && strings.TrimSpace(st.ImpactStatement) == "" {
				return nil, fmt.Errorf("OpenVEX statement %d (%s) is not_affected without justification or impact_statement", i, st.Vulnerability.Name)
			}
		}
	}
	return doc.Statements, nil
}

// LoadBaselineFingerprints loads fingerprints from either a previous GateReport JSON or a simple {"fingerprints":[...]} file.
func LoadBaselineFingerprints(path string) (map[string]struct{}, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	var probe struct {
		Fingerprints []string        `json:"fingerprints"`
		Findings     []model.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	set := make(map[string]struct{}, len(probe.Fingerprints)+len(probe.Findings))
	for _, fp := range probe.Fingerprints {
		if t := strings.TrimSpace(fp); t != "" {
			set[t] = struct{}{}
		}
	}
	for _, f := range probe.Findings {
		fp := strings.TrimSpace(f.Fingerprint)
		if fp == "" {
			fp = f.ComputeFingerprint()
		}
		set[fp] = struct{}{}
	}
	return set, nil
}
