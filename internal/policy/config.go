package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// Official OpenVEX v0.2.0 justification labels for status == "not_affected".
var validOpenVEXJustifications = map[string]bool{
	"component_not_present":                             true,
	"vulnerable_code_not_present":                       true,
	"vulnerable_code_not_in_execute_path":               true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true,
	"inline_mitigations_already_exist":                  true,
}

// Config defines the configurable ASPM decision thresholds and fail-closed controls.
type Config struct {
	SchemaVersion                   string   `json:"schema_version"`
	BlockOnSecrets                  bool     `json:"block_on_secrets"`
	BlockOnKEV                      bool     `json:"block_on_kev"`
	BlockOnRelatedKEVReachable      bool     `json:"block_on_related_kev_reachable"`
	BlockOnCriticalReachable        bool     `json:"block_on_critical_reachable"`
	BlockOnCriticalUnknownPatched   bool     `json:"block_on_critical_unknown_patched"`
	BlockOnHighReachablePatched     bool     `json:"block_on_high_reachable_patched"`
	BlockOnHighReachableUnpatched   bool     `json:"block_on_high_reachable_unpatched"`
	BlockOnHighUnknownPatched       bool     `json:"block_on_high_unknown_patched"`
	BlockOnReachableUnknownSeverity bool     `json:"block_on_reachable_unknown_severity"`
	BlockOnSASTHighOrCritical       bool     `json:"block_on_sast_high_or_critical"`
	BlockOnMisconfigHighOrCritical  bool     `json:"block_on_misconfig_high_or_critical"`
	FailClosedOnMandatoryScanner    bool     `json:"fail_closed_on_mandatory_scanner"`
	FailClosedOnKEVUnavailable      bool     `json:"fail_closed_on_kev_unavailable"`
	NeverBaselineSecrets            bool     `json:"never_baseline_secrets"`
	NeverBaselineKEV                bool     `json:"never_baseline_kev"`
	AllowVEXOnKEV                   bool     `json:"allow_vex_on_kev"`
	AllowExceptionOnKEV             bool     `json:"allow_exception_on_kev"`
	MaxExceptionDays                int      `json:"max_exception_days"`
	EPSSReviewThreshold             float64  `json:"epss_review_threshold"`
	RequiredScanners                []string `json:"required_scanners,omitempty"`
}

// DefaultConfig returns the hardened v0.1.1 ASPM baseline policy.
func DefaultConfig() Config {
	return Config{
		SchemaVersion:                   "1",
		BlockOnSecrets:                  true,
		BlockOnKEV:                      true,
		BlockOnRelatedKEVReachable:      true,
		BlockOnCriticalReachable:        true,
		BlockOnCriticalUnknownPatched:   true,
		BlockOnHighReachablePatched:     true,
		BlockOnHighReachableUnpatched:   false,
		BlockOnHighUnknownPatched:       false, // Produces REVIEW by default (H-9)
		BlockOnReachableUnknownSeverity: true,  // Fail-closed on Go stdlib reachable vulns without CVSS (H-1)
		BlockOnSASTHighOrCritical:       true,
		BlockOnMisconfigHighOrCritical:  true,
		FailClosedOnMandatoryScanner:    true,
		FailClosedOnKEVUnavailable:      true,
		NeverBaselineSecrets:            true,
		NeverBaselineKEV:                true,
		AllowVEXOnKEV:                   false,
		AllowExceptionOnKEV:             false,
		MaxExceptionDays:                90,
		EPSSReviewThreshold:             0.10,
	}
}

// LoadConfigWithDigest reads, strictly validates a single-document JSON policy file, and returns its SHA-256 hex digest.
func LoadConfigWithDigest(path string) (Config, string, error) {
	if strings.TrimSpace(path) == "" {
		cfg := DefaultConfig()
		raw, _ := json.Marshal(cfg)
		sum := sha256.Sum256(raw)
		return cfg, hex.EncodeToString(sum[:]), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, "", fmt.Errorf("read policy %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := decodeSingleStrictJSON(raw, &cfg); err != nil {
		return Config{}, "", fmt.Errorf("parse policy %s: %w", path, err)
	}
	if cfg.SchemaVersion != "1" {
		return Config{}, "", fmt.Errorf("unsupported policy schema_version %q (expected \"1\")", cfg.SchemaVersion)
	}
	if cfg.EPSSReviewThreshold < 0 || cfg.EPSSReviewThreshold > 1 {
		return Config{}, "", fmt.Errorf("invalid epss_review_threshold %.4f (must be within [0, 1])", cfg.EPSSReviewThreshold)
	}
	if cfg.MaxExceptionDays < 0 {
		return Config{}, "", fmt.Errorf("invalid max_exception_days %d (must be >= 0)", cfg.MaxExceptionDays)
	}
	for i := range cfg.RequiredScanners {
		cfg.RequiredScanners[i] = strings.ToLower(strings.TrimSpace(cfg.RequiredScanners[i]))
	}
	sum := sha256.Sum256(raw)
	return cfg, hex.EncodeToString(sum[:]), nil
}

// LoadConfig loads and validates a JSON policy file.
func LoadConfig(path string) (Config, error) {
	cfg, _, err := LoadConfigWithDigest(path)
	return cfg, err
}

// Exception grants a time-boxed, accountable waiver for a specific vulnerability or rule.
type Exception struct {
	ID            string `json:"id"`
	TargetID      string `json:"target_id"` // Vulnerability ID (CVE/GHSA/GO), rule_id, or exact finding fingerprint
	Package       string `json:"package,omitempty"`
	Path          string `json:"path,omitempty"` // required when target_id is a SAST/misconfig rule_id
	Owner         string `json:"owner"`
	Justification string `json:"justification"`
	ExpiresAt     string `json:"expires_at"` // RFC3339 timestamp (exclusive expiry: now >= expires_at is expired)
	AllowSecret   bool   `json:"allow_secret,omitempty"`
	AllowKEV      bool   `json:"allow_kev,omitempty"`

	parsedExpiry time.Time
}

// ExceptionsFile wraps versioned exceptions.
type ExceptionsFile struct {
	SchemaVersion string      `json:"schema_version"`
	Exceptions    []Exception `json:"exceptions"`
}

// LoadExceptions reads and strictly validates a single-document exceptions JSON file.
func LoadExceptions(path string) ([]Exception, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read exceptions %s: %w", path, err)
	}
	var doc ExceptionsFile
	if err := decodeSingleStrictJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse exceptions %s: %w", path, err)
	}
	if doc.SchemaVersion != "1" {
		return nil, fmt.Errorf("unsupported exceptions schema_version %q (expected \"1\")", doc.SchemaVersion)
	}
	for i := range doc.Exceptions {
		ex := &doc.Exceptions[i]
		ex.ID = strings.TrimSpace(ex.ID)
		ex.TargetID = strings.TrimSpace(ex.TargetID)
		ex.Path = strings.TrimPrefix(strings.TrimSpace(ex.Path), "./")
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

// OpenVEXDocument models the supported strict OpenVEX v0.2.0 statement profile.
type OpenVEXDocument struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Role       string         `json:"role,omitempty"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Statements []VEXStatement `json:"statements"`
}

// VEXProduct identifies an OpenVEX product entry.
type VEXProduct struct {
	ID string `json:"@id"`
}

// VEXVulnerability identifies the vulnerability referenced in an OpenVEX statement.
type VEXVulnerability struct {
	ID      string   `json:"@id,omitempty"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

// VEXStatement captures a vulnerability exploitability statement bound to specific products and timestamp.
type VEXStatement struct {
	Vulnerability   VEXVulnerability `json:"vulnerability"`
	Timestamp       string           `json:"timestamp,omitempty"`
	Products        []VEXProduct     `json:"products"`
	Status          string           `json:"status"` // "not_affected", "affected", "fixed", "under_investigation"
	StatusNotes     string           `json:"status_notes,omitempty"`
	Justification   string           `json:"justification,omitempty"`
	ImpactStatement string           `json:"impact_statement,omitempty"`
	ActionStatement string           `json:"action_statement,omitempty"`

	parsedTimestamp time.Time
}

// LoadOpenVEX parses and strictly validates a single-document OpenVEX v0.2.0 JSON file.
func LoadOpenVEX(path string) ([]VEXStatement, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read OpenVEX %s: %w", path, err)
	}
	var doc OpenVEXDocument
	if err := decodeSingleStrictJSON(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse OpenVEX %s: %w", path, err)
	}
	var docTime time.Time
	if strings.TrimSpace(doc.Timestamp) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(doc.Timestamp))
		if err != nil {
			return nil, fmt.Errorf("OpenVEX document has invalid RFC3339 timestamp %q: %w", doc.Timestamp, err)
		}
		docTime = parsed.UTC()
	}

	for i := range doc.Statements {
		st := &doc.Statements[i]
		status := strings.ToLower(strings.TrimSpace(st.Status))
		st.Status = status
		switch status {
		case "not_affected", "affected", "fixed", "under_investigation":
		default:
			return nil, fmt.Errorf("OpenVEX statement %d has invalid status %q", i, st.Status)
		}
		if len(st.Products) == 0 {
			return nil, fmt.Errorf("OpenVEX statement %d (%s) must bind at least one product @id", i, st.Vulnerability.Name)
		}
		if status == "not_affected" {
			just := strings.ToLower(strings.TrimSpace(st.Justification))
			st.Justification = just
			if !validOpenVEXJustifications[just] {
				return nil, fmt.Errorf("OpenVEX statement %d (%s) uses invalid justification %q (must be one of the 5 OpenVEX v0.2.0 labels)", i, st.Vulnerability.Name, st.Justification)
			}
		}
		if strings.TrimSpace(st.Timestamp) != "" {
			parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(st.Timestamp))
			if err != nil {
				return nil, fmt.Errorf("OpenVEX statement %d has invalid RFC3339 timestamp %q: %w", i, st.Timestamp, err)
			}
			st.parsedTimestamp = parsed.UTC()
		} else {
			st.parsedTimestamp = docTime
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&probe); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("baseline %s has unexpected trailing JSON content", path)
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

func decodeSingleStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON content")
	}
	return nil
}
