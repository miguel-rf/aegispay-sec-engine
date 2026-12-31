package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Category classifies the security finding domain.
type Category string

const (
	CategorySecret    Category = "SECRET"
	CategoryVuln      Category = "VULN"
	CategorySAST      Category = "SAST"
	CategoryMisconfig Category = "MISCONFIG"
)

// Severity normalizes scanner severities onto a single comparable scale.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
	SeverityUnknown  Severity = "UNKNOWN"
)

// SeverityRank returns an ordered rank for deterministic comparisons and sorting.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// NormalizeSeverity maps heterogeneous scanner severity strings to Severity.
func NormalizeSeverity(raw string) Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL", "CRIT":
		return SeverityCritical
	case "HIGH", "ERROR":
		return SeverityHigh
	case "MEDIUM", "MODERATE", "WARNING", "WARN":
		return SeverityMedium
	case "LOW", "NOTE":
		return SeverityLow
	case "INFO", "INFORMATIONAL", "NONE":
		return SeverityInfo
	default:
		return SeverityUnknown
	}
}

// Reachability captures whether static symbol-level analysis proved the finding is invoked.
// Static reachability (e.g. govulncheck) is a prioritization signal, never a mathematical proof of absence.
type Reachability string

const (
	ReachabilityReachable    Reachability = "REACHABLE"
	ReachabilityNotReachable Reachability = "NOT_REACHABLE"
	ReachabilityUnknown      Reachability = "UNKNOWN"
)

// MergeReachability prefers concrete evidence: REACHABLE > NOT_REACHABLE > UNKNOWN.
func MergeReachability(a, b Reachability) Reachability {
	if a == ReachabilityReachable || b == ReachabilityReachable {
		return ReachabilityReachable
	}
	if a == ReachabilityNotReachable || b == ReachabilityNotReachable {
		return ReachabilityNotReachable
	}
	return ReachabilityUnknown
}

// Decision represents the outcome assigned by the ASPM policy engine.
type Decision string

const (
	DecisionBlock          Decision = "BLOCK"
	DecisionReview         Decision = "REVIEW"
	DecisionAllowVEX       Decision = "ALLOW_VEX"
	DecisionAllowException Decision = "ALLOW_EXCEPTION"
	DecisionAllowBaseline  Decision = "ALLOW_BASELINE"
	DecisionAllowInfo      Decision = "ALLOW_INFO"
)

// DecisionRank orders risk decisions monotonically so extra risk signals can never weaken a block.
func DecisionRank(d Decision) int {
	switch d {
	case DecisionBlock:
		return 3
	case DecisionReview:
		return 2
	default:
		return 1
	}
}

// Finding is the canonical normalized representation shared across all scanners and subcommands.
type Finding struct {
	CanonicalID      string       `json:"canonical_id"`
	Fingerprint      string       `json:"fingerprint"`
	Category         Category     `json:"category"`
	Severity         Severity     `json:"severity"`
	Title            string       `json:"title"`
	Description      string       `json:"description,omitempty"`
	Target           string       `json:"target,omitempty"`
	Package          string       `json:"package,omitempty"`
	InstalledVersion string       `json:"installed_version,omitempty"`
	FixedVersion     string       `json:"fixed_version,omitempty"`
	Location         string       `json:"location,omitempty"`
	StartLine        int          `json:"start_line,omitempty"`
	SnippetHash      string       `json:"snippet_hash,omitempty"`
	ValueHash        string       `json:"-"` // secret value fingerprint; never serialized
	RuleID           string       `json:"rule_id,omitempty"`
	Sources          []string     `json:"sources"`
	Aliases          []string     `json:"aliases,omitempty"`
	RelatedIDs       []string     `json:"related_ids,omitempty"`
	Reachability     Reachability `json:"reachability"`
	CallStackSample  string       `json:"call_stack_sample,omitempty"`
	InKEV            bool         `json:"in_kev"`
	RelatedKEV       bool         `json:"related_kev"`
	RelatedKEVIDs    []string     `json:"related_kev_ids,omitempty"`
	EPSS             float64      `json:"epss"`
	EPSSKnown        bool         `json:"epss_known"`
	RelatedEPSS      float64      `json:"related_epss,omitempty"`
	RelatedEPSSKnown bool         `json:"related_epss_known,omitempty"`
	RelatedEPSSID    string       `json:"related_epss_id,omitempty"`
	CVSSScore        float64      `json:"cvss_score,omitempty"`
	Decision         Decision     `json:"decision,omitempty"`
	DecisionReason   string       `json:"decision_reason,omitempty"`
	VEXStatus        string       `json:"vex_status,omitempty"`
	VEXJustification string       `json:"vex_justification,omitempty"`
	ExceptionID      string       `json:"exception_id,omitempty"`
	ExceptionOwner   string       `json:"exception_owner,omitempty"`
	InBaseline       bool         `json:"in_baseline,omitempty"`
}

// AllIdentifiers returns the deduplicated sorted set of CanonicalID + Aliases.
func (f *Finding) AllIdentifiers() []string {
	seen := make(map[string]struct{}, 1+len(f.Aliases))
	add := func(id string) {
		norm := strings.ToUpper(strings.TrimSpace(id))
		if norm != "" {
			seen[norm] = struct{}{}
		}
	}
	add(f.CanonicalID)
	for _, a := range f.Aliases {
		add(a)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ComputeFingerprint derives a deterministic, stable identifier suitable for baseline diffing.
// For SAST findings, avoids brittle absolute line numbers by hashing rule + file + code snippet when available.
func (f *Finding) ComputeFingerprint() string {
	var raw string
	switch f.Category {
	case CategoryVuln:
		ver := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f.InstalledVersion)), "v")
		if ver != "" {
			raw = fmt.Sprintf("vuln|%s|%s|%s|%s",
				strings.ToUpper(strings.TrimSpace(f.CanonicalID)),
				strings.ToLower(strings.TrimSpace(f.Package)),
				strings.ToLower(strings.TrimSpace(f.Target)),
				ver,
			)
		} else {
			raw = fmt.Sprintf("vuln|%s|%s|%s",
				strings.ToUpper(strings.TrimSpace(f.CanonicalID)),
				strings.ToLower(strings.TrimSpace(f.Package)),
				strings.ToLower(strings.TrimSpace(f.Target)),
			)
		}
	case CategorySecret:
		if strings.TrimSpace(f.ValueHash) != "" {
			raw = fmt.Sprintf("secret|%s|%s|%s", strings.ToLower(strings.TrimSpace(f.RuleID)), strings.TrimSpace(f.Location), strings.TrimSpace(f.ValueHash))
		} else {
			raw = fmt.Sprintf("secret|%s|%s|%d", strings.ToLower(strings.TrimSpace(f.RuleID)), strings.TrimSpace(f.Location), f.StartLine)
		}
	case CategorySAST:
		if strings.TrimSpace(f.SnippetHash) != "" {
			raw = fmt.Sprintf("sast|%s|%s|%s", strings.ToLower(strings.TrimSpace(f.RuleID)), strings.TrimSpace(f.Location), strings.TrimSpace(f.SnippetHash))
		} else {
			raw = fmt.Sprintf("sast|%s|%s", strings.ToLower(strings.TrimSpace(f.RuleID)), strings.TrimSpace(f.Location))
		}
	case CategoryMisconfig:
		raw = fmt.Sprintf("misconfig|%s|%s|%d", strings.ToUpper(strings.TrimSpace(f.RuleID)), strings.TrimSpace(f.Location), f.StartLine)
	default:
		raw = fmt.Sprintf("%s|%s|%s|%d", f.Category, f.CanonicalID, f.Location, f.StartLine)
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:12])
}

// ScannerStatus records whether an upstream scanner executed cleanly (used for fail-closed gating).
type ScannerStatus struct {
	Name      string `json:"name"`
	Mandatory bool   `json:"mandatory"`
	Status    string `json:"status"` // "ok", "failed", "missing", "skipped"
	ExitCode  int    `json:"exit_code"`
	Artifact  string `json:"artifact,omitempty"`
	Error     string `json:"error,omitempty"`
}

// IntelStatus reports health and provenance of each threat-intelligence source (KEV, EPSS, OSV).
type IntelStatus struct {
	Source    string `json:"source"`
	Status    string `json:"status"` // "ok", "snapshot", "stale", "unavailable", "skipped"
	Entries   int    `json:"entries,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Provenance identifies the exact repository, commit, product, and policy evaluated by the gate.
type Provenance struct {
	Repository   string `json:"repository,omitempty"`
	CommitSHA    string `json:"commit_sha,omitempty"`
	Product      string `json:"product,omitempty"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	RulesRef     string `json:"rules_ref,omitempty"`
}

// GateSummary aggregates counts and overall verdict.
type GateSummary struct {
	Verdict                 string `json:"verdict"` // "PASS" or "BLOCK"
	TotalFindings           int    `json:"total_findings"`
	BlockedCount            int    `json:"blocked_count"`
	ReviewCount             int    `json:"review_count"`
	AllowedVEXCount         int    `json:"allowed_vex_count"`
	AllowedExceptionCount   int    `json:"allowed_exception_count"`
	AllowedBaselineCount    int    `json:"allowed_baseline_count"`
	AllowedInfoCount        int    `json:"allowed_info_count"`
	MandatoryScannerFailure bool   `json:"mandatory_scanner_failure"`
	KEVUnavailableFailure   bool   `json:"kev_unavailable_failure"`
	ExpiredExceptionsCount  int    `json:"expired_exceptions_count"`
	RejectedExceptionsCount int    `json:"rejected_exceptions_count"`
}

// GateReport is the structured JSON output produced by `sec-engine gate`.
type GateReport struct {
	SchemaVersion      string          `json:"schema_version"`
	EngineVersion      string          `json:"engine_version"`
	EvaluatedAt        string          `json:"evaluated_at"`
	Provenance         Provenance      `json:"provenance,omitempty"`
	Summary            GateSummary     `json:"summary"`
	ScannerStatuses    []ScannerStatus `json:"scanner_statuses,omitempty"`
	IntelStatuses      []IntelStatus   `json:"intel_statuses,omitempty"`
	ExpiredExceptions  []string        `json:"expired_exceptions,omitempty"`
	RejectedExceptions []string        `json:"rejected_exceptions,omitempty"`
	Findings           []Finding       `json:"findings"`
}
