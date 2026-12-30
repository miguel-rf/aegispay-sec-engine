package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// EvaluateInput bundles all normalized inputs for a deterministic gate evaluation.
type EvaluateInput struct {
	EngineVersion   string
	Now             time.Time
	Config          Config
	Findings        []model.Finding
	ScannerStatuses []model.ScannerStatus
	Exceptions      []Exception
	VEXStatements   []VEXStatement
	Baseline        map[string]struct{}
}

// Evaluate applies the AegisPay ASPM decision matrix and returns a deterministic GateReport.
func Evaluate(in EvaluateInput) model.GateReport {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	report := model.GateReport{
		SchemaVersion:   "1",
		EngineVersion:   in.EngineVersion,
		EvaluatedAt:     now.Format(time.RFC3339),
		ScannerStatuses: in.ScannerStatuses,
		Findings:        make([]model.Finding, len(in.Findings)),
	}

	// Track active vs expired exceptions up front for governance visibility.
	var activeExceptions []Exception
	for _, ex := range in.Exceptions {
		if now.After(ex.parsedExpiry) {
			report.ExpiredExceptions = append(report.ExpiredExceptions, fmt.Sprintf("%s (target=%s owner=%s expired=%s)", ex.ID, ex.TargetID, ex.Owner, ex.ExpiresAt))
		} else {
			activeExceptions = append(activeExceptions, ex)
		}
	}

	// Check mandatory scanner health (fail-closed).
	mandatoryFailed := false
	for _, st := range in.ScannerStatuses {
		if st.Mandatory && !strings.EqualFold(st.Status, "ok") {
			mandatoryFailed = true
			break
		}
	}

	for i, f := range in.Findings {
		if f.Fingerprint == "" {
			f.Fingerprint = f.ComputeFingerprint()
		}
		if in.Baseline != nil {
			if _, ok := in.Baseline[f.Fingerprint]; ok {
				f.InBaseline = true
			}
		}

		decideFinding(&f, in.Config, activeExceptions, in.VEXStatements)
		report.Findings[i] = f

		switch f.Decision {
		case model.DecisionBlock:
			report.Summary.BlockedCount++
		case model.DecisionReview:
			report.Summary.ReviewCount++
		case model.DecisionAllowVEX:
			report.Summary.AllowedVEXCount++
		case model.DecisionAllowException:
			report.Summary.AllowedExceptionCount++
		case model.DecisionAllowBaseline:
			report.Summary.AllowedBaselineCount++
		default:
			report.Summary.AllowedInfoCount++
		}
	}

	report.Summary.TotalFindings = len(report.Findings)
	report.Summary.MandatoryScannerFailure = mandatoryFailed
	report.Summary.ExpiredExceptionsCount = len(report.ExpiredExceptions)

	if report.Summary.BlockedCount > 0 || (in.Config.FailClosedOnMandatoryScanner && mandatoryFailed) {
		report.Summary.Verdict = "BLOCK"
	} else {
		report.Summary.Verdict = "PASS"
	}

	return report
}

func decideFinding(f *model.Finding, cfg Config, activeExceptions []Exception, vexList []VEXStatement) {
	// 1. Confirmed secrets (Betterleaks v2): never waived by VEX or baseline by default.
	if f.Category == model.CategorySecret {
		if ex, ok := matchException(f, activeExceptions); ok && ex.AllowSecret {
			f.Decision = model.DecisionAllowException
			f.ExceptionID = ex.ID
			f.ExceptionOwner = ex.Owner
			f.DecisionReason = fmt.Sprintf("waived by explicit secret exception %s (owner=%s, expires=%s)", ex.ID, ex.Owner, ex.ExpiresAt)
			return
		}
		if f.InBaseline && !cfg.NeverBaselineSecrets {
			f.Decision = model.DecisionAllowBaseline
			f.DecisionReason = "present in main baseline (policy allows baselined secrets)"
			return
		}
		if cfg.BlockOnSecrets {
			f.Decision = model.DecisionBlock
			f.DecisionReason = "confirmed secret detected by Betterleaks v2"
			return
		}
		f.Decision = model.DecisionReview
		f.DecisionReason = "secret detected (blocking disabled in policy)"
		return
	}

	// 2. OpenVEX `not_affected` statement (vulnerabilities only).
	if f.Category == model.CategoryVuln {
		if st, ok := matchOpenVEX(f, vexList); ok {
			f.Decision = model.DecisionAllowVEX
			f.VEXStatus = st.Status
			f.VEXJustification = firstNonEmpty(st.Justification, st.ImpactStatement)
			f.DecisionReason = fmt.Sprintf("recorded as OpenVEX not_affected (%s)", f.VEXJustification)
			return
		}
	}

	// 3. Valid unexpired exception with owner & justification.
	if ex, ok := matchException(f, activeExceptions); ok {
		f.Decision = model.DecisionAllowException
		f.ExceptionID = ex.ID
		f.ExceptionOwner = ex.Owner
		f.DecisionReason = fmt.Sprintf("approved exception %s (owner=%s, expires=%s): %s", ex.ID, ex.Owner, ex.ExpiresAt, ex.Justification)
		return
	}

	// 4. Direct CISA KEV vulnerability (never baselined by default).
	if f.Category == model.CategoryVuln && f.InKEV {
		if f.InBaseline && !cfg.NeverBaselineKEV {
			f.Decision = model.DecisionAllowBaseline
			f.DecisionReason = "CISA KEV present in baseline (policy allows baselined KEV)"
			return
		}
		if cfg.BlockOnKEV {
			f.Decision = model.DecisionBlock
			f.DecisionReason = fmt.Sprintf("applicable vulnerability in CISA KEV catalog (reachability=%s)", f.Reachability)
			return
		}
	}

	// 5. Related CISA KEV via OSV related graph (e.g. GO-2023-2102 / CVE-2023-39325 -> CVE-2023-44487).
	if f.Category == model.CategoryVuln && f.RelatedKEV {
		if f.Reachability == model.ReachabilityReachable && cfg.BlockOnRelatedKEVReachable {
			f.Decision = model.DecisionBlock
			f.DecisionReason = fmt.Sprintf("reachable vulnerability linked to CISA KEV (%s) via OSV related graph", strings.Join(f.RelatedKEVIDs, ", "))
			return
		}
		if !f.InBaseline {
			f.Decision = model.DecisionReview
			f.DecisionReason = fmt.Sprintf("linked to CISA KEV (%s) via OSV related graph with reachability=%s; human verification required", strings.Join(f.RelatedKEVIDs, ", "), f.Reachability)
			return
		}
	}

	// 6. Pre-existing main baseline (separates legacy tech debt from newly introduced PR risk).
	if f.InBaseline {
		f.Decision = model.DecisionAllowBaseline
		f.DecisionReason = "pre-existing finding present on main baseline"
		return
	}

	// 7. Category-specific policy matrix for new findings.
	switch f.Category {
	case model.CategoryVuln:
		decideNewVulnerability(f, cfg)
	case model.CategorySAST:
		if (f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh) && cfg.BlockOnSASTHighOrCritical {
			f.Decision = model.DecisionBlock
			f.DecisionReason = fmt.Sprintf("new %s SAST finding in first-party code (%s)", f.Severity, f.RuleID)
		} else if f.Severity == model.SeverityMedium {
			f.Decision = model.DecisionReview
			f.DecisionReason = fmt.Sprintf("new MEDIUM SAST finding (%s) queued for review", f.RuleID)
		} else {
			f.Decision = model.DecisionAllowInfo
			f.DecisionReason = fmt.Sprintf("informational %s SAST finding", f.Severity)
		}
	case model.CategoryMisconfig:
		if (f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh) && cfg.BlockOnMisconfigHighOrCritical {
			f.Decision = model.DecisionBlock
			f.DecisionReason = fmt.Sprintf("new %s infrastructure/container misconfiguration (%s)", f.Severity, f.RuleID)
		} else if f.Severity == model.SeverityMedium {
			f.Decision = model.DecisionReview
			f.DecisionReason = fmt.Sprintf("new MEDIUM misconfiguration (%s) queued for review", f.RuleID)
		} else {
			f.Decision = model.DecisionAllowInfo
			f.DecisionReason = fmt.Sprintf("informational %s misconfiguration", f.Severity)
		}
	default:
		f.Decision = model.DecisionAllowInfo
		f.DecisionReason = "informational finding"
	}
}

func decideNewVulnerability(f *model.Finding, cfg Config) {
	hasPatch := strings.TrimSpace(f.FixedVersion) != ""

	// Reachable CRITICAL (with or without patch).
	if f.Severity == model.SeverityCritical && f.Reachability == model.ReachabilityReachable && cfg.BlockOnCriticalReachable {
		f.Decision = model.DecisionBlock
		if hasPatch {
			f.DecisionReason = fmt.Sprintf("reachable CRITICAL vulnerability with fix available (%s)", f.FixedVersion)
		} else {
			f.DecisionReason = "reachable CRITICAL vulnerability with no patch available (requires fix or time-boxed exception)"
		}
		return
	}

	// Reachable HIGH with patch available.
	if f.Severity == model.SeverityHigh && f.Reachability == model.ReachabilityReachable && hasPatch && cfg.BlockOnHighReachablePatched {
		f.Decision = model.DecisionBlock
		f.DecisionReason = fmt.Sprintf("reachable HIGH vulnerability with fix available (%s)", f.FixedVersion)
		return
	}

	// Reachable HIGH without patch.
	if f.Severity == model.SeverityHigh && f.Reachability == model.ReachabilityReachable && !hasPatch {
		if cfg.BlockOnHighReachableUnpatched {
			f.Decision = model.DecisionBlock
			f.DecisionReason = "reachable HIGH vulnerability without patch (strict policy)"
		} else {
			f.Decision = model.DecisionReview
			f.DecisionReason = "reachable HIGH vulnerability with no upstream patch yet; review compensating controls"
		}
		return
	}

	// CRITICAL with UNKNOWN reachability (e.g. non-Go/OS layer where govulncheck does not apply) + patch available.
	if f.Severity == model.SeverityCritical && f.Reachability == model.ReachabilityUnknown && hasPatch && cfg.BlockOnCriticalUnknownPatched {
		f.Decision = model.DecisionBlock
		f.DecisionReason = fmt.Sprintf("CRITICAL vulnerability with unknown reachability and fix available (%s)", f.FixedVersion)
		return
	}

	// Elevated EPSS with UNKNOWN reachability -> human review (avoids blind false-positive blocks while surfacing exploit probability).
	if f.EPSSKnown && f.EPSS >= cfg.EPSSReviewThreshold && f.Reachability == model.ReachabilityUnknown {
		f.Decision = model.DecisionReview
		f.DecisionReason = fmt.Sprintf("elevated EPSS (%.1f%% >= %.1f%%) with unknown reachability; review exposure", f.EPSS*100, cfg.EPSSReviewThreshold*100)
		return
	}

	// Static non-reachable finding: deprioritized with explicit caveat that static analysis is not a mathematical proof.
	if f.Reachability == model.ReachabilityNotReachable {
		if f.EPSSKnown && f.EPSS >= cfg.EPSSReviewThreshold {
			f.Decision = model.DecisionReview
			f.DecisionReason = fmt.Sprintf("high EPSS (%.1f%%) although static analysis found no symbol call path; consider OpenVEX or upgrade", f.EPSS*100)
			return
		}
		f.Decision = model.DecisionAllowInfo
		f.DecisionReason = "not statically reachable by govulncheck (tracked as informational; upgrade in routine maintenance)"
		return
	}

	// Remaining CRITICAL without patch and UNKNOWN reachability -> REVIEW.
	if f.Severity == model.SeverityCritical {
		f.Decision = model.DecisionReview
		f.DecisionReason = "CRITICAL vulnerability with unknown reachability and no patch; review exposure"
		return
	}

	f.Decision = model.DecisionAllowInfo
	f.DecisionReason = fmt.Sprintf("%s vulnerability below blocking threshold (reachability=%s)", f.Severity, f.Reachability)
}

func matchException(f *model.Finding, exceptions []Exception) (Exception, bool) {
	ids := f.AllIdentifiers()
	for _, ex := range exceptions {
		if ex.Package != "" && !strings.EqualFold(strings.TrimSpace(ex.Package), strings.TrimSpace(f.Package)) {
			continue
		}
		target := strings.ToUpper(ex.TargetID)
		if strings.EqualFold(ex.TargetID, f.Fingerprint) || strings.EqualFold(ex.TargetID, f.RuleID) {
			return ex, true
		}
		for _, id := range ids {
			if id == target {
				return ex, true
			}
		}
	}
	return Exception{}, false
}

func matchOpenVEX(f *model.Finding, statements []VEXStatement) (VEXStatement, bool) {
	ids := f.AllIdentifiers()
	for _, st := range statements {
		if !strings.EqualFold(strings.TrimSpace(st.Status), "not_affected") {
			continue
		}
		vexIDs := make(map[string]struct{}, 1+len(st.Vulnerability.Aliases))
		if n := strings.ToUpper(strings.TrimSpace(st.Vulnerability.Name)); n != "" {
			vexIDs[n] = struct{}{}
		}
		for _, a := range st.Vulnerability.Aliases {
			if n := strings.ToUpper(strings.TrimSpace(a)); n != "" {
				vexIDs[n] = struct{}{}
			}
		}
		for _, id := range ids {
			if _, ok := vexIDs[id]; ok {
				return st, true
			}
		}
	}
	return VEXStatement{}, false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
