package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// EvaluateInput bundles all normalized inputs for a deterministic gate evaluation.
type EvaluateInput struct {
	EngineVersion    string
	Now              time.Time
	Provenance       model.Provenance
	Config           Config
	Findings         []model.Finding
	ScannerStatuses  []model.ScannerStatus
	LoadedScanners   map[string]bool // Names of scanner artifacts actually parsed (e.g. "trivy", "govulncheck", "semgrep", "betterleaks")
	ScannerRawCounts map[string]int  // Raw finding counts per scanner prior to deduplication (for coherence checks)
	IntelStatuses    []model.IntelStatus
	OfflineMode      bool
	KEVAvailable     bool
	Exceptions       []Exception
	VEXStatements    []VEXStatement
	Baseline         map[string]struct{}
}

// Evaluate applies the AegisPay ASPM monotonic decision engine and returns a deterministic GateReport.
func Evaluate(in EvaluateInput) model.GateReport {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	report := model.GateReport{
		SchemaVersion:   "1",
		EngineVersion:   in.EngineVersion,
		EvaluatedAt:     now.Format(time.RFC3339),
		Provenance:      in.Provenance,
		ScannerStatuses: in.ScannerStatuses,
		IntelStatuses:   in.IntelStatuses,
		Findings:        make([]model.Finding, len(in.Findings)),
	}

	// Track active, expired (exclusive: now >= expires_at), and over-duration (> MaxExceptionDays) exceptions.
	var activeExceptions []Exception
	maxHorizon := time.Duration(in.Config.MaxExceptionDays) * 24 * time.Hour
	for _, ex := range in.Exceptions {
		if !now.Before(ex.parsedExpiry) {
			report.ExpiredExceptions = append(report.ExpiredExceptions, fmt.Sprintf("%s (target=%s owner=%s expired=%s)", ex.ID, ex.TargetID, ex.Owner, ex.ExpiresAt))
			continue
		}
		if in.Config.MaxExceptionDays > 0 && ex.parsedExpiry.Sub(now) > maxHorizon {
			report.RejectedExceptions = append(report.RejectedExceptions, fmt.Sprintf("%s (target=%s owner=%s exceeds max_exception_days=%d: %s)", ex.ID, ex.TargetID, ex.Owner, in.Config.MaxExceptionDays, ex.ExpiresAt))
			continue
		}
		activeExceptions = append(activeExceptions, ex)
	}

	hasVulnFindings := false
	secretFindings := 0
	for i, f := range in.Findings {
		if f.Category == model.CategoryVuln {
			hasVulnFindings = true
		}
		if f.Category == model.CategorySecret {
			secretFindings++
		}
		if f.Fingerprint == "" {
			f.Fingerprint = f.ComputeFingerprint()
		}
		if in.Baseline != nil {
			if _, ok := in.Baseline[f.Fingerprint]; ok {
				f.InBaseline = true
			}
		}

		decideFinding(&f, in.Config, in.Provenance.Product, activeExceptions, in.VEXStatements)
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

	// Reconcile mandatory/required scanner statuses, artifact presence, and Betterleaks exit_code=10 coherence.
	mandatoryFailed := checkMandatoryScannerIntegrity(in.Config.RequiredScanners, in.ScannerStatuses, in.LoadedScanners, in.ScannerRawCounts, secretFindings)

	// Fail-closed if running online (or expecting KEV) with vulnerability findings and CISA KEV was unavailable.
	kevUnavailableFailure := false
	if in.Config.FailClosedOnKEVUnavailable && !in.OfflineMode && hasVulnFindings && !in.KEVAvailable {
		kevUnavailableFailure = true
	}

	report.Summary.TotalFindings = len(report.Findings)
	report.Summary.MandatoryScannerFailure = mandatoryFailed
	report.Summary.KEVUnavailableFailure = kevUnavailableFailure
	report.Summary.ExpiredExceptionsCount = len(report.ExpiredExceptions)
	report.Summary.RejectedExceptionsCount = len(report.RejectedExceptions)

	if report.Summary.BlockedCount > 0 ||
		(in.Config.FailClosedOnMandatoryScanner && mandatoryFailed) ||
		kevUnavailableFailure {
		report.Summary.Verdict = "BLOCK"
	} else {
		report.Summary.Verdict = "PASS"
	}

	return report
}

func checkMandatoryScannerIntegrity(required []string, statuses []model.ScannerStatus, loaded map[string]bool, rawCounts map[string]int, secretFindings int) bool {
	byName := make(map[string]model.ScannerStatus, len(statuses))
	for _, st := range statuses {
		name := strings.ToLower(strings.TrimSpace(st.Name))
		byName[name] = st
		if st.Mandatory {
			if !strings.EqualFold(st.Status, "ok") {
				return true
			}
			// If LoadedScanners is tracked, every mandatory scanner marked "ok" MUST have a parsed artifact.
			if loaded != nil && !loaded[name] {
				return true
			}
		}
		// Coherence guard: if Betterleaks reported detection (exit_code=10), parsed evidence cannot be zero.
		if name == "betterleaks" && strings.EqualFold(st.Status, "ok") && st.ExitCode == 10 {
			if rawCounts != nil {
				if rawCounts["betterleaks"] == 0 {
					return true
				}
			} else if secretFindings == 0 {
				return true
			}
		}
	}
	for _, req := range required {
		name := strings.ToLower(strings.TrimSpace(req))
		if name == "" {
			continue
		}
		st, ok := byName[name]
		if !ok || !strings.EqualFold(st.Status, "ok") {
			return true
		}
		if loaded != nil && !loaded[name] {
			return true
		}
	}
	return false
}

func decideFinding(f *model.Finding, cfg Config, evaluatedProduct string, activeExceptions []Exception, vexList []VEXStatement) {
	// 1. Confirmed secrets (Betterleaks v2): never waived by VEX; secret exceptions require explicit fingerprint match + allow_secret.
	if f.Category == model.CategorySecret {
		if ex, ok := matchException(f, activeExceptions); ok && ex.AllowSecret {
			f.Decision = model.DecisionAllowException
			f.ExceptionID = ex.ID
			f.ExceptionOwner = ex.Owner
			f.DecisionReason = fmt.Sprintf("waived by fingerprint-bound secret exception %s (owner=%s, expires=%s)", ex.ID, ex.Owner, ex.ExpiresAt)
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

	// 2. OpenVEX `not_affected` statement (product-bound, latest timestamp without tie conflict, anti-contradiction, never waives KEV unless policy allows).
	if f.Category == model.CategoryVuln && (!f.InKEV || cfg.AllowVEXOnKEV) {
		if st, ok := matchOpenVEX(f, evaluatedProduct, vexList); ok {
			f.Decision = model.DecisionAllowVEX
			f.VEXStatus = st.Status
			f.VEXJustification = st.Justification
			f.DecisionReason = fmt.Sprintf("recorded as product-bound OpenVEX not_affected (%s)", st.Justification)
			return
		}
	}

	// 3. Valid unexpired exception with owner & justification (direct KEV requires allow_kev: true unless policy allows).
	if ex, ok := matchException(f, activeExceptions); ok {
		if !f.InKEV || cfg.AllowExceptionOnKEV || ex.AllowKEV {
			f.Decision = model.DecisionAllowException
			f.ExceptionID = ex.ID
			f.ExceptionOwner = ex.Owner
			f.DecisionReason = fmt.Sprintf("approved exception %s (owner=%s, expires=%s): %s", ex.ID, ex.Owner, ex.ExpiresAt, ex.Justification)
			return
		}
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

	// 5. Pre-existing main baseline (applies only to non-secret, non-KEV, and non-reachable-related-KEV findings).
	relatedKEVReachable := f.RelatedKEV && f.Reachability == model.ReachabilityReachable
	if f.InBaseline && !(cfg.NeverBaselineKEV && (f.InKEV || relatedKEVReachable)) {
		f.Decision = model.DecisionAllowBaseline
		f.DecisionReason = "pre-existing finding present on main baseline"
		return
	}

	// 6. Category-specific monotonic policy matrix for new findings.
	// Every independent signal is evaluated and the strictest verdict wins (BLOCK > REVIEW > ALLOW_INFO).
	switch f.Category {
	case model.CategoryVuln:
		decideNewVulnerabilityMonotonic(f, cfg)
	case model.CategorySAST:
		if f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh {
			if cfg.BlockOnSASTHighOrCritical {
				f.Decision = model.DecisionBlock
				f.DecisionReason = fmt.Sprintf("new %s SAST finding in first-party code (%s)", f.Severity, f.RuleID)
			} else {
				f.Decision = model.DecisionReview
				f.DecisionReason = fmt.Sprintf("new %s SAST finding in first-party code (%s; blocking disabled in policy)", f.Severity, f.RuleID)
			}
		} else if f.Severity == model.SeverityMedium {
			f.Decision = model.DecisionReview
			f.DecisionReason = fmt.Sprintf("new MEDIUM SAST finding (%s) queued for review", f.RuleID)
		} else {
			f.Decision = model.DecisionAllowInfo
			f.DecisionReason = fmt.Sprintf("informational %s SAST finding", f.Severity)
		}
	case model.CategoryMisconfig:
		if f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh {
			if cfg.BlockOnMisconfigHighOrCritical {
				f.Decision = model.DecisionBlock
				f.DecisionReason = fmt.Sprintf("new %s infrastructure/container misconfiguration (%s)", f.Severity, f.RuleID)
			} else {
				f.Decision = model.DecisionReview
				f.DecisionReason = fmt.Sprintf("new %s infrastructure/container misconfiguration (%s; blocking disabled in policy)", f.Severity, f.RuleID)
			}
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

// decideNewVulnerabilityMonotonic evaluates every independent vulnerability rule and retains
// the strictest decision (BLOCK > REVIEW > ALLOW_INFO) so an additional risk signal (e.g. RelatedKEV
// or elevated EPSS) can NEVER downgrade an existing BLOCK to REVIEW, and disabling a block toggle
// yields REVIEW instead of silent ALLOW_INFO.
func decideNewVulnerabilityMonotonic(f *model.Finding, cfg Config) {
	hasPatch := strings.TrimSpace(f.FixedVersion) != ""

	best := model.DecisionAllowInfo
	var blockReasons []string
	var reviewReasons []string

	addSignal := func(d model.Decision, reason string) {
		if model.DecisionRank(d) > model.DecisionRank(best) {
			best = d
		}
		switch d {
		case model.DecisionBlock:
			blockReasons = append(blockReasons, reason)
		case model.DecisionReview:
			reviewReasons = append(reviewReasons, reason)
		}
	}

	orReview := func(block bool, reason string) {
		if block {
			addSignal(model.DecisionBlock, reason)
		} else {
			addSignal(model.DecisionReview, reason+" (blocking disabled in policy)")
		}
	}

	// Signal 0: Direct KEV when BlockOnKEV was switched off in policy still requires REVIEW.
	if f.InKEV {
		orReview(cfg.BlockOnKEV, fmt.Sprintf("applicable vulnerability in CISA KEV catalog (reachability=%s)", f.Reachability))
	}

	// Signal A: Related CISA KEV via OSV related graph (e.g. GO-2023-2102 / CVE-2023-39325 -> CVE-2023-44487).
	if f.RelatedKEV {
		if f.Reachability == model.ReachabilityReachable && cfg.BlockOnRelatedKEVReachable {
			addSignal(model.DecisionBlock, fmt.Sprintf("reachable vulnerability linked to CISA KEV (%s) via OSV related graph", strings.Join(f.RelatedKEVIDs, ", ")))
		} else {
			addSignal(model.DecisionReview, fmt.Sprintf("linked to CISA KEV (%s) via OSV related graph with reachability=%s", strings.Join(f.RelatedKEVIDs, ", "), f.Reachability))
		}
	}

	// Signal B: Severity x Reachability x Patch matrix.
	switch {
	case f.Severity == model.SeverityUnknown && f.Reachability == model.ReachabilityReachable:
		if hasPatch {
			orReview(cfg.BlockOnReachableUnknownSeverity, fmt.Sprintf("reachable vulnerability with unknown severity (fail-closed; fix available %s)", f.FixedVersion))
		} else {
			orReview(cfg.BlockOnReachableUnknownSeverity, "reachable vulnerability with unknown severity (fail-closed; upgrade toolchain/module or add exception)")
		}

	case f.Severity == model.SeverityCritical && f.Reachability == model.ReachabilityReachable:
		if hasPatch {
			orReview(cfg.BlockOnCriticalReachable, fmt.Sprintf("reachable CRITICAL vulnerability with fix available (%s)", f.FixedVersion))
		} else {
			orReview(cfg.BlockOnCriticalReachable, "reachable CRITICAL vulnerability with no patch available (requires fix or time-boxed exception)")
		}

	case f.Severity == model.SeverityHigh && f.Reachability == model.ReachabilityReachable && hasPatch:
		orReview(cfg.BlockOnHighReachablePatched, fmt.Sprintf("reachable HIGH vulnerability with fix available (%s)", f.FixedVersion))

	case f.Severity == model.SeverityHigh && f.Reachability == model.ReachabilityReachable && !hasPatch:
		if cfg.BlockOnHighReachableUnpatched {
			addSignal(model.DecisionBlock, "reachable HIGH vulnerability without patch (strict policy)")
		} else {
			addSignal(model.DecisionReview, "reachable HIGH vulnerability with no upstream patch yet; review compensating controls")
		}

	case f.Severity == model.SeverityCritical && f.Reachability == model.ReachabilityUnknown && hasPatch:
		orReview(cfg.BlockOnCriticalUnknownPatched, fmt.Sprintf("CRITICAL vulnerability with unknown reachability and fix available (%s)", f.FixedVersion))

	case f.Severity == model.SeverityCritical && f.Reachability == model.ReachabilityUnknown && !hasPatch:
		addSignal(model.DecisionReview, "CRITICAL vulnerability with unknown reachability and no patch; review exposure")

	case f.Severity == model.SeverityHigh && f.Reachability == model.ReachabilityUnknown && hasPatch:
		if cfg.BlockOnHighUnknownPatched {
			addSignal(model.DecisionBlock, fmt.Sprintf("HIGH vulnerability with unknown reachability and fix available (%s)", f.FixedVersion))
		} else {
			addSignal(model.DecisionReview, fmt.Sprintf("HIGH vulnerability with unknown reachability and fix available (%s); review exposure", f.FixedVersion))
		}
	}

	// Signal C: Elevated EPSS applies uniformly across REACHABLE, UNKNOWN, and NOT_REACHABLE (never weaker when reachable).
	if f.EPSSKnown && f.EPSS >= cfg.EPSSReviewThreshold {
		addSignal(model.DecisionReview, fmt.Sprintf("elevated EPSS (%.1f%% >= %.1f%%, reachability=%s)", f.EPSS*100, cfg.EPSSReviewThreshold*100, f.Reachability))
	}

	f.Decision = best
	switch best {
	case model.DecisionBlock:
		f.DecisionReason = strings.Join(blockReasons, "; ")
	case model.DecisionReview:
		f.DecisionReason = strings.Join(reviewReasons, "; ")
	default:
		if f.Reachability == model.ReachabilityNotReachable {
			f.DecisionReason = "not statically reachable by govulncheck (tracked as informational; upgrade in routine maintenance)"
		} else {
			f.DecisionReason = fmt.Sprintf("%s vulnerability below blocking threshold (reachability=%s)", f.Severity, f.Reachability)
		}
	}
}

func matchException(f *model.Finding, exceptions []Exception) (Exception, bool) {
	ids := f.AllIdentifiers()
	findingLoc := strings.TrimPrefix(strings.TrimSpace(f.Location), "./")
	for _, ex := range exceptions {
		if f.Category == model.CategorySecret {
			// Secret waivers MUST match the exact concrete finding fingerprint (bound to secret value hash).
			if ex.AllowSecret && strings.EqualFold(ex.TargetID, f.Fingerprint) {
				return ex, true
			}
			continue
		}
		if ex.Package != "" && !strings.EqualFold(strings.TrimSpace(ex.Package), strings.TrimSpace(f.Package)) {
			continue
		}
		if strings.EqualFold(ex.TargetID, f.Fingerprint) {
			return ex, true
		}
		// SAST / misconfig rule-level waivers MUST bind explicitly to a file path (never repo-wide).
		if f.Category == model.CategorySAST || f.Category == model.CategoryMisconfig {
			exPath := strings.TrimPrefix(strings.TrimSpace(ex.Path), "./")
			if exPath == "" || !strings.EqualFold(exPath, findingLoc) {
				continue
			}
		}
		if strings.EqualFold(ex.TargetID, f.RuleID) {
			return ex, true
		}
		target := strings.ToUpper(ex.TargetID)
		for _, id := range ids {
			if id == target {
				return ex, true
			}
		}
	}
	return Exception{}, false
}

// matchOpenVEX enforces strict product binding, resolves the latest statement by timestamp
// (refusing to waive on ambiguous same-timestamp status conflicts), and rejects justifications that
// directly contradict static proof of reachability from govulncheck.
func matchOpenVEX(f *model.Finding, evaluatedProduct string, statements []VEXStatement) (VEXStatement, bool) {
	prod := strings.TrimSpace(evaluatedProduct)
	if prod == "" {
		return VEXStatement{}, false
	}

	ids := f.AllIdentifiers()
	var (
		hasMatch       bool
		hasTieConflict bool
		latest         VEXStatement
	)

	for _, st := range statements {
		if !vexMatchesProduct(st, prod) || !vexMatchesVuln(st, ids) {
			continue
		}
		if !hasMatch || st.parsedTimestamp.After(latest.parsedTimestamp) {
			latest = st
			hasMatch = true
			hasTieConflict = false
		} else if st.parsedTimestamp.Equal(latest.parsedTimestamp) && st.Status != latest.Status {
			hasTieConflict = true
		}
	}

	if !hasMatch || hasTieConflict || latest.Status != "not_affected" {
		return VEXStatement{}, false
	}

	// Anti-contradiction guard: do not let VEX claim code is absent/unexecuted when govulncheck proved REACHABLE.
	if f.Reachability == model.ReachabilityReachable {
		switch latest.Justification {
		case "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path":
			return VEXStatement{}, false
		}
	}

	return latest, true
}

func vexMatchesProduct(st VEXStatement, product string) bool {
	for _, p := range st.Products {
		if strings.EqualFold(strings.TrimSpace(p.ID), product) {
			return true
		}
	}
	return false
}

func vexMatchesVuln(st VEXStatement, findingIDs []string) bool {
	vexIDs := make(map[string]struct{}, 2+len(st.Vulnerability.Aliases))
	if n := strings.ToUpper(strings.TrimSpace(st.Vulnerability.Name)); n != "" {
		vexIDs[n] = struct{}{}
	}
	if n := strings.ToUpper(strings.TrimSpace(st.Vulnerability.ID)); n != "" {
		vexIDs[n] = struct{}{}
	}
	for _, a := range st.Vulnerability.Aliases {
		if n := strings.ToUpper(strings.TrimSpace(a)); n != "" {
			vexIDs[n] = struct{}{}
		}
	}
	for _, id := range findingIDs {
		if _, ok := vexIDs[id]; ok {
			return true
		}
	}
	return false
}
