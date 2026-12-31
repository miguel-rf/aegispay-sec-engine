package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/alias"
	"github.com/miguel-rf/aegispay-sec-engine/internal/ingest"
	"github.com/miguel-rf/aegispay-sec-engine/internal/intel"
	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
	"github.com/miguel-rf/aegispay-sec-engine/internal/policy"
	"github.com/miguel-rf/aegispay-sec-engine/internal/report"
)

// Version is overridden at build time via -ldflags="-X main.Version=...".
var Version = "0.1.2-dev"

const (
	exitPass  = 0
	exitBlock = 1
	exitError = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitError
	}

	switch args[0] {
	case "gate":
		return runGate(args[1:], stdout, stderr)
	case "watch", "assess", "report":
		fmt.Fprintf(stderr, "subcommand %q is scheduled for Weeks 13-14 (v0.1.2 currently implements 'gate' and 'version')\n", args[0])
		return exitError
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "aegispay-sec-engine %s\n", Version)
		return exitPass
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitPass
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitError
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "AegisPay ASPM & Regulatory Security Engine (v0.1.2)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  sec-engine gate [flags]     Evaluate multi-scanner PR findings against policy, VEX, exceptions & main baseline")
	fmt.Fprintln(w, "  sec-engine watch            [Planned Weeks 13-14] Continuous SBOM -> OSV -> KEV/EPSS monitoring")
	fmt.Fprintln(w, "  sec-engine assess           [Planned Weeks 13-14] Incident & active exploitation assessment (DORA / CRA C/2026/6013)")
	fmt.Fprintln(w, "  sec-engine report           [Planned Weeks 13-14] Human-reviewed DORA / CRA regulatory drafts")
	fmt.Fprintln(w, "  sec-engine version          Print version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exit codes (gate):")
	fmt.Fprintln(w, "  0  PASS  (complete evaluation with no blocking findings)")
	fmt.Fprintln(w, "  1  BLOCK (blocking findings, mandatory scanner failure, or KEV unavailability)")
	fmt.Fprintln(w, "  2  ERROR (invalid CLI flags, zero scanner inputs, unreadable config/policy, or malformed scanner file)")
}

func runGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	trivyPath := fs.String("trivy-json", "", "path to Trivy JSON output (vuln + misconfig)")
	govulnPath := fs.String("govulncheck-sarif", "", "path to govulncheck SARIF output")
	semgrepPath := fs.String("semgrep-sarif", "", "path to Semgrep SARIF output")
	betterleaksPath := fs.String("betterleaks-json", "", "path to Betterleaks v2 working-tree JSON output")
	betterleaksGitPath := fs.String("betterleaks-git-json", "", "optional path to Betterleaks v2 commit-range JSON output")
	manifestPath := fs.String("scanner-manifest", "", "path to scanner status manifest JSON (fail-closed check)")
	policyPath := fs.String("policy", "", "path to ASPM policy JSON (defaults to hardened v0.1.2 policy)")
	exceptionsPath := fs.String("exceptions", "", "path to time-boxed exceptions JSON")
	vexPath := fs.String("vex", "", "path to OpenVEX v0.2.0 JSON document")
	baselinePath := fs.String("baseline", "", "path to main baseline JSON (prior GateReport or fingerprints file)")
	intelSnapshot := fs.String("intel-snapshot", "", "path to offline KEV/EPSS/OSV snapshot JSON")
	cacheDir := fs.String("cache-dir", "", "optional disk cache directory for OSV/KEV/EPSS feeds")
	offline := fs.Bool("offline", false, "disable live network calls to OSV/KEV/EPSS (use snapshot/cache only)")
	failOnIntelErr := fs.Bool("fail-on-intel-error", false, "exit 2 if any live OSV/KEV/EPSS feed query fails")
	productID := fs.String("product", "", "evaluated product identifier (e.g. pkg:golang/github.com/miguel-rf/aegispay-api) required for OpenVEX matching")
	repoName := fs.String("repo", "", "evaluated repository identifier (for provenance)")
	commitSHA := fs.String("commit", "", "evaluated commit SHA (for provenance)")
	rulesRef := fs.String("rules-ref", "", "pinned rules revision (for provenance)")
	nowOverride := fs.String("now", "", "override UTC evaluation timestamp in RFC3339 (for deterministic tests)")
	outJSON := fs.String("out-json", "", "write structured GateReport JSON to file")
	outMD := fs.String("out-md", "", "write Markdown summary to file (e.g. $GITHUB_STEP_SUMMARY)")
	outSARIF := fs.String("out-sarif", "", "write unified SARIF 2.1.0 report to file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitPass
		}
		return exitError
	}

	evalNow := time.Now().UTC()
	if strings.TrimSpace(*nowOverride) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*nowOverride))
		if err != nil {
			fmt.Fprintf(stderr, "invalid --now timestamp: %v\n", err)
			return exitError
		}
		evalNow = parsed.UTC()
	}

	cfg, policyDigest, err := policy.LoadConfigWithDigest(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "policy error: %v\n", err)
		return exitError
	}
	exceptions, err := policy.LoadExceptions(*exceptionsPath)
	if err != nil {
		fmt.Fprintf(stderr, "exceptions error: %v\n", err)
		return exitError
	}
	vexStatements, err := policy.LoadOpenVEX(*vexPath)
	if err != nil {
		fmt.Fprintf(stderr, "OpenVEX error: %v\n", err)
		return exitError
	}
	baseline, err := policy.LoadBaselineFingerprints(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "baseline error: %v\n", err)
		return exitError
	}

	var scannerStatuses []model.ScannerStatus
	if strings.TrimSpace(*manifestPath) != "" {
		scannerStatuses, err = ingest.ParseScannerManifest(*manifestPath)
		if err != nil {
			fmt.Fprintf(stderr, "scanner manifest error: %v\n", err)
			return exitError
		}
	}

	loadedScanners := make(map[string]bool)
	scannerRawCounts := make(map[string]int)
	var rawFindings []model.Finding
	load := func(scannerName, path string, parser func(string) ([]model.Finding, error)) error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		items, parseErr := parser(path)
		if parseErr != nil {
			return parseErr
		}
		loadedScanners[scannerName] = true
		scannerRawCounts[scannerName] += len(items)
		rawFindings = append(rawFindings, items...)
		return nil
	}

	if err := load("trivy", *trivyPath, ingest.ParseTrivyJSON); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load("govulncheck", *govulnPath, ingest.ParseGovulncheckSARIF); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load("semgrep", *semgrepPath, ingest.ParseSemgrepSARIF); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load("betterleaks", *betterleaksPath, ingest.ParseBetterleaksJSON); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load("betterleaks", *betterleaksGitPath, ingest.ParseBetterleaksGitJSON); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}

	// Fail-closed: never emit PASS when zero scanner artifacts were supplied (unless manifest already declares a mandatory failure).
	if len(loadedScanners) == 0 {
		hasDeclaredFailure := false
		for _, st := range scannerStatuses {
			if st.Mandatory && !strings.EqualFold(st.Status, "ok") {
				hasDeclaredFailure = true
				break
			}
		}
		if !hasDeclaredFailure {
			fmt.Fprintln(stderr, "error: at least one scanner report input (--trivy-json, --govulncheck-sarif, --semgrep-sarif, or --betterleaks-json) is required")
			return exitError
		}
	}

	intelProvider := intel.NewProvider(*cacheDir, *offline)
	if strings.TrimSpace(*intelSnapshot) != "" {
		if err := intelProvider.LoadSnapshot(*intelSnapshot, evalNow); err != nil {
			fmt.Fprintf(stderr, "intel snapshot error: %v\n", err)
			return exitError
		}
	}

	// 1) Dedicated KEV budget FIRST so large OSV batches can never starve KEV availability.
	kevCtx, kevCancel := context.WithTimeout(context.Background(), 12*time.Second)
	kevErr := intelProvider.LoadKEV(kevCtx)
	kevCancel()
	if kevErr != nil {
		fmt.Fprintf(stderr, "warning: CISA KEV unavailable: %v\n", kevErr)
		if *failOnIntelErr {
			return exitError
		}
	}

	// 2) Dedicated OSV alias resolution budget.
	osvCtx, osvCancel := context.WithTimeout(context.Background(), 15*time.Second)
	osvErr := intelProvider.ResolveAliases(osvCtx, rawFindings)
	osvCancel()
	if osvErr != nil {
		fmt.Fprintf(stderr, "warning: OSV alias resolution incomplete: %v\n", osvErr)
		if *failOnIntelErr {
			return exitError
		}
	}

	deduped := alias.Deduplicate(rawFindings, intelProvider.AliasEntries())

	// 3) Dedicated EPSS enrichment budget.
	epssCtx, epssCancel := context.WithTimeout(context.Background(), 10*time.Second)
	epssErr := intelProvider.Enrich(epssCtx, deduped)
	epssCancel()
	if epssErr != nil {
		fmt.Fprintf(stderr, "warning: EPSS enrichment incomplete: %v\n", epssErr)
		if *failOnIntelErr {
			return exitError
		}
	}

	gateReport := policy.Evaluate(policy.EvaluateInput{
		EngineVersion: Version,
		Now:           evalNow,
		Provenance: model.Provenance{
			Repository:   strings.TrimSpace(*repoName),
			CommitSHA:    strings.TrimSpace(*commitSHA),
			Product:      strings.TrimSpace(*productID),
			PolicySHA256: policyDigest,
			RulesRef:     strings.TrimSpace(*rulesRef),
		},
		Config:           cfg,
		Findings:         deduped,
		ScannerStatuses:  scannerStatuses,
		LoadedScanners:   loadedScanners,
		ScannerRawCounts: scannerRawCounts,
		IntelStatuses:    intelProvider.Statuses(),
		OfflineMode:      *offline,
		KEVAvailable:     intelProvider.KEVAvailable(),
		Exceptions:       exceptions,
		VEXStatements:    vexStatements,
		Baseline:         baseline,
	})

	md := report.RenderMarkdown(gateReport)
	fmt.Fprint(stdout, md)

	if strings.TrimSpace(*outJSON) != "" {
		raw, err := json.MarshalIndent(gateReport, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "marshal json report: %v\n", err)
			return exitError
		}
		if err := writeOutputFile(*outJSON, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "write --out-json: %v\n", err)
			return exitError
		}
	}
	if strings.TrimSpace(*outMD) != "" {
		if err := writeOutputFile(*outMD, []byte(md)); err != nil {
			fmt.Fprintf(stderr, "write --out-md: %v\n", err)
			return exitError
		}
	}
	if strings.TrimSpace(*outSARIF) != "" {
		sarifBytes, err := report.RenderSARIF(gateReport)
		if err != nil {
			fmt.Fprintf(stderr, "marshal sarif report: %v\n", err)
			return exitError
		}
		if err := writeOutputFile(*outSARIF, append(sarifBytes, '\n')); err != nil {
			fmt.Fprintf(stderr, "write --out-sarif: %v\n", err)
			return exitError
		}
	}

	if gateReport.Summary.Verdict == "BLOCK" {
		return exitBlock
	}
	return exitPass
}

func writeOutputFile(path string, content []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	return os.WriteFile(path, content, 0o600)
}
