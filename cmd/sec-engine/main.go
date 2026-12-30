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
var Version = "0.1.0-dev"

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
		fmt.Fprintf(stderr, "subcommand %q is scheduled for Weeks 13-14 (v0.1 currently implements 'gate' and 'version')\n", args[0])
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
	fmt.Fprintln(w, "AegisPay ASPM & Regulatory Security Engine (v0.1)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  sec-engine gate [flags]     Evaluate multi-scanner PR findings against policy, VEX, exceptions & main baseline")
	fmt.Fprintln(w, "  sec-engine watch            [Planned Weeks 13-14] Continuous SBOM -> OSV -> KEV/EPSS monitoring")
	fmt.Fprintln(w, "  sec-engine assess           [Planned Weeks 13-14] Incident & active exploitation assessment (DORA / CRA C/2026/6013)")
	fmt.Fprintln(w, "  sec-engine report           [Planned Weeks 13-14] Human-reviewed DORA / CRA regulatory drafts")
	fmt.Fprintln(w, "  sec-engine version          Print version")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exit codes (gate):")
	fmt.Fprintln(w, "  0  PASS  (no blocking findings and all mandatory scanners healthy)")
	fmt.Fprintln(w, "  1  BLOCK (blocking security findings or mandatory scanner failure)")
	fmt.Fprintln(w, "  2  ERROR (invalid CLI flags, unreadable config/policy, or malformed scanner file)")
}

func runGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	trivyPath := fs.String("trivy-json", "", "path to Trivy JSON output (vuln + misconfig)")
	govulnPath := fs.String("govulncheck-sarif", "", "path to govulncheck SARIF output")
	semgrepPath := fs.String("semgrep-sarif", "", "path to Semgrep SARIF output")
	betterleaksPath := fs.String("betterleaks-json", "", "path to Betterleaks v2 JSON output")
	manifestPath := fs.String("scanner-manifest", "", "path to scanner status manifest JSON (fail-closed check)")
	policyPath := fs.String("policy", "", "path to ASPM policy JSON (defaults to Blueprint v2.1 policy)")
	exceptionsPath := fs.String("exceptions", "", "path to time-boxed exceptions JSON")
	vexPath := fs.String("vex", "", "path to OpenVEX JSON document")
	baselinePath := fs.String("baseline", "", "path to main baseline JSON (prior GateReport or fingerprints file)")
	intelSnapshot := fs.String("intel-snapshot", "", "path to offline KEV/EPSS/OSV snapshot JSON")
	cacheDir := fs.String("cache-dir", "", "optional disk cache directory for OSV/KEV/EPSS feeds")
	offline := fs.Bool("offline", false, "disable live network calls to OSV/KEV/EPSS (use snapshot/cache only)")
	failOnIntelErr := fs.Bool("fail-on-intel-error", false, "exit 2 if live OSV/KEV/EPSS enrichment fails")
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

	cfg, err := policy.LoadConfig(*policyPath)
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

	var rawFindings []model.Finding
	load := func(path string, parser func(string) ([]model.Finding, error)) error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		items, parseErr := parser(path)
		if parseErr != nil {
			return parseErr
		}
		rawFindings = append(rawFindings, items...)
		return nil
	}

	if err := load(*trivyPath, ingest.ParseTrivyJSON); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load(*govulnPath, ingest.ParseGovulncheckSARIF); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load(*semgrepPath, ingest.ParseSemgrepSARIF); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}
	if err := load(*betterleaksPath, ingest.ParseBetterleaksJSON); err != nil {
		fmt.Fprintf(stderr, "ingest error: %v\n", err)
		return exitError
	}

	intelProvider := intel.NewProvider(*cacheDir, *offline)
	if strings.TrimSpace(*intelSnapshot) != "" {
		if err := intelProvider.LoadSnapshot(*intelSnapshot); err != nil {
			fmt.Fprintf(stderr, "intel snapshot error: %v\n", err)
			return exitError
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := intelProvider.ResolveAliases(ctx, rawFindings); err != nil {
		fmt.Fprintf(stderr, "warning: OSV alias resolution incomplete: %v\n", err)
		if *failOnIntelErr {
			return exitError
		}
	}

	deduped := alias.Deduplicate(rawFindings, intelProvider.AliasEntries())

	if err := intelProvider.Enrich(ctx, deduped); err != nil {
		fmt.Fprintf(stderr, "warning: KEV/EPSS enrichment incomplete: %v\n", err)
		if *failOnIntelErr {
			return exitError
		}
	}

	gateReport := policy.Evaluate(policy.EvaluateInput{
		EngineVersion:   Version,
		Now:             evalNow,
		Config:          cfg,
		Findings:        deduped,
		ScannerStatuses: scannerStatuses,
		Exceptions:      exceptions,
		VEXStatements:   vexStatements,
		Baseline:        baseline,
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
