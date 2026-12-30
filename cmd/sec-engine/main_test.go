package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestCLIGateEndToEndHardenedContracts(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")
	tmpDir := t.TempDir()

	t.Run("ZeroScannerInputsFailClosedWithExit2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"gate", "--offline"}, &stdout, &stderr)
		if code != exitError {
			t.Fatalf("expected exit 2 when no scanner inputs provided, got %d", code)
		}
	})

	t.Run("BetterleaksTreeAndGitCommitRangeBothIngested", func(t *testing.T) {
		blTree := filepath.Join(tmpDir, "bl-tree.json")
		blGit := filepath.Join(tmpDir, "bl-git.json")
		outJSON := filepath.Join(tmpDir, "merged-bl.json")

		_ = os.WriteFile(blTree, []byte(`{"schema_version":"1","findings":[{"rule_id":"rule-tree","location":{"path":"a.env","start_line":1}}]}`), 0o600)
		_ = os.WriteFile(blGit, []byte(`{"schema_version":"1","findings":[{"rule_id":"rule-git","location":{"path":"b.env","start_line":2}}]}`), 0o600)

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"gate",
			"--betterleaks-json", blTree,
			"--betterleaks-git-json", blGit,
			"--repo", "miguel-rf/aegispay-api",
			"--commit", "1111222233334444",
			"--product", "pkg:golang/github.com/miguel-rf/aegispay-api",
			"--offline",
			"--out-json", outJSON,
		}, &stdout, &stderr)

		if code != exitBlock {
			t.Fatalf("expected exit 1 (BLOCK), got %d (stderr=%s)", code, stderr.String())
		}
		raw, _ := os.ReadFile(outJSON)
		var rep model.GateReport
		_ = json.Unmarshal(raw, &rep)
		if rep.Summary.BlockedCount != 2 {
			t.Fatalf("expected both tree AND git-range secrets reported (2 blocked), got %+v", rep.Summary)
		}
		if rep.Provenance.Repository != "miguel-rf/aegispay-api" || rep.Provenance.PolicySHA256 == "" {
			t.Fatalf("expected provenance metadata populated, got %+v", rep.Provenance)
		}
	})

	t.Run("BlockingFixturesReturnExit1AndWriteOutputs", func(t *testing.T) {
		outJSON := filepath.Join(tmpDir, "gate.json")
		outMD := filepath.Join(tmpDir, "gate.md")
		outSARIF := filepath.Join(tmpDir, "gate.sarif")

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"gate",
			"--trivy-json", filepath.Join(fixturesDir, "trivy_vuln_mix.json"),
			"--govulncheck-sarif", filepath.Join(fixturesDir, "govulncheck_reachability.sarif"),
			"--semgrep-sarif", filepath.Join(fixturesDir, "semgrep_sast.sarif"),
			"--betterleaks-json", filepath.Join(fixturesDir, "betterleaks_v2_secret.json"),
			"--intel-snapshot", filepath.Join(fixturesDir, "intel_snapshot.json"),
			"--policy", filepath.Join(fixturesDir, "policy_default.json"),
			"--exceptions", filepath.Join(fixturesDir, "exceptions.json"),
			"--vex", filepath.Join(fixturesDir, "vex.openvex.json"),
			"--product", "pkg:golang/github.com/miguel-rf/aegispay-api",
			"--offline",
			"--now", "2026-12-30T12:00:00Z",
			"--out-json", outJSON,
			"--out-md", outMD,
			"--out-sarif", outSARIF,
		}, &stdout, &stderr)

		if code != exitBlock {
			t.Fatalf("expected exit 1 (BLOCK), got %d (stderr=%s)", code, stderr.String())
		}
		if _, err := os.Stat(outSARIF); err != nil {
			t.Fatalf("expected out-sarif file: %v", err)
		}
	})

	t.Run("CleanRunReturnsExit0", func(t *testing.T) {
		cleanTrivy := filepath.Join(tmpDir, "clean-trivy.json")
		cleanBL := filepath.Join(tmpDir, "clean-bl.json")
		cleanManifest := filepath.Join(tmpDir, "manifest.json")

		_ = os.WriteFile(cleanTrivy, []byte(`{"SchemaVersion":2,"ArtifactName":".","Results":[]}`), 0o600)
		_ = os.WriteFile(cleanBL, []byte(`{"schema_version":"1","findings":[]}`), 0o600)
		_ = os.WriteFile(cleanManifest, []byte(`{"schema_version":"1","scanners":[{"name":"trivy","mandatory":true,"status":"ok","exit_code":0},{"name":"betterleaks","mandatory":true,"status":"ok","exit_code":0}]}`), 0o600)

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"gate",
			"--trivy-json", cleanTrivy,
			"--betterleaks-json", cleanBL,
			"--scanner-manifest", cleanManifest,
			"--offline",
		}, &stdout, &stderr)
		if code != exitPass {
			t.Fatalf("expected exit 0 (PASS), got %d (stderr=%s)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "🟢 PASS") {
			t.Fatalf("expected PASS banner, got:\n%s", stdout.String())
		}
	})

	t.Run("InvalidFlagOrUnknownSubcommandReturnsExit2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"gate", "--unknown-flag"}, &stdout, &stderr); code != exitError {
			t.Fatalf("expected exit 2 on bad flag, got %d", code)
		}
		if code := run([]string{"watch"}, &stdout, &stderr); code != exitError {
			t.Fatalf("expected exit 2 on unimplemented watch stub, got %d", code)
		}
	})
}
