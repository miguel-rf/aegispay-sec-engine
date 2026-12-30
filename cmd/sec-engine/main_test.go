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

func TestCLIGateEndToEndExitCodesAndOutputs(t *testing.T) {
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")
	tmpDir := t.TempDir()

	t.Run("BlockingFixturesReturnExit1AndWriteJSONMarkdownSARIF", func(t *testing.T) {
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
			"--offline",
			"--now", "2026-12-30T12:00:00Z",
			"--out-json", outJSON,
			"--out-md", outMD,
			"--out-sarif", outSARIF,
		}, &stdout, &stderr)

		if code != exitBlock {
			t.Fatalf("expected exit %d (BLOCK), got %d (stderr=%s)", exitBlock, code, stderr.String())
		}

		rawJSON, err := os.ReadFile(outJSON)
		if err != nil {
			t.Fatalf("read out-json: %v", err)
		}
		var rep model.GateReport
		if err := json.Unmarshal(rawJSON, &rep); err != nil {
			t.Fatalf("unmarshal gate.json: %v", err)
		}
		if rep.Summary.Verdict != "BLOCK" || rep.Summary.BlockedCount == 0 {
			t.Fatalf("unexpected summary: %+v", rep.Summary)
		}
		if _, err := os.Stat(outMD); err != nil {
			t.Fatalf("expected out-md file: %v", err)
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
		_ = os.WriteFile(cleanManifest, []byte(`{"scanners":[{"name":"trivy","mandatory":true,"status":"ok","exit_code":0},{"name":"betterleaks","mandatory":true,"status":"ok","exit_code":0}]}`), 0o600)

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"gate",
			"--trivy-json", cleanTrivy,
			"--betterleaks-json", cleanBL,
			"--scanner-manifest", cleanManifest,
			"--offline",
		}, &stdout, &stderr)
		if code != exitPass {
			t.Fatalf("expected exit %d (PASS), got %d (stderr=%s)", exitPass, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "🟢 PASS") {
			t.Fatalf("expected PASS markdown banner, got:\n%s", stdout.String())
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
