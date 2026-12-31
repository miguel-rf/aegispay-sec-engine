package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestBetterleaksFingerprintFollowsSecretValue verifies H-21: secret fingerprints bind to
// Betterleaks v2's match.fingerprint value hash rather than brittle line numbers.
func TestBetterleaksFingerprintFollowsSecretValue(t *testing.T) {
	fingerprint := func(value string, line int) string {
		p := filepath.Join(t.TempDir(), "bl.json")
		doc := fmt.Sprintf(`{"schema_version":"1","findings":[{"rule_id":"github-pat","match":{"value":"REDACTED","fingerprint":%q},"location":{"path":"./a.go","start_line":%d}}]}`, value, line)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := ParseBetterleaksJSON(p)
		if err != nil || len(f) != 1 {
			t.Fatalf("findings=%d err=%v", len(f), err)
		}
		return f[0].Fingerprint
	}
	if fingerprint("aaa", 4) == fingerprint("bbb", 4) {
		t.Error("a different secret on the same line kept the waived fingerprint")
	}
	if fingerprint("aaa", 4) != fingerprint("aaa", 9) {
		t.Error("moving the same secret changed its fingerprint")
	}
}

func TestSARIFRequiresVersion210(t *testing.T) {
	p := filepath.Join(t.TempDir(), "old.sarif")
	if err := os.WriteFile(p, []byte(`{"version":"2.0.0","runs":[{"tool":{"driver":{"name":"Semgrep"}},"results":[]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSemgrepSARIF(p); err == nil {
		t.Error("Semgrep parser accepted non-2.1.0 SARIF version")
	}
	if _, err := ParseGovulncheckSARIF(p); err == nil {
		t.Error("govulncheck parser accepted non-2.1.0 SARIF version")
	}
}
