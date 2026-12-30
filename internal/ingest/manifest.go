package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// ScannerManifest captures upstream scanner execution statuses so `gate` fails closed
// whenever any mandatory scanner crashes, times out, or fails to produce a valid artifact.
type ScannerManifest struct {
	SchemaVersion string                `json:"schema_version,omitempty"`
	Scanners      []model.ScannerStatus `json:"scanners"`
}

// ParseScannerManifest reads and strictly validates a single-document scanner manifest JSON file.
func ParseScannerManifest(path string) ([]model.ScannerStatus, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scanner manifest %s: %w", path, err)
	}
	var m ScannerManifest
	if err := decodeSingleStrictJSON(raw, &m); err != nil {
		return nil, fmt.Errorf("parse scanner manifest %s: %w", path, err)
	}
	if m.SchemaVersion != "" && m.SchemaVersion != "1" {
		return nil, fmt.Errorf("unsupported scanner manifest schema_version %q", m.SchemaVersion)
	}
	if len(m.Scanners) == 0 {
		return nil, fmt.Errorf("scanner manifest %s contains no scanners", path)
	}
	seen := make(map[string]struct{}, len(m.Scanners))
	for i := range m.Scanners {
		m.Scanners[i].Name = strings.ToLower(strings.TrimSpace(m.Scanners[i].Name))
		m.Scanners[i].Status = strings.ToLower(strings.TrimSpace(m.Scanners[i].Status))
		if m.Scanners[i].Name == "" {
			return nil, fmt.Errorf("scanner manifest entry %d has empty name", i)
		}
		if _, dup := seen[m.Scanners[i].Name]; dup {
			return nil, fmt.Errorf("scanner manifest contains duplicate scanner %q", m.Scanners[i].Name)
		}
		seen[m.Scanners[i].Name] = struct{}{}
		switch m.Scanners[i].Status {
		case "ok", "failed", "missing", "skipped":
		default:
			return nil, fmt.Errorf("scanner manifest entry %q has invalid status %q", m.Scanners[i].Name, m.Scanners[i].Status)
		}
		if m.Scanners[i].Status == "ok" && !validOKExitCode(m.Scanners[i].Name, m.Scanners[i].ExitCode) {
			return nil, fmt.Errorf("scanner manifest entry %q reports ok with unexpected exit_code %d", m.Scanners[i].Name, m.Scanners[i].ExitCode)
		}
	}
	return m.Scanners, nil
}

func validOKExitCode(scanner string, code int) bool {
	if code == 0 {
		return true
	}
	if scanner == "betterleaks" && code == 10 {
		return true
	}
	return false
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

func decodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON content")
	}
	return nil
}
