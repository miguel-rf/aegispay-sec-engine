package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// ScannerManifest captures upstream scanner execution statuses so `gate` fails closed
// whenever any mandatory scanner crashes, times out, or fails to produce a valid artifact.
type ScannerManifest struct {
	Scanners []model.ScannerStatus `json:"scanners"`
}

// ParseScannerManifest reads and strictly validates a scanner execution manifest JSON file.
func ParseScannerManifest(path string) ([]model.ScannerStatus, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scanner manifest %s: %w", path, err)
	}
	var m ScannerManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse scanner manifest %s: %w", path, err)
	}
	for i := range m.Scanners {
		m.Scanners[i].Name = strings.TrimSpace(m.Scanners[i].Name)
		m.Scanners[i].Status = strings.ToLower(strings.TrimSpace(m.Scanners[i].Status))
		if m.Scanners[i].Name == "" {
			return nil, fmt.Errorf("scanner manifest entry %d has empty name", i)
		}
		if m.Scanners[i].Status == "" {
			return nil, fmt.Errorf("scanner manifest entry %q has empty status", m.Scanners[i].Name)
		}
	}
	return m.Scanners, nil
}
