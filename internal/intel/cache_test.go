package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

func TestProviderKEVFirstOSVCaseSensitivityFixedVersionAndSeparateRelatedEPSS(t *testing.T) {
	var kevHits, osvHits, epssHits atomic.Int32
	var queriedGHSAPath atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			kevHits.Add(1)
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2023-44487"}]}`))
		case r.URL.Path == "/osv/GHSA-mh63-6h87-95cp":
			queriedGHSAPath.Store(r.URL.Path)
			osvHits.Add(1)
			_, _ = w.Write([]byte(`{"aliases":["CVE-2026-78669"],"related":["CVE-2023-44487"],"database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"1.27.5"}]}]}]}`))
		case r.URL.Path == "/osv/CVE-2099-0001":
			http.NotFound(w, r) // Normal OSV 404 miss MUST NOT fail resolution
		case r.URL.Path == "/epss":
			epssHits.Add(1)
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2023-44487","epss":"0.94"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	ctx := context.Background()

	makeProvider := func() *Provider {
		p := NewProvider(cacheDir, false)
		p.HTTPClient = srv.Client()
		p.KEVURL = srv.URL + "/kev"
		p.OSVURL = srv.URL + "/osv"
		p.EPSSURL = srv.URL + "/epss"
		p.CacheTTL = time.Hour
		return p
	}

	raw := []model.Finding{
		{
			CanonicalID: "GHSA-MH63-6H87-95CP", // Stored uppercase internally, MUST query lowercase suffix on OSV!
			RelatedIDs:  []string{"CVE-2023-44487"},
			Category:    model.CategoryVuln,
			Severity:    model.SeverityUnknown,
		},
		{
			CanonicalID: "CVE-2099-0001", // 404 on OSV -> normal miss
			Category:    model.CategoryVuln,
			Severity:    model.SeverityLow,
		},
	}

	p1 := makeProvider()
	if err := p1.LoadKEV(ctx); err != nil {
		t.Fatalf("LoadKEV failed: %v", err)
	}
	if !p1.KEVAvailable() {
		t.Fatal("expected KEVAvailable() == true")
	}
	if err := p1.ResolveAliases(ctx, raw); err != nil {
		t.Fatalf("ResolveAliases should ignore normal OSV 404 misses, got: %v", err)
	}
	if gotPath, _ := queriedGHSAPath.Load().(string); gotPath != "/osv/GHSA-mh63-6h87-95cp" {
		t.Fatalf("expected OSV lowercase GHSA query /osv/GHSA-mh63-6h87-95cp, got %q", gotPath)
	}
	if err := p1.Enrich(ctx, raw); err != nil {
		t.Fatalf("Enrich failed: %v", err)
	}

	if raw[0].Severity != model.SeverityHigh || raw[0].FixedVersion != "1.27.5" {
		t.Fatalf("expected OSV severity HIGH and fixed 1.27.5, got %+v", raw[0])
	}
	if raw[0].EPSSKnown {
		t.Fatalf("related CVE EPSS must NOT overwrite direct EPSS field: %+v", raw[0])
	}
	if !raw[0].RelatedEPSSKnown || raw[0].RelatedEPSSID != "CVE-2023-44487" || raw[0].RelatedEPSS < 0.90 {
		t.Fatalf("expected separate RelatedEPSS from CVE-2023-44487, got %+v", raw[0])
	}

	// Second provider sharing cacheDir MUST reuse disk cache for KEV and OSV.
	p2 := makeProvider()
	if err := p2.LoadKEV(ctx); err != nil {
		t.Fatalf("cached LoadKEV failed: %v", err)
	}
	if err := p2.ResolveAliases(ctx, raw[:1]); err != nil {
		t.Fatalf("cached ResolveAliases failed: %v", err)
	}
	if kevHits.Load() != 1 || osvHits.Load() != 1 {
		t.Fatalf("expected KEV=1 and OSV=1 HTTP hits (cached), got KEV=%d OSV=%d", kevHits.Load(), osvHits.Load())
	}
	if epssHits.Load() < 1 {
		t.Fatalf("expected EPSS hits >= 1, got %d", epssHits.Load())
	}
}

func TestEmptyKEVCatalogRejectedFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	p := NewProvider(t.TempDir(), false)
	p.HTTPClient = srv.Client()
	p.KEVURL = srv.URL
	if err := p.LoadKEV(context.Background()); err == nil {
		t.Fatal("expected unexpectedly empty KEV catalog to fail")
	}
	if p.KEVAvailable() {
		t.Fatal("expected KEVAvailable() == false after empty KEV feed")
	}
}
