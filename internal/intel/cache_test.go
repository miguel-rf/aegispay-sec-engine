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

func TestProviderLiveFetchAndDiskCache(t *testing.T) {
	var kevHits, osvHits, epssHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			kevHits.Add(1)
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2023-44487"}]}`))
		case r.URL.Path == "/osv/GO-2023-2102":
			osvHits.Add(1)
			_, _ = w.Write([]byte(`{"aliases":["CVE-2023-39325"],"related":["CVE-2023-44487"],"database_specific":{"severity":"HIGH"}}`))
		case r.URL.Path == "/epss":
			epssHits.Add(1)
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2023-39325","epss":"0.715"}]}`))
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

	findings := []model.Finding{
		{
			CanonicalID: "GO-2023-2102",
			Aliases:     []string{"CVE-2023-39325"},
			RelatedIDs:  []string{"CVE-2023-44487"},
			Category:    model.CategoryVuln,
			Severity:    model.SeverityUnknown,
		},
	}

	p1 := makeProvider()
	if err := p1.ResolveAliases(ctx, []model.Finding{{CanonicalID: "GO-2023-2102", Category: model.CategoryVuln}}); err != nil {
		t.Fatalf("ResolveAliases p1 failed: %v", err)
	}
	if err := p1.Enrich(ctx, findings); err != nil {
		t.Fatalf("Enrich p1 failed: %v", err)
	}
	if !findings[0].RelatedKEV || len(findings[0].RelatedKEVIDs) != 1 || findings[0].RelatedKEVIDs[0] != "CVE-2023-44487" {
		t.Fatalf("expected RelatedKEV=[CVE-2023-44487], got %+v", findings[0])
	}
	if !findings[0].EPSSKnown || findings[0].EPSS < 0.70 {
		t.Fatalf("expected EPSS ~0.715, got %+v", findings[0])
	}
	if findings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected OSV severity enrichment HIGH, got %s", findings[0].Severity)
	}

	// Second provider sharing the same cacheDir MUST hit disk cache for KEV and OSV without extra HTTP calls.
	p2 := makeProvider()
	if err := p2.ResolveAliases(ctx, []model.Finding{{CanonicalID: "GO-2023-2102", Category: model.CategoryVuln}}); err != nil {
		t.Fatalf("ResolveAliases p2 failed: %v", err)
	}
	if err := p2.Enrich(ctx, findings); err != nil {
		t.Fatalf("Enrich p2 failed: %v", err)
	}

	if kevHits.Load() != 1 {
		t.Fatalf("expected KEV HTTP hits=1 (second call cached), got %d", kevHits.Load())
	}
	if osvHits.Load() != 1 {
		t.Fatalf("expected OSV HTTP hits=1 (second call cached), got %d", osvHits.Load())
	}
	if epssHits.Load() < 1 {
		t.Fatalf("expected EPSS HTTP hits>=1, got %d", epssHits.Load())
	}
}
