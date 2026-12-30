package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miguel-rf/aegispay-sec-engine/internal/alias"
	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

const (
	DefaultKEVURL      = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSBaseURL = "https://api.first.org/data/v1/epss"
	DefaultOSVBaseURL  = "https://api.osv.dev/v1/vulns"
	DefaultCacheTTL    = 24 * time.Hour
	DefaultSnapshotTTL = 7 * 24 * time.Hour
	maxIntelBodyBytes  = 32 << 20 // 32 MiB cap for CISA KEV catalog
	maxLiveOSVQueries  = 50
)

var errNotFoundInFeed = errors.New("not found in feed")

// Snapshot is an offline/cached representation of KEV, EPSS, and OSV alias/related intel.
type Snapshot struct {
	UpdatedAt string                  `json:"updated_at,omitempty"`
	KEV       []string                `json:"kev"`
	EPSS      map[string]float64      `json:"epss"`
	OSV       map[string]OSVReference `json:"osv"`
}

// OSVReference stores exact aliases, related IDs, and optional severity/fixed hints from OSV.
type OSVReference struct {
	Aliases      []string `json:"aliases,omitempty"`
	Related      []string `json:"related,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
}

// Provider enriches findings with KEV, EPSS, and OSV data using offline snapshots, disk cache, or live feeds.
type Provider struct {
	Offline        bool
	CacheDir       string
	CacheTTL       time.Duration
	MaxSnapshotAge time.Duration
	HTTPClient     *http.Client
	KEVURL         string
	EPSSURL        string
	OSVURL         string

	kevSet         map[string]struct{}
	epssMap        map[string]float64
	osvMap         map[string]OSVReference
	loadedAt       time.Time
	snapshotLoaded bool
	snapshotDate   string
	kevStatus      model.IntelStatus
	epssStatus     model.IntelStatus
	osvStatus      model.IntelStatus
}

// NewProvider initializes an intelligence provider with safe HTTP timeouts and redirect checks.
func NewProvider(cacheDir string, offline bool) *Provider {
	return &Provider{
		Offline:        offline,
		CacheDir:       cacheDir,
		CacheTTL:       DefaultCacheTTL,
		MaxSnapshotAge: DefaultSnapshotTTL,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too many redirects fetching threat intel")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL.Scheme)
				}
				return nil
			},
		},
		KEVURL:     DefaultKEVURL,
		EPSSURL:    DefaultEPSSBaseURL,
		OSVURL:     DefaultOSVBaseURL,
		kevSet:     make(map[string]struct{}),
		epssMap:    make(map[string]float64),
		osvMap:     make(map[string]OSVReference),
		kevStatus:  model.IntelStatus{Source: "cisa_kev", Status: "skipped"},
		epssStatus: model.IntelStatus{Source: "first_epss", Status: "skipped"},
		osvStatus:  model.IntelStatus{Source: "osv", Status: "skipped"},
	}
}

// LoadSnapshot loads deterministic offline threat-intel JSON into the provider and records freshness.
func (p *Provider) LoadSnapshot(path string, now time.Time) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read intel snapshot %s: %w", path, err)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("parse intel snapshot %s: %w", path, err)
	}
	for _, cve := range snap.KEV {
		if n := norm(cve); n != "" {
			p.kevSet[n] = struct{}{}
		}
	}
	for cve, score := range snap.EPSS {
		if n := norm(cve); n != "" {
			p.epssMap[n] = score
		}
	}
	for id, ref := range snap.OSV {
		if n := norm(id); n != "" {
			p.osvMap[n] = normalizeOSVRef(ref)
		}
	}
	p.snapshotLoaded = true
	p.snapshotDate = strings.TrimSpace(snap.UpdatedAt)
	p.loadedAt = now.UTC()

	status := "snapshot"
	if p.snapshotDate != "" && p.MaxSnapshotAge > 0 && !now.IsZero() {
		if ts, err := time.Parse(time.RFC3339, p.snapshotDate); err == nil {
			if now.Sub(ts) > p.MaxSnapshotAge {
				status = "stale"
			}
		}
	}
	p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: status, Entries: len(p.kevSet), UpdatedAt: p.snapshotDate}
	p.epssStatus = model.IntelStatus{Source: "first_epss", Status: status, Entries: len(p.epssMap), UpdatedAt: p.snapshotDate}
	p.osvStatus = model.IntelStatus{Source: "osv", Status: status, Entries: len(p.osvMap), UpdatedAt: p.snapshotDate}
	return nil
}

// Statuses returns explicit health metadata for KEV, EPSS, and OSV.
func (p *Provider) Statuses() []model.IntelStatus {
	return []model.IntelStatus{p.kevStatus, p.epssStatus, p.osvStatus}
}

// KEVAvailable reports whether CISA KEV was loaded cleanly (either live/cached or fresh snapshot).
func (p *Provider) KEVAvailable() bool {
	return p.kevStatus.Status == "ok" || p.kevStatus.Status == "snapshot"
}

// AliasEntries returns the alias/related table known by the provider for alias deduplication.
func (p *Provider) AliasEntries() map[string]alias.Entry {
	out := make(map[string]alias.Entry, len(p.osvMap))
	for id, ref := range p.osvMap {
		out[id] = alias.Entry{
			Aliases: ref.Aliases,
			Related: ref.Related,
		}
	}
	return out
}

// LoadKEV loads the mandatory CISA KEV catalog first with its own dedicated budget so large OSV
// batches can never starve KEV availability.
func (p *Provider) LoadKEV(ctx context.Context) error {
	if p.snapshotLoaded && len(p.kevSet) > 0 {
		return nil
	}
	if p.Offline {
		cacheFile := p.cachePath("cisa_kev.json")
		if raw, ok := p.readFreshCache(cacheFile); ok {
			if err := p.parseKEVBytes(raw); err == nil {
				p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "ok", Entries: len(p.kevSet)}
				return nil
			}
		}
		p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "skipped"}
		return nil
	}

	if err := p.ensureKEVLoaded(ctx); err != nil {
		p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "unavailable", Error: err.Error()}
		return err
	}
	return nil
}

// ResolveAliases fetches OSV metadata (using disk cache when fresh) for vulnerability IDs not already known.
// HTTP 404 responses are normal misses (ID not indexed in OSV) and do not degrade status.
func (p *Provider) ResolveAliases(ctx context.Context, findings []model.Finding) error {
	if p.Offline {
		if !p.snapshotLoaded {
			p.osvStatus = model.IntelStatus{Source: "osv", Status: "skipped"}
		}
		return nil
	}
	var errs []error
	seen := make(map[string]struct{})
	queried := 0
	for _, f := range findings {
		if f.Category != model.CategoryVuln {
			continue
		}
		for _, id := range f.AllIdentifiers() {
			n := norm(id)
			if n == "" {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			if _, already := p.osvMap[n]; already {
				continue
			}
			if queried >= maxLiveOSVQueries {
				break
			}
			queried++
			ref, err := p.fetchOSV(ctx, n)
			if errors.Is(err, errNotFoundInFeed) {
				continue
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			p.osvMap[n] = ref
		}
	}

	if len(errs) > 0 {
		p.osvStatus = model.IntelStatus{Source: "osv", Status: "unavailable", Entries: len(p.osvMap), Error: errors.Join(errs...).Error()}
	} else if !p.snapshotLoaded {
		p.osvStatus = model.IntelStatus{Source: "osv", Status: "ok", Entries: len(p.osvMap)}
	}
	return errors.Join(errs...)
}

// Enrich annotates deduplicated vulnerability findings with KEV, RelatedKEV, direct EPSS,
// separate RelatedEPSS, and OSV severity/fixed_version hints.
func (p *Provider) Enrich(ctx context.Context, findings []model.Finding) error {
	var errs []error
	if !p.Offline {
		cvesToQuery := p.collectUnknownEPSSCVEs(findings)
		if len(cvesToQuery) > 0 {
			if err := p.fetchEPSSBatch(ctx, cvesToQuery); err != nil {
				p.epssStatus = model.IntelStatus{Source: "first_epss", Status: "unavailable", Entries: len(p.epssMap), Error: err.Error()}
				errs = append(errs, err)
			} else if !p.snapshotLoaded {
				p.epssStatus = model.IntelStatus{Source: "first_epss", Status: "ok", Entries: len(p.epssMap)}
			}
		} else if !p.snapshotLoaded {
			p.epssStatus = model.IntelStatus{Source: "first_epss", Status: "ok", Entries: len(p.epssMap)}
		}
	} else if !p.snapshotLoaded {
		p.epssStatus = model.IntelStatus{Source: "first_epss", Status: "skipped"}
	}

	for i := range findings {
		if findings[i].Category != model.CategoryVuln {
			continue
		}
		ids := findings[i].AllIdentifiers()
		for _, id := range ids {
			if _, ok := p.kevSet[id]; ok {
				findings[i].InKEV = true
			}
			if score, ok := p.epssMap[id]; ok {
				if !findings[i].EPSSKnown || score > findings[i].EPSS {
					findings[i].EPSS = score
					findings[i].EPSSKnown = true
				}
			}
			if ref, ok := p.osvMap[id]; ok {
				if findings[i].Severity == model.SeverityUnknown && ref.Severity != "" {
					findings[i].Severity = model.NormalizeSeverity(ref.Severity)
				}
				if findings[i].FixedVersion == "" && ref.FixedVersion != "" {
					findings[i].FixedVersion = ref.FixedVersion
				}
			}
		}

		var relKEV []string
		for _, rel := range findings[i].RelatedIDs {
			rn := norm(rel)
			if _, ok := p.kevSet[rn]; ok {
				findings[i].RelatedKEV = true
				relKEV = append(relKEV, rn)
			}
			// Keep related CVE EPSS strictly separate from direct EPSS.
			if score, ok := p.epssMap[rn]; ok {
				if !findings[i].RelatedEPSSKnown || score > findings[i].RelatedEPSS {
					findings[i].RelatedEPSS = score
					findings[i].RelatedEPSSKnown = true
					findings[i].RelatedEPSSID = rn
				}
			}
		}
		if len(relKEV) > 0 {
			findings[i].RelatedKEVIDs = relKEV
		}
	}

	return errors.Join(errs...)
}

func (p *Provider) collectUnknownEPSSCVEs(findings []model.Finding) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		n := norm(id)
		if !strings.HasPrefix(n, "CVE-") {
			return
		}
		if _, ok := p.epssMap[n]; ok {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	for _, f := range findings {
		if f.Category != model.CategoryVuln {
			continue
		}
		for _, id := range f.AllIdentifiers() {
			add(id)
		}
		for _, rel := range f.RelatedIDs {
			add(rel)
		}
	}
	return out
}

func (p *Provider) ensureKEVLoaded(ctx context.Context) error {
	if len(p.kevSet) > 0 && time.Since(p.loadedAt) < p.CacheTTL {
		p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "ok", Entries: len(p.kevSet)}
		return nil
	}
	cacheFile := p.cachePath("cisa_kev.json")
	if raw, ok := p.readFreshCache(cacheFile); ok {
		if err := p.parseKEVBytes(raw); err == nil {
			p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "ok", Entries: len(p.kevSet)}
			return nil
		}
	}
	raw, err := p.httpGet(ctx, p.KEVURL)
	if err != nil {
		return fmt.Errorf("fetch CISA KEV: %w", err)
	}
	if err := p.parseKEVBytes(raw); err != nil {
		return err
	}
	p.writeCache(cacheFile, raw)
	p.kevStatus = model.IntelStatus{Source: "cisa_kev", Status: "ok", Entries: len(p.kevSet), UpdatedAt: p.loadedAt.Format(time.RFC3339)}
	return nil
}

func (p *Provider) parseKEVBytes(raw []byte) error {
	var catalog struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return fmt.Errorf("parse CISA KEV catalog: %w", err)
	}
	if len(catalog.Vulnerabilities) == 0 {
		return errors.New("CISA KEV catalog returned 0 vulnerabilities (unexpected empty feed)")
	}
	for _, v := range catalog.Vulnerabilities {
		if n := norm(v.CVEID); n != "" {
			p.kevSet[n] = struct{}{}
		}
	}
	p.loadedAt = time.Now().UTC()
	return nil
}

func (p *Provider) fetchEPSSBatch(ctx context.Context, cves []string) error {
	const batchSize = 50
	for start := 0; start < len(cves); start += batchSize {
		end := start + batchSize
		if end > len(cves) {
			end = len(cves)
		}
		chunk := cves[start:end]
		u := fmt.Sprintf("%s?cve=%s", strings.TrimRight(p.EPSSURL, "/"), url.QueryEscape(strings.Join(chunk, ",")))
		raw, err := p.httpGet(ctx, u)
		if err != nil {
			return fmt.Errorf("fetch FIRST EPSS batch: %w", err)
		}
		var resp struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return fmt.Errorf("parse FIRST EPSS response: %w", err)
		}
		for _, row := range resp.Data {
			score, err := strconv.ParseFloat(strings.TrimSpace(row.EPSS), 64)
			if err == nil {
				p.epssMap[norm(row.CVE)] = score
			}
		}
	}
	return nil
}

func (p *Provider) fetchOSV(ctx context.Context, vulnID string) (OSVReference, error) {
	// OSV API is case-sensitive: GHSA identifiers require lowercase suffix (GHSA-xxxx-xxxx-xxxx).
	osvID := formatOSVQueryID(vulnID)
	safeName := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(osvID)
	cacheFile := p.cachePath("osv_" + safeName + ".json")
	if raw, ok := p.readFreshCache(cacheFile); ok {
		return parseOSVBytes(raw)
	}
	u := fmt.Sprintf("%s/%s", strings.TrimRight(p.OSVURL, "/"), url.PathEscape(osvID))
	raw, err := p.httpGet(ctx, u)
	if err != nil {
		return OSVReference{}, err
	}
	ref, err := parseOSVBytes(raw)
	if err != nil {
		return OSVReference{}, err
	}
	p.writeCache(cacheFile, raw)
	return ref, nil
}

// formatOSVQueryID preserves canonical OSV casing: GHSA-<lower>, CVE-<upper>, GO-<upper>.
func formatOSVQueryID(vulnID string) string {
	upper := norm(vulnID)
	if rest, ok := strings.CutPrefix(upper, "GHSA-"); ok {
		return "GHSA-" + strings.ToLower(rest)
	}
	return upper
}

func parseOSVBytes(raw []byte) (OSVReference, error) {
	var doc struct {
		Aliases          []string `json:"aliases"`
		Related          []string `json:"related"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
		Affected []struct {
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return OSVReference{}, fmt.Errorf("parse OSV vuln JSON: %w", err)
	}
	var fixed string
	for _, a := range doc.Affected {
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				if f := strings.TrimSpace(ev.Fixed); f != "" && fixed == "" {
					fixed = f
				}
			}
		}
	}
	return normalizeOSVRef(OSVReference{
		Aliases:      doc.Aliases,
		Related:      doc.Related,
		Severity:     doc.DatabaseSpecific.Severity,
		FixedVersion: fixed,
	}), nil
}

func (p *Provider) httpGet(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "aegispay-sec-engine/0.1.1")
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFoundInFeed
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d from %s", resp.StatusCode, targetURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxIntelBodyBytes))
}

func (p *Provider) cachePath(name string) string {
	if strings.TrimSpace(p.CacheDir) == "" {
		return ""
	}
	return filepath.Join(p.CacheDir, name)
}

func (p *Provider) readFreshCache(path string) ([]byte, bool) {
	if path == "" {
		return nil, false
	}
	info, err := os.Stat(path)
	if err != nil || time.Since(info.ModTime()) > p.CacheTTL {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (p *Provider) writeCache(path string, data []byte) {
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

func normalizeOSVRef(ref OSVReference) OSVReference {
	out := OSVReference{
		Severity:     strings.TrimSpace(ref.Severity),
		FixedVersion: strings.TrimSpace(ref.FixedVersion),
	}
	for _, a := range ref.Aliases {
		if n := norm(a); n != "" {
			out.Aliases = append(out.Aliases, n)
		}
	}
	for _, r := range ref.Related {
		if n := norm(r); n != "" {
			out.Related = append(out.Related, n)
		}
	}
	return out
}

func norm(s string) string {
	return strings.ToUpper(strings.TrimSpace(s))
}
