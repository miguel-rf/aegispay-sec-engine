package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// TestOSVFixedVersionsPerPackageAndNoGitHashes covers Claude H-22 and ChatGPT 3.B:
// preserves all maintenance branches, skips GIT commit hashes, and never attributes
// another package's patch to an unpatched package in a multi-package advisory.
func TestOSVFixedVersionsPerPackageAndNoGitHashes(t *testing.T) {
	ref, err := parseOSVBytes([]byte(`{"affected":[
	  {"package":{"name":"stdlib"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"2f0e9add62078527821828c76865661aa7718a84"}]}]},
	  {"package":{"name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.26.10"},{"introduced":"1.27.0-0"},{"fixed":"1.27.3"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := resolveOSVFixedVersion(ref, "stdlib"); got != "1.26.10, 1.27.3" {
		t.Fatalf("stdlib fixed version = %q, want %q", got, "1.26.10, 1.27.3")
	}
	if got := resolveOSVFixedVersion(ref, "net/http"); got != "1.26.10, 1.27.3" {
		t.Fatalf("net/http stdlib subpackage fixed version = %q, want %q", got, "1.26.10, 1.27.3")
	}

	multi, err := parseOSVBytes([]byte(`{"affected":[
	  {"package":{"name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.26.12"},{"introduced":"1.27.0-0"},{"fixed":"1.27.5"}]}]},
	  {"package":{"name":"golang.org/x/net"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.64.0"}]}]},
	  {"package":{"name":"example.com/unpatched"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := resolveOSVFixedVersion(multi, "golang.org/x/net"); got != "0.64.0" {
		t.Fatalf("golang.org/x/net fixed = %q, want 0.64.0", got)
	}
	if got := resolveOSVFixedVersion(multi, "example.com/unpatched"); got != "" {
		t.Fatalf("unpatched package falsely inherited another package's fix: %q", got)
	}
	if got := resolveOSVFixedVersion(multi, ""); got != "golang.org/x/net 0.64.0; stdlib 1.26.12, 1.27.5" {
		t.Fatalf("package-less multi-package summary = %q", got)
	}
}

// TestOSVTruncationIsReportedAndGoIDsGoFirst covers Claude H-24 and ChatGPT 3.E.
func TestOSVTruncationIsReportedAndGoIDsGoFirst(t *testing.T) {
	asked := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path] = true
		http.NotFound(w, r)
	}))
	defer srv.Close()

	p := NewProvider(t.TempDir(), false)
	p.HTTPClient, p.OSVURL = srv.Client(), srv.URL
	var findings []model.Finding
	for i := range maxLiveOSVQueries + 10 {
		findings = append(findings, model.Finding{CanonicalID: fmt.Sprintf("CVE-2022-%d", 20000+i), Category: model.CategoryVuln})
	}
	findings = append(findings, model.Finding{CanonicalID: "GO-2023-2102", Category: model.CategoryVuln})
	if err := p.ResolveAliases(context.Background(), findings); err != nil {
		t.Fatal(err)
	}
	if p.osvStatus.Status != "partial" || p.osvStatus.Error == "" {
		t.Fatalf("truncated OSV lookup reported as %+v", p.osvStatus)
	}
	if !asked["/GO-2023-2102"] {
		t.Fatal("GO-2023-2102 was not prioritized first")
	}
}

// TestKEVRejectsRowsWithoutUsableCVEIdentifiers covers ChatGPT 3.E.
func TestKEVRejectsRowsWithoutUsableCVEIdentifiers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":""},{"cveID":"not-a-cve"}]}`))
	}))
	defer srv.Close()

	p := NewProvider(t.TempDir(), false)
	p.HTTPClient = srv.Client()
	p.KEVURL = srv.URL
	if err := p.LoadKEV(context.Background()); err == nil {
		t.Fatal("expected KEV catalog with 0 usable CVE IDs to fail closed")
	}
	if p.KEVAvailable() {
		t.Fatal("expected KEVAvailable() == false when catalog has no usable CVE IDs")
	}
}
