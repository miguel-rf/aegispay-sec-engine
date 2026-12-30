package alias

import (
	"sort"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// Entry maps a vulnerability ID (CVE/GHSA/GO-*) to its exact alias IDs
// and separate `Related` references (which are NOT merged as duplicates, e.g. GO-2023-2102 -> related CVE-2023-44487).
type Entry struct {
	Aliases []string
	Related []string
}

// Deduplicate merges vulnerability findings that share any exact identifier (CanonicalID or Alias)
// within the same target (e.g. same go.mod), compatible package, and compatible installed version.
// Non-VULN findings (SECRET, SAST, MISCONFIG) are deduplicated strictly by fingerprint.
func Deduplicate(findings []model.Finding, external map[string]Entry) []model.Finding {
	if len(findings) == 0 {
		return nil
	}

	var vulns []model.Finding
	var others []model.Finding
	for _, f := range findings {
		if f.Category == model.CategoryVuln {
			vulns = append(vulns, f)
		} else {
			others = append(others, f)
		}
	}

	mergedVulns := deduplicateVulns(vulns, external)
	mergedOthers := deduplicateByFingerprint(others)

	out := make([]model.Finding, 0, len(mergedVulns)+len(mergedOthers))
	out = append(out, mergedOthers...)
	out = append(out, mergedVulns...)

	sortFindingsDeterministic(out)
	return out
}

func deduplicateByFingerprint(items []model.Finding) []model.Finding {
	byFP := make(map[string]model.Finding, len(items))
	for _, f := range items {
		fp := f.Fingerprint
		if fp == "" {
			fp = f.ComputeFingerprint()
			f.Fingerprint = fp
		}
		if existing, ok := byFP[fp]; ok {
			byFP[fp] = mergeTwoFindings(existing, f)
		} else {
			byFP[fp] = f
		}
	}
	out := make([]model.Finding, 0, len(byFP))
	for _, f := range byFP {
		out = append(out, f)
	}
	return out
}

func deduplicateVulns(vulns []model.Finding, external map[string]Entry) []model.Finding {
	if len(vulns) == 0 {
		return nil
	}

	// Expand each finding's alias set using external OSV/advisory equivalences (exact aliases only).
	expandedIDs := make([][]string, len(vulns))
	for i := range vulns {
		idSet := make(map[string]struct{})
		relSet := make(map[string]struct{})

		queue := vulns[i].AllIdentifiers()
		for _, r := range vulns[i].RelatedIDs {
			if norm := normID(r); norm != "" {
				relSet[norm] = struct{}{}
			}
		}

		for len(queue) > 0 {
			cur := normID(queue[0])
			queue = queue[1:]
			if cur == "" {
				continue
			}
			if _, seen := idSet[cur]; seen {
				continue
			}
			idSet[cur] = struct{}{}

			if entry, ok := external[cur]; ok {
				for _, a := range entry.Aliases {
					if na := normID(a); na != "" {
						if _, seen := idSet[na]; !seen {
							queue = append(queue, na)
						}
					}
				}
				for _, rel := range entry.Related {
					if nr := normID(rel); nr != "" {
						relSet[nr] = struct{}{}
					}
				}
			}
		}

		// Ensure exact aliases are not duplicated in related_ids.
		for id := range idSet {
			delete(relSet, id)
		}

		ids := sortedKeys(idSet)
		expandedIDs[i] = ids
		vulns[i].CanonicalID = chooseCanonicalID(ids)
		vulns[i].Aliases = excludeCanonical(ids, vulns[i].CanonicalID)
		vulns[i].RelatedIDs = sortedKeys(relSet)
	}

	// Union-Find over vulnerability findings sharing any exact identifier within compatible target/package/version.
	parent := make([]int, len(vulns))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			if ra < rb {
				parent[rb] = ra
			} else {
				parent[ra] = rb
			}
		}
	}

	idToIndices := make(map[string][]int)
	for i, ids := range expandedIDs {
		for _, id := range ids {
			for _, prev := range idToIndices[id] {
				if vulnsMergeable(vulns[prev], vulns[i]) {
					union(prev, i)
				}
			}
			idToIndices[id] = append(idToIndices[id], i)
		}
	}

	groups := make(map[int]model.Finding)
	for i, f := range vulns {
		root := find(i)
		if existing, ok := groups[root]; ok {
			groups[root] = mergeTwoFindings(existing, f)
		} else {
			groups[root] = f
		}
	}

	out := make([]model.Finding, 0, len(groups))
	for _, f := range groups {
		allIDs := f.AllIdentifiers()
		f.CanonicalID = chooseCanonicalID(allIDs)
		f.Aliases = excludeCanonical(allIDs, f.CanonicalID)
		f.Fingerprint = f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}

func vulnsMergeable(a, b model.Finding) bool {
	if !targetsCompatible(a.Target, b.Target) {
		return false
	}
	if !packagesCompatible(a.Package, b.Package) {
		return false
	}
	if !versionsCompatible(a.InstalledVersion, b.InstalledVersion) {
		return false
	}
	return true
}

// targetsCompatible prevents root `go.mod` reachability (NOT_REACHABLE) from bleeding into `svc/go.mod`.
func targetsCompatible(t1, t2 string) bool {
	a := strings.ToLower(strings.TrimSpace(t1))
	b := strings.ToLower(strings.TrimSpace(t2))
	if a == "" || b == "" {
		return true
	}
	return a == b
}

func versionsCompatible(v1, v2 string) bool {
	a := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v1)), "v")
	b := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v2)), "v")
	if a == "" || b == "" {
		return true
	}
	return a == b
}

func mergeTwoFindings(a, b model.Finding) model.Finding {
	out := a
	if model.SeverityRank(b.Severity) > model.SeverityRank(out.Severity) {
		out.Severity = b.Severity
	}
	if b.CVSSScore > out.CVSSScore {
		out.CVSSScore = b.CVSSScore
	}
	if out.Title == "" || (len(b.Title) > len(out.Title) && strings.HasPrefix(out.Title, "GO-")) {
		out.Title = b.Title
	}
	if out.Description == "" {
		out.Description = b.Description
	}
	if out.Target == "" {
		out.Target = b.Target
	}
	if out.Package == "" {
		out.Package = b.Package
	}
	if out.InstalledVersion == "" {
		out.InstalledVersion = b.InstalledVersion
	}
	if out.FixedVersion == "" {
		out.FixedVersion = b.FixedVersion
	}
	if out.Location == "" {
		out.Location = b.Location
		out.StartLine = b.StartLine
	}
	if out.SnippetHash == "" {
		out.SnippetHash = b.SnippetHash
	}
	if out.CallStackSample == "" {
		out.CallStackSample = b.CallStackSample
	}
	out.Reachability = model.MergeReachability(out.Reachability, b.Reachability)
	out.InKEV = out.InKEV || b.InKEV
	out.RelatedKEV = out.RelatedKEV || b.RelatedKEV
	if b.EPSSKnown && (!out.EPSSKnown || b.EPSS > out.EPSS) {
		out.EPSS = b.EPSS
		out.EPSSKnown = true
	}
	if b.RelatedEPSSKnown && (!out.RelatedEPSSKnown || b.RelatedEPSS > out.RelatedEPSS) {
		out.RelatedEPSS = b.RelatedEPSS
		out.RelatedEPSSKnown = true
		out.RelatedEPSSID = b.RelatedEPSSID
	}

	out.Sources = mergeUniqueSorted(out.Sources, b.Sources)
	allIDs := mergeUniqueSorted(out.AllIdentifiers(), b.AllIdentifiers())
	out.CanonicalID = chooseCanonicalID(allIDs)
	out.Aliases = excludeCanonical(allIDs, out.CanonicalID)
	out.RelatedIDs = mergeUniqueSorted(out.RelatedIDs, b.RelatedIDs)
	out.RelatedKEVIDs = mergeUniqueSorted(out.RelatedKEVIDs, b.RelatedKEVIDs)
	out.Fingerprint = out.ComputeFingerprint()
	return out
}

func packagesCompatible(p1, p2 string) bool {
	a := strings.ToLower(strings.TrimSpace(p1))
	b := strings.ToLower(strings.TrimSpace(p2))
	if a == "" || b == "" {
		return true
	}
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// chooseCanonicalID establishes a deterministic precedence: CVE > GO > GHSA > lexicographic first.
func chooseCanonicalID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	for _, prefix := range []string{"CVE-", "GO-", "GHSA-"} {
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				return id
			}
		}
	}
	return ids[0]
}

func excludeCanonical(ids []string, canonical string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != canonical {
			out = append(out, id)
		}
	}
	return out
}

func mergeUniqueSorted(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if t := strings.TrimSpace(s); t != "" {
			set[t] = struct{}{}
		}
	}
	for _, s := range b {
		if t := strings.TrimSpace(s); t != "" {
			set[t] = struct{}{}
		}
	}
	return sortedKeys(set)
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func normID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func sortFindingsDeterministic(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if model.SeverityRank(findings[i].Severity) != model.SeverityRank(findings[j].Severity) {
			return model.SeverityRank(findings[i].Severity) > model.SeverityRank(findings[j].Severity)
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].CanonicalID != findings[j].CanonicalID {
			return findings[i].CanonicalID < findings[j].CanonicalID
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
}
