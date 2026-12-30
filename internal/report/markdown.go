package report

import (
	"fmt"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// RenderMarkdown formats a GateReport for GitHub Step Summary and Pull Request comments.
func RenderMarkdown(r model.GateReport) string {
	var b strings.Builder

	badge := "🟢 PASS"
	if r.Summary.Verdict == "BLOCK" {
		badge = "🔴 BLOCK"
	}

	fmt.Fprintf(&b, "## AegisPay ASPM Security Gate — %s\n\n", badge)
	fmt.Fprintf(&b, "* **Engine:** `aegispay-sec-engine %s` · **Evaluated (UTC):** `%s`\n", r.EngineVersion, r.EvaluatedAt)
	fmt.Fprintf(&b, "* **Findings:** `%d` total (`%d` bloqueados · `%d` a revisar · `%d` VEX · `%d` excepciones · `%d` baseline `main` · `%d` informativos)\n\n",
		r.Summary.TotalFindings,
		r.Summary.BlockedCount,
		r.Summary.ReviewCount,
		r.Summary.AllowedVEXCount,
		r.Summary.AllowedExceptionCount,
		r.Summary.AllowedBaselineCount,
		r.Summary.AllowedInfoCount,
	)

	if len(r.ScannerStatuses) > 0 {
		b.WriteString("### Estado de escáneres (*fail-closed*)\n\n")
		b.WriteString("| Escáner | Obligatorio | Estado | Código |\n")
		b.WriteString("| :--- | :---: | :---: | :---: |\n")
		for _, st := range r.ScannerStatuses {
			icon := "✅"
			if !strings.EqualFold(st.Status, "ok") {
				if st.Mandatory {
					icon = "🔴"
				} else {
					icon = "⚠️"
				}
			}
			req := "No"
			if st.Mandatory {
				req = "Sí"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s `%s` | `%d` |\n", st.Name, req, icon, st.Status, st.ExitCode)
		}
		b.WriteString("\n")
	}

	if len(r.ExpiredExceptions) > 0 {
		b.WriteString("### ⚠️ Excepciones caducadas (no aplicadas)\n\n")
		for _, ex := range r.ExpiredExceptions {
			fmt.Fprintf(&b, "* `%s`\n", ex)
		}
		b.WriteString("\n")
	}

	writeSection(&b, "### 🔴 Hallazgos bloqueantes", r.Findings, model.DecisionBlock)
	writeSection(&b, "### 🟠 Hallazgos en revisión humana", r.Findings, model.DecisionReview)
	writeSection(&b, "### 🟢 Excepciones, VEX y deuda baseline aplicada", r.Findings, model.DecisionAllowVEX, model.DecisionAllowException, model.DecisionAllowBaseline)

	if r.Summary.TotalFindings == 0 && !r.Summary.MandatoryScannerFailure {
		b.WriteString("✅ Sin hallazgos de seguridad reportados en esta ejecución.\n")
	}

	return b.String()
}

func writeSection(b *strings.Builder, heading string, findings []model.Finding, decisions ...model.Decision) {
	allowed := make(map[model.Decision]struct{}, len(decisions))
	for _, d := range decisions {
		allowed[d] = struct{}{}
	}
	var rows []model.Finding
	for _, f := range findings {
		if _, ok := allowed[f.Decision]; ok {
			rows = append(rows, f)
		}
	}
	if len(rows) == 0 {
		return
	}

	fmt.Fprintf(b, "%s (%d)\n\n", heading, len(rows))
	b.WriteString("| ID | Cat. | Sev. | Paquete / Ubicación | Reachability | KEV / EPSS | Fix | Motivo |\n")
	b.WriteString("| :--- | :---: | :---: | :--- | :---: | :---: | :--- | :--- |\n")
	for _, f := range rows {
		target := f.Package
		if target == "" {
			target = f.Location
			if f.StartLine > 0 {
				target = fmt.Sprintf("%s:%d", target, f.StartLine)
			}
		} else if f.InstalledVersion != "" {
			target = fmt.Sprintf("%s@%s", target, f.InstalledVersion)
		}

		intelCell := "—"
		switch {
		case f.InKEV:
			intelCell = "**KEV**"
		case f.RelatedKEV:
			intelCell = "Related-KEV"
		}
		if f.EPSSKnown {
			if intelCell == "—" {
				intelCell = fmt.Sprintf("EPSS %.1f%%", f.EPSS*100)
			} else {
				intelCell = fmt.Sprintf("%s · %.1f%%", intelCell, f.EPSS*100)
			}
		}

		fix := f.FixedVersion
		if fix == "" {
			fix = "—"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | `%s` | `%s` | %s | `%s` | %s |\n",
			escapePipe(f.CanonicalID), f.Category, f.Severity, escapePipe(target), f.Reachability, intelCell, escapePipe(fix), escapePipe(f.DecisionReason))
	}
	b.WriteString("\n")
}

func escapePipe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
