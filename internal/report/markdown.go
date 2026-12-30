package report

import (
	"fmt"
	"strings"

	"github.com/miguel-rf/aegispay-sec-engine/internal/model"
)

// RenderMarkdown formats a GateReport for GitHub Step Summary and Pull Request comments,
// strictly escaping Markdown metacharacters in all untrusted fields (mitigating summary spoofing).
func RenderMarkdown(r model.GateReport) string {
	var b strings.Builder

	badge := "🟢 PASS"
	if r.Summary.Verdict == "BLOCK" {
		badge = "🔴 BLOCK"
	}

	fmt.Fprintf(&b, "## AegisPay ASPM Security Gate — %s\n\n", badge)
	fmt.Fprintf(&b, "* **Engine:** `%s` · **Evaluated (UTC):** `%s`\n", escapeCode(r.EngineVersion), escapeCode(r.EvaluatedAt))
	if r.Provenance.Repository != "" || r.Provenance.CommitSHA != "" || r.Provenance.Product != "" || r.Provenance.PolicySHA256 != "" {
		fmt.Fprintf(&b, "* **Provenance:** repo=`%s` · commit=`%s` · product=`%s` · policy_sha256=`%s`\n",
			escapeCode(orDash(r.Provenance.Repository)),
			escapeCode(shortHex(r.Provenance.CommitSHA)),
			escapeCode(orDash(r.Provenance.Product)),
			escapeCode(shortHex(r.Provenance.PolicySHA256)),
		)
	}
	fmt.Fprintf(&b, "* **Findings:** `%d` total (`%d` bloqueados · `%d` a revisar · `%d` VEX · `%d` excepciones · `%d` baseline `main` · `%d` informativos)\n\n",
		r.Summary.TotalFindings,
		r.Summary.BlockedCount,
		r.Summary.ReviewCount,
		r.Summary.AllowedVEXCount,
		r.Summary.AllowedExceptionCount,
		r.Summary.AllowedBaselineCount,
		r.Summary.AllowedInfoCount,
	)

	if r.Summary.MandatoryScannerFailure {
		b.WriteString("> **FAIL-CLOSED:** Uno o más escáneres obligatorios fallaron o no entregaron artefacto válido.\n\n")
	}
	if r.Summary.KEVUnavailableFailure {
		b.WriteString("> **FAIL-CLOSED:** El catálogo CISA KEV no estuvo disponible durante la evaluación de vulnerabilidades.\n\n")
	}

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
			fmt.Fprintf(&b, "| `%s` | %s | %s `%s` | `%d` |\n", escapeCode(st.Name), req, icon, escapeCode(st.Status), st.ExitCode)
		}
		b.WriteString("\n")
	}

	if len(r.IntelStatuses) > 0 {
		b.WriteString("### Estado de fuentes de inteligencia\n\n")
		b.WriteString("| Fuente | Estado | Entradas | Actualización |\n")
		b.WriteString("| :--- | :---: | :---: | :--- |\n")
		for _, is := range r.IntelStatuses {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%d` | `%s` |\n",
				escapeCode(is.Source), escapeCode(is.Status), is.Entries, escapeCode(orDash(is.UpdatedAt)))
		}
		b.WriteString("\n")
	}

	if len(r.ExpiredExceptions) > 0 {
		b.WriteString("### ⚠️ Excepciones caducadas (no aplicadas)\n\n")
		for _, ex := range r.ExpiredExceptions {
			fmt.Fprintf(&b, "* %s\n", escapeMarkdown(ex))
		}
		b.WriteString("\n")
	}

	if len(r.RejectedExceptions) > 0 {
		b.WriteString("### ⚠️ Excepciones rechazadas por política (no aplicadas)\n\n")
		for _, ex := range r.RejectedExceptions {
			fmt.Fprintf(&b, "* %s\n", escapeMarkdown(ex))
		}
		b.WriteString("\n")
	}

	writeSection(&b, "### 🔴 Hallazgos bloqueantes", r.Findings, model.DecisionBlock)
	writeSection(&b, "### 🟠 Hallazgos en revisión humana", r.Findings, model.DecisionReview)
	writeSection(&b, "### 🟢 Excepciones, VEX y deuda baseline aplicada", r.Findings, model.DecisionAllowVEX, model.DecisionAllowException, model.DecisionAllowBaseline)
	writeSection(&b, "### ℹ️ Hallazgos informativos", r.Findings, model.DecisionAllowInfo)

	if r.Summary.TotalFindings == 0 && !r.Summary.MandatoryScannerFailure && !r.Summary.KEVUnavailableFailure {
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
		} else if f.RelatedEPSSKnown {
			if intelCell == "—" {
				intelCell = fmt.Sprintf("Rel-EPSS %.1f%%", f.RelatedEPSS*100)
			} else {
				intelCell = fmt.Sprintf("%s · Rel %.1f%%", intelCell, f.RelatedEPSS*100)
			}
		}

		fix := f.FixedVersion
		if fix == "" {
			fix = "—"
		}
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | `%s` | `%s` | %s | `%s` | %s |\n",
			escapeCode(f.CanonicalID), f.Category, f.Severity, escapeCode(target), f.Reachability, intelCell, escapeCode(fix), escapeMarkdown(f.DecisionReason))
	}
	b.WriteString("\n")
}

// escapeMarkdown prevents heading, link, image, HTML, or table breakout injection in GitHub Markdown summaries.
func escapeMarkdown(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", `\'`,
		"|", `\|`,
		"<", `&lt;`,
		">", `&gt;`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"#", `\#`,
		"!", `\!`,
		"*", `\*`,
		"_", `\_`,
	)
	return replacer.Replace(s)
}

// escapeCode strips backticks, pipes, and newlines inside inline code spans in Markdown tables.
func escapeCode(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "`", "'", "|", "/").Replace(strings.TrimSpace(s))
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return strings.TrimSpace(s)
}

func shortHex(s string) string {
	t := strings.TrimSpace(s)
	if t == "" {
		return "—"
	}
	if len(t) > 12 {
		return t[:12]
	}
	return t
}
