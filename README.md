# aegispay-sec-engine (Repo 5 del Ecosistema DevSecOps AegisPay)

Motor propio de **ASPM** (*Application Security Posture Management*) y evaluación regulatoria europea (**DORA / CRA**) escrito en **Go puro con cero dependencias externas** (biblioteca estándar exclusivamente, minimizando la propia superficie de cadena de suministro del motor de seguridad).

## Subcomandos

| Subcomando | Estado | Responsabilidad |
| :--- | :---: | :--- |
| **`gate`** | ✅ **v0.1 activo** | Evalúa hallazgos multi-escáner en PRs (Trivy JSON, `govulncheck` SARIF, Semgrep SARIF, Betterleaks v2 JSON), deduplica por alias (`CVE`/`GHSA`/`GO-*`) preservando referencias `related` (ej. `GO-2023-2102`/`CVE-2023-39325` ↔ `CVE-2023-44487`), enriquece con caché local/offline de OSV, CISA KEV y FIRST EPSS, aplica OpenVEX, excepciones con propietario y caducidad, comparación diferencial contra `main` y modo *fail-closed* ante fallo de escáner obligatorio. Exporta resumen Markdown, JSON y **SARIF 2.1.0** (adaptando Betterleaks v2 a SARIF). |
| **`watch`** | ⏳ Semanas 13–14 | Vigilancia continua por `CronJob` sobre SBOMs de app, CLI y plataforma vía OSV → KEV/EPSS. |
| **`assess`** | ⏳ Semanas 13–14 | Evaluación formal de gravedad DORA (`2024/1772`) y explotación real CRA (`C/2026/6013`). |
| **`report`** | ⏳ Semanas 13–14 | Generación de borradores estructurados para revisión humana obligatoria. |

## Matriz de decisiones de `gate` (política por defecto)

| Condición | Decisión | Código salida CLI |
| :--- | :---: | :---: |
| Fallo de escáner obligatorio (*fail-closed*) | 🔴 `BLOCK` | `1` |
| Secreto confirmado (Betterleaks v2) — nunca eximido por *baseline* | 🔴 `BLOCK` | `1` |
| Vulnerabilidad en **CISA KEV** — nunca eximida por *baseline* | 🔴 `BLOCK` | `1` |
| Vulnerabilidad alcanzable vinculada a KEV por grafo `related` de OSV | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `CRITICAL` alcanzable (con o sin parche, salvo excepción vigente) | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `HIGH` alcanzable con parche (`FixedVersion` en Trivy JSON) | 🔴 `BLOCK` | `1` |
| Nuevo hallazgo SAST o Misconfig `HIGH`/`CRITICAL` (fuera de *baseline*) | 🔴 `BLOCK` | `1` |
| EPSS ≥ 10 % con alcanzabilidad desconocida (o `related` KEV no alcanzable) | 🟠 `REVIEW` | `0` (aviso destacado) |
| Declaración **OpenVEX** `not_affected` justificada | 🟢 `ALLOW_VEX` | `0` |
| Excepción vigente con `owner`, `justification` y `expires_at` (las caducadas bloquean) | 🟢 `ALLOW_EXCEPTION` | `0` |
| Deuda previa en *baseline* de `main` (excepto secretos y KEV) | 🟢 `ALLOW_BASELINE` | `0` |

## Uso rápido

```bash
make test
make benchmark
make build

./bin/sec-engine gate \
  --trivy-json trivy.json \
  --govulncheck-sarif govulncheck.sarif \
  --semgrep-sarif semgrep.sarif \
  --betterleaks-json betterleaks.json \
  --scanner-manifest scanners.json \
  --policy .aegispay/sec-policy.json \
  --exceptions .aegispay/exceptions.json \
  --vex .aegispay/vex.openvex.json \
  --baseline baseline-main.json \
  --out-json gate-report.json \
  --out-md summary.md \
  --out-sarif gate.sarif
```

> **Hub central:** [`miguel-rf/aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub).
