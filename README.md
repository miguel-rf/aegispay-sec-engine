# aegispay-sec-engine (Repo 5 del Ecosistema DevSecOps AegisPay)

Motor propio de **ASPM** (*Application Security Posture Management*) y evaluación regulatoria europea (**DORA / CRA**) escrito en **Go puro con cero dependencias de terceros** (`go.mod` sin módulos externos).

## Subcomandos

| Subcomando | Estado | Responsabilidad |
| :--- | :---: | :--- |
| **`gate`** | ✅ **v0.1.1 activo** | Evalúa hallazgos multi-escáner en PRs (Trivy JSON, `govulncheck` SARIF, Semgrep SARIF, Betterleaks v2 JSON de árbol + rango Git), deduplica por alias (`CVE`/`GHSA`/`GO-*`) acotado a cada target (`go.mod`) preservando el grafo `related` de OSV, carga **CISA KEV primero** con timeout dedicado y estado de inteligencia explícito, exige **OpenVEX vinculado a producto** con anti-contradicción y caducidad exclusiva (`>=`) + tope de 90 días en excepciones, aplica *baseline diff* contra `main` y modo *fail-closed* real ante ausencia de informes, fallo de escáner obligatorio o indisponibilidad de KEV. Exporta Markdown saneado, JSON con procedencia y **SARIF 2.1.0** con `partialFingerprints`. |
| **`watch`** | ⏳ Semanas 13–14 | Vigilancia continua por `CronJob` sobre SBOMs de app, CLI y plataforma vía OSV → KEV/EPSS. |
| **`assess`** | ⏳ Semanas 13–14 | Evaluación formal de gravedad DORA (`2024/1772`) y explotación real CRA (`C/2026/6013`). |
| **`report`** | ⏳ Semanas 13–14 | Generación de borradores estructurados para revisión humana obligatoria. |

## Matriz de decisiones monotónica de `gate` (`BLOCK > REVIEW > ALLOW_INFO`)

Cada señal de riesgo se evalúa de forma independiente y prevalece siempre la decisión más estricta (una señal adicional como `RelatedKEV` o `EPSS` nunca puede rebajar un `BLOCK` existente):

| Condición | Decisión | Código salida CLI |
| :--- | :---: | :---: |
| Cero informes de escáner o JSON malformado / esquema desconocido | ❌ `ERROR` | `2` |
| Escáner obligatorio/requerido fallido o sin artefacto parseado (*fail-closed*) | 🔴 `BLOCK` | `1` |
| CISA KEV indisponible en modo online habiendo vulnerabilidades (*fail-closed*) | 🔴 `BLOCK` | `1` |
| Secreto confirmado (Betterleaks árbol o rango Git) — solo eximible por huella exacta + `allow_secret` | 🔴 `BLOCK` | `1` |
| Vulnerabilidad en **CISA KEV** — no eximida por *baseline* ni VEX; excepción requiere `allow_kev: true` | 🔴 `BLOCK` | `1` |
| Vulnerabilidad alcanzable con severidad desconocida (ej. librería estándar Go en `govulncheck`) | 🔴 `BLOCK` | `1` |
| Vulnerabilidad alcanzable vinculada a KEV por grafo `related` de OSV | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `CRITICAL` alcanzable (con o sin parche) o `CRITICAL` alcance desconocido con parche | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `HIGH` alcanzable con parche (`FixedVersion`) | 🔴 `BLOCK` | `1` |
| Nuevo hallazgo SAST o Misconfig `HIGH`/`CRITICAL` (fuera de *baseline*) | 🔴 `BLOCK` | `1` |
| `HIGH` alcanzable sin parche, `HIGH` alcance desconocido con parche, `CRITICAL` alcance desconocido sin parche, `RelatedKEV` no alcanzable o **EPSS ≥ 10 %** (cualquier alcanzabilidad) | 🟠 `REVIEW` | `0` (listado en resumen) |
| Declaración **OpenVEX** `not_affected` vinculada a `--product`, etiqueta oficial, timestamp vigente y sin contradicción con `govulncheck` | 🟢 `ALLOW_VEX` | `0` |
| Excepción vigente (`now < expires_at`, máximo 90 días) con `owner` y `justification` | 🟢 `ALLOW_EXCEPTION` | `0` |
| Deuda previa en *baseline* de `main` (excepto secretos y KEV) | 🟢 `ALLOW_BASELINE` | `0` |
| Resto de hallazgos de bajo riesgo o no alcanzables estáticamente (listados en resumen) | ℹ️ `ALLOW_INFO` | `0` |

> **Hub central:** [`miguel-rf/aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub).
