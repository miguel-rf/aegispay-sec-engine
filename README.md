# aegispay-sec-engine (Repo 5 del Ecosistema DevSecOps AegisPay)

Motor propio de **ASPM** (*Application Security Posture Management*) y evaluación regulatoria europea (**DORA / CRA**) escrito en **Go puro sin módulos externos de terceros** (`go.mod` solo `stdlib`).

## Subcomandos

| Subcomando | Estado | Responsabilidad |
| :--- | :---: | :--- |
| **`gate`** | ✅ **`v0.1.2` activo** | Evalúa hallazgos multi-escáner en PRs (Trivy JSON, `govulncheck` SARIF 2.1.0, Semgrep SARIF 2.1.0, Betterleaks v2 JSON de árbol + rango Git), deduplica en **dos fases no transitivas** (`InstalledVersion` exacta + observaciones sin versión solo ante coincidencia única), atribuye parches OSV **por paquete** sin hashes `GIT` y reporta truncamiento OSV como `partial`, valida IDs `CVE-` útiles en CISA KEV, verifica coherencia entre `exit_code=10` de Betterleaks y evidencia parseada, vincula huellas de secretos al valor (`match.fingerprint`), exige `path` en excepciones por regla SAST/misconfig, bloquea empates contradictorios de timestamp en OpenVEX y mantiene monotonicidad incluso con bloqueos desactivados. Exporta Markdown escapado, JSON con procedencia y **SARIF 2.1.0** con `partialFingerprints`. |
| **`watch`** | ⏳ Semanas 13–14 | Vigilancia continua por `CronJob` sobre SBOMs de app, CLI y plataforma vía OSV → KEV/EPSS. |
| **`assess`** | ⏳ Semanas 13–14 | Evaluación formal de gravedad DORA (`2024/1772`) y explotación real CRA (`C/2026/6013`). |
| **`report`** | ⏳ Semanas 13–14 | Generación de borradores estructurados para revisión humana obligatoria. |

## Matriz de decisiones monotónica de `gate` (`BLOCK > REVIEW > ALLOW_INFO`)

Cada señal de riesgo se evalúa de forma independiente y prevalece siempre la decisión más estricta; desactivar un interruptor `block_on_*` en política degrada a `REVIEW`, nunca a silencio `ALLOW_INFO`:

| Condición | Decisión | Código salida CLI |
| :--- | :---: | :---: |
| Cero informes de escáner o JSON malformado / esquema desconocido / SARIF ≠ `2.1.0` | ❌ `ERROR` | `2` |
| Escáner obligatorio fallido, sin artefacto parseado o Betterleaks `exit_code=10` con `0` hallazgos (*fail-closed*) | 🔴 `BLOCK` | `1` |
| CISA KEV indisponible (o sin IDs `CVE-` útiles) en modo online habiendo vulnerabilidades (*fail-closed*) | 🔴 `BLOCK` | `1` |
| Secreto confirmado (Betterleaks árbol o rango Git) — solo eximible por huella de valor exacta + `allow_secret` | 🔴 `BLOCK` | `1` |
| Vulnerabilidad en **CISA KEV** (o **KEV relacionada alcanzable**) — no eximida por *baseline* ni VEX; excepción directa requiere `allow_kev: true` | 🔴 `BLOCK` | `1` |
| Vulnerabilidad alcanzable con severidad desconocida (ej. librería estándar Go en `govulncheck`) | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `CRITICAL` alcanzable (con o sin parche) o `CRITICAL` alcance desconocido con parche | 🔴 `BLOCK` | `1` |
| Vulnerabilidad `HIGH` alcanzable con parche (`FixedVersion` atribuido al mismo paquete) | 🔴 `BLOCK` | `1` |
| Nuevo hallazgo SAST o Misconfig `HIGH`/`CRITICAL` (fuera de *baseline*) | 🔴 `BLOCK` | `1` |
| `HIGH` alcanzable sin parche, `HIGH` alcance desconocido con parche, `CRITICAL` alcance desconocido sin parche, `RelatedKEV` no alcanzable o **EPSS ≥ 10 %** (cualquier alcanzabilidad) | 🟠 `REVIEW` | `0` (listado en resumen) |
| Declaración **OpenVEX** `not_affected` vinculada a `--product`, etiqueta oficial, último timestamp sin empate contradictorio y sin contradicción con `govulncheck` | 🟢 `ALLOW_VEX` | `0` |
| Excepción vigente (`now < expires_at`, máximo 90 días) con `owner`, `justification` y `path` (obligatorio en reglas SAST/misconfig) | 🟢 `ALLOW_EXCEPTION` | `0` |
| Deuda previa en *baseline* de `main` (excepto secretos, KEV y KEV relacionada alcanzable) | 🟢 `ALLOW_BASELINE` | `0` |
| Resto de hallazgos de bajo riesgo o no alcanzables estáticamente (listados en resumen) | ℹ️ `ALLOW_INFO` | `0` |

> **Hub central:** [`miguel-rf/aegispay-devsecops-hub`](https://github.com/miguel-rf/aegispay-devsecops-hub).
