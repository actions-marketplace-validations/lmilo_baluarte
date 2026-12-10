# Investigación de herramientas para el auditor de seguridad (CLI uv + plugin Claude Code)

Fecha de corte: 2026-12-10. Producto previsto: MIT o Apache-2.0, con posible uso como **auditoría como servicio**.

## Método y nivel de verificación

- **Verificado por API de GitHub (`gh api`) hoy**: licencia SPDX del repo, `archived`, último push, última release estable (tag + fecha), assets de release. Cuando hay matiz legal, se leyó el texto del LICENSE.
- **Verificado en registros**: `jdx/mise/registry/<tool>.toml` (atajo de mise) y `aquaproj/aqua-registry/pkgs/<owner>/<repo>/registry.yaml` (HTTP 200/404). PyPI y npm por su API JSON.
- **Verificado en web**: incidentes (Trivy, KICS), adquisición de Promptfoo, licencia de reglas de Semgrep, cambios de npm audit, Wordfence.
- `[NV]` = no verificado en esta sesión (se dice por qué).
- "Actividad" = último push al repo / release. "Activa" = push en las últimas semanas.
- **Regla práctica de licencias para un orquestador MIT/Apache**: invocar un binario GPL/AGPL **sin modificarlo y como subproceso** no contagia tu código (agregación). Riesgo real: (a) licencias que **prohíben explícitamente** el uso comercial o como servicio (Semgrep Rules License, Commons Clause, WPScan, CodeQL, bases de Nikto), (b) **sqlmap**, que declara derivada cualquier app que "ejecute sqlmap y parsee sus resultados", (c) AGPL si **modificas** la herramienta y la ofreces por red. No es asesoría legal.

---

## 1. SAST (código fuente)

| Herramienta | Licencia código | Licencia reglas | Última release | Actividad | SARIF / JSON | Instalación | Veredicto |
|---|---|---|---|---|---|---|---|
| **Opengrep** (fork de Semgrep) | LGPL-2.1 | No publica ruleset vigente: `opengrep/opengrep-rules` está **archivado** (último push 2025-11-28) y su LICENSE es **LGPL-2.1 + Commons Clause** ("no Sell", incluye hosting/consultoría) y dice "for research, testing & benchmarking" | v2.1.0 (2026-11-25) | Activa (push hoy) | SARIF sí, JSON sí | `aqua:opengrep/opengrep` (atajo mise `opengrep`) | **Usar como motor**, con reglas propias + packs permisivos. Taint cross-function y cross-file gratis (en Semgrep CE no) |
| Semgrep CE | LGPL-2.1 | **Semgrep Rules License v1.0** (act. 2024-12-13): "only for your own internal business purposes… does not allow you to… make them available to others as a service" | v1.189.0 (2026-12-09) | Muy activa | SARIF/JSON sí | `pipx:semgrep` (atajo mise `semgrep`) | **Alternativa** del motor; **descartar sus reglas del registry** (`p/…`, `semgrep-rules`) para un servicio. Usar `--metrics=off` |
| GitLab `sast-rules` (reglas Semgrep) | MIT (doc/ CC BY-SA) | MIT | sin releases; activa (2026-12-10) | Activa | (las ejecuta Opengrep) | git clone / vendorizar | **Usar** como base permisiva. Cubre python, javascript, java, go, c, csharp, scala; **no PHP**. Procedencia de cada regla `[NV]` |
| Trail of Bits `semgrep-rules` | AGPL-3.0 | AGPL-3.0 | sin releases; push 2026-05-07 | Baja | — | git clone | **Descartar para servicio** salvo consulta legal (AGPL sobre "programa" ejecutado en red) |
| njsscan | LGPL-3.0 | reglas propias LGPL-3.0 | 1.0.2 (2026-10-27) | Media | SARIF/JSON sí | `pipx:njsscan` (sin atajo mise) | **Alternativa** para Node/Express. Fija `semgrep==1.172.0` → aislar con pipx/uvx |
| Bandit | Apache-2.0 | — | 1.9.4 (2026-02-25) | Activa (push 2026-12-08) | JSON sí; SARIF sí (formatter `sarif.py`, requiere extra `bandit[sarif]` `[NV]`) | `pipx:bandit` | **Usar** (Django/DRF/FastAPI) |
| PHPStan | MIT | — | 2.4.0 (2026-12-04) | Muy activa | JSON sí; SARIF no nativo `[NV]` | composer o `github:phpstan/phpstan` (publica `phpstan.phar`) | **Usar** solo como base de tipos; no tiene taint |
| Larastan | MIT | — | v3.16.0 (2026-12-04) | Activa | igual que PHPStan | composer (`larastan/larastan`) | **Alternativa**: calidad, no seguridad (sin taint) |
| Psalm (taint) | MIT | — | 7.35.0 (2026-12-10) | Muy activa | SARIF sí (`src/Psalm/Report/SarifReport.php`), JSON sí | composer o `github:vimeo/psalm` (publica `psalm.phar`) | **Usar** para taint en PHP/WordPress |
| psalm-plugin-laravel | MIT | — | v4.24.3 (2026-12-10) | Muy activa | (vía Psalm) | composer | **Usar** para Laravel: taint request→sink (SQLi, XSS, SSRF, open redirect…) |
| Enlightn | NOASSERTION | — | v2.10.0 (2024-04-05) | **Archivado** | — | — | **Descartar** |
| eslint-plugin-security | Apache-2.0 | — | v4.2.1 (2026-10-30) | Media | SARIF con `@microsoft/eslint-formatter-sarif` (MIT, 3.1.0) | `npm:` dentro del proyecto | **Alternativa** (ruidoso; útil en Vite/React/Expo si el repo ya usa ESLint) |
| CodeQL CLI | Términos propietarios de GitHub (repo `codeql-cli-binaries` NOASSERTION); queries `github/codeql` MIT | MIT (queries) | v2.27.6 (2026-11-24) | Activa | SARIF sí | `github:github/codeql-cli-binaries` (atajo mise `codeql`) | **Descartar**: solo permite analizar código bajo licencia OSI, investigación académica o demo; prohíbe uso en código no-OSS (sin GHAS pagado) y "provide… as a hosted solution… for others" |
| ast-grep (extra) | MIT `[NV licencia por API]` | propias | — | — | JSON sí | `aqua:ast-grep/ast-grep` | **Alternativa** para reglas estructurales propias (p. ej. configs) |

Fuentes: https://github.com/opengrep/opengrep · https://github.com/opengrep/opengrep-rules (LICENSE) · https://semgrep.dev/legal/rules-license · https://github.com/semgrep/semgrep-rules · https://gitlab.com/gitlab-org/security-products/sast-rules · https://github.com/trailofbits/semgrep-rules · https://github.com/ajinabraham/njsscan · https://github.com/PyCQA/bandit · https://github.com/phpstan/phpstan · https://github.com/vimeo/psalm · https://github.com/psalm/psalm-plugin-laravel · https://github.com/larastan/larastan · https://github.com/eslint-community/eslint-plugin-security · https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md

Complemento sin instalar nada: Django `manage.py check --deploy` (built-in) `[NV en esta sesión]`.

---

## 2. Secretos (incluido historial git)

| Herramienta | Licencia | Última release | Actividad | SARIF / JSON | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **Betterleaks** (del autor de Gitleaks, patrocinado por Aikido) | MIT | estable **v1.10.1 (2026-11-12)**; v2.0.0-rc.19 (2026-12-10, prerelease) | Muy activa | v1: SARIF/JSON (compatible gitleaks). **v2 elimina el reporter SARIF** (y CSV/JUnit/plantillas); JSON con nuevo envelope | `aqua:betterleaks/betterleaks` (atajo mise `betterleaks`) | **Usar**, fijado a v1.x mientras necesites SARIF; o generar SARIF tú desde el JSON de v2. Validación de credenciales en v2 es opt-in (`--validate`) |
| Gitleaks | MIT | v8.30.1 (2026-03-21) | Solo dependabot. README: "feature complete… security patches only… shifting focus to Betterleaks" | SARIF/JSON sí | `aqua:gitleaks/gitleaks` | **Alternativa** estable (congelado) |
| Kingfisher (MongoDB) | Apache-2.0 | v2.22.0 (2026-12-08) | Muy activa | SARIF/JSON/JSONL sí | `github:mongodb/kingfisher` (atajo mise `kingfisher`; también en aqua) | **Alternativa fuerte** (validación en vivo, Apache) |
| TruffleHog | **AGPL-3.0** | v3.100.1 (2026-11-23) | Muy activa | JSON sí; SARIF sí (`--sarif`) | `aqua:trufflesecurity/trufflehog` | **Alternativa** solo como binario sin modificar (subproceso). Si se modifica y se sirve → AGPL §13 |
| detect-secrets (Yelp) | Apache-2.0 | v1.5.0 (2024-05-06) | Estancada | JSON sí, SARIF no | `pipx:detect-secrets` | **Descartar** (sin release en 2,5 años) |
| Nosey Parker | Apache-2.0 | v0.24.0 (2025-05-08) | **Archivado** | — | — | **Descartar** (su sucesor práctico es Kingfisher) |

Fuentes: https://github.com/betterleaks/betterleaks · https://github.com/betterleaks/betterleaks/blob/main/docs/v2_migration.md · https://www.helpnetsecurity.com/2026/03/19/betterleaks-open-source-secrets-scanner/ · https://www.aikido.dev/blog/betterleaks-gitleaks-successor · https://github.com/gitleaks/gitleaks · https://github.com/mongodb/kingfisher · https://github.com/trufflesecurity/trufflehog · https://github.com/Yelp/detect-secrets · https://github.com/praetorian-inc/noseyparker

---

## 3. Dependencias / CVE / SBOM

| Herramienta | Licencia | Última release | Actividad | SARIF / JSON | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **OSV-Scanner v2** | Apache-2.0 | v2.7.1 (2026-11-09) | Muy activa (SLSA 3) | SARIF/JSON/HTML sí | `aqua:google/osv-scanner` | **Usar** como escáner principal multi-lockfile. **Sí escanea imágenes** (`osv-scanner scan image`, layer-aware, SO + lenguajes), guided remediation y `--licenses` (deps.dev) |
| Trivy | Apache-2.0 | v0.77.0 (2026-12-01) | Muy activa | SARIF/JSON/CycloneDX/SPDX | `aqua:aquasecurity/trivy` | **Usar con condiciones** (ver incidente): fijar versión + verificar checksum/cosign; imagen por **digest**; nunca `trivy-action@<tag>` |
| Grype | Apache-2.0 | v0.122.1 (2026-11-18) | Muy activa | SARIF/JSON/CycloneDX sí | `aqua:anchore/grype` | **Alternativa** (segunda opinión sobre imágenes/SBOM) |
| Syft | Apache-2.0 | v1.57.2 (2026-11-16) | Activa | SBOM CycloneDX/SPDX/JSON | `aqua:anchore/syft` | **Usar** para SBOM |
| pip-audit | Apache-2.0 | v2.10.1 (2026-06-10) | Activa | JSON/CycloneDX sí, SARIF no `[NV]` | `pipx:pip-audit` | **Alternativa** (OSV ya cubre Python; útil para venv real) |
| npm audit | (npm, Artistic-2.0 `[NV]`) | built-in | — | JSON sí | npm ≥ 8 | **Alternativa**. npm retiró los endpoints legacy de audit el **2026-07-15**; npm v8+ y Yarn 4 no afectados |
| pnpm audit | MIT `[NV]` | built-in | — | JSON sí | pnpm | **Ojo**: pnpm ≤ 10 usa el endpoint legacy retirado → falla; **pnpm 11** usa el bulk endpoint y filtra por GHSA, no CVE |
| composer audit | MIT | built-in | — | JSON sí (`--format=json`) | composer | **Usar** en Laravel/WordPress (OSV cubre `composer.lock` también) |

### Incidente de cadena de suministro en Trivy (2026) — sí, dos fases

1. **Fase 1 (27–28 feb 2026, "hackerbot-claw")**: un bot autónomo abrió PRs que explotaron el workflow `apidiff.yaml` con `pull_request_target` (checkout del fork con secretos del repo), robó un PAT, **privatizó el repo y borró releases** (v0.27.0–v0.69.1). Aqua rotó credenciales el 1-mar, pero la rotación **no fue completa**.
2. **Fase 2 (19-mar-2026, atribuida a "TeamPCP")** — GHSA-69fq-xp46-6x23 / **CVE-2026-33634**:
   - Release maliciosa **trivy v0.69.4** (binarios GitHub/deb/rpm e imágenes GHCR/ECR/Docker Hub) ~3 h.
   - **76 de 77 tags** de `aquasecurity/trivy-action` reapuntados a un infostealer ("Setup environment" antes del scan) ~12 h; solo v0.35.0 se salvó (immutable releases).
   - **Los 7 tags** de `aquasecurity/setup-trivy` reemplazados ~4 h.
   - 22-mar: imágenes Docker Hub maliciosas **v0.69.5 y v0.69.6** (~10 h) — el atacante recuperó acceso.
   - No afectados: ≤ v0.69.3, imágenes por digest, builds desde fuente, Homebrew oficial.
3. **Contagio**: el 23-mar se comprometieron **35 tags de `checkmarx/kics-github-action`** (y `ast-github-action` + extensiones OpenVSX); en abril hubo una **imagen Docker de KICS maliciosa**. Wiz lo atribuye a TeamPCP (misma llave RSA).

Lecciones para el producto: instalar escáneres por versión exacta con checksum/attestation (mise `aqua:` verifica checksums; `github:` soporta `attestations_since`), imágenes por `@sha256:`, Actions por SHA completo, y que el propio auditor corra zizmor sobre sus workflows.

Fuentes: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 · https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/ · https://www.stepsecurity.io/blog/trivy-compromised-a-second-time---malicious-v0-69-4-release · https://orca.security/resources/blog/hackerbot-claw-github-actions-attack/ · https://socket.dev/blog/trivy-under-Attack-again-github-actions-compromise · https://wiz.io/blog/teampcp-attack-kics-github-action · https://thehackernews.com/2026/04/malicious-kics-docker-images-and-vs.html · https://google.github.io/osv-scanner/usage/scan-image · https://github.com/anchore/grype · https://github.com/anchore/syft · https://github.com/pypa/pip-audit · https://jfrog.com/help/r/artifactory-npm-legacy-audit-api-endpoints-retired · https://pnpm.io/cli/audit

---

## 4. Contenedores e IaC

| Herramienta | Licencia | Última release | Actividad | SARIF / JSON | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **Checkov** | Apache-2.0 | 3.4.14 (2026-12-01) | Activa | SARIF/JSON/CycloneDX sí | `pipx:checkov` (atajo mise; también `aqua:bridgecrewio/checkov`) | **Usar** (Dockerfile, compose `[NV]`, GH Actions, K8s, Terraform; políticas propias en Python/YAML) |
| **Hadolint** | GPL-3.0 | v2.16.1 (2026-12-07) | Activa | SARIF/JSON sí | `aqua:hadolint/hadolint` | **Usar** (subproceso; GPL no afecta) |
| Trivy `config` / `image` | Apache-2.0 | v0.77.0 | Muy activa | SARIF/JSON | `aqua:aquasecurity/trivy` | **Alternativa** (misconfig + secretos en imagen), con las cautelas del §3 |
| Dockle | Apache-2.0 | v0.4.15 (2025-01-06) | Baja (sin release en 23 meses) | SARIF/JSON sí | `aqua:goodwithtech/dockle` | **Alternativa** menor (CIS de imagen); considerar reemplazable |
| KICS | Apache-2.0 | v2.2.3 (2026-12-04) | Activa | SARIF/JSON y muchos más | **Solo Docker**: la release no publica binarios (aqua-registry tiene entrada pero sin assets) | **Descartar** por ahora: solapa con Checkov y su action + imagen fueron comprometidas en 2026 |
| docker-bench-security | Apache-2.0 | v1.6.1 (2023-12-20) | Estancada | texto/JSON | script | **Descartar** (audita el host Docker, no el repo) |
| Terrascan | Apache-2.0 | v1.19.9 (2024-09) | **Archivado** | — | — | **Descartar** |
| tfsec | MIT | v1.28.14 (2025-05) | Deprecado en favor de Trivy | — | — | **Descartar** |

**render.yaml, netlify.toml, vercel.json, wrangler.toml: confirmado que no hay reglas.** Busqué con `gh search code` en `bridgecrewio/checkov`, `Checkmarx/kics` y `aquasecurity/trivy-checks` los cuatro nombres de archivo: **0 resultados**. En `semgrep/semgrep-rules`, 0 para `vercel.json` y `netlify.toml`; para `wrangler`/`render.yaml` la búsqueda quedó limitada por rate limit `[NV]`. Tampoco encontré un escáner OSS dedicado (solo un producto de pago sin verificar). **Conclusión**: reglas propias (Checkov custom policies YAML/Python, o Opengrep/ast-grep sobre YAML/TOML/JSON): cabeceras de seguridad, rewrites que actúan como proxy abierto, `env` con secretos en claro, `routes` sin auth, `compatibility_date` vieja, bindings expuestos, servicios públicos en Render, etc.

Fuentes: https://github.com/bridgecrewio/checkov · https://github.com/hadolint/hadolint · https://github.com/goodwithtech/dockle · https://github.com/Checkmarx/kics · https://github.com/docker/docker-bench-security · https://github.com/tenable/terrascan · https://github.com/aquasecurity/tfsec

---

## 5. CI / cadena de suministro

| Herramienta | Licencia | Última release | Actividad | SARIF / JSON | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **zizmor** | MIT | v1.33.1 (2026-11-22) | Muy activa | SARIF, JSON (`json-v1`), GitHub annotations | `aqua:zizmorcore/zizmor` (atajo mise; también `cargo:zizmor`) | **Usar** (detecta justo el patrón `pull_request_target` que tumbó a Trivy, tags sin fijar, template injection) |
| **actionlint** | MIT | v1.7.12 (2026-03-30) | Media (push 2026-07) | JSON vía `-format '{{json .}}'`; SARIF por plantilla | `aqua:rhysd/actionlint` | **Usar** (sintaxis + shellcheck) |
| poutine (BoostSecurity) | Apache-2.0 | v1.1.6 (2026-05-22) | Activa (push 2026-12-08) | SARIF/JSON sí | `github:boostsecurityio/poutine` (no está en aqua) o `ghcr.io/boostsecurityio/poutine` | **Alternativa** (multi-CI: GitLab, Azure; solapa con zizmor) |
| OpenSSF Scorecard | Apache-2.0 | v5.7.0 (2026-11-19) | Activa | JSON/SARIF `[NV SARIF]` | `aqua:ossf/scorecard` | **Alternativa**: requiere `GITHUB_AUTH_TOKEN` y evalúa el repo remoto; útil para puntuar dependencias |
| octoscan (Synacktiv) | GPL-3.0 | v0.1.7 (2026-03-30) | Media | SARIF sí | `github:synacktiv/octoscan` (publica binario) o `ghcr.io/synacktiv/octoscan` | **Descartar** como base (redundante con zizmor) |

Fuentes: https://github.com/zizmorcore/zizmor · https://github.com/rhysd/actionlint · https://github.com/boostsecurityio/poutine · https://github.com/ossf/scorecard · https://github.com/synacktiv/octoscan

---

## 6. DAST (app corriendo, local/staging)

| Herramienta | Licencia | Última release | Actividad | SARIF / JSON | Ritmo / no destructivo | Instalación | Veredicto |
|---|---|---|---|---|---|---|---|
| **OWASP ZAP** | Apache-2.0 | v2.17.1 (2026-11-29) | Muy activa | JSON/XML/HTML/MD; **SARIF** vía Automation Framework (plantilla `sarif-json` del add-on reports) | **Baseline = pasivo** ("doesn't perform any actual attacks"); `zap-api-scan.py` (OpenAPI/GraphQL) y full scan son **activos**. Rate limit: add-on *network* tiene `RateLimiter`; baseline sin flag de rate `[NV config exacta]`; `-m` minutos de spider, `-T` tope | Docker `ghcr.io/zaproxy/zaproxy:stable` (o `zaproxy/zap-stable`) | **Usar**: baseline por defecto; API scan solo contra local/staging con autorización |
| **Nuclei** | MIT | v3.11.1 (2026-08-08) | Muy activa | SARIF (`-se`), JSON/JSONL, MD | `-rl` (def. 150 req/s), `-c`, `-bs`; excluir con `-etags`/`-es`; fuzzing solo con `-dast`; code/headless opt-in. Cloud upload **off** por defecto; desactivar update check con `-duc` | `aqua:projectdiscovery/nuclei` | **Usar** con `-rl` bajo y `-etags intrusive,dos,fuzz` `[NV que esas tags existan todas]` |
| nuclei-templates | **MIT** | v10.5.4 (2026-12-04) | Muy activa | — | — | descarga del CLI | **Usar** (licencia apta para servicio) |
| testssl.sh | GPL-2.0 | v3.2.5 (2026-11-04) | Muy activa | 2 formatos JSON, CSV, HTML | Solo handshakes TLS (no destructivo) | `ghcr.io/testssl/testssl.sh` (la imagen de Docker Hub se retira el **2026-12-31**) | **Usar** (subproceso) |
| MDN HTTP Observatory | MPL-2.0 | v1.7.2 (2026-10-26) | Activa | JSON | Una petición; pasivo | `npm:@mdn/mdn-http-observatory` (bin `mdn-http-observatory-scan`) | **Usar** para cabeceras/CSP/cookies |
| shcheck | GPL-3.0 | v1.7 (2026-03-07) | Baja | JSON `[NV]` | Pasivo | `pipx:shcheck` `[NV]` | **Alternativa** (redundante con Observatory) |
| Nikto | Código GPL-3.0; **bases de datos no-GPL**, solo con Nikto, uso comercial requiere licencia de CIRT `[NV términos exactos: cirt.net/Nikto-Licensing devolvió 404]` | 2.6.1 (2026-07-31) | Activa | JSON/XML | Ruidoso; `-Pause` `[NV]` | Docker/Perl | **Descartar para servicio** |
| sqlmap (solo mención) | GPL-2.0 con aclaraciones: considera **obra derivada** a cualquier app que "executes sqlmap and parses the results" | 1.10 (2026-01-01) | Activa | — | Intrusivo por naturaleza | — | **Descartar** como integración (choca con MIT/Apache); a lo sumo "recomendación manual" |

Fuentes: https://www.zaproxy.org/docs/docker/baseline-scan/ · https://github.com/zaproxy/zaproxy/tree/main/docker · https://github.com/zaproxy/zap-extensions/tree/main/addOns/reports/src/main/zapHomeFiles/reports · https://docs.projectdiscovery.io/opensource/nuclei/running · https://github.com/projectdiscovery/nuclei-templates · https://github.com/testssl/testssl.sh · https://github.com/mdn/mdn-http-observatory · https://github.com/santoru/shcheck · https://github.com/sullo/nikto/blob/master/COPYING · https://gitlab.com/fedora/legal/fedora-license-data/-/issues/420 · https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE

---

## 7. Supabase / Postgres (RLS y llaves) / Drizzle

| Herramienta | Licencia | Última release | Actividad | Salida | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **splinter** (Supabase Postgres linter) | PostgreSQL | 2026.11.0 (2026-11-17) | Activa | Filas SQL (name, level, categories SECURITY/PERFORMANCE, detail, remediation) → JSON fácil | `splinter.sql` (una sola query) contra cualquier Postgres ≥ 15, **solo lectura** | **Usar**. Lints clave: `0013_rls_disabled_in_public`, `0007_policy_exists_rls_disabled`, `0008_rls_enabled_no_policy`, `0024_rls_policy_always_true`, `0002_auth_users_exposed`, `0010_security_definer_view`, `0011_function_search_path_mutable`, `0023_sensitive_columns_exposed`, `0025_public_bucket_allows_listing`, `0026/0027_pg_graphql_*_exposed`, `0028/0029_*_security_definer_function_executable`, `0031/0032_*_dynamic_sql_function_executable`. Ojo: lints de exposición API usan `pgrst.db_schemas` (por defecto solo `public`) |
| Supabase CLI `db advisors` / `issues` | MIT | v3.6.0 (2026-12-10) | Muy activa | texto/JSON `[NV flag JSON]` | `aqua:supabase/cli` (atajo mise `supabase`) | **Usar** para proyectos Supabase (envuelve splinter; `--remote`). `db advisors` **anunciado para deprecación** en favor de `supabase issues`. (`db lint` es plpgsql_check de funciones, no RLS) |
| Drizzle | — | — | — | — | — | **No encontré** herramienta que audite RLS de Drizzle `[NV exhaustivo]`. Resolver con: (a) splinter sobre la BD real, (b) query propia `pg_class.relrowsecurity/relforcerowsecurity` + `pg_policies`, (c) regla Opengrep sobre `pgTable(...)` sin `.enableRLS()`/`pgPolicy` y uso del rol owner (que salta RLS si no hay `FORCE`) |

Fuentes: https://github.com/supabase/splinter · https://supabase.github.io/splinter · https://github.com/supabase/cli/blob/develop/apps/cli/docs/supabase/db/advisors.md

---

## 8. Apps con IA y agentes / MCP

| Herramienta | Licencia | Última release | Actividad | Salida | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **promptfoo** (red teaming + evals) | MIT (npm 0.127.0) | 0.127.0 (2026-12-02) | Muy activa | JSON/HTML/CSV; SARIF `[NV]` | `npm:promptfoo` | **Usar** para red team de apps LLM. **OpenAI anunció su compra el 2026-03-09**; promete mantenerlo OSS con la licencia actual; cierre del deal `[NV]`. Riesgo de gobernanza a vigilar |
| garak (NVIDIA) | Apache-2.0 | v0.18.0 (2026-12-04) | Muy activa | JSONL + HTML | `pipx:garak` | **Usar** como segunda batería (190+ probes) contra el endpoint del modelo/app |
| PyRIT (Microsoft) | MIT | v1.2.1 (2026-11-18) | Muy activa | — (framework Python) | `pipx:pyrit` | **Alternativa** (framework, no CLI de escaneo). Se movió de `Azure/PyRIT` (archivado) a `microsoft/PyRIT` |
| Snyk Agent Scan (ex mcp-scan de Invariant Labs) | Apache-2.0 | v0.7.4 (2026-12-10) | Muy activa | JSON `[NV]` | `uvx snyk-agent-scan@<ver>` o binario | **Descartar como dependencia del servicio**: exige `SNYK_TOKEN`, límite diario en free y **envía** descripciones de tools, configs y contenido de skills a la API de Snyk. Útil solo como opción del usuario |
| Cisco AI Defense `mcp-scanner` | Apache-2.0 | 4.8.8 (2026-11-30) | Muy activa | JSON `[NV SARIF]` | `uv tool install cisco-ai-mcp-scanner` (`pipx:cisco-ai-mcp-scanner`) | **Usar** en modo **YARA/offline** (sin API key; LLM y Cisco API opcionales). Escaneo estático de JSON de tools para CI |
| agentic-radar (SPLX) | Apache-2.0 | v0.14.2 (2026-11-13) | Activa | HTML (JSON `[NV]`) | `pipx:agentic-radar` (extras por framework; CrewAI requiere Py < 3.13) | **Alternativa**: inventario de agentes/tools/MCP para LangGraph, CrewAI, OpenAI Agents, n8n… |

Fuentes: https://github.com/promptfoo/promptfoo · https://openai.com/index/openai-to-acquire-promptfoo/ · https://promptfoo.dev/blog/promptfoo-joining-openai · https://github.com/NVIDIA/garak · https://github.com/microsoft/PyRIT · https://github.com/snyk/agent-scan · https://github.com/cisco-ai-defense/mcp-scanner · https://github.com/splx-ai/agentic-radar

---

## 9. Móvil (Expo / React Native)

| Herramienta | Licencia | Última release | Actividad | Salida | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **MobSF** | GPL-3.0 | v4.7.1 (2026-12-07) | Muy activa | JSON/PDF vía REST API | Docker `opensecurity/mobile-security-framework-mobsf` (pinear digest) | **Usar** sobre el **APK/IPA** construido. Analiza bundles JS y **bytecode Hermes** de React Native/Expo. Como servicio Docker separado, la GPL no contagia |
| **mobsfscan** | LGPL-3.0 (reglas propias) | 1.2.0 (2026-11-14) | Activa | SARIF/JSON sí | `pipx:mobsfscan` (fija `semgrep==1.172.0`: aislar) | **Usar** como opción ligera sobre el **código fuente** (Android/iOS nativo; cobertura JS `[NV]`) |
| Alternativa ligera para Expo | — | — | — | — | — | Reglas propias Opengrep sobre `app.json`/`app.config.*` (secretos en `extra`, `usesCleartextTraffic`, `allowBackup`, deep links/intent filters, `EXPO_PUBLIC_*` con secretos) + Betterleaks sobre el bundle |

Fuentes: https://github.com/MobSF/Mobile-Security-Framework-MobSF · https://github.com/MobSF/mobsfscan

---

## 10. Plugins de WordPress

| Herramienta | Licencia | Última release | Actividad | Salida | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **PHPCS + WordPress Coding Standards** (sniffs `WordPress.Security.*`: EscapeOutput, NonceVerification, ValidatedSanitizedInput, SafeRedirect…) | MIT | 3.4.1 (2026-07-27) | Activa | JSON/checkstyle (SARIF no nativo `[NV]`) | composer `wp-coding-standards/wpcs` | **Usar** (estático, código del plugin) |
| **Psalm taint** (+ stubs WP `[NV plugin concreto]`) | MIT | 7.35.0 | Muy activa | SARIF | phar/composer | **Usar** para flujos fuente→sink |
| Plugin Check (oficial WordPress.org) | GPL-2.0 | 2.2.0 (2026-11-06) | Muy activa | JSON vía WP-CLI `[NV]` | Requiere instalación WP + `wp plugin check` | **Alternativa** (necesita levantar WP; incluye chequeos de seguridad) |
| WPScan | **WPScan Public Source License** (no OSI): uso comercial "Using WPScan to provide commercial managed/Software-as-a-Service services" **requiere licencia comercial**; pentesters y uso propio sí gratis. Datos de vulns requieren **API token** (25 req/día gratis) | v4.2.1 (2026-11-19) | Activa | JSON sí | Docker `wpscanteam/wpscan` / gem | **Descartar para servicio** (opción "trae tu propia licencia/token") |
| Wordfence CLI | GPL-3.0 | v5.0.6 (2026-09-14) | **Fin de vida**: versión Free EOL el **2026-10-14**; no emite licencias nuevas | — | — | **Descartar** |
| Wordfence Intelligence API (datos de vulns) | Términos de Wordfence (gratis, "personal and commercial use"; v3 exige API key gratis; rate limit 429) | — | Activa | JSON | HTTP | **Usar** como fuente de vulns de plugins/temas cruzando versión instalada (leer términos completos antes `[NV texto íntegro]`) |

Fuentes: https://github.com/WordPress/WordPress-Coding-Standards · https://github.com/WordPress/plugin-check · https://github.com/wpscanteam/wpscan/blob/master/LICENSE · https://github.com/wpscanteam/wpscan#readme · https://github.com/wordfence/wordfence-cli · https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ · https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/

---

## 11. Cloud en vivo (solo lectura de cuentas propias)

| Herramienta | Licencia | Última release | Actividad | Salida | Instalación | Veredicto |
|---|---|---|---|---|---|---|
| **Prowler** | Apache-2.0 | 5.54.0 (2026-12-04) | Muy activa | SARIF, JSON-OCSF, CSV, HTML | `pipx:prowler`; Docker `prowlercloud/prowler` | **Usar**. Proveedores oficiales hoy: AWS (662 checks), Azure, GCP, K8s, **GitHub (24)**, M365, OCI, Alibaba, **Cloudflare (43 checks)**, **Vercel (26 checks)**, MongoDB Atlas, Google Workspace, Okta, OpenStack. Nota: su proveedor IaC usa **Trivy** y el de LLM usa **promptfoo** por debajo |
| Steampipe | **AGPL-3.0** (CLI); plugins Apache-2.0 | v2.6.0 (2026-12-08) | Activa | SQL → JSON/CSV | `aqua:turbot/steampipe` | **Alternativa** para reglas SQL propias. Plugin Cloudflare activo (v1.6.2, 2026-11-16); plugin Vercel sin release desde 2024-10; **no existe plugin Netlify** (404) ni Render `[NV Render]` |
| Netlify / Render | — | — | — | — | — | **Confirmado: sin escáner OSS**. Resolver por API con reglas propias (tokens de solo lectura): site settings, env vars expuestas al build, deploy previews públicos, password protection, headers; Render: servicios públicos, env groups, IP allowlist |

Fuentes: https://github.com/prowler-cloud/prowler · https://github.com/turbot/steampipe · https://github.com/turbot/steampipe-plugin-cloudflare · https://github.com/turbot/steampipe-plugin-vercel

---

## Tabla de instalación resumida (mise)

| Atajo mise verificado en `jdx/mise/registry` | Backend |
|---|---|
| opengrep | `aqua:opengrep/opengrep` |
| semgrep | `pipx:semgrep` |
| codeql | `github:github/codeql-cli-binaries` |
| betterleaks | `aqua:betterleaks/betterleaks` (+ `github:` con attestations) |
| gitleaks | `aqua:gitleaks/gitleaks` |
| kingfisher | `github:mongodb/kingfisher` (attestations ≥ 1.91.0) |
| trufflehog | `aqua:trufflesecurity/trufflehog` |
| osv-scanner | `aqua:google/osv-scanner` |
| trivy / grype / syft | `aqua:aquasecurity/trivy` / `aqua:anchore/grype` / `aqua:anchore/syft` |
| checkov | `pipx:checkov` |
| hadolint / dockle | `aqua:hadolint/hadolint` / `aqua:goodwithtech/dockle` |
| zizmor / actionlint / scorecard | `aqua:zizmorcore/zizmor` / `aqua:rhysd/actionlint` / `aqua:ossf/scorecard` |
| supabase | `aqua:supabase/cli` |
| steampipe | `aqua:turbot/steampipe` |
| ast-grep | `aqua:ast-grep/ast-grep` |

Sin atajo en mise (usar backend explícito): `aqua:projectdiscovery/nuclei` (existe en aqua-registry), `github:boostsecurityio/poutine`, `github:synacktiv/octoscan`, `pipx:bandit`, `pipx:njsscan`, `pipx:mobsfscan`, `pipx:pip-audit`, `pipx:garak`, `pipx:pyrit`, `pipx:prowler`, `pipx:cisco-ai-mcp-scanner`, `pipx:agentic-radar`, `npm:promptfoo`, `npm:@mdn/mdn-http-observatory`. PHP (phpstan, psalm, wpcs, psalm-plugin-laravel): composer o `github:` con el `.phar`. Solo contenedor: ZAP, MobSF, testssl.sh (GHCR), KICS, WPScan.

## Pendientes `[NV]` relevantes

1. Texto completo de cirt.net/Nikto-Licensing (404).
2. Cierre formal de la compra de Promptfoo por OpenAI.
3. Flags exactas de rate limit de ZAP en modo Automation Framework; SARIF en garak/promptfoo/scorecard/agent-scan.
4. Búsqueda de `wrangler`/`render.yaml` en `semgrep-rules` (rate limit de code search).
5. Procedencia regla a regla de GitLab `sast-rules` (si alguna proviene de semgrep-rules con Commons Clause).
6. Términos íntegros de Wordfence Intelligence (redistribución de datos en un informe de pago).
