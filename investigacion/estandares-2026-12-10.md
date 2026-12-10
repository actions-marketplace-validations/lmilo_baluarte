# Investigación: versiones vigentes de estándares y fuentes vivas (verificado al 2026-12-10)

Método: WebSearch + WebFetch sobre páginas oficiales, `gh api` sobre los repos oficiales (fechas de release exactas) y `curl` a los endpoints públicos (KEV, EPSS, OSV) para confirmar formato. Lo marcado **[NO VERIFICADO]** viene solo de fuentes secundarias o no se pudo confirmar en la fuente primaria.

---

## 1. Versión vigente de cada estándar

### 1.1 OWASP ASVS
- **Vigente estable: 5.0.0**, lanzada el **2025-05-30** (Global AppSec EU Barcelona). Release `v5.0.0_release` publicado 2025-05-30T09:35Z. No existe 5.1. La siguiente prevista es un parche **5.0.1** (sin fecha).
  - https://github.com/OWASP/ASVS (README: «The latest stable version is version 5.0.0 (dated May 2025)… next release target will be a patch release, version 5.0.1»)
  - https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release
- Hay además un release **`latest` («Bleeding Edge»)** que se regenera automáticamente desde `master` (último: 2026-12-08). Solo para preview, no para producción.
  - https://github.com/OWASP/ASVS/releases/tag/latest
- **Formato de ID**: `<capítulo>.<sección>.<requisito>` (p. ej. `1.2.5`). Forma recomendada para herramientas: **`v<versión>-<cap>.<sec>.<req>`**, p. ej. `v5.0.0-1.2.5` (la `v` siempre minúscula), porque los IDs cambian entre versiones. Fuente: README de https://github.com/OWASP/ASVS
  - Nota: en 5.0 los capítulos se renumeraron frente a 4.0.3 (los `V1.x` de 4.0 no equivalen a los de 5.0). Usar siempre el prefijo de versión.
- **Exportes machine-readable (confirmados con `gh api`)** en `5.0/docs_en/` del tag `v5.0.0_release` y como assets del release `latest`:
  - `OWASP_Application_Security_Verification_Standard_5.0.0_en.json`
  - `..._en.flat.json` (plano, el más cómodo para un catálogo)
  - `..._en.csv`, `..._en.xml`, `..._en.cdx.json` (CycloneDX)
  - variantes `*.legacy.*` (json, csv, xml, flat.legacy.json)
  - URL directa CSV: https://github.com/OWASP/ASVS/raw/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv
  - Patrón JSON plano: `https://github.com/OWASP/ASVS/raw/v5.0.0_release/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json` (ruta confirmada por listado del directorio; la URL `raw` exacta con ese ref no la descargué).

### 1.2 OWASP Top 10 (web)
- **Vigente: OWASP Top 10:2025** (8.ª edición). RC presentado el 2025-11-06 (Global AppSec DC); en el repo oficial el commit «Removed RC from title» es del **2025-12-24**, que es la fecha más fiable de paso a final. Prensa secundaria habla de «final en enero 2026» **[fecha exacta de publicación final NO VERIFICADA en una página oficial]**.
  - https://top10.owasp.org/2025/0x00_2025-Introduction (owasp.org/Top10 redirige ahí)
  - Commit history: https://github.com/OWASP/Top10/commits/master/2025/docs/en/index.md
  - https://www.theregister.com/2025/11/11/new_owasp_top_ten_broken/
- Categorías (fuente: página de introducción oficial):
  - A01:2025 Broken Access Control (absorbe SSRF)
  - A02:2025 Security Misconfiguration
  - A03:2025 Software Supply Chain Failures (nueva, amplía «Vulnerable and Outdated Components»)
  - A04:2025 Cryptographic Failures
  - A05:2025 Injection
  - A06:2025 Insecure Design
  - A07:2025 Authentication Failures
  - A08:2025 Software or Data Integrity Failures
  - A09:2025 Security Logging & Alerting Failures (renombrada el 2025-12-13, issue #847)
  - A10:2025 Mishandling of Exceptional Conditions (nueva, ~24 CWEs)
- Datos: carpeta `2025/Data` en https://github.com/OWASP/Top10 (mapeo CWE↔categoría; formato exacto no inspeccionado) **[NO VERIFICADO el formato]**.

### 1.3 OWASP API Security Top 10
- **Vigente: 2023.** No hay edición 2025 ni 2026 anunciada en el sitio oficial (último commit del repo: 2026-09-21, sin release nuevo).
  - https://api-security.owasp.org/ (owasp.org/API-Security redirige ahí)
- IDs: API1:2023 Broken Object Level Authorization · API2:2023 Broken Authentication · API3:2023 Broken Object Property Level Authorization · API4:2023 Unrestricted Resource Consumption · API5:2023 Broken Function Level Authorization · API6:2023 Unrestricted Access to Sensitive Business Flows · API7:2023 Server Side Request Forgery · API8:2023 Security Misconfiguration · API9:2023 Improper Inventory Management · API10:2023 Unsafe Consumption of APIs.

### 1.4 OWASP Top 10 for LLM Applications — **OJO: ya existe la edición 2026**
- **Vigente: 2026**, publicada el **2026-08-04** (3.ª versión). La 2025 queda como anterior.
  - Repo oficial: https://github.com/GenAI-Security-Project/GenAI-LLM-Top10 (README: «current release: 2026, published August 4, 2026»; carpetas `2026/final/`, `2025/`)
  - https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
  - https://www.helpnetsecurity.com/2026/08/06/owasp-2026-llm-top-10-released/
- IDs 2026:
  - LLM01:2026 Prompt Injection (alcance ampliado: cross-modal, persistencia en memoria, «agentic blast radius»)
  - LLM02:2026 Sensitive Information Disclosure
  - LLM03:2026 Excessive Agency (sube; en 2025 era LLM06)
  - LLM04:2026 Supply Chain
  - LLM05:2026 Data and Model Poisoning
  - LLM06:2026 Unbounded Consumption (sube desde LLM10)
  - LLM07:2026 Misinformation
  - LLM08:2026 Hidden Context Exposure (renombra/amplía System Prompt Leakage)
  - LLM09:2026 Vector and Embedding Weaknesses
  - LLM10:2026 Improper Output Handling (baja desde LLM05)
- Machine-readable: el repo solo declara `CITATION.cff`; **no hay JSON/YAML/CSV oficial** de la lista. Habrá que mantener el catálogo a mano.
- Nuevo relacionado: **Agent Control Standard (ACS)**, donado al OWASP GenAI Security Project (anuncio 2026-09-01/02). Formato de IDs y versión **[NO VERIFICADO]**. https://genai.owasp.org/announcement/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/

### 1.5 OWASP Top 10 for Agentic Applications
- **Vigente: «Top 10 for Agentic Applications for 2026»**, publicada el **2025-12-09** (London Agentic Security Summit). No encontré revisión posterior.
  - https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/
  - https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- IDs: ASI01 Agent Goal Hijack · ASI02 Tool Misuse · ASI03 Identity & Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory & Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents.
- Formato descargable: PDF (link «Download»); sin JSON oficial **[NO VERIFICADO que no exista]**.
- Relacionado: **OWASP MCP Top 10** (IDs `MCP01:2025`… ; MCP01 = Token Mismanagement & Secret Exposure), proyecto en **beta**. https://owasp.org/www-project-mcp-top-10/ **[estado/versión final NO VERIFICADO]**.

### 1.6 CWE Top 25
- **Vigente: 2025 CWE Top 25** (página oficial actualizada 2025-12-15; publicada ~2025-12-10/11). **No hay edición 2026 a hoy** (la página /top25/ solo referencia 2025; última actualización 2026-01-29). Ojo: la de 2026 podría salir en estos días (la de 2025 salió el 10–11 de diciembre).
  - https://cwe.mitre.org/top25/
  - https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html
- Ranking 2025: 1 CWE-79 · 2 CWE-89 · 3 CWE-352 · 4 CWE-862 · 5 CWE-787 · 6 CWE-22 · 7 CWE-416 · 8 CWE-125 · 9 CWE-78 · 10 CWE-94 · 11 CWE-120 · 12 CWE-434 · 13 CWE-476 · 14 CWE-121 · 15 CWE-502 · 16 CWE-122 · 17 CWE-863 · 18 CWE-20 · 19 CWE-284 · 20 CWE-200 · 21 CWE-306 · 22 CWE-918 · 23 CWE-77 · 24 CWE-639 · 25 CWE-770.
- Cambio metodológico 2025: se eliminó la normalización a la vista CWE-1003 (aparecen CWEs más concretos). Hay lista complementaria «Top 10 KEV Weaknesses 2025»: https://cwe.mitre.org/top25/archive/2025/2025_kev_list.html
- Datos CWE completos: https://cwe.mitre.org/data/downloads.html (XML/CSV) y REST API de CWE (enlazada desde la página). Formatos exactos **[NO VERIFICADO]**.

### 1.7 OWASP MASVS / MASTG
- **MASVS v2.1.0**, release **2024-01-18** (agrega categoría MASVS-PRIVACY, controles PRIVACY-1…4). Assets: `OWASP_MASVS.yaml`, `OWASP_MASVS.cdx.json`, PDF, EPUB (confirmado con `gh api`).
  - https://github.com/OWASP/owasp-masvs/releases
  - IDs de control: `MASVS-<CATEGORÍA>-<n>` (p. ej. MASVS-STORAGE-1, MASVS-PRIVACY-4).
- **MASTG v2.0.0**, release **2026-06-30**: primera versión estable del MASTG refactorizado; tests atómicos enlazados a **MASWE** (weaknesses) → controles MASVS.
  - https://github.com/OWASP/mastg/releases
  - https://www.nowsecure.com/?p=32114 (secundaria: «860+ atomic tests», grafo machine-readable) **[cifra NO VERIFICADA en fuente primaria]**

### 1.8 CIS Docker Benchmark
- **Vigente: v1.9.0** según la página oficial de CIS (única versión listada como «recent»). Fecha de publicación **[NO VERIFICADA]**; resultados de búsqueda más viejos aún decían 1.8.0.
  - https://www.cisecurity.org/benchmark/docker
- El PDF requiere registro gratuito en CIS WorkBench; la licencia CIS restringe redistribuir el contenido. Para el catálogo conviene referenciar IDs de recomendación (p. ej. `5.x`) sin copiar texto. **[términos de licencia NO revisados en detalle]**

### 1.9 SLSA, OpenSSF Scorecard, OSPS Baseline y GitHub Actions
- **SLSA v1.2** = especificación **aprobada vigente**, anunciada el **2025-11-24**; introduce el **Source Track** (además del Build Track); retrocompatible con v1.1. En curso: Build Environment Track y Dependency Track.
  - https://slsa.dev/spec/ · https://slsa.dev/blog/2025/11/announce-slsa-v1.2 · https://slsa.dev/spec/v1.2/source-requirements
- **OpenSSF Scorecard v5.7.0** (2026-11-19): sin checks nuevos, cambia el puntaje de Branch-Protection, Code-Review, Maintained, Pinned-Dependencies, Signed-Releases, Vulnerabilities; agrega modo experimental de conformidad **OSPS Baseline** y `scorecard mcp`. v5.6.0 retiró imágenes `gcr.io` → `ghcr.io/ossf/scorecard`. v6 = solo propuesta.
  - https://github.com/ossf/scorecard/releases
- **OpenSSF OSPS Baseline** (controles `OSPS-AC-01.01`, `OSPS-LE-03.01`…; niveles 1–3). Versiones fechadas: v2026.02.19 y **v2026.08.28** (migra al esquema Gemara v1). El home del sitio aún muestra 2026.02.19 → inconsistencia en la fuente oficial. Es el estándar más «controlable» para repos/CI y es lo que Scorecard está alineando.
  - https://baseline.openssf.org/ · https://baseline.openssf.org/versions/2026-08-28 · https://baseline.openssf.org/release_notes.html
- **GitHub Actions**: no hay un estándar formal único. Referencias útiles para el catálogo:
  - OWASP GitHub Actions Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html
  - GitHub Well-Architected, «Securing GitHub Actions Workflows»: https://wellarchitected.github.com/library/application-security/recommendations/actions-security/
  - **zizmor** (linter estático de workflows: template injection, permisos excesivos, triggers peligrosos como `pull_request_target`, acciones sin pin, credenciales persistidas): https://docs.zizmor.sh/ ; adopción por WordPress (2026): https://make.wordpress.org/security/2026/07/13/hardening-github-actions-workflows-across-the-wordpress-organisation/
  - Comparativa académica de scanners de Actions (2026): https://arxiv.org/html/2601.14455v2
  - **[NO VERIFICADO]**: que GitHub ya ofrezca «workflow lockfiles» y políticas centralizadas de ejecución (solo lo afirma un blog de terceros: https://www.wiz.io/blog/github-actions-security-guide).

### 1.10 CVSS 4.0 y librería Python
- **CVSS v4.0 sigue vigente** («CVSS is currently at version 4.0», publicada noviembre 2023). No hay 4.1/5.0 anunciadas; 3.1 queda en «archive». https://www.first.org/cvss/
- Librería: **`cvss`** (PyPI) de Red Hat Product Security — soporta CVSS2/3/4 (clase `CVSS4`), licencia **LGPLv3+**, última versión **3.6 (2025-08-04)**. Mantenida pero con cadencia lenta (>1 año sin release). Ojo: LGPL es compatible con distribuir una CLI open source, pero conviene declararlo.
  - https://pypi.org/project/cvss/ · https://github.com/RedHatProductSecurity/cvss
  - Alternativas **[NO VERIFICADAS]**: implementación de referencia JS de FIRST/RedHat (cvss-v4-calculator) portable a Python.

### 1.11 OWASP WSTG
- **Vigente estable: v4.2** (release **2020-12-03**). v5.0 en desarrollo; el único artefacto posterior es un pre-release del 2023-09-28. La versión «latest» del sitio es contenido en curso, no una release.
  - https://github.com/OWASP/wstg/releases · https://owasp.org/www-project-web-security-testing-guide/
- IDs: `WSTG-<CATEGORÍA>-<nn>` (p. ej. `WSTG-ATHN-01`) — formato conocido, **[NO re-verificado en esta sesión]**.

---

## 2. Fuentes vivas y cómo consumirlas

| Fuente | Endpoint / formato | Auth | Límites | Fuente |
|---|---|---|---|---|
| **CISA KEV** | JSON: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` · CSV: `https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv` · Schema: `.../feeds/known_exploited_vulnerabilities_schema.json` | No | No documentados | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| **OSV.dev API** | `POST https://api.osv.dev/v1/query`, `POST /v1/querybatch`, `GET /v1/vulns/{id}` | No | «no limits on the API»; respuesta máx. 32 MiB en HTTP/1.1 (usar HTTP/2) | https://google.github.io/osv.dev/api/ |
| **OSV dumps** | `https://storage.googleapis.com/osv-vulnerabilities/all.zip`, `/<ECOSYSTEM>/all.zip`, `/<ECOSYSTEM>/modified_id.csv` (incremental, más reciente primero), `/ecosystems.txt` | No | — | https://google.github.io/osv.dev/data/ |
| **GHSA REST** | `GET https://api.github.com/advisories` (filtros: `ecosystem`, `severity`, `cwes`, `cve_id`, `ghsa_id`, `affects` ≤1000, `type`=reviewed/malware/unreviewed, `modified`, `epss_percentage`, `per_page` ≤100, cursores `before/after`) · header `X-GitHub-Api-Version: 2026-03-10` | Token opcional (sin token aplica el límite anónimo de la REST API) | 429 si se excede; límites concretos no documentados en esa página | https://docs.github.com/en/rest/security-advisories/global-advisories |
| **GHSA repo** | `github/advisory-database`, carpeta `advisories/` en **formato OSV**, licencia **CC-BY 4.0**; es espejo de la base de GitHub | No (git clone) | — | https://github.com/github/advisory-database |
| **EPSS (FIRST)** | `GET https://api.first.org/data/v1/epss?cve=CVE-…` (param. `cve` coma-separado ≤2000 chars, `date`, `days`, `epss-gt/lt`, `percentile-gt/lt`, `scope=time-series`, `offset/limit`, `pretty`) · Bulk diario: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (302 a `epss_scores-YYYY-MM-DD.csv.gz`; el host viejo `epss.cyentia.com` redirige 301 aquí) | No | Sección de rate limit existe pero sin cifra legible **[NO VERIFICADO]** | https://api.first.org/epss/ |
| **NVD API 2.0** | `https://services.nvd.nist.gov/rest/json/cves/2.0` (`cveId`, `lastModStartDate/EndDate`, `cpeName`, `kevStartDate`…, `resultsPerPage` ≤2000) | API key opcional en **header `apiKey`** | 5 req/30 s sin key; 50 req/30 s con key; NIST sugiere dormir 6 s entre requests | https://nvd.nist.gov/developers/start-here · https://nvd.nist.gov/developers/api-workflows |

Verificado con `curl` hoy:
- KEV JSON: `catalogVersion` 2026.12.10, `count` 1824. Campos por entrada: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, notes, cwes, forensicTriage` (este último es nuevo, ligado a la **BOD 26-04** de CISA).
- EPSS API responde `{"status":"OK","version":"1.0","access":"public",…,"data":[{"cve","epss","percentile","date"}]}`. Modelo vigente: **EPSS v4 (2025-03-17)** según https://www.first.org/epss (citado en búsqueda) — **[no hay v5 anunciada que yo encontrara]**.
- OSV `query` responde registros con `schema_version` 1.9.0 (no lo consulté en la documentación del schema).

**Advertencia importante sobre NVD**: desde el **2026-04-15** NIST solo enriquece con prioridad (CVE en KEV en ≤1 día hábil, software usado por el gobierno federal, «critical software» de EO 14028). El resto queda «Lowest Priority – not scheduled»; el backlog previo al 2026-03-01 pasa a «Not Scheduled»; NIST ya no pone su propio score cuando el CNA ya puntuó. Consecuencia para la herramienta: **no depender de NVD para CVSS/CPE**; usar OSV/GHSA (que traen severidad y rangos de versión) + KEV + EPSS, y NVD solo como complemento.
- https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth

**Dónde publica OWASP en formato machine-readable**
- ASVS: JSON/flat JSON/CSV/XML/CycloneDX en https://github.com/OWASP/ASVS (`5.0/docs_en/`, release `latest`).
- MASVS: YAML + CycloneDX en assets de https://github.com/OWASP/owasp-masvs/releases ; MASTG/MASWE en https://github.com/OWASP/mastg
- Top 10:2025: fuentes Markdown y carpeta `Data` en https://github.com/OWASP/Top10
- API Top 10: Markdown en https://github.com/OWASP/API-Security
- LLM Top 10: Markdown en https://github.com/GenAI-Security-Project/GenAI-LLM-Top10 (sin JSON)
- Cheat Sheets: Markdown en https://github.com/OWASP/CheatSheetSeries **[no inspeccionado en esta sesión]**
- Mapeos entre estándares: OpenCRE (https://opencre.org) expone API REST con vínculos ASVS↔CWE↔Top 10↔NIST **[NO VERIFICADO en esta sesión]**.
- MITRE ATLAS: datos YAML en https://github.com/mitre-atlas/atlas-data ; último release **v2026.11** (2026-11-27), previos v2026.10 y v2026.09 (confirmado con `gh api`).

---

## 3. Estado del arte 2025–2026: IA encontrando vulnerabilidades y nuevos ataques contra apps con IA

**IA como cazadora de bugs**
1. **Anthropic, Claude Opus 4.6 (2026-02-05)**: >500 vulnerabilidades de alta severidad validadas en OSS. La técnica no es fuzzing (que falló en GhostScript/OpenSC) sino **razonar sobre el código como investigador humano**: leer el **historial git** para encontrar un fix de bounds-check y buscar la **variante no parchada** en otra ruta de llamada (GhostScript), buscar funciones peligrosas (`strcat` en OpenSC) y razonar supuestos de algoritmo (LZW en CGIF). Foco en corrupción de memoria por facilidad de validar. https://www.anthropic.com/research/zero-days
2. **Anthropic, dashboard de divulgación coordinada (al 2026-12-05)**: 5.279 vulnerabilidades reportadas en 718 proyectos, 1.424 parchadas, 910 identificadores (311 CVE + 599 GHSA); ~60.727 candidatos, 94,1 % de verdaderos positivos en la muestra revisada por firmas externas; el cuello de botella es el triage humano. Dominan desbordamientos (heap/stack), UAF, bypass de autenticación/autorización, inyección. https://red.anthropic.com/2026/cvd/
3. **Anthropic, Claude Mythos Preview / Project Glasswing (abril–mayo 2026)**: **cadenas de exploits** (exploit de navegador encadenando 4 bugs con heap spray JIT y escape de sandbox; LPE en Linux encadenando bugs con races y bypass de KASLR; RCE en el servidor NFS de FreeBSD; bug de 27 años en OpenBSD). >10.000 vulnerabilidades altas/críticas con ~50 socios a mayo 2026; Mozilla corrigió 271 en Firefox 150. https://www.anthropic.com/research/mythos-preview · https://www.anthropic.com/glasswing · https://helpnetsecurity.com/2026/05/26/anthropic-project-glasswing-update
4. **Claude Code Security (2026-02-20)**: escaneo de codebase en Claude Code web, con verificación multi-etapa (Claude intenta probar/refutar cada hallazgo), severidad + confianza y parche sugerido con aprobación humana; research preview Enterprise/Team. https://www.anthropic.com/news/claude-code-security
5. **OpenAI Aardvark → «Codex Security» (renombrado 2026-03-06)**: agente que modela amenazas del repo, analiza commits, valida en sandbox y propone parche; 92 % de recall en repos «golden» con bugs conocidos/sintéticos; 10 CVE en OSS; destaca que también encuentra **fallas de lógica, fixes incompletos y problemas de privacidad**. https://openai.com/index/introducing-aardvark
6. **Google Big Sleep (Project Zero + DeepMind)**: 20 vulnerabilidades en OSS (FFmpeg, ImageMagick) anunciadas en agosto 2025, y una de SQLite detectada antes de su explotación in-the-wild. https://techcrunch.com/2025/08/04/google-says-its-ai-based-bug-hunter-found-20-security-vulnerabilities/
7. **Google CodeMender (oct. 2025; preview gestionada jul. 2026)**: agente que **arregla** (72 fixes upstream al lanzamiento) y reescribe código hacia APIs seguras; usa análisis estático/dinámico, fuzzing y solvers SMT, más un crítico LLM que revisa el parche. https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/ · https://securitybrief.co.uk/story/google-cloud-security-launches-codemender-for-bug-fixes **[cifras 2026 de Big Sleep/CodeMender NO VERIFICADAS]**
8. **DARPA AIxCC (final ago. 2025)**: gana Team Atlanta, luego Trail of Bits y Theori. Los sistemas encontraron 54 de 63 vulnerabilidades sintéticas (86 %), parcharon 43 (68 %) y además hallaron 18 zero-days reales; parche promedio en ~45 min. Los CRS combinan fuzzing + LLM. https://darpa.mil/news/2025/aixcc-results
9. **XBOW**: pentester autónomo, n.º 1 del leaderboard de HackerOne en EE. UU. (2025), con validadores deterministas en vez de un LLM juez. Críticas: sesgo hacia XSS (según HackerOne, el 78 % de los envíos de herramientas IA son XSS) y humano en el loop antes de enviar. https://xbow.com/blog/top-1-how-xbow-did-it/ · https://www.lesswrong.com/posts/qefrWyeiMvWEFRitN/milestone-announcements-by-young-ai-applications-startups **[desglose por clase de XBOW NO VERIFICADO]**

**Lectura para el producto**: lo que hoy aporta un LLM sobre un SAST está en el **análisis de variantes de fixes previos (git history)**, la **autorización/lógica de negocio** (IDOR, bypass), las **cadenas** de fallas y la **validación** de cada hallazgo (prueba/refutación) para bajar falsos positivos. Lo que escala mal es el triage humano.

**Nuevas técnicas de ataque contra apps con IA y agentes**
10. **Prompt injection indirecta en CI/CD**: *PromptPwnd* (Aikido, fines de 2025) muestra títulos de issue, cuerpos de PR o mensajes de commit inyectados en el prompt de Actions con IA. *Clinejection* (divulgado por Adnan Khan el 2026-02-09) va de la inyección en el título de un issue al bot de triage (Claude con Bash, disparable por cualquier usuario), de ahí a envenenar la caché de Actions (Cacheract), robar tokens del workflow nightly y publicar `cline@2.3.0` malicioso en npm (2026-02-17), GHSA-9ppg-jx86-fqw7. *GitInject* (arXiv, jun. 2026): 11 escenarios en 5 workflows de 4 proveedores. https://snyk.io/de/blog/cline-supply-chain-attack-prompt-injection-github-actions/ · https://arxiv.org/html/2606.09935 · https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-github-actions-security-20260503-csa-st/
11. **Tool poisoning en MCP** (instrucciones ocultas en la descripción de la herramienta), **rug pull** (la definición cambia después de aprobada) y **Full-Schema Poisoning** (CyberArk: el veneno puede ir en cualquier campo del schema). Estudio empírico de 7 clientes MCP (Claude Desktop, Claude Code, Cursor, Cline, Continue, Gemini CLI, Langflow), mar. 2026: validación estática insuficiente en la mayoría. https://owasp.org/www-community/attacks/MCP_Tool_Poisoning · https://arxiv.org/html/2603.22489v1 · https://www.elastic.co/security-labs/mcp-tools-attack-defense-recommendations
12. **Exfiltración vía Markdown/imágenes y la «lethal trifecta»** (datos privados + contenido no confiable + canal de salida): EchoLeak en M365 Copilot (CVE-2025-32711, zero-click; usaba una sintaxis alternativa de imagen Markdown que el filtro no cubría), GitLab Duo (mayo 2025), Google Antigravity (dic. 2025), bypass de CSP con imágenes desde docs.google.com (ene. 2026). Mitigación más simple: cortar el canal de salida (no renderizar imágenes/enlaces a dominios arbitrarios). https://simonwillison.net/tags/lethal-trifecta · https://simonwillison.net/2025/Jun/11/echoleak/ · https://thehackernews.com/2025/06/zero-click-ai-vulnerability-exposes.html
13. **MITRE ATLAS con técnicas agénticas**: releases mensuales (v2026.09 → v2026.11). Incluye técnicas como «Publish Poisoned AI Agent Tool» (AML.T0104) y «Escape to Host»; según Speakeasy, v2026.09 tiene 16 tácticas, 120 técnicas y 88 subtécnicas. https://github.com/mitre-atlas/atlas-data/releases · https://www.speakeasy.com/blog/mitre-atlas-explained · https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release **[IDs exactos y conteos NO VERIFICADOS en atlas-data]**
14. **Marcos OWASP GenAI como taxonomía para mapear**: LLM Top 10 2026 (§1.4), Agentic Top 10 (§1.5; ASI01 Goal Hijack es justo la inyección indirecta, ASI04 la supply chain agéntica que cubre MCP y tools) y MCP Top 10 (beta). https://genai.owasp.org/

---

## 4. `/security-review` de Claude Code y la GitHub Action `anthropics/claude-code-security-review`

**GitHub Action** (repo MIT, ~7,3k estrellas, último push 2026-02-11): https://github.com/anthropics/claude-code-security-review
- Trigger: `pull_request`. **Solo mira el diff** («diff-aware»: solo archivos cambiados). Por defecto no reanaliza commits ya vistos (`run-every-commit` desactiva esa caché).
- Categorías que busca: inyección (SQL, comandos, LDAP, XPath, NoSQL, XXE), authn/authz (bypass, escalada, IDOR, sesiones), exposición de datos (secretos hardcodeados, logging sensible, PII), cripto (algoritmos débiles, mala gestión de llaves, aleatoriedad), validación de entrada (incl. buffer overflows), lógica de negocio (race conditions, TOCTOU), configuración (defaults inseguros, headers, CORS permisivo), supply chain (dependencias vulnerables, typosquatting), ejecución de código (deserialización, pickle, eval) y XSS.
- Segunda pasada de **filtrado de falsos positivos** (`findings_filter.py`) que excluye DoS, rate limiting, agotamiento de memoria/CPU, validación genérica sin impacto y open redirects.
- Inputs: `claude-api-key` (obligatorio), `comment-pr`, `upload-results`, `exclude-directories`, `claude-model` (default `claude-opus-4-1-20250805`), `claudecode-timeout` (20 min), `run-every-commit`, `false-positive-filtering-instructions`, `custom-security-scan-instructions`.
- Outputs: comentarios de revisión en las líneas del PR, `findings-count`, `results-file` (JSON) y artifacts.
- Advertencia del propio repo: **no está endurecida contra prompt injection**; correrla solo en PRs confiables (activar «Require approval for all external contributors»).

**Slash command `/security-review`** (incluido en Claude Code; su definición pública está en `.claude/commands/security-review.md` del mismo repo y se puede copiar a `.claude/commands/` del proyecto para personalizarlo):
- Revisa **solo los cambios pendientes de la rama** (`git diff --merge-base origin/HEAD`, `git log origin/HEAD...`) y **no reporta problemas preexistentes** («Do not comment on existing security concerns»).
- Herramientas permitidas: solo lectura (git diff/status/log/show, Read, Glob, Grep, Task). Fases: contexto del repo, comparación con los patrones del proyecto y evaluación (flujo de datos de la entrada al sink).
- Umbral: reporta solo con **>80 % de confianza** de explotabilidad, severidad HIGH/MEDIUM, y descarta lo que esté por debajo de 0,7.
- **Exclusiones duras** (lo que NO cubre, y por eso es hueco para tu herramienta): DoS/agotamiento de recursos, rate limiting, secretos en disco, **dependencias desactualizadas** («managed separately»), falta de hardening («only flag concrete vulnerabilities»), races teóricas, tests, log spoofing, SSRF solo de path, regex injection/ReDoS, documentación, **falta de audit logs**, **contenido de usuario en prompts de IA («not a vulnerability»)**, vulnerabilidades en workflows de GitHub Actions salvo ataque concreto, notebooks, checks de auth en el cliente, XSS en React/Angular salvo `dangerouslySetInnerHTML`.
- Salida: Markdown por hallazgo (archivo:línea, severidad, categoría, descripción, escenario de explotación, recomendación). No mapea a estándares (ni ASVS, ni CWE, ni Top 10) ni da score CVSS.
- Fuentes: https://github.com/anthropics/claude-code-security-review/blob/main/.claude/commands/security-review.md · https://www.anthropic.com/news/automate-security-reviews-with-claude-code · https://support.claude.com/en/articles/11932705
- **[NO VERIFICADO]**: que la versión del comando embebida en el binario actual de Claude Code sea idéntica a la del repo (el repo es de feb. 2026).

**Producto aparte: Claude Code Security** (2026-02-20, Claude Code web, Enterprise/Team en preview): escanea codebases completas con verificación multi-etapa y parches sugeridos en un dashboard. https://www.anthropic.com/news/claude-code-security

**Lo que no duplicarías** (diferenciación posible): las tres herramientas de Anthropic se centran en vulnerabilidades concretas de código, sin mapear a estándares. Tu herramienta puede cubrir:
1. Auditoría de **todo el repo y su configuración** (no solo el diff).
2. **Mapeo a controles** (ASVS v5.0.0-x.y.z, Top 10:2025, API:2023, LLM:2026, ASI, CWE, MASVS, OSPS Baseline, SLSA).
3. **Hardening y postura**: headers, CI/CD, Actions, Docker/CIS, supply chain, todo lo que `/security-review` excluye a propósito.
4. **Dependencias con inteligencia viva** (OSV/GHSA + KEV + EPSS).
5. **Riesgos de IA/agentes**: inyección en prompts, MCP, exfiltración por Markdown, que `/security-review` declara «no vulnerabilidad».
6. Reporte de cumplimiento con evidencia.
