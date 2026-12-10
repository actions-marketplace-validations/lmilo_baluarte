# Changelog del catálogo

Formato: versión semántica del catálogo. Un ID `BAL-*` no se reutiliza nunca: si un control cambia de sentido, se depreca con `deprecado_por`.

## 0.1.0 · 2026-12-10

Primera versión. Estándares vigentes al 2026-12-10 (ver `estandares.yml`): ASVS 5.0.0, Top 10:2025, API Top 10 2023, LLM Top 10 2026, Agentic Top 10 2026, CWE (vista 1000) y MASVS 2.1.0.

### Controles (137)
- **M1, completos:** secretos (5), dependencias (4), CI de GitHub Actions (7), Docker (5), app corriendo (8), autorización e IDOR (8), lógica de negocio (6), datos en Postgres/Drizzle (10), autenticación y sesión (11), SSRF, open redirect, XSS, subida de archivos, inyección, validación, logs y manejo de errores (14).
- **M2 a M5, versión breve:** plataformas `BAL-CFG-*` (7) y cuentas de nube `BAL-NUBE-*` (8), Supabase (5), Django/DRF (5), FastAPI (4), Laravel (4), WordPress (4), SPA (3), Expo/MASVS (7), IA y agentes (12).
- IDs usados por la CLI: `BAL-SEC-001/002`, `BAL-DEP-001`, `BAL-CI-001/002`, `BAL-DOCKER-001`, `BAL-DATA-001..005` (`cli: pg-catalogo`), `BAL-APP-001..006` (`cli: app-pasivo`), `BAL-CFG-*` (`cli: config-plataformas`).

### Reglas opengrep propias (39)
comun 13 · nuxt-nitro 9 · drizzle 2 · python 4 · php 4 · expo 2 · llm 2 · react 1 · node 1 · supabase 1. Cada una con fixture anotado; `opengrep scan --test catalogo/reglas/opengrep/` pasa 39/39 con opengrep 2.1.0.
`bal-nitro-handler-sin-sesion` y `bal-nitro-id-sin-filtro-dueno` son sospechas (`baluarte-triage: agente`): el agente authz-idor decide leyendo `server/middleware`.

### Sin mapear a propósito
CIS Docker y SLSA: IDs no verificables en fuente primaria a la fecha.
