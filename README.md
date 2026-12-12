# baluarte

**English** · [Español](README.es.md)

An AI security advisor for **your own projects**. It audits the code, the running app (local or
verified staging), Postgres in read-only mode, cloud and CI configuration, and LLM apps. The report
says what is broken, with what evidence and how to fix it, and also **what it could not verify**.

It is a Claude Code plugin (`/auditar`) backed by a Python CLI that does the deterministic work:
pinned scanners, normalization, CVSS 4.0, scope, audit log and reports.

> **Your own projects only.** Local targets are always allowed. A remote target must be listed in
> `alcance.yml` and prove ownership (a `/.well-known/` file or a DNS TXT record). Without
> verification nothing runs, not even passive checks.

## What sets it apart

- **Coverage declared per control.** Each catalog control (137 in v0.1, mapped to ASVS 5.0, OWASP
  Top 10:2025, API Top 10 2023, LLM Top 10 2026, Agentic Top 10 2026, CWE Top 25 2025 and
  MASVS 2.1) ends as `pass`, `fail`, `not applicable` or `not verified`, always with a reason.
  "Found nothing" is never presented as "secure".
- **No confirmed finding without a reproduction.** In `/auditar`, agents propose and a clean-context
  verifier confirms. It gets only the location and the reproduction, never the title or the
  conclusion. Anything that does not reproduce stays a `suspicion`. The scanners-only path (CLI,
  GitHub Action) does not verify: see [Two ways to run it](#two-ways-to-run-it).
- **Goes where scanners don't:** cross-tenant IDOR and authz, Postgres RLS, business logic, chained
  flaws and threat modeling.
- **Built not to be destructive.** While an audit is active, a guard hook blocks `rm`, destructive
  SQL, `git push`, reading `.env` and out-of-scope requests it can recognize, and fails closed.
  There is `--simulacro` (dry run) and per-target rate limits. The hook is a brake, not a
  guarantee: see [Limits of the guard hook](#limits-of-the-guard-hook).
- **Secrets never appear in clear**, including the ones it finds: they are masked before they
  reach disk.
- **Current.** `baluarte actualizar` refreshes KEV and EPSS, and the report states its cutoff date.

## Install

```bash
# Claude Code plugin
/plugin marketplace add lmilo/baluarte
/plugin install baluarte@baluarte

# CLI, from PyPI (needs uv and mise)
uv tool install baluarte

# CLI, from source
git clone https://github.com/lmilo/baluarte && cd baluarte
uv tool install .

# Either way
baluarte herramientas instalar   # scanners pinned by version and sha256
baluarte herramientas doctor
```

## Use

```bash
cd ~/my-project
baluarte init          # creates alcance.yml (test users and DB only as variable NAMES)
```

In Claude Code: `/auditar` (normal, ~1M tokens), `/auditar --rapido` (~300k) or
`/auditar --profundo` (~3M). At the cap it asks whether to continue instead of stopping.

Deterministic part only, without agents (for CI, for example):

```bash
baluarte corrida iniciar --modo rapido
baluarte escanear
baluarte reporte --formato md,html,sarif --incluir-sin-triage --lang en
baluarte corrida cerrar
```

A composite GitHub Action (`action.yml`) produces SARIF for code scanning. That output is raw
scanner results, not verified findings. Example (pin to a commit SHA in your own workflows):

```yaml
# .github/workflows/baluarte.yml
name: baluarte
on: [push, pull_request]
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # to upload SARIF
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - id: baluarte
        uses: lmilo/baluarte@v0.1.0
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.baluarte.outputs.sarif }}
```

Results go to `<project>/.baluarte/corridas/<date>/`, which is added to `.git/info/exclude` so
they are **never committed**. Sample reports with fictitious data live in [`ejemplos/`](ejemplos/).

## Two ways to run it

| Path | What runs | Verification | Findings state |
|---|---|---|---|
| `/auditar` (`--rapido`, normal, `--profundo`) | Scanners + domain agents + clean-context verifier + coverage judge | Yes. `--rapido` verifies only high and critical suspicions; normal, all except `info`; `--profundo`, all. What the mode leaves out is reported as `not verified: mode <mode>` | `confirmed`, `suspicion`, `dismissed` |
| `baluarte escanear` / GitHub Action | Pinned scanners only, 0 tokens | **None** | `sin_triage` (raw scanner output) |

A `sin_triage` result is a lead, not a finding: in the benchmark below, the scanners alone hit 6 of
13 decoys. Do not read a scanners-only SARIF as "verified". Making the deterministic path verify
too is tracked in [#1](https://github.com/lmilo/baluarte/issues/1).

## Limits of the guard hook

The tool is for projects you own. Remote targets need proven ownership, and the CLI refuses to
touch anything else. The guard hook is the second line, and it is **a brake, not a guarantee**: it
matches commands by pattern, so it can be bypassed. Known bypasses: wrapping the request in
`python -c`, using a literal IP instead of a host name, or hiding the URL in base64. It is meant to
stop accidents, not a determined user or a hostile prompt injected through the audited code. Run
audits on a machine and a network where a mistake costs nothing, and only against what is yours.
Network-level isolation is proposed in [#2](https://github.com/lmilo/baluarte/issues/2).

## How well it works

Measured against **nuxt-sembrada** (`bench/`), a multi-tenant Nuxt + Drizzle + Postgres app with
27 seeded flaws and 13 decoys (code that looks vulnerable and is not). The answer key is kept out
of the repo so no agent can read it during the audit.

Run of 2026-12-10, normal mode, catalog 0.1.0. It cost 946k agent tokens (1M cap) and about
30 minutes of wall time.

| View | Recall | Strict precision | Decoys hit |
|---|---|---|---|
| Scanners only (deterministic, 0 tokens) | 25/27 · 92.6% | 41/60 · 68.3% | 6 of 13 |
| Confirmed by the verifier | **25/27 · 92.6%** | **33/42 · 78.6%** | **0 of 13** |
| Confirmed + suspicions | 26/27 · 96.3% | 34/45 · 75.6% | 0 of 13 |

- **Scanners alone appear to find almost everything, but that list is not actionable.** Recall is
  matched by file and line proximity, so a generic result near a flaw counts as a hit. They also
  hit 6 decoys. The agents' job is to triage that noise and prove impact.
- **I reviewed the 9 confirmed findings outside the key one by one: all 9 are real.** They are
  issues in the test app that were not seeded on purpose: `.dockerignore` without `.env*`, Postgres
  published on all interfaces, `app.tenant_id` never set, two more tables without RLS, missing
  headers, an export token that never expires, logout that does not revoke, and the role read from
  the cookie. Adjudicated, confirmed precision is 42/42.
- **Missed:** S13, CORS `*` with `Allow-Credentials: true`. The verifier dismissed it because,
  under the Fetch spec, browsers refuse credentialed reads with a wildcard origin. That dismissal is
  defensible. S26, axios 0.21.1, stayed a suspicion: the verifier found no advisory reachable
  through how the app uses it.

On the author's own 33 repos (Nuxt, Django, FastAPI, Expo, WordPress, Workers), the deterministic
sweep takes 3–53 s per repo with no scanner errors. Those results are private and not in this
repo.

A finding counts as a false positive when it is not in the key, even if it is real. The table above
breaks those cases out.

## v0.1 scope

| Front | Status |
|---|---|
| JS/TS and Python code, secrets, dependencies, CI, Docker | yes |
| Local app or verified staging (passive and active authz) | yes |
| Postgres: RLS, roles, grants, SECURITY DEFINER | yes |
| Nuxt / Nitro / Drizzle | reference profile, deepest |
| Live cloud accounts (Render, Netlify, Neon, Supabase…) | M2 |
| Python backends, Supabase, SPAs | M3 |
| LLM apps, MCP, Laravel and WordPress | M4 |
| Mobile (Expo) | M5 |

## License

Apache-2.0. Third-party rules keep their own license (see [NOTICE](NOTICE)). No Semgrep Registry
rules, CodeQL queries or other content whose terms forbid redistribution are included.
