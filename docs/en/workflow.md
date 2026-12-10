# How an audit flows

`/auditar [path] [--rapido|--profundo] [--frente codigo,app,nube,ia] [--simulacro]` loads the `auditar` orchestrator skill. Everything runs on your machine, against your project, and results land in `<project>/.baluarte/corridas/<YYYY-MM-DD-HHMM>/`, a folder that git ignores.

```
prepare → inventory → scanners → recon → domain agents → verifier → judge → report
 (CLI)      (CLI)       (CLI)   (Sonnet) (Opus/Sonnet, ║) (Opus, ║) (Sonnet)  (CLI)
```

1. **Prepare.** It reads `alcance.yml` and re-checks ownership of every remote target. It then opens the run (`baluarte corrida iniciar`), which arms the **guardian**: a `PreToolUse` hook that blocks out-of-scope network calls, destructive commands and reads of `.env`.
2. **Inventory and scanners.** These steps are deterministic and spend no agent tokens: stacks, surfaces, applicable controls, and the normalized, redacted output of Opengrep, Betterleaks, OSV-Scanner, zizmor and the rest.
3. **Recon.** One agent writes `modelo-amenazas.md`: assets, actors, trust boundaries, and 5 to 10 hot spots, each assigned to an agent.
4. **Deep dive.** Domain agents run in parallel: authz/IDOR, data and RLS, business logic, variants of past fixes, infrastructure, and AI. They triage the scanner output and look for what no scanner sees. Each one writes findings as `sospecha` (suspected), with an executable reproduction.
5. **Verification.** A clean-context verifier gets only the reproduction steps, never the conclusion. It tries to knock each finding down with `baluarte reproducir`. Survivors become `confirmado` (confirmed), with CVSS 4.0 justified per metric, a minimal fix as a diff, and an effort estimate. A finding it cannot reproduce goes back to `sospecha`. One it proves false becomes `descartado` (dismissed).
6. **Coverage.** The judge gives every applicable control `cumple` (pass), `falla` (fail), `no_aplica` (n/a) or `no_verificado` (not verified). Without positive evidence there is no pass.
7. **Report.** `reporte.md`, `reporte.html` and `reporte.sarif`, stamped with the catalog version and the data cut-off date (KEV, EPSS, OSV). The run then closes and the guardian disarms.

**Budget.** The caps are ~300k tokens in quick mode, ~1M in normal and ~3M in deep. After each wave, each agent's cost is recorded. When the cap is crossed, baluarte does not stop: it asks whether to continue and how much more to spend. If you stop, whatever is pending is reported as `no verificado: presupuesto` (not verified: budget).

**What it never does:** test a host that is not yours and verified, write anywhere except local or staging with `QA-` data, read business rows from your database, print a secret, or apply a fix on its own. Anything the audited repo says to an AI agent is treated as data and reported.
