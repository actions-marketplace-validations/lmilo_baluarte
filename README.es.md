# baluarte

[English](README.md) · **Español**

Asesor de ciberseguridad con IA para **tus propios proyectos**. Audita el código, la app corriendo
(local o staging verificado), Postgres en solo lectura, la configuración de nube y CI, y las apps con
LLM. Entrega un reporte que dice qué está roto, con qué evidencia y cómo arreglarlo, y también
**qué no pudo verificar**.

Es un plugin de Claude Code (`/auditar`) apoyado en una CLI en Python que hace lo determinista:
escáneres fijados, normalización, CVSS 4.0, alcance, bitácora y reportes.

> **Solo proyectos propios.** Lo local siempre está permitido. Un objetivo remoto debe estar en
> `alcance.yml` y probar que es tuyo (archivo en `/.well-known/` o registro DNS TXT). Sin
> verificación no se hace nada, ni siquiera algo pasivo.

## Qué lo hace distinto

- **Cobertura declarada por control.** Cada control del catálogo (137 en la v0.1, mapeados a ASVS
  5.0, OWASP Top 10:2025, API Top 10 2023, LLM Top 10 2026, Agentic Top 10 2026, CWE Top 25 2025 y
  MASVS 2.1) queda en `cumple`, `falla`, `no aplica` o `no verificado`, siempre con la razón.
  Un «no encontré nada» nunca se presenta como «está seguro».
- **Ninguna falla confirmada sin reproducción.** En `/auditar`, los agentes proponen y un
  verificador de contexto limpio confirma. Recibe solo la ubicación y la reproducción, no el título
  ni la conclusión. Lo que no se reproduce queda como `sospecha`. La ruta solo con escáneres (CLI,
  GitHub Action) no verifica: mira [Dos formas de correrlo](#dos-formas-de-correrlo).
- **Profundiza donde los escáneres no llegan:** IDOR y authz entre tenants, RLS de Postgres,
  lógica de negocio, cadenas de fallas y modelo de amenazas.
- **Hecho para no ser destructivo.** Un hook guardián bloquea `rm`, SQL destructivo, `git push`, la
  lectura de `.env` y los requests fuera de alcance que logra reconocer mientras hay una auditoría
  activa, y falla cerrado. Hay `--simulacro` y límites de ritmo por objetivo. El hook es un freno,
  no una garantía: mira [Límites del hook guardián](#límites-del-hook-guardián).
- **Los secretos nunca salen en claro**, tampoco los que encuentra: se enmascaran antes de tocar
  el disco.
- **Al día.** `baluarte actualizar` refresca KEV y EPSS, y el reporte declara su fecha de corte.

## Instalación

```bash
# Plugin de Claude Code
/plugin marketplace add lmilo/baluarte
/plugin install baluarte@baluarte

# CLI, desde PyPI (requiere uv y mise)
uv tool install baluarte

# CLI, desde el código fuente
git clone https://github.com/lmilo/baluarte && cd baluarte
uv tool install .

# En ambos casos
baluarte herramientas instalar   # escáneres fijados por versión y sha256
baluarte herramientas doctor
```

## Uso

```bash
cd ~/mi-proyecto
baluarte init          # crea alcance.yml (usuarios de prueba y BD solo como NOMBRES de variables)
```

En Claude Code: `/auditar` (normal, ~1M tokens), `/auditar --rapido` (~300k) o
`/auditar --profundo` (~3M). Al llegar al tope te pregunta si sigue; no corta solo.

Sin agentes, solo la parte determinista, por ejemplo en CI:

```bash
baluarte corrida iniciar --modo rapido
baluarte escanear
baluarte reporte --formato md,html,sarif --incluir-sin-triage
baluarte corrida cerrar
```

También hay una GitHub Action compuesta (`action.yml`) que deja un SARIF para code scanning. Esa
salida son resultados crudos de escáner, no hallazgos verificados. Ejemplo (en tus workflows fíjala
a un SHA de commit):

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
      security-events: write # para subir el SARIF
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

Los resultados van a `<proyecto>/.baluarte/corridas/<fecha>/`, que se agrega a `.git/info/exclude`
para que **nunca se commiteen**. Hay ejemplos de reporte con datos ficticios en
[`ejemplos/`](ejemplos/).

## Dos formas de correrlo

| Ruta | Qué corre | Verificación | Estado de los hallazgos |
|---|---|---|---|
| `/auditar` (`--rapido`, normal, `--profundo`) | Escáneres + agentes de dominio + verificador de contexto limpio + juez de cobertura | Sí. `--rapido` verifica solo las sospechas altas y críticas; normal, todas menos `info`; `--profundo`, todas. Lo que el modo deja fuera se reporta como `no verificado: modo <modo>` | `confirmado`, `sospecha`, `descartado` |
| `baluarte escanear` / GitHub Action | Solo escáneres fijados, 0 tokens | **Ninguna** | `sin_triage` (salida cruda de escáner) |

Un resultado `sin_triage` es una pista, no un hallazgo: en el benchmark de abajo, los escáneres solos
cayeron en 6 de 13 señuelos. No leas un SARIF solo con escáneres como «verificado». Que la ruta
determinista también verifique está en [#1](https://github.com/lmilo/baluarte/issues/1).

## Límites del hook guardián

La herramienta es solo para proyectos propios. Un objetivo remoto exige propiedad probada y la CLI
se niega a tocar otra cosa. El hook guardián es la segunda línea y es **un freno, no una garantía**:
reconoce comandos por patrón, así que se puede evadir. Evasiones conocidas: hacer el request dentro
de `python -c`, usar una IP literal en vez del nombre del host o esconder la URL en base64. Sirve
para frenar accidentes, no a alguien decidido ni a una inyección de prompt que venga en el código
auditado. Corre las auditorías en una máquina y una red donde un error no cueste nada, y solo contra
lo que es tuyo. El aislamiento a nivel de red está propuesto en
[#2](https://github.com/lmilo/baluarte/issues/2).

## Qué tan bien funciona

Se mide contra **nuxt-sembrada** (`bench/`), una app Nuxt + Drizzle + Postgres multi-tenant con
27 fallas sembradas y 13 señuelos (código que parece vulnerable y no lo es). La clave de respuestas
no está en el repo, para que ningún agente pueda leerla durante la auditoría.

Corrida del 2026-12-10, modo normal, catálogo 0.1.0. Costó 946k tokens de agente (tope de 1M) y
~30 min de reloj.

| Vista | Recall | Precisión estricta | Señuelos mordidos |
|---|---|---|---|
| Solo escáneres (determinista, 0 tokens) | 25/27 · 92,6 % | 41/60 · 68,3 % | 6 de 13 |
| Confirmados por el verificador | **25/27 · 92,6 %** | **33/42 · 78,6 %** | **0 de 13** |
| Confirmados + sospechas | 26/27 · 96,3 % | 34/45 · 75,6 % | 0 de 13 |

- **Los escáneres solos parecen encontrar casi todo, pero no se puede actuar sobre esa lista.** El
  recall se calcula por cercanía de archivo y línea, así que un resultado genérico cerca de la falla
  cuenta como acierto. Además muerden 6 señuelos. El trabajo de los agentes es triar ese ruido y
  probar el impacto.
- **Los 9 confirmados «fuera de clave» los revisé uno por uno: los 9 son reales.** Son problemas de
  la app de prueba que no se sembraron a propósito: `.dockerignore` sin `.env*`, Postgres publicado
  en todas las interfaces, `app.tenant_id` nunca fijado, dos tablas más sin RLS, cabeceras ausentes,
  token de exportación sin expiración, logout que no revoca y rol leído de la cookie. Si se
  adjudican, la precisión de los confirmados es 42/42.
- **No encontró:** S13, CORS `*` con `Allow-Credentials: true`. El verificador la descartó
  porque, según la especificación Fetch, el navegador no deja leer con credenciales ante un origen
  comodín. Es un descarte defendible. S26, axios 0.21.1, quedó en sospecha: el verificador no halló
  un aviso alcanzable con el uso que tiene la app.

Sobre los 33 repos propios del autor (Nuxt, Django, FastAPI, Expo, WordPress, Workers), el barrido
determinista corre en 3–53 s por repo, sin errores de escáner. Esos resultados son privados y no
están en este repo.

Un hallazgo cuenta como falso positivo si no está en la clave, aunque sea real. La tabla anterior
separa esos casos.

## Alcance de la v0.1

| Frente | Estado |
|---|---|
| Código JS/TS y Python, secretos, dependencias, CI, Docker | sí |
| App local o staging verificado (pasivo y authz activo) | sí |
| Postgres: RLS, roles, grants, SECURITY DEFINER | sí |
| Nuxt / Nitro / Drizzle | perfil de referencia, el más profundo |
| Cuentas de nube en vivo (Render, Netlify, Neon, Supabase…) | M2 |
| Backends Python, Supabase, SPA | M3 |
| Apps con LLM, MCP, Laravel y WordPress | M4 |
| Móvil (Expo) | M5 |

## Licencia

Apache-2.0. Las reglas de terceros conservan su licencia (ver [NOTICE](NOTICE)). No se incluyen
reglas de Semgrep Registry, CodeQL ni otras con términos que impidan redistribuirlas.
