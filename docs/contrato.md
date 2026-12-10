# Contrato interno: CLI ↔ plugin ↔ catálogo

Fuente única para quien escribe skills, agentes, reglas o controles. Si algo aquí cambia, cambia el código.

## Carpeta de una corrida (en el proyecto auditado, ignorada por git)
```
<proyecto>/alcance.yml                    # declarado por el dueño (ver PLAN §4)
<proyecto>/.baluarte/corrida-activa        # existe mientras hay auditoría: activa el guardián
<proyecto>/.baluarte/verificaciones.yml    # tokens de propiedad por host
<proyecto>/.baluarte/corridas/<AAAA-MM-DD-HHMM>/
  corrida.json          modo, tope de tokens, catálogo, fecha de corte de fuentes, herramientas
  inventario.json       salida de `baluarte inventario`
  ejecuciones.json      estado de cada escáner (ok | error | omitida | simulacro)
  crudo/                salida cruda ya enmascarada de cada escáner
  hallazgos.json        TODOS los hallazgos normalizados (modelo Hallazgo); lo único que se lee
  agentes/<agente>.json hallazgos propuestos por un agente (lista de Hallazgo), antes de importar
  agentes/<agente>.cobertura.json veredictos por control de ese agente (lista de CoberturaControl); el juez los consolida
  cobertura-agente.json veredictos por control del juez de cobertura (lista de CoberturaControl)
  modelo-amenazas.md    escrito por el agente de reconocimiento
  costo.json            tokens por agente y total vs. tope
  bitacora.jsonl        cada request activo: hora, método, url, estado (sin cuerpos ni cabeceras sensibles)
  reporte.md · reporte.html · reporte.sarif
```

## Comandos (todos aceptan `--ruta <proyecto>`, por defecto `.`)
| Comando | Qué hace |
|---|---|
| `baluarte init` | Crea `alcance.yml` de plantilla y agrega `.baluarte/` a `.git/info/exclude`. |
| `baluarte inventario [--json]` | Detecta stacks y superficies. |
| `baluarte alcance verificar <url>` | Genera o comprueba el token de propiedad (well-known o DNS TXT). |
| `baluarte alcance comprobar <url> [--metodo GET]` | Exit 0 si la prueba está autorizada; 1 con el motivo. Los agentes lo llaman antes de cada request activo. |
| `baluarte corrida iniciar [--modo rapido\|normal\|profundo]` | Crea la carpeta, marca la corrida activa e imprime su ruta. |
| `baluarte corrida cerrar` | Quita la marca de corrida activa (el guardián deja de actuar). |
| `baluarte escanear [--frente codigo,dependencias,ci,infra,datos,app] [--simulacro]` | Corre los escáneres que aplican y deja `hallazgos.json`. |
| `baluarte db catalogo --url-env VAR` | Chequeos de Postgres en sesión READ ONLY sobre el catálogo del sistema (roles, RLS, grants, SECURITY DEFINER). Nunca lee filas de negocio. |
| `baluarte app pasivo <url>` | Cabeceras, cookies, CORS, errores verbosos y archivos expuestos de la app ya autorizada. |
| `baluarte hallazgo importar <archivo.json>` | Valida, enmascara, asigna id y fusiona hallazgos de un agente. |
| `baluarte hallazgo estado <id> <confirmado\|sospecha\|descartado> --motivo "..."` | Lo usa el verificador. |
| `baluarte hallazgo listar [--estado X] [--json]` | |
| `baluarte reproducir <id> [--url-env VAR]` | Ejecuta la reproducción del hallazgo bajo el alcance y muestra la salida enmascarada (`--url-env` para las de tipo `sql`). |
| `baluarte cvss <vector>` | Calcula CVSS 4.0. El puntaje nunca se escribe a mano: `hallazgo importar` lo recalcula igual. |
| `baluarte cobertura importar <archivo.json>` | Veredictos del juez de cobertura. |
| `baluarte costo registrar <tokens> --agente <nombre>` / `baluarte costo estado` / `baluarte costo ampliar <tokens>` | Presupuesto: `estado` sale con código 3 si se cruzó el tope. |
| `baluarte reporte [--formato md,html,sarif] [--lang es\|en]` | |
| `baluarte catalogo listar [--frente X] [--aplicables] [--json]` / `baluarte catalogo mostrar <ID>` | |
| `baluarte actualizar [--estandares] [--tecnicas]` | |
| `baluarte herramientas doctor\|instalar` | |

## Modelo `Hallazgo` (JSON; ver `src/baluarte/models.py`)
```json
{
  "titulo": "GET /api/facturas/{id} devuelve facturas de otro tenant",
  "controles": ["BAL-AUTHZ-002"],
  "cwe": ["CWE-639"],
  "origen": "agente:authz-idor",
  "ubicacion": {"archivo": "server/api/facturas/[id].get.ts", "linea": 12, "endpoint": "GET /api/facturas/{id}"},
  "estado": "sospecha",
  "severidad": "alta",
  "cvss": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
           "justificacion": {"PR": "requiere cualquier sesión válida", "VC": "datos de facturación de otros clientes"}},
  "dano": "Cualquier usuario autenticado lee las facturas de todos los clientes cambiando el id.",
  "evidencia": "Usuario QA-A (tenant 1) obtiene 200 y la factura 7 del tenant 2",
  "reproduccion": {"tipo": "request", "contenido": "curl -s -b 'sesion=$BAL_COOKIE_A' http://localhost:3010/api/facturas/7", "esperado": "HTTP 200 con tenantId=2"},
  "arreglo_minimo": {"descripcion": "Filtrar por tenant de la sesión", "parche": "--- a/server/api/...\n+++ b/..."},
  "mejora": "Política RLS por tenant en Postgres como segunda barrera",
  "esfuerzo": "S"
}
```
- `estado` lo propone el agente como `sospecha`; solo el verificador lo sube a `confirmado`.
- Un hallazgo importado con `origen: verificador...` y el mismo id sobrescribe CVSS, arreglo, reproducción, daño, mejora y estado del original (el verificador tiene la última palabra).
- `cvss` lleva solo `vector` y `justificacion`; `puntaje` y `severidad` los calcula `hallazgo importar` (si el vector es inválido, se quita el CVSS con un aviso).
- **Triar un resultado de escáner:** escribe tu hallazgo con la misma `ubicacion` (archivo y línea, `endpoint`, o `recurso` si no hay archivo). Al importar, absorbe los resultados `sin_triage` del mismo lugar (misma línea, o ±3 si comparten CWE; mismo endpoint; recurso igual o que lo nombre, p. ej. `npm:tar y npm:minimatch`) y su origen pasa a `duplicados`. Para descartarlo, el mismo hallazgo con `estado: descartado` y `motivo_estado`.
- Ningún valor secreto en ningún campo: cookies y tokens van como `$VARIABLE`.
- `reproduccion.tipo`: `comando` (shell, sin red o solo hacia objetivos autorizados), `request` (curl), `test` (comando de test del proyecto), `sql` (consulta de solo lectura).

## Control del catálogo (YAML; ver `src/baluarte/catalogo.py`)
`catalogo/controles/<frente>/BAL-<AREA>-<NNN>.yml`. Frentes: `codigo`, `secretos`, `dependencias`, `authz`, `datos`, `app`, `ci`, `infra`, `nube`, `ia`, `movil`.
IDs ya usados por el código: `BAL-SEC-001` (secreto en código actual), `BAL-SEC-002` (secreto en historial git), `BAL-DEP-001` (dependencia con vulnerabilidad conocida), `BAL-CI-001` (workflow inseguro, zizmor/checkov), `BAL-CI-002` (errores de expresión/shell en workflows, actionlint), `BAL-DOCKER-001` (Dockerfile inseguro).

## Regla opengrep propia
`catalogo/reglas/opengrep/<stack>/<id>.yml` con su fixture `<id>.<ext>` anotado (`// ruleid: <id>` / `// ok: <id>`) para `opengrep scan --test`. Metadata obligatoria:
```yaml
metadata:
  baluarte-controles: [BAL-AUTHZ-001]
  baluarte-severidad: alta      # critica | alta | media | baja | info
  cwe: ["CWE-862: Missing Authorization"]
```
