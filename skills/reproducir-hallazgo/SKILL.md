---
name: reproducir-hallazgo
description: Formato de salida y reproducción ejecutable de un hallazgo de baluarte. Explica cómo escribir un Hallazgo válido (JSON del contrato) y una reproducción que otro agente pueda correr desde cero con `baluarte reproducir <id>` (tipos comando, request, test y sql), cómo se verifica, cómo se calcula CVSS 4.0 y qué cuenta como evidencia. Úsala siempre que un agente de baluarte vaya a reportar, triar o verificar un hallazgo.
user-invocable: false
---

# reproducir-hallazgo: un hallazgo es lo que otro puede reproducir

Ningún hallazgo sube a `confirmado` sin una reproducción que corra otra persona, sin contexto y sin tu conclusión. Escribe pensando en ese lector: el verificador va a recibir **solo** `ubicacion` y `reproduccion`.

CLI: `uv run --quiet --project "${CLAUDE_PLUGIN_ROOT}" baluarte <cmd> --ruta "<PROYECTO>"`. Contrato: `${CLAUDE_PLUGIN_ROOT}/docs/contrato.md`.

## Formato de salida: `agentes/<agente>.json`

Es una lista JSON de `Hallazgo` (modelo en `src/baluarte/models.py`). Créala con `[]` al empezar y agrega con un script corto cada vez que tengas uno, para no perder nada si la sesión se corta:

```bash
python3 - "<CORRIDA>/agentes/auditor-authz.json" <<'PY'
import json, sys
p = sys.argv[1]
hs = json.load(open(p))
hs.append({
  "titulo": "GET /api/facturas/{id} devuelve facturas de otro tenant",
  "controles": ["BAL-AUTHZ-002"],
  "cwe": ["CWE-639"],
  "origen": "agente:authz-idor",
  "ubicacion": {"archivo": "server/api/facturas/[id].get.ts", "linea": 12, "endpoint": "GET /api/facturas/{id}"},
  "estado": "sospecha",
  "severidad": "alta",
  "dano": "Cualquier usuario autenticado lee las facturas de todos los tenants cambiando el id.",
  "evidencia": "QA-AUTHZ-A1 (tenant 1) recibe 200 y tenantId=2 en la factura 7",
  "reproduccion": {"tipo": "request", "contenido": "<ver abajo>", "esperado": "HTTP 200 y el campo tenantId distinto del tenant de la sesión"},
  "arreglo_minimo": {"descripcion": "Filtrar por el tenant de la sesión", "parche": "--- a/server/api/facturas/[id].get.ts\n+++ b/server/api/facturas/[id].get.ts\n@@ ..."},
  "mejora": "Política RLS por tenant como segunda barrera",
  "esfuerzo": "S"
})
json.dump(hs, open(p, "w"), ensure_ascii=False, indent=2)
PY
```

Campos:
- `titulo`: síntoma concreto con método y ruta, o con el recurso. Nada de «posible problema de seguridad».
- `controles`: IDs del catálogo. Sácalos de `baluarte catalogo listar --frente <frente> --aplicables` y `baluarte catalogo mostrar <ID>`. Si nada encaja, deja `[]` y explícalo en `mejora` («proponer control nuevo: …»).
- `cwe`: el más específico (`CWE-639` antes que `CWE-284`). La huella del hallazgo sale del primer CWE más la ubicación, así que un CWE vago junta cosas distintas.
- `origen`: `agente:<skill>`. El verificador usa `verificador`.
- `ubicacion`: `archivo` y `linea` del sumidero, no del síntoma. Agrega `endpoint` (`"POST /api/x/{id}"`) o `recurso` (`"tabla public.facturas"`, `"cuenta render:servicio-api"`).
- `estado`: tú propones `sospecha`. Al triar un hallazgo de escáner que es falso positivo, usa `descartado` con `motivo_estado` y su evidencia (archivo:línea que prueba que no es alcanzable). `confirmado` solo lo pone el verificador; la CLI baja a `sospecha` cualquier otro.
- `severidad`: `critica | alta | media | baja | info`. Si pones `cvss`, la CLI recalcula severidad y puntaje desde el vector.
- `evidencia`: lo observado, en una o dos líneas y **enmascarado**: ids, códigos HTTP, nombres de campo, conteos. Nunca filas de negocio, tokens, cookies, hashes ni cabeceras `Authorization`.
- `arreglo_minimo.parche`: diff unificado contra el archivo real, el cambio más chico que cierra la falla. Nunca lo aplicas.
- `esfuerzo`: `S` (< 1 h, un archivo), `M` (un día, varios archivos o una migración), `L` (rediseño).

## Reproducción: los cuatro tipos

La CLI la corre con `bash -c` desde la raíz del proyecto, bajo las mismas reglas del guardián. Las variables de entorno las hereda del usuario. Tiene que ser **autocontenida** (incluye el login), **idempotente**, **no destructiva** y **sin valores secretos**.

### `request`: HTTP contra un objetivo autorizado
```bash
J=.baluarte/tmp-jar-qa-a1.txt
curl -s -o /dev/null -c "$J" -H 'content-type: application/json' \
  -d "{\"email\":\"$BAL_QA_A1_USER\",\"password\":\"$BAL_QA_A1_PASS\"}" http://localhost:3010/api/auth/login
curl -s -b "$J" -o .baluarte/tmp-resp.json -w 'HTTP %{http_code}\n' http://localhost:3010/api/facturas/7
python3 -c "import json; print('tenantId =', json.load(open('.baluarte/tmp-resp.json')).get('tenantId'))"
```
- Imprime solo lo que prueba la falla: el código HTTP y los nombres o ids de los campos, nunca el cuerpo completo.
- El login va con `-d`. Contra un objetivo con `escritura: prohibida` (producción) el guardián lo bloquea: en producción solo hay GET anónimos.
- El jar vive en `.baluarte/`, que está ignorado. No lo imprimas con `cat`.

### `comando`: shell sin red, o solo hacia objetivos autorizados
Úsalo para fallas estáticas que un comando demuestra. Por ejemplo:
`grep -n "sql.raw(" server/api/reportes/index.get.ts`, o `git show <sha>:server/api/x.ts | grep -n requireUserSession`.

### `test`: test del proyecto
Escribe el test en `<CORRIDA>/repro/<slug>.test.ts` (o `.py`) y pásale la ruta explícita al runner del proyecto: `npx vitest run <ruta>` o `uv run pytest <ruta>`. El test **pasa si la falla existe**. No toques archivos versionados.

### `sql`: consulta de solo lectura
Solo catálogo del sistema (`pg_class`, `pg_policies`, `pg_roles`, `information_schema`, `pg_proc`), nunca tablas de negocio. La CLI la corre en sesión `READ ONLY` contra la primera BD de `bases_de_datos` en `alcance.yml`. Ejemplo:
```sql
select relname, relrowsecurity, relforcerowsecurity from pg_class where relname = 'facturas'
```

### `esperado`
Es un predicado observable («HTTP 200 y `tenantId` ≠ 1», «la consulta devuelve 1 fila con relforcerowsecurity = f»), no la conclusión («es vulnerable»). Si se cumple, la falla existe; si no, no.

## Cómo lo verifica `baluarte reproducir <id>`

1. Carga el hallazgo y, si `tipo` no es `sql`, pasa `contenido` por el guardián: si toca un host fuera de alcance o algo destructivo, no lo corre y devuelve el motivo.
2. Lo ejecuta, deja cada URL en `bitacora.jsonl` y devuelve la salida enmascarada (hasta 6000 caracteres) junto al `esperado`.
3. **No juzga.** El verificador compara la salida con el `esperado` y decide con `baluarte hallazgo estado <id> confirmado|sospecha|descartado --motivo "..."`.

Antes de entregar, corre tu reproducción una vez a mano (salvo en simulacro). Si no la puedes correr tú, no la va a correr nadie.

## CVSS 4.0

- Vector base completo: `CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_`.
- `justificacion`: una línea por cada una de las 11 métricas, basada en lo observado. Por ejemplo, `"PR": "basta cualquier sesión de rol lector"` o `"VC": "expone datos de salud de otros tenants"`.
- Puntaje: no lo calcules a ojo.
  ```bash
  baluarte cvss 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
  ```
- Reglas de criterio: `SC/SI/SA` solo si se afecta otro sistema (p. ej. la cuenta de nube o la BD compartida); `AT:P` si hace falta una condición de carrera o un estado previo; `PR:N` solo si se probó sin sesión.

## Qué cuenta como evidencia

| Sí | No |
|---|---|
| Código HTTP + campo que prueba el cruce («200, tenantId=2 con sesión de tenant 1») | «El endpoint parece no validar» |
| `archivo:línea` del sumidero y del punto donde falta el chequeo | Un patrón de grep sin confirmar el flujo |
| Salida de `baluarte db catalogo` o de una consulta al catálogo | Filas de tablas de negocio |
| Commit y diff que muestran el fix original y la variante sin corregir | «Seguramente pasa en otros lados» |

Lo que no tenga evidencia se reporta igual, como `sospecha`, con `motivo_estado` explicando qué faltó para probarlo.
