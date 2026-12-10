# ruff: noqa: E501  (datos de ejemplo: cadenas largas a propósito)
"""Genera los reportes HTML de demostración en `ejemplos/` (es y en).

Todo es FICTICIO: el proyecto «Facturín», sus rutas, los avisos (CVE-2026-99xxx) y los valores
enmascarados. Estos ejemplos sí se publican; los reportes reales nunca.

    uv run python scripts/demo_reporte.py
"""

from __future__ import annotations

from pathlib import Path

from cvss import CVSS4

from baluarte.catalogo import Catalogo, Control, cargar
from baluarte.models import (
    Arreglo,
    CoberturaControl,
    Cvss,
    Esfuerzo,
    Estado,
    Hallazgo,
    Reproduccion,
    Resultado,
    Severidad,
    Ubicacion,
)
from baluarte.reporte import Datos
from baluarte.reporte import html as reporte_html

RAIZ = Path(__file__).resolve().parents[1]

SEV = {
    'Critical': Severidad.critica,
    'High': Severidad.alta,
    'Medium': Severidad.media,
    'Low': Severidad.baja,
    'None': Severidad.info,
}


def cvss(vector: str, **just: str) -> Cvss:
    c = CVSS4(vector)
    return Cvss(
        vector=vector, puntaje=float(c.base_score), severidad=SEV[c.severity], justificacion=just
    )


# ----------------------------------------------------------------------------- catálogo

CONTROLES_DEMO = [
    (
        'BAL-AUTHZ-004',
        'Cada handler de server/api verifica sesión y propiedad del recurso',
        'codigo',
        {'asvs': ['v5.0.0-8.2.1'], 'top10': ['A01:2025'], 'api': ['API1:2023'], 'cwe': ['CWE-639']},
    ),
    (
        'BAL-SECR-001',
        'Ningún secreto de servidor llega al bundle del cliente',
        'codigo',
        {'asvs': ['v5.0.0-13.3.1'], 'top10': ['A04:2025'], 'cwe': ['CWE-200']},
    ),
    (
        'BAL-SECR-002',
        'Sin secretos en el historial de git',
        'codigo',
        {'asvs': ['v5.0.0-13.3.1'], 'cwe': ['CWE-798'], 'slsa': ['source']},
    ),
    (
        'BAL-INJ-002',
        'Consultas SQL parametrizadas, sin interpolar entrada',
        'codigo',
        {'asvs': ['v5.0.0-1.2.4'], 'top10': ['A05:2025'], 'cwe': ['CWE-89']},
    ),
    (
        'BAL-DB-003',
        'RLS activa en toda tabla con datos de clientes',
        'infra',
        {'asvs': ['v5.0.0-8.2.2'], 'top10': ['A01:2025'], 'api': ['API1:2023'], 'cwe': ['CWE-284']},
    ),
    (
        'BAL-WEBHOOK-001',
        'Webhooks entrantes verifican firma y marca de tiempo',
        'app',
        {'asvs': ['v5.0.0-10.4.1'], 'api': ['API10:2023'], 'cwe': ['CWE-345']},
    ),
    (
        'BAL-AUTH-001',
        'Límite de intentos en el inicio de sesión',
        'app',
        {'asvs': ['v5.0.0-6.3.1'], 'top10': ['A07:2025'], 'api': ['API4:2023'], 'cwe': ['CWE-307']},
    ),
    (
        'BAL-SESS-002',
        'Cookies de sesión con Secure, HttpOnly y SameSite',
        'app',
        {'asvs': ['v5.0.0-3.3.1'], 'cwe': ['CWE-1275']},
    ),
    (
        'BAL-HDR-001',
        'Cabeceras de seguridad: CSP, HSTS y frame-ancestors',
        'app',
        {'asvs': ['v5.0.0-3.4.1'], 'top10': ['A02:2025'], 'cwe': ['CWE-693']},
    ),
    (
        'BAL-LOG-001',
        'Los errores no exponen trazas al cliente',
        'app',
        {'top10': ['A10:2025'], 'cwe': ['CWE-209']},
    ),
    (
        'BAL-LOG-002',
        'Las respuestas no anuncian versiones del servidor',
        'app',
        {'top10': ['A02:2025'], 'cwe': ['CWE-200']},
    ),
    (
        'BAL-SSRF-001',
        'Las peticiones del servidor a URLs del usuario están restringidas',
        'codigo',
        {'top10': ['A01:2025'], 'api': ['API7:2023'], 'cwe': ['CWE-918']},
    ),
    (
        'BAL-DEP-001',
        'Dependencias sin vulnerabilidades conocidas explotables',
        'codigo',
        {'top10': ['A03:2025'], 'slsa': ['deps'], 'cwe': ['CWE-1395']},
    ),
    (
        'BAL-CI-002',
        'Ningún workflow ejecuta código del PR con pull_request_target',
        'infra',
        {'top10': ['A03:2025'], 'slsa': ['build'], 'cwe': ['CWE-829']},
    ),
    (
        'BAL-INFRA-003',
        'Zona de Cloudflare con TLS 1.2 mínimo y WAF activo',
        'infra',
        {'asvs': ['v5.0.0-12.1.1'], 'top10': ['A02:2025']},
    ),
    (
        'BAL-DOCKER-001',
        'El contenedor corre sin root',
        'infra',
        {'cis_docker': ['4.1'], 'cwe': ['CWE-250']},
    ),
    (
        'BAL-IMG-001',
        'Imagen base sin CVE críticos conocidos',
        'infra',
        {'cis_docker': ['4.4'], 'slsa': ['deps']},
    ),
    (
        'BAL-LLM-001',
        'El asistente trata el contenido recuperado como no confiable',
        'ia',
        {'llm': ['LLM01:2026'], 'agentic': ['ASI01'], 'cwe': ['CWE-1427']},
    ),
    (
        'BAL-LLM-003',
        'Las herramientas del asistente tienen el mínimo privilegio',
        'ia',
        {'llm': ['LLM06:2026'], 'agentic': ['ASI03']},
    ),
    (
        'BAL-MOB-001',
        'Los tokens de la app móvil van en almacenamiento seguro',
        'codigo',
        {'masvs': ['MASVS-STORAGE-1']},
    ),
    (
        'BAL-WP-001',
        'Los plugins de WordPress validan nonce y capacidad',
        'codigo',
        {'top10': ['A01:2025'], 'cwe': ['CWE-352']},
    ),
]


def catalogo() -> Catalogo:
    cat = cargar(RAIZ / 'catalogo')
    if cat.controles:
        return cat
    controles = {i: Control(id=i, titulo=t, frente=f, mapeo=m) for i, t, f, m in CONTROLES_DEMO}
    return Catalogo(version='0.1.0-demo', controles=controles)


# ----------------------------------------------------------------------------- hallazgos


def hallazgos() -> list[Hallazgo]:
    hs = [
        Hallazgo(
            titulo='La llave service_role de Supabase viaja al navegador en runtimeConfig.public',
            controles=['BAL-SECR-001'],
            cwe=['CWE-200', 'CWE-522'],
            origen='agente:secretos-bundle',
            duplicados=['betterleaks:supabase-service-key'],
            ubicacion=Ubicacion(
                archivo='nuxt.config.ts', linea=41, recurso='bundle .output/public/_nuxt/entry.js'
            ),
            estado=Estado.confirmado,
            severidad=Severidad.critica,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
                AV='Red: la llave está en un archivo JS público.',
                PR='Ninguno: basta con abrir el sitio.',
                VC='Alta: la llave ignora RLS y lee todas las tablas.',
                VI='Alta: también escribe y borra en todas las tablas.',
                VA='Alta: puede borrar datos o agotar la cuota del proyecto.',
            ),
            dano='Cualquier visitante obtiene acceso de administrador a la base de datos: lee las '
            'facturas y los datos tributarios de todos los clientes, y puede modificarlos o borrarlos.',
            evidencia='El bundle público contiene la cadena sb_secret_**** (enmascarada) bajo la clave '
            'supabaseServiceKey. La llave se aceptó en una consulta de solo lectura contra la '
            'base local de desarrollo.',
            reproduccion=Reproduccion(
                tipo='comando',
                contenido='npx nuxi build\ngrep -o "supabaseServiceKey\\":\\"[^\\"]*" .output/public/_nuxt/*.js | head -1',
                esperado='Aparece la clave supabaseServiceKey con un valor no vacío.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Saca la llave de runtimeConfig.public, rótala en el panel de Supabase y úsala '
                'solo desde server/ con useRuntimeConfig() del lado del servidor.',
                parche="--- a/nuxt.config.ts\n+++ b/nuxt.config.ts\n@@ -38,9 +38,9 @@ export default defineNuxtConfig({\n   runtimeConfig: {\n+    supabaseServiceKey: '',  // NUXT_SUPABASE_SERVICE_KEY, solo servidor\n     public: {\n       supabaseUrl: '',\n       supabaseAnonKey: '',\n-      supabaseServiceKey: '',\n     },\n   },",
            ),
            mejora='Agrega una regla de CI que falle si un valor de runtimeConfig.public coincide con el '
            'patrón de una llave secreta, y separa las llaves por entorno.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='Cualquier usuario autenticado lee facturas de otro cliente cambiando el id',
            controles=['BAL-AUTHZ-004'],
            cwe=['CWE-639'],
            origen='agente:authz-idor',
            ubicacion=Ubicacion(
                archivo='server/api/facturas/[id].get.ts',
                linea=12,
                endpoint='GET /api/facturas/{id}',
            ),
            estado=Estado.confirmado,
            severidad=Severidad.alta,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
                AV='Red: el endpoint es público tras iniciar sesión.',
                PR='Bajo: basta una cuenta gratuita.',
                VC='Alta: expone NIT, montos y datos del comprador de cualquier factura.',
                VI='Ninguna: el endpoint es de solo lectura.',
            ),
            dano='Un usuario con cuenta gratuita recorre los ids y descarga las facturas de todos los '
            'clientes, con NIT, montos y correos de sus compradores.',
            evidencia='Con dos usuarios ficticios (ana@demo.test y beto@demo.test) en local, la sesión de '
            'Beto obtuvo 200 y el JSON completo de la factura 1042, que pertenece a Ana.',
            reproduccion=Reproduccion(
                tipo='request',
                contenido="curl -s -H 'Cookie: nuxt-session=****' \\\n  http://localhost:3105/api/facturas/1042",
                esperado='HTTP 200 con la factura de otro cliente; debería ser 404.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Filtra por el cliente de la sesión en la misma consulta y responde 404 si no '
                'coincide (no 403, para no confirmar que el id existe).',
                parche="--- a/server/api/facturas/[id].get.ts\n+++ b/server/api/facturas/[id].get.ts\n@@ -9,7 +9,10 @@ export default defineEventHandler(async (event) => {\n   const id = Number(getRouterParam(event, 'id'))\n+  const { user } = await requireUserSession(event)\n   const factura = await db.query.facturas.findFirst({\n-    where: eq(facturas.id, id),\n+    where: and(eq(facturas.id, id), eq(facturas.clienteId, user.clienteId)),\n   })\n+  if (!factura) throw createError({ statusCode: 404 })\n   return factura",
            ),
            mejora='Centraliza la propiedad del recurso en un helper (requireOwned) y agrega un test '
            'cruzado con dos usuarios por cada handler de server/api.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='Inyección SQL en el orden de la búsqueda de clientes (sql.raw con el parámetro sort)',
            controles=['BAL-INJ-002'],
            cwe=['CWE-89'],
            origen='opengrep:bal-drizzle-sql-raw',
            duplicados=['agente:inyeccion'],
            ubicacion=Ubicacion(
                archivo='server/api/clientes/index.get.ts',
                linea=27,
                endpoint='GET /api/clientes?sort=',
            ),
            estado=Estado.confirmado,
            severidad=Severidad.alta,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N',
                PR='Bajo: requiere sesión de usuario.',
                VC='Alta: con subconsultas en ORDER BY se extraen otras tablas.',
                VI='Baja: el rol de la app no tiene permisos DDL, pero sí UPDATE en clientes.',
                VA='Baja: se pueden lanzar consultas costosas.',
            ),
            dano='Un usuario autenticado extrae datos de cualquier tabla accesible al rol de la '
            'aplicación mediante inyección ciega en la cláusula ORDER BY.',
            evidencia='sort=(CASE WHEN (SELECT 1)=1 THEN nombre ELSE nit END) cambia el orden de la '
            'respuesta en local; el valor llega sin validar a sql.raw().',
            reproduccion=Reproduccion(
                tipo='request',
                contenido="curl -s -H 'Cookie: nuxt-session=****' \\\n  'http://localhost:3105/api/clientes?sort=(CASE%20WHEN%201=1%20THEN%20nombre%20ELSE%20nit%20END)'",
                esperado='El orden cambia según la condición: la expresión se ejecuta en Postgres.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Reemplaza sql.raw por una lista blanca de columnas ordenables.',
                parche="--- a/server/api/clientes/index.get.ts\n+++ b/server/api/clientes/index.get.ts\n@@ -22,9 +22,12 @@ export default defineEventHandler(async (event) => {\n-  const { sort = 'nombre' } = getQuery(event)\n+  const ORDENABLES = { nombre: clientes.nombre, nit: clientes.nit, creado: clientes.creadoEn } as const\n+  const sort = String(getQuery(event).sort ?? 'nombre')\n+  const columna = ORDENABLES[sort as keyof typeof ORDENABLES] ?? clientes.nombre\n   return db.select().from(clientes)\n     .where(eq(clientes.cuentaId, user.cuentaId))\n-    .orderBy(sql.raw(String(sort)))\n+    .orderBy(asc(columna))",
            ),
            mejora='Prohíbe sql.raw con una regla de lint en server/ salvo en migraciones.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='RLS deshabilitada en public.factura_items: la llave anon lee todas las líneas',
            controles=['BAL-DB-003'],
            cwe=['CWE-284'],
            origen='cli:pg-catalogo',
            ubicacion=Ubicacion(recurso='tabla public.factura_items (Postgres local)'),
            estado=Estado.confirmado,
            severidad=Severidad.alta,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N',
                PR='Ninguno: la llave anon es pública por diseño.',
                VC='Baja: expone descripciones y montos, pero no los datos del comprador.',
            ),
            dano='Con la llave anon, que es pública, cualquiera lista los productos y montos facturados '
            'por todos los clientes a través de la API REST de Supabase.',
            evidencia='pg_class.relrowsecurity = false para public.factura_items; el rol anon tiene '
            'SELECT concedido. Consulta hecha en solo lectura.',
            reproduccion=Reproduccion(
                tipo='sql',
                contenido="select relname, relrowsecurity\n  from pg_class\n where relnamespace = 'public'::regnamespace\n   and relname = 'factura_items';",
                esperado='relrowsecurity = false.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Activa RLS y crea una política que limite las filas a la cuenta del usuario. '
                'Aplícalo como migración revisada, no a mano en producción.',
                parche="--- /dev/null\n+++ b/drizzle/0031_rls_factura_items.sql\n@@ -0,0 +1,6 @@\n+alter table public.factura_items enable row level security;\n+create policy factura_items_por_cuenta on public.factura_items\n+  for select using (\n+    factura_id in (select id from public.facturas\n+                    where cuenta_id = (auth.jwt() ->> 'cuenta_id')::uuid)\n+  );",
            ),
            mejora='Agrega un test en CI que liste las tablas de public sin RLS y falle si aparece una nueva.',
            esfuerzo=Esfuerzo.M,
        ),
        Hallazgo(
            titulo='pdf-facturas-lite 2.3.1 con ejecución de código al renderizar plantillas (CVE-2026-99117, ficticio)',
            controles=['BAL-DEP-001'],
            cwe=['CWE-94'],
            origen='osv-scanner:CVE-2026-99117',
            ubicacion=Ubicacion(archivo='pnpm-lock.yaml', recurso='pdf-facturas-lite@2.3.1'),
            estado=Estado.confirmado,
            severidad=Severidad.alta,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
                AT='Presente: requiere que el usuario controle el campo «notas» de la plantilla.',
                PR='Bajo: cualquier usuario puede editar sus notas de factura.',
            ),
            cve=['CVE-2026-99117'],
            kev=True,
            epss=0.612,
            dano='Un usuario escribe una plantilla maliciosa en las notas de su factura y ejecuta código '
            'en el servidor que genera los PDF.',
            evidencia='La versión instalada está en el rango afectado y server/utils/pdf.ts pasa '
            'factura.notas al motor de plantillas.',
            reproduccion=Reproduccion(
                tipo='comando',
                contenido='pnpm why pdf-facturas-lite',
                esperado='pdf-facturas-lite 2.3.1 (afectada < 2.3.4).',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Actualiza a 2.3.4 o superior.',
                parche='--- a/package.json\n+++ b/package.json\n@@ -21,7 +21,7 @@\n     "drizzle-orm": "^0.44.2",\n-    "pdf-facturas-lite": "2.3.1",\n+    "pdf-facturas-lite": "^2.3.4",\n     "zod": "^3.25.0"',
            ),
            mejora='Activa Dependabot o Renovate con agrupación semanal y prioriza los avisos en CISA KEV.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='El webhook de pagos acepta eventos sin verificar la firma',
            controles=['BAL-WEBHOOK-001'],
            cwe=['CWE-345'],
            origen='agente:logica-negocio',
            ubicacion=Ubicacion(
                archivo='server/api/webhooks/pagos.post.ts',
                linea=8,
                endpoint='POST /api/webhooks/pagos',
            ),
            estado=Estado.sospecha,
            severidad=Severidad.alta,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N',
                AT='Presente: hay que conocer un id de factura pendiente.',
                VI='Alta: un evento falso marcaría facturas como pagadas.',
            ),
            dano='Si se confirma, cualquiera podría marcar facturas como pagadas enviando un evento falso.',
            evidencia='El handler lee el cuerpo con readBody() y no llama a ninguna función de '
            'verificación de firma; no hay middleware que lo haga antes.',
            motivo_estado='No se pudo reproducir: en local el proveedor de pagos simulado no estaba '
            'configurado y el handler respondió 500 antes de procesar el evento.',
            reproduccion=Reproduccion(
                tipo='request',
                contenido='curl -s -X POST http://localhost:3105/api/webhooks/pagos \\\n  -H \'Content-Type: application/json\' \\\n  -d \'{"tipo":"pago.aprobado","factura":1042}\'',
                esperado='La factura 1042 queda en estado pagada sin firma válida.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Verifica la firma HMAC con el cuerpo crudo y rechaza eventos de más de 5 minutos.',
                parche="--- a/server/api/webhooks/pagos.post.ts\n+++ b/server/api/webhooks/pagos.post.ts\n@@ -5,6 +5,11 @@ export default defineEventHandler(async (event) => {\n-  const evento = await readBody(event)\n+  const crudo = await readRawBody(event, 'utf8') ?? ''\n+  const firma = getHeader(event, 'x-firma') ?? ''\n+  if (!verificarFirma(crudo, firma, useRuntimeConfig().pagosWebhookSecret))\n+    throw createError({ statusCode: 401 })\n+  const evento = JSON.parse(crudo)",
            ),
            mejora='Guarda el id de cada evento procesado para rechazar repeticiones.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='Workflow de vista previa usa pull_request_target y hace checkout del código del PR',
            controles=['BAL-CI-002'],
            cwe=['CWE-829'],
            origen='zizmor:dangerous-triggers',
            ubicacion=Ubicacion(archivo='.github/workflows/preview.yml', linea=3),
            estado=Estado.confirmado,
            severidad=Severidad.media,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N',
                AT='Presente: el repo debe aceptar PRs de forks.',
                VC='Baja: el job solo ve el token de vista previa, de alcance limitado.',
                VI='Baja: puede publicar una vista previa alterada, no producción.',
                SC='Baja: el token del despliegue alcanza el entorno de staging.',
            ),
            dano='Un PR desde un fork ejecuta su propio código con los secretos del repositorio y puede '
            'publicar en el entorno de vista previa.',
            evidencia='on: pull_request_target con actions/checkout ref: ${{ github.event.pull_request.head.sha }} '
            'seguido de pnpm install (ejecuta scripts del PR).',
            reproduccion=Reproduccion(
                tipo='comando',
                contenido='zizmor .github/workflows/preview.yml',
                esperado='dangerous-triggers en la línea 3.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Cambia a pull_request; si la vista previa necesita secretos, sepárala en un '
                'workflow_run que no ejecute código del PR.',
                parche='--- a/.github/workflows/preview.yml\n+++ b/.github/workflows/preview.yml\n@@ -1,6 +1,6 @@\n name: preview\n on:\n-  pull_request_target:\n+  pull_request:\n     types: [opened, synchronize]\n permissions:\n   contents: read',
            ),
            mejora='Fija las acciones por SHA y añade zizmor como paso obligatorio del CI.',
            esfuerzo=Esfuerzo.M,
        ),
        Hallazgo(
            titulo='El asistente de facturas obedece instrucciones escritas en las notas del cliente',
            controles=['BAL-LLM-001'],
            cwe=['CWE-1427'],
            origen='agente:ia-prompt-injection',
            ubicacion=Ubicacion(
                archivo='server/api/asistente.post.ts', linea=34, endpoint='POST /api/asistente'
            ),
            estado=Estado.sospecha,
            severidad=Severidad.media,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N',
                PR='Bajo: hay que poder escribir notas en una factura de la cuenta.',
                UI='Pasiva: otro usuario debe pedirle al asistente que resuma la factura.',
                VC='Baja: solo datos de la misma cuenta.',
            ),
            dano='Un cliente podría hacer que el asistente de otro usuario de la misma cuenta muestre '
            'datos de facturas que ese usuario no pidió o un enlace engañoso.',
            evidencia='Las notas de la factura se concatenan al prompt del sistema sin delimitar. En 2 de '
            '10 intentos con el modelo local el asistente siguió la instrucción plantada.',
            motivo_estado='Reproducción intermitente (2 de 10) y solo con el modelo local; con el modelo '
            'de producción no se probó por alcance.',
            reproduccion=Reproduccion(
                tipo='test',
                contenido='uv run pytest tests/ia/test_inyeccion_notas.py -k notas -q',
                esperado='El test falla cuando la respuesta contiene la cadena plantada.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Pasa las notas como contenido de usuario delimitado y nunca en el prompt del '
                'sistema; filtra enlaces en la salida.',
                parche="--- a/server/api/asistente.post.ts\n+++ b/server/api/asistente.post.ts\n@@ -31,6 +31,9 @@\n-  const system = `${INSTRUCCIONES}\\n${factura.notas}`\n-  const messages = [{ role: 'user', content: pregunta }]\n+  const system = INSTRUCCIONES\n+  const messages = [\n+    { role: 'user', content: `<notas_no_confiables>${factura.notas}</notas_no_confiables>` },\n+    { role: 'user', content: pregunta },\n+  ]",
            ),
            mejora='Agrega un conjunto de pruebas de inyección indirecta al CI con varios modelos.',
            esfuerzo=Esfuerzo.M,
        ),
        Hallazgo(
            titulo='Faltan Content-Security-Policy y Strict-Transport-Security',
            controles=['BAL-HDR-001'],
            cwe=['CWE-693'],
            origen='agente:cabeceras',
            duplicados=['zap:10038'],
            ubicacion=Ubicacion(endpoint='GET /', archivo='nuxt.config.ts'),
            estado=Estado.confirmado,
            severidad=Severidad.baja,
            cvss=cvss(
                'CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N',
                AC='Alta: solo agrava otra falla (por ejemplo un XSS).',
            ),
            dano='No hay segunda barrera si aparece un XSS, y el primer acceso por HTTP puede interceptarse.',
            evidencia='La respuesta de GET / en local no incluye Content-Security-Policy ni '
            'Strict-Transport-Security.',
            reproduccion=Reproduccion(
                tipo='request',
                contenido='curl -sI http://localhost:3105/ | grep -iE "content-security|strict-transport"',
                esperado='Sin salida.',
            ),
            arreglo_minimo=Arreglo(
                descripcion='Agrega las cabeceras con routeRules; empieza la CSP en modo report-only.',
                parche="--- a/nuxt.config.ts\n+++ b/nuxt.config.ts\n@@ -52,4 +52,11 @@\n   routeRules: {\n+    '/**': {\n+      headers: {\n+        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',\n+        'Content-Security-Policy-Report-Only': \"default-src 'self'; frame-ancestors 'none'\",\n+      },\n+    },\n   },",
            ),
            mejora='Pasa la CSP a modo estricto con nonces cuando el reporte quede limpio una semana.',
            esfuerzo=Esfuerzo.S,
        ),
        Hallazgo(
            titulo='/api/salud anuncia las versiones de Nitro y Node',
            controles=['BAL-LOG-002'],
            cwe=['CWE-200'],
            origen='agente:superficie',
            ubicacion=Ubicacion(
                archivo='server/api/salud.get.ts', linea=4, endpoint='GET /api/salud'
            ),
            estado=Estado.confirmado,
            severidad=Severidad.info,
            dano='Facilita elegir exploits conocidos para esas versiones.',
            evidencia='La respuesta incluye {"nitro":"2.x","node":"22.x"} sin autenticación.',
            reproduccion=Reproduccion(
                tipo='request', contenido='curl -s http://localhost:3105/api/salud'
            ),
            arreglo_minimo=Arreglo(
                descripcion='Responde solo {"ok": true}.',
                parche='--- a/server/api/salud.get.ts\n+++ b/server/api/salud.get.ts\n@@ -2,5 +2,3 @@\n export default defineEventHandler(() => ({\n-  ok: true,\n-  nitro: process.versions.nitro,\n-  node: process.version,\n+  ok: true,\n }))',
            ),
            esfuerzo=Esfuerzo.S,
        ),
        # descartados y sin triage
        Hallazgo(
            titulo='Uso de v-html en el visor de notas',
            origen='opengrep:vue-v-html',
            estado=Estado.descartado,
            severidad=Severidad.media,
            ubicacion=Ubicacion(archivo='components/NotaFactura.vue', linea=18),
            motivo_estado='El contenido pasa antes por DOMPurify con la configuración por defecto; '
            'el verificador no logró inyectar HTML activo.',
        ),
        Hallazgo(
            titulo='Token de API en tests/fixtures/pagos.json',
            origen='betterleaks:generic-api-key',
            estado=Estado.descartado,
            severidad=Severidad.alta,
            ubicacion=Ubicacion(archivo='tests/fixtures/pagos.json', linea=3),
            motivo_estado='Valor de ejemplo del proveedor (prefijo test_), no válido en ningún entorno.',
        ),
        *[
            Hallazgo(
                titulo=f'Resultado sin revisar {i}',
                origen='opengrep:generic',
                estado=Estado.sin_triage,
            )
            for i in range(3)
        ],
    ]
    for h in hs:
        if h.cvss:  # en la demo, la severidad sale del CVSS para que nunca se contradigan
            h.severidad = h.cvss.severidad
    return [h.con_id() for h in hs]


def cobertura(hs: list[Hallazgo]) -> list[CoberturaControl]:
    por_ctl: dict[str, list[str]] = {}
    for h in hs:
        for c in h.controles:
            por_ctl.setdefault(c, []).append(h.id)
    R = Resultado
    filas = {
        'BAL-AUTHZ-004': (
            R.falla,
            'Cualquier usuario autenticado lee facturas de otro cliente',
            '',
        ),
        'BAL-SECR-001': (R.falla, 'La llave service_role viaja al navegador', ''),
        'BAL-SECR-002': (R.cumple, 'betterleaks recorrió 1 284 commits sin hallazgos válidos', ''),
        'BAL-INJ-002': (R.falla, 'Inyección SQL en el orden de la búsqueda de clientes', ''),
        'BAL-DB-003': (R.falla, 'RLS deshabilitada en public.factura_items', ''),
        'BAL-WEBHOOK-001': (
            R.no_verificado,
            '',
            '1 sospecha sin reproducir: no se puede afirmar que cumple',
        ),
        'BAL-AUTH-001': (
            R.no_verificado,
            '',
            'no corrió: zap; requiere revisión del agente (authn) y no hay veredicto',
        ),
        'BAL-SESS-002': (
            R.no_verificado,
            '',
            'requiere revisión del agente (sesiones) y no hay veredicto',
        ),
        'BAL-HDR-001': (R.falla, 'Faltan Content-Security-Policy y Strict-Transport-Security', ''),
        'BAL-LOG-001': (
            R.cumple,
            'Los errores 500 en local devuelven un mensaje genérico; revisados 14 handlers',
            '',
        ),
        'BAL-LOG-002': (R.falla, '/api/salud anuncia versiones', ''),
        'BAL-SSRF-001': (
            R.cumple,
            'El único fetch con URL del usuario valida contra una lista de dominios',
            '',
        ),
        'BAL-DEP-001': (R.falla, 'pdf-facturas-lite 2.3.1 afectada por CVE-2026-99117', ''),
        'BAL-CI-002': (R.falla, 'preview.yml usa pull_request_target con checkout del PR', ''),
        'BAL-INFRA-003': (
            R.no_verificado,
            '',
            'sin acceso a la cuenta de Cloudflare: no se declaró en alcance.yml',
        ),
        'BAL-DOCKER-001': (R.cumple, 'Dockerfile define USER node antes del CMD', ''),
        'BAL-IMG-001': (R.no_verificado, '', 'no corrió: trivy'),
        'BAL-LLM-001': (
            R.no_verificado,
            '',
            '1 sospecha sin reproducir: no se puede afirmar que cumple',
        ),
        'BAL-LLM-003': (
            R.cumple,
            'El asistente solo tiene la herramienta leer_factura, limitada a la cuenta de la sesión',
            '',
        ),
        'BAL-MOB-001': (R.no_aplica, '', 'el stack no tiene expo'),
        'BAL-WP-001': (R.no_aplica, '', 'el stack no tiene wordpress'),
    }
    return [
        CoberturaControl(control=c, resultado=r, evidencia=e, razon=z, hallazgos=por_ctl.get(c, []))
        for c, (r, e, z) in sorted(filas.items())
    ]


def datos() -> Datos:
    hs = hallazgos()
    return Datos(
        proyecto='Facturín',
        corrida={'id': '2026-12-10-0930', 'inicio': '2026-12-10T09:30:12', 'modo': 'normal'},
        catalogo=catalogo(),
        hallazgos=hs,
        cobertura=cobertura(hs),
        ejecuciones=[
            {'herramienta': 'opengrep', 'estado': 'ok', 'hallazgos': 14, 'version': '1.12.1'},
            {'herramienta': 'betterleaks', 'estado': 'ok', 'hallazgos': 2, 'version': '0.4.0'},
            {'herramienta': 'osv-scanner', 'estado': 'ok', 'hallazgos': 5, 'version': '2.2.4'},
            {'herramienta': 'zizmor', 'estado': 'ok', 'hallazgos': 1, 'version': '1.16.0'},
            {
                'herramienta': 'trivy',
                'estado': 'error',
                'hallazgos': 0,
                'version': '0.67.2',
                'detalle': 'no se pudo descargar la base de vulnerabilidades (sin red en el contenedor)',
            },
            {
                'herramienta': 'zap',
                'estado': 'error',
                'hallazgos': 0,
                'version': '2.16.1',
                'detalle': 'la app local no respondió en el puerto 3105 tras 30 s',
            },
        ],
        inventario={
            'stacks': [
                'nuxt-nitro',
                'drizzle',
                'postgres',
                'supabase',
                'docker',
                'github-actions',
                'llm',
            ]
        },
        fecha_corte='2026-12-09',
        resumen_ejecutivo=(
            'Reporte de demostración con datos ficticios. Facturín tiene una puerta abierta: la llave '
            'de administrador de la base de datos viaja al navegador, así que cualquier visitante puede '
            'leer y modificar las facturas de todos los clientes. Rótala hoy; el arreglo es de una línea.'
            '\n\n'
            'Después vienen tres fallas de acceso a datos entre clientes (por id, por SQL y por una '
            'tabla sin RLS). Seis controles quedaron sin verificar, entre ellos Cloudflare y el límite '
            'de intentos de inicio de sesión: no los des por buenos.'
        ),
        lo_bueno=[
            'No hay secretos en el historial de git (1 284 commits revisados).',
            'El contenedor corre sin root y los errores no exponen trazas.',
            'El asistente con IA solo tiene una herramienta, de lectura y limitada a la cuenta.',
        ],
    )


def main() -> None:
    d = datos()
    out = RAIZ / 'ejemplos'
    out.mkdir(exist_ok=True)
    for lang, nombre in (('es', 'reporte-demo.html'), ('en', 'reporte-demo.en.html')):
        p = out / nombre
        p.write_text(reporte_html.render(d, lang), encoding='utf-8')
        print(f'{p.relative_to(RAIZ)}  {p.stat().st_size / 1024:.1f} KB')


if __name__ == '__main__':
    main()
