"""Chequeos de la app corriendo con peticiones normales (GET/HEAD/OPTIONS), ya autorizadas.

Nunca se guarda el cuerpo de una respuesta que pueda traer secretos: solo estado, tamaño
y si aparece un marcador.
"""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from baluarte import corrida
from baluarte.alcance import Decision
from baluarte.models import Hallazgo, Reproduccion, Severidad, Ubicacion

ORIGEN_AJENO = 'https://origen-ajeno.baluarte.invalid'
EXPUESTOS = [
    ('/.git/HEAD', 'ref: refs/', Severidad.critica),
    ('/.env', '=', Severidad.critica),
    ('/.env.local', '=', Severidad.critica),
    ('/.env.production', '=', Severidad.critica),
    ('/backup.sql', 'CREATE TABLE', Severidad.critica),
    ('/dump.sql', 'CREATE TABLE', Severidad.critica),
    ('/.DS_Store', '\x00\x00\x00\x01Bud1', Severidad.baja),
    ('/server-status', 'Apache Server Status', Severidad.media),
    ('/_nuxt/builds/meta/dev.json', '"id"', Severidad.baja),
]
STACK_MARCAS = (
    'at Object.',
    'at async ',
    'Traceback (most recent call last)',
    'node_modules/',
    '.ts:',
    'stack":"',
    'Whoops!',
    'SQLSTATE[',
    'pg_query',
    'DrizzleQueryError',
)


class Pasivo:
    def __init__(self, url: str, decision: Decision, salida: Path | None):
        self.url = url.rstrip('/') + '/'
        self.salida = salida
        ritmo = decision.objetivo.ritmo if decision.objetivo else None
        self.pausa = 1 / ritmo.rps if ritmo and ritmo.rps else 0.2
        self.c = httpx.Client(
            timeout=15, follow_redirects=False, headers={'User-Agent': 'baluarte-pasivo'}
        )
        self.hallazgos: list[Hallazgo] = []

    def _get(self, path: str, metodo: str = 'GET', **kw) -> httpx.Response | None:
        url = urljoin(self.url, path.lstrip('/'))
        time.sleep(self.pausa)
        try:
            r = self.c.request(metodo, url, **kw)
        except httpx.HTTPError as e:
            corrida.bitacora(self.salida, metodo, url, 'error', str(e)[:120])
            return None
        corrida.bitacora(self.salida, metodo, url, r.status_code)
        return r

    def _h(
        self,
        titulo: str,
        control: str,
        sev: Severidad,
        evidencia: str,
        curl: str,
        esperado: str,
        endpoint: str = '/',
    ) -> None:
        self.hallazgos.append(
            Hallazgo(
                titulo=titulo,
                origen=f'app-pasivo:{control}',
                controles=[control],
                severidad=sev,
                ubicacion=Ubicacion(endpoint=endpoint),
                evidencia=evidencia,
                reproduccion=Reproduccion(tipo='request', contenido=curl, esperado=esperado),
            ).con_id()
        )

    def cabeceras(self) -> None:
        r = self._get('/')
        if r is None:
            return
        h = {k.lower(): v for k, v in r.headers.items()}
        https = urlsplit(self.url).scheme == 'https'
        faltan = []
        if 'content-security-policy' not in h:
            faltan.append('Content-Security-Policy')
        elif (
            "'unsafe-inline'" in h['content-security-policy']
            and 'script-src' in h['content-security-policy']
            and 'nonce-' not in h['content-security-policy']
        ):
            faltan.append("CSP con script-src 'unsafe-inline' sin nonce")
        if h.get('x-content-type-options', '').lower() != 'nosniff':
            faltan.append('X-Content-Type-Options: nosniff')
        if (
            'frame-ancestors' not in h.get('content-security-policy', '')
            and 'x-frame-options' not in h
        ):
            faltan.append('frame-ancestors / X-Frame-Options')
        if https and 'strict-transport-security' not in h:
            faltan.append('Strict-Transport-Security')
        if faltan:
            self._h(
                'Faltan cabeceras de seguridad: ' + ', '.join(faltan),
                'BAL-APP-001',
                Severidad.baja if len(faltan) < 3 else Severidad.media,
                'Respuesta de / sin: ' + ', '.join(faltan),
                f'curl -sI {self.url}',
                'las cabeceras listadas no aparecen',
            )
        if 'x-powered-by' in h or 'server' in h and any(ch.isdigit() for ch in h['server']):
            self._h(
                'El servidor revela tecnología y versión',
                'BAL-APP-004',
                Severidad.info,
                f'x-powered-by={h.get("x-powered-by", "-")} server={h.get("server", "-")}',
                f'curl -sI {self.url}',
                'aparece X-Powered-By o Server con versión',
            )
        for cookie in r.headers.get_list('set-cookie'):
            nombre = cookie.split('=', 1)[0]
            attrs = cookie.lower()
            faltan_c = [
                a
                for a, ok in (
                    ('HttpOnly', 'httponly' in attrs),
                    ('Secure', 'secure' in attrs or not https),
                    ('SameSite', 'samesite' in attrs),
                )
                if not ok
            ]
            if faltan_c:
                self._h(
                    f'Cookie {nombre} sin {", ".join(faltan_c)}',
                    'BAL-APP-002',
                    Severidad.media,
                    f'Set-Cookie {nombre}=**** ; faltan {faltan_c}',
                    f'curl -sI {self.url}',
                    f'Set-Cookie de {nombre} sin {faltan_c}',
                )

    def cors(self, rutas: list[str]) -> None:
        for ruta in rutas:
            r = self._get(ruta, headers={'Origin': ORIGEN_AJENO})
            if r is None:
                continue
            acao = r.headers.get('access-control-allow-origin', '')
            acac = r.headers.get('access-control-allow-credentials', '').lower() == 'true'
            if acao == ORIGEN_AJENO or (acao == '*' and acac):
                self._h(
                    f'CORS permite un origen ajeno{" con credenciales" if acac else ""} en {ruta}',
                    'BAL-APP-003',
                    Severidad.alta if acac else Severidad.media,
                    f'ACAO={acao} ACAC={acac}',
                    f"curl -sI -H 'Origin: {ORIGEN_AJENO}' {urljoin(self.url, ruta.lstrip('/'))}",
                    f'Access-Control-Allow-Origin: {ORIGEN_AJENO}',
                    endpoint=f'GET {ruta}',
                )

    def errores(self, rutas: list[str]) -> None:
        for ruta in rutas:
            r = self._get(ruta)
            if r is None or r.status_code < 400:
                continue
            marcas = [m for m in STACK_MARCAS if m in r.text]
            if marcas:
                self._h(
                    f'Error con detalles internos en {ruta}',
                    'BAL-APP-004',
                    Severidad.media,
                    f'HTTP {r.status_code}; aparecen marcas de stack/SQL: {marcas[:3]}',
                    f'curl -s {urljoin(self.url, ruta.lstrip("/"))}',
                    f'la respuesta contiene {marcas[0]!r}',
                    endpoint=f'GET {ruta}',
                )

    def expuestos(self) -> None:
        for ruta, marca, sev in EXPUESTOS:
            r = self._get(ruta)
            if (
                r is not None
                and r.status_code == 200
                and marca in r.text[:4000]
                and 'text/html' not in r.headers.get('content-type', '')
            ):
                self._h(
                    f'Archivo sensible expuesto: {ruta}',
                    'BAL-APP-005',
                    sev,
                    f'HTTP 200, {len(r.content)} bytes (contenido no guardado)',
                    f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}' "
                    f'{urljoin(self.url, ruta.lstrip("/"))}',
                    'HTTP 200 con tamaño > 0',
                    endpoint=f'GET {ruta}',
                )

    def https(self) -> None:
        if urlsplit(self.url).scheme != 'https':
            return
        http_url = 'http://' + self.url.split('://', 1)[1]
        try:
            r = self.c.get(http_url)
        except httpx.HTTPError:
            return
        corrida.bitacora(self.salida, 'GET', http_url, r.status_code)
        if not (
            300 <= r.status_code < 400 and r.headers.get('location', '').startswith('https://')
        ):
            self._h(
                'HTTP no redirige a HTTPS',
                'BAL-APP-006',
                Severidad.media,
                f'GET {http_url} -> {r.status_code}',
                f'curl -sI {http_url}',
                'no hay 301/308 hacia https://',
            )


def correr(
    url: str, decision: Decision, salida: Path | None, rutas_api: list[str] | None = None
) -> list[Hallazgo]:
    p = Pasivo(url, decision, salida)
    p.cabeceras()
    rutas = rutas_api or ['/api/']
    p.cors(['/', *rutas[:10]])
    p.errores(['/api/baluarte-no-existe-%ff', *[r.rstrip('/') + '/%ff' for r in rutas[:5]]])
    p.expuestos()
    p.https()
    return p.hallazgos
