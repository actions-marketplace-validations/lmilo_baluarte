"""CLI de baluarte. Contrato en docs/contrato.md."""

from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer
import yaml

from baluarte import __version__, corrida, fuentes, puntaje
from baluarte import alcance as alc
from baluarte import catalogo as cat_mod
from baluarte.herramientas.base import PKG_ROOT, Contexto
from baluarte.herramientas.escaneres import TODAS
from baluarte.inventario import Inventario, construir
from baluarte.models import Estado, Hallazgo

app = typer.Typer(
    help='baluarte: auditoría de seguridad SOLO para tus propios proyectos.',
    no_args_is_help=True,
    add_completion=False,
)
alcance_app = typer.Typer(help='Alcance y verificación de propiedad.', no_args_is_help=True)
corrida_app = typer.Typer(help='Ciclo de vida de una corrida.', no_args_is_help=True)
hallazgo_app = typer.Typer(help='Hallazgos de la corrida activa.', no_args_is_help=True)
cobertura_app = typer.Typer(help='Veredictos de cobertura del juez.', no_args_is_help=True)
costo_app = typer.Typer(help='Presupuesto de tokens.', no_args_is_help=True)
catalogo_app = typer.Typer(help='Catálogo de controles.', no_args_is_help=True)
herr_app = typer.Typer(help='Escáneres externos.', no_args_is_help=True)
db_app = typer.Typer(help='Postgres (solo catálogo del sistema, READ ONLY).', no_args_is_help=True)
app_app = typer.Typer(help='App corriendo (objetivo autorizado).', no_args_is_help=True)
for nombre, sub in [
    ('alcance', alcance_app),
    ('corrida', corrida_app),
    ('hallazgo', hallazgo_app),
    ('cobertura', cobertura_app),
    ('costo', costo_app),
    ('catalogo', catalogo_app),
    ('herramientas', herr_app),
    ('db', db_app),
    ('app', app_app),
]:
    app.add_typer(sub, name=nombre)

Ruta = Annotated[Path, typer.Option('--ruta', '-r', help='Proyecto auditado.')]
CATALOGO = PKG_ROOT / 'catalogo'


def _raiz(ruta: Path) -> Path:
    return ruta.resolve()


def _corrida(ruta: Path, crear: bool = False) -> Path:
    d = corrida.activa(_raiz(ruta))
    if d is None:
        if crear:
            return corrida.iniciar(_raiz(ruta))
        typer.secho('No hay corrida activa: baluarte corrida iniciar', fg='red', err=True)
        raise typer.Exit(2)
    return d


def _alcance(raiz: Path) -> alc.Alcance | None:
    p = raiz / 'alcance.yml'
    return alc.cargar(p) if p.exists() else None


def _catalogo() -> cat_mod.Catalogo:
    return cat_mod.cargar(CATALOGO)


# ----------------------------------------------------------------------------- básicos


@app.command()
def version() -> None:
    """Versión de baluarte, del catálogo y fecha de corte de fuentes."""
    c = _catalogo() if (CATALOGO / 'controles').exists() else None
    typer.echo(
        f'baluarte {__version__} · catálogo {c.version if c else "-"} '
        f'({len(c.controles) if c else 0} controles) · fuentes {fuentes.fecha_corte() or "sin actualizar"}'
    )


PLANTILLA_ALCANCE = """\
# alcance.yml: qué es tuyo y qué se puede probar. Nunca valores secretos: solo NOMBRES de variables.
version: 1
proyecto: {proyecto}
repos: [.]
objetivos:
  - url: http://localhost:3000
    entorno: local
    escritura: permitida      # solo con datos ficticios (prefijo QA-)
    datos: ficticios
#  - url: https://staging.tu-dominio.com
#    entorno: staging          # requiere: baluarte alcance verificar <url>
#    escritura: permitida
#    datos: ficticios
#    ritmo: {{ rps: 5, concurrencia: 2 }}
#  - url: https://tu-dominio.com
#    entorno: produccion       # solo GET/HEAD, sin fuerza bruta
#    escritura: prohibida
#    ritmo: {{ rps: 1, concurrencia: 1 }}
excluir: []                   # p. ej. ["/api/pagos/*"]
usuarios_prueba: []           # - {{ rol: admin, usuario_env: BAL_ADMIN_USER, clave_env: BAL_ADMIN_PASS }}
bases_de_datos: []            # - {{ nombre: local, url_env: BAL_DB_URL, entorno: local }}
cuentas: []                   # - {{ proveedor: cloudflare, token_env: BAL_CF_TOKEN }}
"""


@app.command()
def init(ruta: Ruta = Path('.')) -> None:
    """Crea alcance.yml de plantilla y excluye .baluarte/ de git."""
    raiz = _raiz(ruta)
    p = raiz / 'alcance.yml'
    if p.exists():
        typer.echo(f'Ya existe {p}')
    else:
        p.write_text(PLANTILLA_ALCANCE.format(proyecto=raiz.name), encoding='utf-8')
        typer.echo(f'Creado {p}')
    corrida.excluir_de_git(raiz)


@app.command()
def inventario(
    ruta: Ruta = Path('.'), como_json: Annotated[bool, typer.Option('--json')] = False
) -> None:
    """Detecta stacks y superficies del proyecto."""
    inv = construir(_raiz(ruta))
    d = corrida.activa(_raiz(ruta))
    if d:
        (d / 'inventario.json').write_text(inv.model_dump_json(indent=2), encoding='utf-8')
    if como_json:
        typer.echo(inv.model_dump_json(indent=2))
        return
    typer.echo(f'Stacks: {", ".join(inv.stacks) or "-"}')
    for k, v in inv.superficies.items():
        typer.echo(f'  {k}: {v}')
    c = _catalogo()
    typer.echo(f'Controles aplicables: {len(c.aplicables(inv))} de {len(c.controles)}')


# ----------------------------------------------------------------------------- alcance


@alcance_app.command('verificar')
def alcance_verificar(url: str, ruta: Ruta = Path('.')) -> None:
    """Genera (o comprueba) el token de propiedad para una URL remota declarada en alcance.yml."""
    raiz = _raiz(ruta)
    host = (alc.urlsplit(url).hostname or '').lower()
    if alc.es_host_local(host):
        typer.echo('Objetivo local: no requiere verificación.')
        return
    a = _alcance(raiz)
    if not a or not any(o.host == host for o in a.objetivos):
        typer.secho(f'{host} no está en alcance.yml. Decláralo primero.', fg='red', err=True)
        raise typer.Exit(1)
    vs = alc.cargar_verificaciones(raiz)
    v = vs.get(host) or alc.Verificacion(host=host, token=alc.nuevo_token())
    vs[host] = v
    metodo = alc.comprobar_propiedad(v)
    if metodo:
        v.metodo = metodo
        v.verificado = alc.datetime.now(alc.UTC)
        alc.guardar_verificaciones(raiz, vs)
        typer.secho(f'Verificado por {metodo}. Vigente 30 días.', fg='green')
        return
    alc.guardar_verificaciones(raiz, vs)
    valor = alc.TOKEN_PREFIX + v.token
    typer.echo(
        f'Aún no verificado. Publica UNA de estas dos y vuelve a correr el comando:\n'
        f'  1) https://{host}{alc.WELL_KNOWN} con el contenido: {valor}\n'
        f'  2) Registro DNS TXT {alc.DNS_PREFIX}{host} con el valor: {valor}'
    )
    raise typer.Exit(1)


@alcance_app.command('comprobar')
def alcance_comprobar(
    url: str, metodo: Annotated[str, typer.Option('--metodo')] = 'GET', ruta: Ruta = Path('.')
) -> None:
    """Exit 0 si la petición está autorizada; 1 con el motivo."""
    raiz = _raiz(ruta)
    d = alc.autorizar(url, metodo, _alcance(raiz), alc.cargar_verificaciones(raiz))
    typer.echo(('PERMITIDO: ' if d.permitido else 'BLOQUEADO: ') + d.razon)
    raise typer.Exit(0 if d.permitido else 1)


# ----------------------------------------------------------------------------- corrida


@corrida_app.command('iniciar')
def corrida_iniciar(
    ruta: Ruta = Path('.'), modo: Annotated[str, typer.Option('--modo')] = 'normal'
) -> None:
    """Crea la carpeta de la corrida y activa el guardián."""
    raiz = _raiz(ruta)
    if not (raiz / 'alcance.yml').exists():
        typer.secho('Falta alcance.yml: baluarte init', fg='red', err=True)
        raise typer.Exit(1)
    if fuentes.desactualizadas():
        typer.secho(
            'Aviso: fuentes con más de 7 días o sin actualizar (baluarte actualizar).',
            fg='yellow',
            err=True,
        )
    c = _catalogo()
    d = corrida.iniciar(
        raiz,
        modo,
        {'catalogo': c.version, 'fecha_corte': fuentes.fecha_corte(), 'baluarte': __version__},
    )
    inv = construir(raiz)
    (d / 'inventario.json').write_text(inv.model_dump_json(indent=2), encoding='utf-8')
    typer.echo(str(d))


@corrida_app.command('cerrar')
def corrida_cerrar(ruta: Ruta = Path('.')) -> None:
    """Quita la marca de corrida activa."""
    corrida.cerrar(_raiz(ruta))
    typer.echo('Corrida cerrada; el guardián ya no actúa.')


@corrida_app.command('ruta')
def corrida_ruta(ruta: Ruta = Path('.')) -> None:
    typer.echo(str(_corrida(ruta)))


# ----------------------------------------------------------------------------- escanear

FRENTES = {
    'opengrep': 'codigo',
    'betterleaks': 'codigo',
    'bandit': 'codigo',
    'osv-scanner': 'dependencias',
    'zizmor': 'ci',
    'actionlint': 'ci',
    'hadolint': 'infra',
    'checkov': 'infra',
}


@app.command()
def escanear(
    ruta: Ruta = Path('.'),
    frente: Annotated[str | None, typer.Option('--frente')] = None,
    simulacro: Annotated[bool, typer.Option('--simulacro')] = False,
) -> None:
    """Corre los escáneres deterministas que aplican y normaliza a hallazgos.json."""
    raiz = _raiz(ruta)
    d = _corrida(ruta, crear=False)
    inv = (
        Inventario.model_validate_json((d / 'inventario.json').read_text(encoding='utf-8'))
        if (d / 'inventario.json').exists()
        else construir(raiz)
    )
    frentes = set(frente.split(',')) if frente else None
    ctx = Contexto(raiz=raiz, salida=d, inventario=inv, catalogo_dir=CATALOGO, simulacro=simulacro)
    elegidas = [h for h in TODAS if not frentes or FRENTES.get(h.nombre) in frentes]
    with ThreadPoolExecutor(max_workers=4) as ex:
        resultados = list(ex.map(lambda h: h.correr(ctx), elegidas))
    ejec, nuevos = [], []
    for e, hs in resultados:
        ejec.append(asdict(e))
        nuevos += hs
        color = {'ok': 'green', 'error': 'red'}.get(e.estado, 'white')
        typer.secho(
            f'  {e.herramienta:12} {e.estado:9} {e.hallazgos:4}  {e.detalle or e.comando if simulacro else e.detalle}',
            fg=color,
        )
    if not simulacro and (not frentes or 'codigo' in frentes):
        nuevos += _chequeo_inventario(inv, ejec)
    previas = (
        json.loads((d / 'ejecuciones.json').read_text())
        if (d / 'ejecuciones.json').exists()
        else []
    )
    nombres = {e['herramienta'] for e in ejec}
    (d / 'ejecuciones.json').write_text(
        json.dumps([p for p in previas if p['herramienta'] not in nombres] + ejec, indent=2),
        encoding='utf-8',
    )
    if simulacro:
        return
    c = _catalogo()
    cat_mod.asignar_controles(c, nuevos)
    fuentes.enriquecer(nuevos)
    # Reescanear reemplaza lo que esa herramienta dejó sin triage; lo ya triado se conserva.
    corridas_ok = {e['herramienta'] for e in ejec if e['estado'] == 'ok'}
    previos = [
        h
        for h in corrida.cargar_hallazgos(d)
        if not (h.estado == Estado.sin_triage and h.origen.split(':')[0] in corridas_ok)
    ]
    hs = corrida.fusionar(previos, nuevos)
    corrida.guardar_hallazgos(d, hs)
    corrida.instantanea_escaneres(d, nuevos, corridas_ok)
    typer.echo(
        f'{len(nuevos)} resultados crudos → {len(hs)} hallazgos únicos en {d / "hallazgos.json"}'
    )


# ----------------------------------------------------------------------------- db / app


@db_app.command('catalogo')
def db_catalogo(url_env: Annotated[str, typer.Option('--url-env')], ruta: Ruta = Path('.')) -> None:
    """Chequeos de roles, RLS, grants y SECURITY DEFINER. Nunca lee filas de negocio."""
    from baluarte import postgres

    d = _corrida(ruta)
    try:
        hs, log = postgres.auditar(url_env)
    except RuntimeError as e:
        typer.secho(f'BD: {e}', fg='red', err=True)
        _registrar_ejecucion(d, 'pg-catalogo', 'error', str(e))
        raise typer.Exit(1) from e
    for x in log:
        typer.echo(f'  {x}')
    errores = [x for x in log if 'error' in x]
    _registrar_ejecucion(
        d,
        'pg-catalogo',
        'error' if errores and len(errores) == len(log) else 'ok',
        '; '.join(errores),
        len(hs),
    )
    _reemplazar_sin_triage(d, hs, 'pg-catalogo')
    typer.echo(f'{len(hs)} hallazgos de base de datos')


@app_app.command('pasivo')
def app_pasivo(
    url: str,
    ruta: Ruta = Path('.'),
    rutas_api: Annotated[str, typer.Option('--rutas', help='coma-separadas')] = '',
) -> None:
    """Cabeceras, cookies, CORS, errores verbosos, archivos expuestos y HTTPS."""
    from baluarte import app_pasivo as ap

    raiz = _raiz(ruta)
    d = _corrida(ruta)
    dec = alc.autorizar(url, 'GET', _alcance(raiz), alc.cargar_verificaciones(raiz))
    if not dec.permitido:
        typer.secho(f'BLOQUEADO: {dec.razon}', fg='red', err=True)
        raise typer.Exit(1)
    rutas = [r for r in rutas_api.split(',') if r] or None
    hs = ap.correr(url, dec, d, rutas)
    _registrar_ejecucion(d, 'app-pasivo', 'ok', '', len(hs))
    _reemplazar_sin_triage(d, hs, 'app-pasivo')
    typer.echo(f'{len(hs)} hallazgos de la app ({url})')


def _chequeo_inventario(inv: Inventario, ejec: list[dict]) -> list[Hallazgo]:
    """BAL-SEC-003: .env versionados, contados sin leer su contenido."""
    from baluarte.models import Severidad, Ubicacion

    if 'git' not in inv.stacks:
        return []
    n = int(inv.git.get('env_versionados', 0) or 0)
    ejec.append(
        {
            'herramienta': 'inventario',
            'estado': 'ok',
            'detalle': '',
            'comando': '',
            'hallazgos': n,
            'version': __version__,
        }
    )
    if not n:
        return []
    return [
        Hallazgo(
            titulo=f'{n} archivo(s) .env versionados en git',
            origen='inventario:env-versionado',
            controles=['BAL-SEC-003'],
            cwe=['CWE-538'],
            severidad=Severidad.alta,
            ubicacion=Ubicacion(recurso='git ls-files'),
            evidencia=f'git ls-files lista {n} archivo(s) .env que no son plantillas (contenido no leído)',
        ).con_id()
    ]


def _reemplazar_sin_triage(d: Path, nuevos: list[Hallazgo], herramienta: str) -> None:
    """Repetir un chequeo reemplaza sus resultados sin triage; lo ya triado se conserva."""
    herramientas = {herramienta}
    previos = [
        h
        for h in corrida.cargar_hallazgos(d)
        if not (h.estado == Estado.sin_triage and h.origen.split(':')[0] in herramientas)
    ]
    corrida.guardar_hallazgos(d, corrida.fusionar(previos, nuevos))
    corrida.instantanea_escaneres(d, nuevos, herramientas)


def _registrar_ejecucion(d: Path, nombre: str, estado: str, detalle: str = '', n: int = 0) -> None:
    p = d / 'ejecuciones.json'
    ej = json.loads(p.read_text()) if p.exists() else []
    ej = [e for e in ej if e['herramienta'] != nombre]
    ej.append(
        {
            'herramienta': nombre,
            'estado': estado,
            'detalle': detalle,
            'comando': '',
            'hallazgos': n,
            'version': '',
        }
    )
    p.write_text(json.dumps(ej, indent=2), encoding='utf-8')


# ----------------------------------------------------------------------------- hallazgos


@hallazgo_app.command('importar')
def hallazgo_importar(archivo: Path, ruta: Ruta = Path('.')) -> None:
    """Valida, enmascara y fusiona hallazgos propuestos por un agente."""
    d = _corrida(ruta)
    n = corrida.importar_archivo(d, archivo)
    hs = corrida.cargar_hallazgos(d)
    for h in hs:
        if h.cvss:
            try:
                puntaje.recalcular(h)
            except ValueError as e:
                # Sin puntaje calculable no hay CVSS que mostrar: mejor ninguno que uno inventado.
                typer.secho(f'{h.id}: {e}; se quita el CVSS', fg='yellow', err=True)
                h.cvss = None
    corrida.guardar_hallazgos(d, hs)
    typer.echo(f'{n} hallazgos importados')


@hallazgo_app.command('estado')
def hallazgo_estado(
    hid: str,
    estado: Estado,
    motivo: Annotated[str, typer.Option('--motivo')],
    ruta: Ruta = Path('.'),
) -> None:
    """Cambia el estado (lo usa el verificador)."""
    d = _corrida(ruta)
    try:
        h = corrida.cambiar_estado(d, hid, estado, motivo)
    except KeyError:
        typer.secho(f'No existe {hid}', fg='red', err=True)
        raise typer.Exit(1) from None
    typer.echo(f'{h.id} → {h.estado.value}')


@hallazgo_app.command('listar')
def hallazgo_listar(
    ruta: Ruta = Path('.'),
    estado: Annotated[Estado | None, typer.Option('--estado')] = None,
    como_json: Annotated[bool, typer.Option('--json')] = False,
) -> None:
    d = _corrida(ruta)
    hs = [h for h in corrida.cargar_hallazgos(d) if estado is None or h.estado == estado]
    if como_json:
        typer.echo(
            json.dumps([h.model_dump(mode='json') for h in hs], indent=2, ensure_ascii=False)
        )
        return
    for h in hs:
        loc = h.ubicacion.archivo or h.ubicacion.endpoint or h.ubicacion.recurso or ''
        typer.echo(
            f'{h.id}  {h.estado.value:11} {h.severidad.value:8} {h.origen:32} {loc}  {h.titulo[:70]}'
        )


@app.command()
def reproducir(
    hid: str,
    ruta: Ruta = Path('.'),
    url_env: Annotated[str | None, typer.Option('--url-env')] = None,
) -> None:
    """Ejecuta la reproducción de un hallazgo bajo el alcance (salida enmascarada)."""
    from baluarte import reproducir as rep

    raiz = _raiz(ruta)
    d = _corrida(ruta)
    h = next((x for x in corrida.cargar_hallazgos(d) if x.id == hid), None)
    if h is None:
        typer.secho(f'No existe {hid}', fg='red', err=True)
        raise typer.Exit(1)
    r = rep.ejecutar(h, raiz, url_env)
    if r.bloqueo:
        typer.secho(f'NO EJECUTADO: {r.bloqueo}', fg='red')
        raise typer.Exit(1)
    typer.echo(f'exit={r.codigo}\n--- esperado ---\n{r.esperado}\n--- salida ---\n{r.salida}')


# ----------------------------------------------------------------------------- cobertura y costo


@cobertura_app.command('importar')
def cobertura_importar(archivo: Path, ruta: Ruta = Path('.')) -> None:
    d = _corrida(ruta)
    typer.echo(f'{corrida.importar_cobertura(d, archivo)} veredictos importados')


@costo_app.command('registrar')
def costo_registrar(
    tokens: int, agente: Annotated[str, typer.Option('--agente')], ruta: Ruta = Path('.')
) -> None:
    d = _corrida(ruta)
    c = corrida.registrar_costo(d, tokens, agente)
    typer.echo(f'total {c["total"]:,} tokens')


@costo_app.command('estado')
def costo_estado(ruta: Ruta = Path('.')) -> None:
    """Exit 3 si se cruzó el tope (la orquestadora pregunta si seguir)."""
    d = _corrida(ruta)
    e = corrida.estado_costo(d)
    typer.echo(f'{e["total"]:,} / {e["tope"]:,} tokens')
    for a, t in sorted(e['por_agente'].items(), key=lambda x: -x[1]):
        typer.echo(f'  {a}: {t:,}')
    raise typer.Exit(3 if e['excedido'] else 0)


@costo_app.command('ampliar')
def costo_ampliar(tokens: int, ruta: Ruta = Path('.')) -> None:
    """Sube el tope cuando el usuario decide seguir."""
    d = _corrida(ruta)
    m = corrida.meta(d)
    corrida.actualizar_meta(d, ampliacion_tokens=m.get('ampliacion_tokens', 0) + tokens)
    typer.echo(f'tope ampliado en {tokens:,}')


# ----------------------------------------------------------------------------- reporte


@app.command()
def reporte(
    ruta: Ruta = Path('.'),
    formato: Annotated[str, typer.Option('--formato')] = 'md,html,sarif',
    lang: Annotated[str, typer.Option('--lang')] = 'es',
    sin_triage: Annotated[
        bool,
        typer.Option('--incluir-sin-triage', help='CI: incluye resultados de escáneres no triados'),
    ] = False,
) -> None:
    """Genera los reportes de la última corrida."""
    from baluarte.reporte import Datos, escribir

    raiz = _raiz(ruta)
    d = corrida.ultima(raiz)
    if d is None:
        typer.secho('No hay corridas.', fg='red', err=True)
        raise typer.Exit(1)
    c = _catalogo()
    inv_p = d / 'inventario.json'
    inv = Inventario.model_validate_json(inv_p.read_text()) if inv_p.exists() else construir(raiz)
    hs = corrida.cargar_hallazgos(d)
    ejec = (
        json.loads((d / 'ejecuciones.json').read_text())
        if (d / 'ejecuciones.json').exists()
        else []
    )
    ok = {e['herramienta'] for e in ejec if e['estado'] == 'ok'}
    cob = cat_mod.cobertura(c, inv, hs, ok, corrida.cargar_cobertura_agente(d))
    (d / 'cobertura.json').write_text(
        json.dumps([x.model_dump(mode='json') for x in cob], indent=2, ensure_ascii=False),
        encoding='utf-8',
    )
    extra = d / 'resumen.yml'
    ex = yaml.safe_load(extra.read_text(encoding='utf-8')) if extra.exists() else {}
    m = corrida.meta(d)
    datos = Datos(
        proyecto=(_alcance(raiz).proyecto if _alcance(raiz) else raiz.name),
        corrida=m,
        catalogo=c,
        hallazgos=hs,
        cobertura=cob,
        ejecuciones=ejec,
        inventario=inv.model_dump(),
        fecha_corte=m.get('fecha_corte') or fuentes.fecha_corte(),
        resumen_ejecutivo=ex.get('resumen_ejecutivo', ''),
        lo_bueno=ex.get('lo_bueno', []),
        incluir_sin_triage=sin_triage,
    )
    for p in escribir(datos, d, formato.split(','), lang):
        typer.echo(str(p))


# ----------------------------------------------------------------------------- catálogo, fuentes, herramientas


@catalogo_app.command('listar')
def catalogo_listar(
    frente: Annotated[str | None, typer.Option('--frente')] = None,
    aplicables: Annotated[bool, typer.Option('--aplicables')] = False,
    como_json: Annotated[bool, typer.Option('--json')] = False,
    ruta: Ruta = Path('.'),
) -> None:
    c = _catalogo()
    ctls = c.aplicables(construir(_raiz(ruta))) if aplicables else list(c.controles.values())
    if como_json:
        typer.echo(
            json.dumps(
                [
                    x.model_dump(mode='json')
                    for x in sorted(ctls, key=lambda x: x.id)
                    if not frente or x.frente == frente
                ],
                indent=2,
                ensure_ascii=False,
            )
        )
        return
    for x in sorted(ctls, key=lambda x: x.id):
        if frente and x.frente != frente:
            continue
        metodos = ','.join(m.herramienta or m.agente or m.cli or '?' for m in x.metodo)
        typer.echo(f'{x.id:16} {x.frente:12} {x.severidad_base.value:8} {x.titulo}  [{metodos}]')


@catalogo_app.command('mostrar')
def catalogo_mostrar(control: str) -> None:
    c = _catalogo()
    if control not in c.controles:
        raise typer.Exit(1)
    typer.echo(
        yaml.safe_dump(
            c.controles[control].model_dump(mode='json'), allow_unicode=True, sort_keys=False
        )
    )


@app.command()
def cvss(vector: str) -> None:
    """Calcula CVSS 4.0 (el puntaje nunca se escribe a ojo)."""
    try:
        c = puntaje.calcular(vector)
    except ValueError as e:
        typer.secho(str(e), fg='red', err=True)
        raise typer.Exit(1) from e
    typer.echo(f'{c.puntaje} {c.severidad.value} {c.vector}')


@app.command()
def actualizar(
    estandares: Annotated[bool, typer.Option('--estandares')] = False,
    tecnicas: Annotated[bool, typer.Option('--tecnicas')] = False,
) -> None:
    """Baja KEV y ASVS, revisa versiones de estándares y fija la fecha de corte."""
    e = fuentes.actualizar(CATALOGO / 'estandares.yml' if estandares else None)
    typer.echo(
        f'KEV {e["kev"]["version"]} ({e["kev"]["total"]} CVEs) · fecha de corte {fuentes.fecha_corte()}'
    )
    for aviso in e.get('estandares', {}).get('cambios', []):
        typer.secho(f'  NUEVA EDICIÓN: {aviso} → revisa el mapeo (PR manual)', fg='yellow')
    if tecnicas:
        typer.echo(
            'Técnicas: corre la skill ia-agentes/actualizar-tecnicas desde Claude Code; '
            'las fichas nuevas se proponen como PR.'
        )


@herr_app.command('doctor')
def herramientas_doctor() -> None:
    """Comprueba que cada escáner está instalado y fijado."""
    from baluarte.herramientas.base import resolver_binario

    faltan = 0
    for h in TODAS:
        b = resolver_binario(h.binario)
        faltan += b is None
        typer.secho(f'  {h.nombre:12} {b or "NO INSTALADO"}', fg='green' if b else 'red')
    raise typer.Exit(1 if faltan else 0)


@herr_app.command('instalar')
def herramientas_instalar() -> None:
    """mise install + binarios de herramientas.lock.yml con sha256 verificado."""
    from baluarte import instalar as inst

    for linea in inst.instalar_todo():
        typer.echo(linea)


@app.command()
def bench(
    app_nombre: Annotated[str, typer.Argument(help='p. ej. nuxt-sembrada')],
    ruta: Ruta = Path('.'),
    clave: Annotated[Path | None, typer.Option('--clave')] = None,
) -> None:
    """Mide recall y precisión de la última corrida contra la clave de respuestas."""
    from baluarte import benchmark

    raiz = _raiz(ruta)
    d = corrida.ultima(raiz)
    if d is None:
        raise typer.Exit(1)
    clave = clave or PKG_ROOT / 'bench' / app_nombre / 'clave-privada.yml'
    r = benchmark.medir(corrida.cargar_hallazgos(d), clave, corrida.cargar_instantanea(d))
    (d / 'bench.json').write_text(json.dumps(r, indent=2, ensure_ascii=False), encoding='utf-8')
    typer.echo(benchmark.resumen(r))


def _env_presente(nombre: str) -> bool:
    return bool(os.environ.get(nombre))


if __name__ == '__main__':
    app()
