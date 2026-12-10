"""Reporte HTML: un solo archivo autónomo (sin peticiones de red), imprimible.

Muestra todo lo que muestra el Markdown. El diseño vive en `_branding/` y en la plantilla.
"""

from __future__ import annotations

import base64
from datetime import date, datetime
from functools import cache
from pathlib import Path
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

from baluarte.models import Estado, Hallazgo, Resultado, Severidad
from baluarte.reporte import ORDEN_SEV, VERSION, Datos, nivel_exposicion

AQUI = Path(__file__).parent

# Solo cadenas de interfaz: el contenido de hallazgos se muestra tal cual.
TXT: dict[str, dict[str, str]] = {
    'es': {
        'doc': 'Auditoría de seguridad',
        'skip': 'Saltar al contenido',
        'private': 'Reporte privado. Describe fallas de un sistema real: '
        'no lo compartas ni lo commitees.',
        'run': 'Corrida',
        'mode': 'Modo',
        'catalog': 'Catálogo',
        'cutoff': 'Fecha de corte',
        'cutoff_missing': 'SIN ACTUALIZAR',
        'cutoff_stale': 'fuentes con {n} días: corre «baluarte actualizar»',
        'cutoff_none': 'las fuentes nunca se actualizaron: corre «baluarte actualizar»',
        'toc': 'Índice',
        'print': 'Imprimir o guardar PDF',
        'sec_first': 'Qué arreglar primero',
        'exposure': 'Exposición estimada',
        'exposure_note': 'Calculada solo con los hallazgos confirmados.',
        'auto_summary': 'Exposición estimada: {lvl}. Fallas confirmadas: {c}; sospechas: {s}.',
        'fix_first': 'Arregla primero',
        'none_confirmed': 'Ninguna falla confirmada en esta corrida.',
        'coverage': 'Cobertura',
        'cov_line': 'De {total} controles aplicables, {cumple} cumplen, {falla} fallan y '
        '{nv} no se verificaron.',
        'cov_warn': 'No verificado no significa seguro.',
        'cov_na': 'No aplican {n} controles (fuera del total).',
        'see_unverified': 'Ver lo no verificado',
        'sec_findings': 'Hallazgos',
        'f_sev': 'Severidad',
        'f_state': 'Estado',
        'f_ctl': 'Control',
        'f_all_ctl': 'Todos los controles',
        'f_reset': 'Restablecer',
        'f_open': 'Abrir todos',
        'f_close': 'Cerrar todos',
        'f_showing': 'Mostrando {n} de {t} hallazgos',
        'f_empty': 'Ningún hallazgo coincide con estos filtros.',
        'f_label': 'Filtrar hallazgos',
        'no_findings': 'Sin hallazgos confirmados ni sospechas en esta corrida.',
        'confirmed': 'Confirmado',
        'suspect': 'Sospecha',
        'n_conf': '{n} confirmados',
        'n_sosp': '{n} sospechas',
        'not_reproduced': 'no reproducido',
        'controls': 'Controles',
        'cwe': 'CWE',
        'where': 'Dónde',
        'origin': 'Origen',
        'also': 'También lo detectó',
        'cvss': 'CVSS 4.0',
        'metric': 'Métrica',
        'why': 'Justificación',
        'advisories': 'Avisos',
        'kev': 'En CISA KEV: explotada activamente',
        'epss': 'EPSS',
        'damage': 'Daño posible',
        'evidence': 'Evidencia',
        'repro': 'Cómo reproducirlo',
        'expected': 'Esperado',
        'why_suspect': 'Por qué es sospecha',
        'fix_min': 'Arreglo mínimo obligatorio',
        'patch': 'Parche sugerido',
        'patch_note': 'Sugerido: baluarte nunca lo aplica solo.',
        'improve': 'Mejora propuesta',
        'effort': 'Esfuerzo',
        'calc': 'Abrir el vector en la calculadora de FIRST',
        'effort_S': 'S · pequeño',
        'effort_M': 'M · mediano',
        'effort_L': 'L · grande',
        'sec_matrix': 'Matriz de cobertura por estándar',
        'matrix_note': 'Cuenta controles del catálogo mapeados a cada estándar, '
        'no requisitos del estándar.',
        'standard': 'Estándar',
        'distribution': 'Distribución',
        'sec_controls': 'Cobertura por control',
        'control': 'Control',
        'result': 'Resultado',
        'evid_reason': 'Evidencia o razón',
        'linked': 'Hallazgos',
        'r_filter': 'Filtrar por resultado',
        'r_all': 'Todos',
        'sec_unverified': 'Lo no verificado y por qué',
        'unverified_intro': 'Nada de esta lista se puede dar por seguro. '
        'Son controles que esta corrida '
        'no pudo comprobar y la razón concreta de cada uno.',
        'tool_failed': 'falló',
        'untriaged': '{n} resultado(s) de escáneres quedaron '
        'sin triage del agente (no se reportan como fallas ni como seguros).',
        'nothing_pending': 'Nada pendiente.',
        'sec_good': 'Lo que está bien',
        'sec_discarded': 'Descartados (falsos positivos)',
        'finding': 'Hallazgo',
        'reason': 'Motivo',
        'sec_tools': 'Herramientas',
        'tool': 'Herramienta',
        'version': 'Versión',
        'state': 'Estado',
        'findings_n': 'Hallazgos',
        'detail': 'Detalle',
        'stacks': 'Stacks detectados',
        'footer': 'Generado con baluarte {v}. Catálogo {c}. Fecha de corte de fuentes: {f}.',
        'license': 'baluarte es software libre (Apache-2.0) y audita solo proyectos propios.',
        'page': 'Página',
    },
    'en': {
        'doc': 'Security audit',
        'skip': 'Skip to content',
        'private': 'Private report. It describes flaws in a real system: '
        'do not share or commit it.',
        'run': 'Run',
        'mode': 'Mode',
        'catalog': 'Catalog',
        'cutoff': 'Data cutoff',
        'cutoff_missing': 'NOT UPDATED',
        'cutoff_stale': 'sources are {n} days old: run “baluarte actualizar”',
        'cutoff_none': 'sources were never updated: run “baluarte actualizar”',
        'toc': 'Contents',
        'print': 'Print or save as PDF',
        'sec_first': 'What to fix first',
        'exposure': 'Estimated exposure',
        'exposure_note': 'Computed from confirmed findings only.',
        'auto_summary': 'Estimated exposure: {lvl}. Confirmed flaws: {c}; suspected: {s}.',
        'fix_first': 'Fix first',
        'none_confirmed': 'No confirmed flaws in this run.',
        'coverage': 'Coverage',
        'cov_line': 'Of {total} applicable controls, {cumple} pass, {falla} fail and '
        '{nv} were not verified.',
        'cov_warn': 'Not verified does not mean safe.',
        'cov_na': '{n} controls do not apply (outside the total).',
        'see_unverified': 'See what was not verified',
        'sec_findings': 'Findings',
        'f_sev': 'Severity',
        'f_state': 'Status',
        'f_ctl': 'Control',
        'f_all_ctl': 'All controls',
        'f_reset': 'Reset',
        'f_open': 'Expand all',
        'f_close': 'Collapse all',
        'f_showing': 'Showing {n} of {t} findings',
        'f_empty': 'No finding matches these filters.',
        'f_label': 'Filter findings',
        'no_findings': 'No confirmed or suspected findings in this run.',
        'confirmed': 'Confirmed',
        'suspect': 'Suspected',
        'n_conf': '{n} confirmed',
        'n_sosp': '{n} suspected',
        'not_reproduced': 'not reproduced',
        'controls': 'Controls',
        'cwe': 'CWE',
        'where': 'Where',
        'origin': 'Source',
        'also': 'Also detected by',
        'cvss': 'CVSS 4.0',
        'metric': 'Metric',
        'why': 'Rationale',
        'advisories': 'Advisories',
        'kev': 'In CISA KEV: actively exploited',
        'epss': 'EPSS',
        'damage': 'Possible damage',
        'evidence': 'Evidence',
        'repro': 'How to reproduce',
        'expected': 'Expected',
        'why_suspect': 'Why it is a suspicion',
        'fix_min': 'Minimum required fix',
        'patch': 'Suggested patch',
        'patch_note': 'Suggested: baluarte never applies it on its own.',
        'improve': 'Proposed improvement',
        'effort': 'Effort',
        'calc': 'Open the vector in the FIRST calculator',
        'effort_S': 'S · small',
        'effort_M': 'M · medium',
        'effort_L': 'L · large',
        'sec_matrix': 'Coverage matrix by standard',
        'matrix_note': 'Counts catalog controls mapped to each standard, '
        'not requirements of the standard.',
        'standard': 'Standard',
        'distribution': 'Distribution',
        'sec_controls': 'Coverage by control',
        'control': 'Control',
        'result': 'Result',
        'evid_reason': 'Evidence or reason',
        'linked': 'Findings',
        'r_filter': 'Filter by result',
        'r_all': 'All',
        'sec_unverified': 'What was not verified and why',
        'unverified_intro': 'Nothing on this list can be assumed safe. These are controls this run '
        'could not check, each with the concrete reason.',
        'tool_failed': 'failed',
        'untriaged': '{n} scanner result(s) were left untriaged by '
        'the agent (reported neither as flaws nor as safe).',
        'nothing_pending': 'Nothing pending.',
        'sec_good': 'What is fine',
        'sec_discarded': 'Discarded (false positives)',
        'finding': 'Finding',
        'reason': 'Reason',
        'sec_tools': 'Tools',
        'tool': 'Tool',
        'version': 'Version',
        'state': 'Status',
        'findings_n': 'Findings',
        'detail': 'Detail',
        'stacks': 'Detected stacks',
        'footer': 'Generated with baluarte {v}. Catalog {c}. Source data cutoff: {f}.',
        'license': 'baluarte is free software (Apache-2.0) and audits only your own projects.',
        'page': 'Page',
    },
}

SEV_TXT = {
    'es': {'critica': 'Crítica', 'alta': 'Alta', 'media': 'Media', 'baja': 'Baja', 'info': 'Info'},
    'en': {'critica': 'Critical', 'alta': 'High', 'media': 'Medium', 'baja': 'Low', 'info': 'Info'},
}
RES_TXT = {
    'es': {
        'cumple': 'Cumple',
        'falla': 'Falla',
        'no_verificado': 'No verificado',
        'no_aplica': 'No aplica',
    },
    'en': {
        'cumple': 'Pass',
        'falla': 'Fail',
        'no_verificado': 'Not verified',
        'no_aplica': 'Not applicable',
    },
}
EXPO = {  # nivel_exposicion() -> (clave, severidad equivalente)
    'baja (con lo verificado)': ('baja', 'baja'),
    'media': ('media', 'media'),
    'media-alta': ('media-alta', 'alta'),
    'alta': ('alta', 'critica'),
}
EXPO_TXT = {
    'es': {
        'baja': 'Baja (con lo verificado)',
        'media': 'Media',
        'media-alta': 'Media-alta',
        'alta': 'Alta',
    },
    'en': {
        'baja': 'Low (with what was verified)',
        'media': 'Medium',
        'media-alta': 'Medium-high',
        'alta': 'High',
    },
}
EXPO_CORTO = {
    'es': {'baja': 'Baja', 'media': 'Media', 'media-alta': 'Media-alta', 'alta': 'Alta'},
    'en': {'baja': 'Low', 'media': 'Medium', 'media-alta': 'Med-high', 'alta': 'High'},
}
TOOL_TXT = {
    'es': {'ok': 'ok', 'error': 'error', 'omitida': 'omitida', 'simulacro': 'simulacro'},
    'en': {'ok': 'ok', 'error': 'error', 'omitida': 'skipped', 'simulacro': 'dry run'},
}
MODO_TXT = {'en': {'rapido': 'quick', 'normal': 'normal', 'profundo': 'deep'}}
REPRO_TXT = {'en': {'comando': 'command', 'request': 'request', 'test': 'test', 'sql': 'sql'}}

# Nombres y enlaces de texto a los estándares (los únicos http(s) permitidos en el HTML).
ESTANDAR = {
    'asvs': (
        'OWASP ASVS',
        'https://owasp.org/www-project-application-security-verification-standard/',
    ),
    'top10': ('OWASP Top 10', 'https://owasp.org/www-project-top-ten/'),
    'api': ('OWASP API Security Top 10', 'https://owasp.org/www-project-api-security/'),
    'llm': ('OWASP Top 10 for LLM Applications', 'https://genai.owasp.org/'),
    'agentic': ('OWASP Agentic Security', 'https://genai.owasp.org/'),
    'cwe': ('CWE Top 25', 'https://cwe.mitre.org/top25/'),
    'masvs': ('OWASP MASVS', 'https://mas.owasp.org/MASVS/'),
    'cis_docker': ('CIS Docker Benchmark', 'https://www.cisecurity.org/benchmark/docker'),
    'slsa': ('SLSA', 'https://slsa.dev/'),
}
ENLACES_PERMITIDOS = (
    'owasp.org',
    'genai.owasp.org',
    'mas.owasp.org',
    'cwe.mitre.org',
    'www.cisecurity.org',
    'slsa.dev',
    'www.first.org',
)

DIAS_FUENTES_VIEJAS = 7


@cache
def _fuente_b64() -> str:
    p = AQUI / 'fuentes' / 'SourceSerif4-subset.woff2'
    return base64.b64encode(p.read_bytes()).decode() if p.exists() else ''


@cache
def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(AQUI), autoescape=True, trim_blocks=True, lstrip_blocks=True
    )
    env.filters['css_str'] = _css_str
    return env


def _css_str(s: str) -> Markup:
    """Cadena CSS segura para `content:` dentro de <style> (donde el autoescape HTML no aplica)."""
    out = ''.join(c if c.isalnum() or c in ' ·-_.,' else f'\\{ord(c):x} ' for c in str(s))
    return Markup(f'"{out}"')


def _diff(parche: str) -> list[tuple[str, str]]:
    filas = []
    for ln in parche.splitlines():
        if ln.startswith(('+++', '---')):
            k = 'file'
        elif ln.startswith('@@'):
            k = 'hunk'
        elif ln.startswith('+'):
            k = 'add'
        elif ln.startswith('-'):
            k = 'del'
        else:
            k = 'ctx'
        filas.append((k, ln))
    return filas


def _cwe_url(cwe: str) -> str | None:
    n = cwe.upper().removeprefix('CWE-')
    return f'https://cwe.mitre.org/data/definitions/{n}.html' if n.isdigit() else None


def _dias(fecha: str | None, ref: str | None) -> int | None:
    if not fecha:
        return None
    try:
        f = date.fromisoformat(fecha[:10])
        r = datetime.fromisoformat(ref).date() if ref else date.today()
    except ValueError:
        return None
    return (r - f).days


def _hallazgo(h: Hallazgo, n: int, d: Datos, lang: str) -> dict:
    loc = h.ubicacion
    archivo = (f'{loc.archivo}:{loc.linea}' if loc.archivo and loc.linea else loc.archivo) or ''
    donde = [x for x in (archivo, loc.endpoint or '', loc.recurso or '') if x]
    ctl = [
        {'id': c, 'titulo': d.catalogo.controles[c].titulo if c in d.catalogo.controles else ''}
        for c in h.controles
    ]
    rep = h.reproduccion
    return {
        'h': h,
        'n': n,
        'anchor': h.id or f'hallazgo-{n}',
        'sev': h.severidad.value,
        'confirmado': h.estado == Estado.confirmado,
        'donde': donde,
        'controles': ctl,
        'cwe': [(c, _cwe_url(c)) for c in h.cwe],
        'calc': (
            f'https://www.first.org/cvss/calculator/4.0#{quote(h.cvss.vector, safe=":/")}'
            if h.cvss and h.cvss.vector.startswith('CVSS:4.0/')
            else None
        ),
        'repro_tipo': REPRO_TXT.get(lang, {}).get(rep.tipo, rep.tipo) if rep else '',
        'diff': _diff(h.arreglo_minimo.parche) if h.arreglo_minimo else [],
        'esfuerzo': TXT[lang][f'effort_{h.esfuerzo.value}'] if h.esfuerzo else '',
    }


def contexto(d: Datos, lang: str = 'es') -> dict:
    lang = lang if lang in TXT else 'es'
    t = TXT[lang]
    vis = d.visibles()
    conf = [h for h in vis if h.estado == Estado.confirmado]
    hs = [_hallazgo(h, i, d, lang) for i, h in enumerate(vis, 1)]
    por_id = {x['h'].id: x for x in hs if x['h'].id}

    cc = d.conteo_cobertura()
    total = sum(cc.values()) - cc[Resultado.no_aplica]
    expo_clave, expo_sev = EXPO.get(nivel_exposicion(d), ('baja', 'baja'))

    matriz = []
    for est, c in sorted(
        d.matriz_estandar().items(),
        key=lambda kv: list(ESTANDAR).index(kv[0]) if kv[0] in ESTANDAR else 99,
    ):
        nombre, url = ESTANDAR.get(est, (est, None))
        fila = {r.value: c[r] for r in Resultado}
        matriz.append(
            {'clave': est, 'nombre': nombre, 'url': url, 'n': fila, 'total': sum(fila.values())}
        )

    cobertura = []
    # Lo que falla y lo no verificado arriba: es lo que hay que leer primero.
    orden_res = {
        Resultado.falla: 0,
        Resultado.no_verificado: 1,
        Resultado.cumple: 2,
        Resultado.no_aplica: 3,
    }
    for c in sorted(d.cobertura, key=lambda c: (orden_res[c.resultado], c.control)):
        ctl = d.catalogo.controles.get(c.control)
        cobertura.append(
            {
                'c': c,
                'titulo': ctl.titulo if ctl else '',
                'res': c.resultado.value,
                'texto': c.evidencia or c.razon,
                'hallazgos': [(i, por_id[i]['n'] if i in por_id else None) for i in c.hallazgos],
            }
        )

    nv = [x for x in cobertura if x['res'] == Resultado.no_verificado.value]
    errores = [e for e in d.ejecuciones if e.get('estado') == 'error']

    sev_conteo = {s.value: sum(1 for x in hs if x['sev'] == s.value) for s in Severidad}
    ctl_filtro = sorted({c['id'] for x in hs for c in x['controles']})

    m = d.corrida
    dias = _dias(d.fecha_corte, m.get('inicio'))
    if not d.fecha_corte:
        aviso_corte = t['cutoff_none']
    elif dias is not None and dias > DIAS_FUENTES_VIEJAS:
        aviso_corte = t['cutoff_stale'].format(n=dias)
    else:
        aviso_corte = ''

    return {
        'lang': lang,
        't': t,
        'sev_txt': SEV_TXT[lang],
        'res_txt': RES_TXT[lang],
        'expo_txt': EXPO_TXT[lang],
        'expo_corto': EXPO_CORTO[lang],
        'tool_txt': TOOL_TXT[lang],
        'd': d,
        'version': VERSION,
        'corrida': m,
        'modo': MODO_TXT.get(lang, {}).get(m.get('modo'), m.get('modo')),
        'fecha_corte': d.fecha_corte or t['cutoff_missing'],
        'aviso_corte': aviso_corte,
        'hallazgos': hs,
        'top': [x for x in hs if x['confirmado']][:5],
        'n_conf': len(conf),
        'n_sosp': len(vis) - len(conf),
        'expo': expo_clave,
        'expo_sev': expo_sev,
        'niveles': ['baja', 'media', 'media-alta', 'alta'],
        'cc': {r.value: cc[r] for r in Resultado},
        'total': total,
        'matriz': matriz,
        'cobertura': cobertura,
        'nv': nv,
        'errores': errores,
        'sin_triage': len(d.sin_triage()),
        'n_pendientes': len(nv) + len(errores) + (1 if d.sin_triage() else 0),
        'descartados': d.descartados(),
        'sev_orden': sorted((s.value for s in Severidad), key=lambda v: ORDEN_SEV[Severidad(v)]),
        'sev_conteo': sev_conteo,
        'ctl_filtro': ctl_filtro,
        'ctl_titulos': {k: v.titulo for k, v in d.catalogo.controles.items()},
        'stacks': d.inventario.get('stacks', []),
        'fuente': _fuente_b64(),
    }


def render(d: Datos, lang: str = 'es') -> str:
    return _env().get_template('plantilla.html.j2').render(**contexto(d, lang))
