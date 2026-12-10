"""Reporte Markdown: la fuente de verdad legible."""

from __future__ import annotations

from baluarte.models import Estado, Hallazgo, Resultado
from baluarte.reporte import RESULTADO_TXT, VERSION, Datos, nivel_exposicion


def _h(h: Hallazgo, n: int, d: Datos) -> str:
    est = 'CONFIRMADO' if h.estado == Estado.confirmado else 'SOSPECHA (no reproducido)'
    lineas = [
        f'### {n}. {h.titulo}',
        '',
        f'`{h.id}` · **{h.severidad.value.upper()}** · {est} · origen `{h.origen}`'
        + (f' (+ {", ".join(h.duplicados)})' if h.duplicados else ''),
        '',
    ]
    ctl = [
        f'`{c}` {d.catalogo.controles[c].titulo}' if c in d.catalogo.controles else f'`{c}`'
        for c in h.controles
    ]
    if ctl:
        lineas.append('- **Controles:** ' + '; '.join(ctl))
    if h.cwe:
        lineas.append('- **CWE:** ' + ', '.join(h.cwe))
    loc = h.ubicacion
    donde = ' · '.join(
        x
        for x in [
            f'`{loc.archivo}:{loc.linea}`'
            if loc.archivo and loc.linea
            else (f'`{loc.archivo}`' if loc.archivo else ''),
            f'`{loc.endpoint}`' if loc.endpoint else '',
            loc.recurso or '',
        ]
        if x
    )
    if donde:
        lineas.append(f'- **Dónde:** {donde}')
    if h.cvss:
        lineas.append(
            f'- **CVSS 4.0:** {h.cvss.puntaje} ({h.cvss.severidad.value}) `{h.cvss.vector}`'
        )
        for m, j in h.cvss.justificacion.items():
            lineas.append(f'  - {m}: {j}')
    if h.cve:
        extra = []
        if h.kev:
            extra.append('**en CISA KEV: explotada activamente**')
        if h.epss is not None:
            extra.append(f'EPSS {h.epss:.1%}')
        lineas.append(
            f'- **Avisos:** {", ".join(h.cve)}' + (f' · {" · ".join(extra)}' if extra else '')
        )
    if h.dano:
        lineas.append(f'- **Daño posible:** {h.dano}')
    if h.evidencia:
        lineas.append(f'- **Evidencia:** {h.evidencia}')
    if h.reproduccion:
        lineas += [
            '- **Cómo reproducirlo** (' + h.reproduccion.tipo + '):',
            '',
            '  ```',
            *['  ' + x for x in h.reproduccion.contenido.splitlines()],
            '  ```',
            f'  Esperado: {h.reproduccion.esperado}' if h.reproduccion.esperado else '',
        ]
    if h.estado == Estado.sospecha and h.motivo_estado:
        lineas.append(f'- **Por qué es sospecha:** {h.motivo_estado}')
    if h.arreglo_minimo:
        lineas.append(f'- **Arreglo mínimo obligatorio:** {h.arreglo_minimo.descripcion}')
        if h.arreglo_minimo.parche:
            lineas += [
                '',
                '  ```diff',
                *['  ' + x for x in h.arreglo_minimo.parche.splitlines()],
                '  ```',
            ]
    if h.mejora:
        lineas.append(f'- **Mejora propuesta:** {h.mejora}')
    if h.esfuerzo:
        lineas.append(f'- **Esfuerzo:** {h.esfuerzo.value}')
    return '\n'.join(x for x in lineas if x is not None) + '\n'


def render(d: Datos) -> str:
    vis = d.visibles()
    conf = [h for h in vis if h.estado == Estado.confirmado]
    cc = d.conteo_cobertura()
    m = d.corrida
    s = [
        f'# Auditoría de seguridad: {d.proyecto}',
        '',
        f'baluarte {VERSION} · corrida `{m.get("id")}` · modo {m.get("modo")} · '
        f'catálogo {d.catalogo.version} · **fecha de corte de fuentes: {d.fecha_corte or "SIN ACTUALIZAR"}**',
        '',
        '> Reporte privado. Describe fallas de un sistema real: no lo compartas ni lo commitees.',
        '',
        '## Resumen ejecutivo',
        '',
    ]
    if d.resumen_ejecutivo:
        s.append(d.resumen_ejecutivo)
    else:
        top = ', '.join(f'**{h.titulo}**' for h in conf[:3]) or 'ninguna falla confirmada'
        s.append(
            f'Exposición estimada: **{nivel_exposicion(d)}**. Fallas confirmadas: {len(conf)}; '
            f'sospechas: {len(vis) - len(conf)}. Arregla primero: {top}.'
        )
    total = sum(cc.values()) - cc[Resultado.no_aplica]
    s += [
        '',
        f'Cobertura: de {total} controles aplicables, **{cc[Resultado.cumple]} cumplen**, '
        f'**{cc[Resultado.falla]} fallan** y **{cc[Resultado.no_verificado]} no se verificaron** '
        f'(ver la sección «Lo no verificado»). No verificado no significa seguro.',
        '',
    ]

    s += ['## Hallazgos', '']
    if not vis:
        s.append('Sin hallazgos confirmados ni sospechas en esta corrida.\n')
    for i, h in enumerate(vis, 1):
        s.append(_h(h, i, d))

    s += [
        '## Matriz de cobertura por estándar',
        '',
        '| Estándar | Cumple | Falla | No verificado | No aplica |',
        '|---|---|---|---|---|',
    ]
    for est, c in sorted(d.matriz_estandar().items()):
        s.append(
            f'| {est} | {c[Resultado.cumple]} | {c[Resultado.falla]} | '
            f'{c[Resultado.no_verificado]} | {c[Resultado.no_aplica]} |'
        )
    s += [
        '',
        '_Cuenta controles del catálogo mapeados a cada estándar, no requisitos del estándar._',
        '',
        '## Cobertura por control',
        '',
        '| Control | Resultado | Evidencia o razón |',
        '|---|---|---|',
    ]
    for c in d.cobertura:
        if c.resultado == Resultado.no_aplica:
            continue
        t = d.catalogo.controles.get(c.control)
        s.append(
            f'| `{c.control}` {t.titulo if t else ""} | {RESULTADO_TXT[c.resultado]} | '
            f'{(c.evidencia or c.razon).replace("|", "/")[:200]} |'
        )

    s += ['', '## Lo no verificado y por qué', '']
    nv = [c for c in d.cobertura if c.resultado == Resultado.no_verificado]
    for c in nv:
        s.append(f'- `{c.control}`: {c.razon}')
    errores = [e for e in d.ejecuciones if e.get('estado') == 'error']
    for e in errores:
        s.append(f'- Herramienta `{e["herramienta"]}` falló: {e.get("detalle", "")}')
    if d.sin_triage():
        s.append(
            f'- {len(d.sin_triage())} resultado(s) de escáneres quedaron sin triage del agente '
            '(no se reportan como fallas ni como seguros).'
        )
    if not nv and not errores:
        s.append('- Nada pendiente.')

    if d.lo_bueno:
        s += ['', '## Lo que está bien', ''] + [f'- {x}' for x in d.lo_bueno]
    desc = d.descartados()
    if desc:
        s += ['', '## Descartados (falsos positivos)', '']
        s += [f'- `{h.origen}` {h.titulo}: {h.motivo_estado}' for h in desc]
    s += ['', '## Herramientas', '', '| Herramienta | Estado | Hallazgos |', '|---|---|---|']
    s += [
        f'| {e["herramienta"]} | {e["estado"]} | {e.get("hallazgos", 0)} |' for e in d.ejecuciones
    ]
    s += ['', f'Stacks detectados: {", ".join(d.inventario.get("stacks", []))}.', '']
    return '\n'.join(s)
