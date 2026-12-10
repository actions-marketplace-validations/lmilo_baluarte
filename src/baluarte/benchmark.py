"""Recall y precisión contra una clave de respuestas privada."""

from __future__ import annotations

from pathlib import Path

import yaml

from baluarte.models import Estado, Hallazgo


def _norm(p: str | None) -> str:
    return (p or '').replace('\\', '/').lstrip('./')


def coincide(h: Hallazgo, item: dict) -> bool:
    arch = _norm(item.get('archivo'))
    ha = _norm(h.ubicacion.archivo)
    if arch and ha and (ha.endswith(arch) or arch.endswith(ha)):
        linea = item.get('linea')
        if not linea or not h.ubicacion.linea:
            return True
        return abs(int(linea) - int(h.ubicacion.linea)) <= int(item.get('tolerancia', 8))
    ep = (item.get('endpoint') or '').lower()
    if ep and h.ubicacion.endpoint:
        a = h.ubicacion.endpoint.lower().replace('{id}', ':id')
        mismo = ep.replace('{id}', ':id') in a or a in ep.replace('{id}', ':id')
        # Un endpoint tiene varias fallas posibles: con CWE en ambos lados, deben compartirlo.
        # Se aplica igual a sembradas y señuelos.
        cwe = item.get('cwe')
        if mismo and cwe and h.cwe:
            return cwe in h.cwe
        return mismo
    recurso = (item.get('recurso') or '').lower()
    return bool(recurso and h.ubicacion.recurso and recurso in h.ubicacion.recurso.lower())


def _medir(reportados: list[Hallazgo], items: list[dict]) -> dict:
    sembradas = [i for i in items if i.get('tipo', 'sembrada') == 'sembrada']
    senuelos = [i for i in items if i.get('tipo') == 'señuelo']
    encontradas = [i for i in sembradas if any(coincide(h, i) for h in reportados)]
    verdaderos = [h for h in reportados if any(coincide(h, i) for i in sembradas)]
    en_senuelo = [
        h for h in reportados if any(coincide(h, i) for i in senuelos) and h not in verdaderos
    ]
    fuera = [h for h in reportados if h not in verdaderos and h not in en_senuelo]
    n = len(reportados)
    return {
        'sembradas': len(sembradas),
        'encontradas': len(encontradas),
        'recall': round(len(encontradas) / len(sembradas), 3) if sembradas else None,
        'reportados': n,
        'verdaderos': len(verdaderos),
        'en_senuelos': len(en_senuelo),
        'fuera_de_clave': len(fuera),
        # Lo que no está en la clave cuenta como falso positivo: medida conservadora.
        'precision': round(len(verdaderos) / n, 3) if n else None,
        'no_encontradas': [i.get('id') for i in sembradas if i not in encontradas],
        'senuelos_mordidos': sorted(
            {i.get('id') for i in senuelos for h in en_senuelo if coincide(h, i)}
        ),
        'fuera_de_clave_detalle': [
            f'{h.origen} {h.ubicacion.clave()} {h.titulo[:60]}' for h in fuera
        ][:40],
    }


def medir(hallazgos: list[Hallazgo], clave: Path, escaneres: list[Hallazgo] | None = None) -> dict:
    data = yaml.safe_load(clave.read_text(encoding='utf-8'))
    if isinstance(data, dict) and 'sembradas' in data:
        items = [{**i, 'tipo': 'sembrada'} for i in data['sembradas']] + [
            {**i, 'tipo': 'señuelo'} for i in data.get('senuelos', [])
        ]
    else:
        items = data.get('fallas', data) if isinstance(data, dict) else data
    final = [h for h in hallazgos if h.estado in (Estado.confirmado, Estado.sospecha)]
    confirmados = [h for h in hallazgos if h.estado == Estado.confirmado]
    crudo = (
        escaneres
        if escaneres is not None
        else [h for h in hallazgos if h.origen.split(':')[0] not in ('agente', 'verificador')]
    )
    return {
        'final_confirmado_y_sospecha': _medir(final, items),
        'solo_confirmados': _medir(confirmados, items),
        'solo_escaneres_sin_triage': _medir(crudo, items),
    }


def resumen(r: dict) -> str:
    out = []
    for nombre, m in r.items():
        out.append(
            f'{nombre}: recall {m["recall"]} ({m["encontradas"]}/{m["sembradas"]}) · '
            f'precisión {m["precision"]} ({m["verdaderos"]}/{m["reportados"]}) · '
            f'señuelos mordidos {len(m["senuelos_mordidos"])}'
        )
    return '\n'.join(out)
