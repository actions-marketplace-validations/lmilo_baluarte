"""SARIF 2.1.0 para GitHub code scanning. Solo confirmados y sospechas (estas como 'note')."""

from __future__ import annotations

from baluarte.models import Estado, Severidad
from baluarte.reporte import VERSION, Datos

_NIVEL = {
    Severidad.critica: 'error',
    Severidad.alta: 'error',
    Severidad.media: 'warning',
    Severidad.baja: 'note',
    Severidad.info: 'note',
}
_SEC = {
    Severidad.critica: '9.5',
    Severidad.alta: '8.0',
    Severidad.media: '5.5',
    Severidad.baja: '3.0',
    Severidad.info: '0.0',
}


def render(d: Datos) -> dict:
    reglas: dict[str, dict] = {}
    resultados = []
    for h in d.visibles():
        rid = h.controles[0] if h.controles else h.origen
        ctl = d.catalogo.controles.get(rid)
        if rid not in reglas:
            reglas[rid] = {
                'id': rid,
                'name': rid.replace('-', ''),
                'shortDescription': {'text': ctl.titulo if ctl else h.titulo},
                'fullDescription': {'text': (ctl.descripcion if ctl else '') or h.titulo},
                'help': {'text': ctl.arreglo_tipico if ctl and ctl.arreglo_tipico else h.titulo},
                'properties': {
                    'tags': ['security', *h.cwe],
                    'security-severity': str(h.cvss.puntaje) if h.cvss else _SEC[h.severidad],
                },
            }
        loc = h.ubicacion
        r = {
            'ruleId': rid,
            'level': 'note' if h.estado == Estado.sospecha else _NIVEL[h.severidad],
            'message': {
                'text': h.titulo
                + {Estado.sospecha: ' [sospecha]', Estado.sin_triage: ' [sin triage]'}.get(
                    h.estado, ''
                )
                + (f' — {h.dano}' if h.dano else '')
            },
            'partialFingerprints': {'baluarte/v1': h.id},
            'properties': {'estado': h.estado.value, 'origen': h.origen},
        }
        if loc.archivo:
            r['locations'] = [
                {
                    'physicalLocation': {
                        'artifactLocation': {'uri': loc.archivo},
                        **({'region': {'startLine': loc.linea}} if loc.linea else {}),
                    }
                }
            ]
        resultados.append(r)
    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [
            {
                'tool': {
                    'driver': {
                        'name': 'baluarte',
                        'version': VERSION,
                        'informationUri': 'https://github.com/lmilo/baluarte',
                        'rules': list(reglas.values()),
                    }
                },
                'results': resultados,
            }
        ],
    }
