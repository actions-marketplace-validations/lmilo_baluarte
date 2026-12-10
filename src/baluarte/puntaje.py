"""CVSS 4.0 con la librería `cvss` (Red Hat, LGPLv3+, usada sin modificar)."""

from __future__ import annotations

from cvss import CVSS4
from cvss.exceptions import CVSSError

from baluarte.models import Cvss, Hallazgo, Severidad

_SEV = {
    'Critical': Severidad.critica,
    'High': Severidad.alta,
    'Medium': Severidad.media,
    'Low': Severidad.baja,
    'None': Severidad.info,
}
BASE = ('AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA')


def calcular(vector: str, justificacion: dict[str, str] | None = None) -> Cvss:
    try:
        c = CVSS4(vector)
    except CVSSError as e:
        raise ValueError(f'vector CVSS 4.0 inválido: {e}') from e
    return Cvss(
        vector=c.clean_vector(),
        puntaje=float(c.base_score),
        severidad=_SEV.get(c.severity, Severidad.media),
        justificacion=justificacion or {},
    )


def faltan_justificaciones(cv: Cvss) -> list[str]:
    return [m for m in BASE if m not in cv.justificacion]


def recalcular(h: Hallazgo) -> Hallazgo:
    """El puntaje lo calcula la librería, no el agente: se corrige si el agente lo escribió mal."""
    if h.cvss:
        nuevo = calcular(h.cvss.vector, h.cvss.justificacion)
        h.cvss = nuevo
        h.severidad = nuevo.severidad
    return h
