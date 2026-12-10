"""Reportes: Markdown (fuente), SARIF 2.1.0 (code scanning) y HTML."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from baluarte import __version__
from baluarte.catalogo import Catalogo
from baluarte.models import CoberturaControl, Estado, Hallazgo, Resultado, Severidad

ORDEN_SEV = {
    Severidad.critica: 0,
    Severidad.alta: 1,
    Severidad.media: 2,
    Severidad.baja: 3,
    Severidad.info: 4,
}


@dataclass
class Datos:
    proyecto: str
    corrida: dict
    catalogo: Catalogo
    hallazgos: list[Hallazgo]
    cobertura: list[CoberturaControl]
    ejecuciones: list[dict]
    inventario: dict
    fecha_corte: str | None
    resumen_ejecutivo: str = ''
    lo_bueno: list[str] = field(default_factory=list)
    incluir_sin_triage: bool = False  # CI determinista: no hay agente que trie

    def visibles(self) -> list[Hallazgo]:
        estados = {Estado.confirmado, Estado.sospecha}
        if self.incluir_sin_triage:
            estados.add(Estado.sin_triage)
        hs = [h for h in self.hallazgos if h.estado in estados]
        return sorted(
            hs,
            key=lambda h: (
                h.estado != Estado.confirmado,
                ORDEN_SEV[h.severidad],
                -(h.cvss.puntaje if h.cvss else 0),
            ),
        )

    def sin_triage(self) -> list[Hallazgo]:
        return [h for h in self.hallazgos if h.estado == Estado.sin_triage]

    def descartados(self) -> list[Hallazgo]:
        return [h for h in self.hallazgos if h.estado == Estado.descartado]

    def conteo_cobertura(self) -> Counter:
        return Counter(c.resultado for c in self.cobertura)

    def matriz_estandar(self) -> dict[str, Counter]:
        """Por estándar: cuántos de sus requisitos mapeados quedan en cada resultado."""
        por: dict[str, Counter] = {}
        res = {c.control: c.resultado for c in self.cobertura}
        for ctl in self.catalogo.controles.values():
            r = res.get(ctl.id)
            if r is None:
                continue
            for est, ids in ctl.mapeo.items():
                if ids:
                    por.setdefault(est, Counter())[r] += 1
        return por


def nivel_exposicion(d: Datos) -> str:
    conf = [h for h in d.hallazgos if h.estado == Estado.confirmado]
    sev = Counter(h.severidad for h in conf)
    if sev[Severidad.critica] or any(h.kev for h in conf):
        return 'alta'
    if sev[Severidad.alta]:
        return 'media-alta'
    if sev[Severidad.media]:
        return 'media'
    return 'baja (con lo verificado)'


def escribir(d: Datos, carpeta: Path, formatos: list[str], lang: str = 'es') -> list[Path]:
    from baluarte.reporte import html, markdown, sarif

    out = []
    if 'md' in formatos:
        p = carpeta / 'reporte.md'
        p.write_text(markdown.render(d), encoding='utf-8')
        out.append(p)
    if 'sarif' in formatos:
        p = carpeta / 'reporte.sarif'
        p.write_text(json.dumps(sarif.render(d), indent=2, ensure_ascii=False), encoding='utf-8')
        out.append(p)
    if 'html' in formatos:
        p = carpeta / 'reporte.html'
        p.write_text(html.render(d, lang), encoding='utf-8')
        out.append(p)
    return out


RESULTADO_TXT = {
    Resultado.cumple: 'cumple',
    Resultado.falla: 'falla',
    Resultado.no_aplica: 'no aplica',
    Resultado.no_verificado: 'no verificado',
}
VERSION = __version__
