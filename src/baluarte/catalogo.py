"""Catálogo versionado de controles y matriz de cobertura.

Principio: cada control aplicable termina en cumple / falla / no_aplica / no_verificado,
con evidencia o razón. Nada se da por bueno por omisión.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator

from baluarte.inventario import Inventario
from baluarte.models import CoberturaControl, Estado, Hallazgo, Resultado, Severidad

ESTANDARES = ('asvs', 'top10', 'api', 'llm', 'agentic', 'cwe', 'masvs', 'cis_docker', 'slsa')


class AplicaSi(BaseModel):
    stacks: list[str] = Field(default_factory=list)  # basta uno
    superficies: list[str] = Field(default_factory=list)  # basta una con conteo > 0
    siempre: bool = False


class Metodo(BaseModel):
    herramienta: str | None = None  # "opengrep", "betterleaks", ...
    reglas: list[str] = Field(default_factory=list)  # ids de regla; ["*"] = toda la herramienta
    agente: str | None = None  # skill del plugin que lo prueba
    stacks: list[str] = Field(default_factory=list)  # el método solo cuenta si hay uno de estos
    cli: str | None = None  # chequeo propio de la CLI (p. ej. "pg-catalogo")


class Control(BaseModel):
    id: str
    titulo: str
    frente: str
    descripcion: str = ''
    stacks: list[str] = Field(default_factory=list)
    aplica_si: AplicaSi = Field(default_factory=AplicaSi)
    metodo: list[Metodo] = Field(default_factory=list)
    severidad_base: Severidad = Severidad.media
    mapeo: dict[str, list[str]] = Field(default_factory=dict)
    evidencia_cumple: str = ''
    arreglo_tipico: str = ''
    version_desde: str = '0.1.0'
    deprecado_por: str | None = None

    @field_validator('mapeo')
    @classmethod
    def _estandares_conocidos(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        desconocidos = set(v) - set(ESTANDARES)
        if desconocidos:
            raise ValueError(f'estándar desconocido en mapeo: {sorted(desconocidos)}')
        return v

    def aplica(self, inv: Inventario) -> bool:
        a = self.aplica_si
        if a.siempre or (not a.stacks and not a.superficies):
            return True
        if a.stacks and inv.tiene(*a.stacks):
            return True
        return any(inv.superficies.get(s, 0) > 0 for s in a.superficies)

    def metodos(self, inv: Inventario | None = None) -> list[Metodo]:
        return [m for m in self.metodo if not m.stacks or inv is None or inv.tiene(*m.stacks)]

    def herramientas(self, inv: Inventario | None = None) -> set[str]:
        """Escáneres y chequeos propios de la CLI que deben correr para afirmar «cumple»."""
        return {m.herramienta or m.cli for m in self.metodos(inv) if m.herramienta or m.cli}

    def solo_determinista(self, inv: Inventario | None = None) -> bool:
        ms = self.metodos(inv)
        return bool(ms) and all(m.herramienta or m.cli for m in ms)


class Catalogo(BaseModel):
    version: str
    controles: dict[str, Control]

    def aplicables(self, inv: Inventario) -> list[Control]:
        return [c for c in self.controles.values() if not c.deprecado_por and c.aplica(inv)]

    def indice_reglas(self) -> dict[str, list[str]]:
        """'herramienta:regla' -> controles. '*' cubre todas las reglas de la herramienta."""
        idx: dict[str, list[str]] = {}
        for c in self.controles.values():
            for m in c.metodo:
                if not m.herramienta:
                    continue
                for r in m.reglas or ['*']:
                    idx.setdefault(f'{m.herramienta}:{r}', []).append(c.id)
        return idx

    def indice_cwe(self) -> dict[str, list[str]]:
        idx: dict[str, list[str]] = {}
        for c in self.controles.values():
            for cwe in c.mapeo.get('cwe', []):
                idx.setdefault(cwe, []).append(c.id)
        return idx


def cargar(directorio: Path) -> Catalogo:
    version = (
        (directorio / 'VERSION').read_text(encoding='utf-8').strip()
        if (directorio / 'VERSION').exists()
        else '0.0.0'
    )
    controles: dict[str, Control] = {}
    for f in sorted((directorio / 'controles').rglob('*.yml')):
        c = Control.model_validate(yaml.safe_load(f.read_text(encoding='utf-8')))
        if c.id in controles:
            raise ValueError(f'ID de control duplicado: {c.id} ({f})')
        controles[c.id] = c
    return Catalogo(version=version, controles=controles)


def asignar_controles(cat: Catalogo, hallazgos: list[Hallazgo]) -> None:
    reglas = cat.indice_reglas()
    cwes = cat.indice_cwe()
    for h in hallazgos:
        if h.controles:
            continue
        herramienta, _, regla = h.origen.partition(':')
        ids = reglas.get(f'{herramienta}:{regla}') or reglas.get(f'{herramienta}:*')
        if not ids:
            ids = sorted({c for cwe in h.cwe for c in cwes.get(cwe, [])})
        h.controles = list(ids or [])


def cobertura(
    cat: Catalogo,
    inv: Inventario,
    hallazgos: list[Hallazgo],
    herramientas_ok: set[str],
    veredictos_agente: dict[str, CoberturaControl] | None = None,
) -> list[CoberturaControl]:
    """Combina escáneres, hallazgos verificados y el veredicto del juez de cobertura."""
    veredictos_agente = veredictos_agente or {}
    por_control: dict[str, list[Hallazgo]] = {}
    for h in hallazgos:
        for c in h.controles:
            por_control.setdefault(c, []).append(h)

    filas: list[CoberturaControl] = []
    for c in sorted(cat.controles.values(), key=lambda x: x.id):
        if c.deprecado_por:
            continue
        if not c.aplica(inv):
            filas.append(
                CoberturaControl(
                    control=c.id,
                    resultado=Resultado.no_aplica,
                    razon=f'el stack no tiene {", ".join(c.aplica_si.stacks or c.aplica_si.superficies)}',
                )
            )
            continue
        hs = por_control.get(c.id, [])
        confirmados = [h for h in hs if h.estado == Estado.confirmado]
        sospechas = [h for h in hs if h.estado in (Estado.sospecha, Estado.sin_triage)]
        if confirmados:
            filas.append(
                CoberturaControl(
                    control=c.id,
                    resultado=Resultado.falla,
                    hallazgos=[h.id for h in confirmados],
                    evidencia='; '.join(h.titulo for h in confirmados[:3]),
                )
            )
            continue
        v = veredictos_agente.get(c.id)
        if v and v.resultado != Resultado.no_verificado and not sospechas:
            filas.append(v)
            continue
        if sospechas:
            filas.append(
                CoberturaControl(
                    control=c.id,
                    resultado=Resultado.no_verificado,
                    hallazgos=[h.id for h in sospechas],
                    razon=f'{len(sospechas)} sospecha(s) sin reproducir: no se puede afirmar que cumple',
                )
            )
            continue
        requeridas = c.herramientas(inv)
        if c.solo_determinista(inv) and requeridas and requeridas <= herramientas_ok:
            filas.append(
                CoberturaControl(
                    control=c.id,
                    resultado=Resultado.cumple,
                    evidencia=f'{", ".join(sorted(requeridas))} corrió sin hallazgos para este control',
                )
            )
            continue
        if v:
            filas.append(v)
            continue
        faltan = sorted(requeridas - herramientas_ok)
        agentes = sorted({m.agente for m in c.metodos(inv) if m.agente})
        razon = []
        if faltan:
            razon.append(f'no corrió: {", ".join(faltan)}')
        if agentes:
            razon.append(f'requiere revisión del agente ({", ".join(agentes)}) y no hay veredicto')
        filas.append(
            CoberturaControl(
                control=c.id,
                resultado=Resultado.no_verificado,
                razon='; '.join(razon) or 'ningún método cubrió el control',
            )
        )
    return filas
