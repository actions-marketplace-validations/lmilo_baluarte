"""Modelo único de datos: todo escáner y todo agente termina aquí."""

from __future__ import annotations

import hashlib
from enum import StrEnum

from pydantic import BaseModel, Field


class Estado(StrEnum):
    confirmado = 'confirmado'  # reproducido por el verificador
    sospecha = 'sospecha'  # sin reproducción: se reporta marcado así
    descartado = 'descartado'  # falso positivo, con motivo
    sin_triage = 'sin_triage'  # salida cruda de un escáner, aún sin revisar


class Severidad(StrEnum):
    critica = 'critica'
    alta = 'alta'
    media = 'media'
    baja = 'baja'
    info = 'info'


class Esfuerzo(StrEnum):
    S = 'S'
    M = 'M'
    L = 'L'


class Resultado(StrEnum):
    cumple = 'cumple'
    falla = 'falla'
    no_aplica = 'no_aplica'
    no_verificado = 'no_verificado'


class Ubicacion(BaseModel):
    archivo: str | None = None
    linea: int | None = None
    endpoint: str | None = None  # "GET /api/x/{id}"
    recurso: str | None = None  # "tabla public.pacientes", "cuenta cloudflare:zona"

    def clave(self) -> str:
        return f'{self.archivo}:{self.linea}|{self.endpoint}|{self.recurso}'


class Reproduccion(BaseModel):
    tipo: str = Field(description='comando | request | test | sql')
    contenido: str
    esperado: str = Field('', description='qué debe observarse si la falla existe')


class Cvss(BaseModel):
    vector: str
    # Los agentes solo dan vector y justificación; la CLI calcula puntaje y severidad al importar.
    puntaje: float | None = None
    severidad: Severidad | None = None
    justificacion: dict[str, str] = Field(default_factory=dict)


class Arreglo(BaseModel):
    descripcion: str
    parche: str = ''  # diff unificado sugerido; nunca se aplica solo


class Hallazgo(BaseModel):
    id: str = ''
    titulo: str
    controles: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    origen: str  # "opengrep:regla" | "agente:authz-idor"
    ubicacion: Ubicacion = Field(default_factory=Ubicacion)
    estado: Estado = Estado.sin_triage
    severidad: Severidad = Severidad.media
    cvss: Cvss | None = None
    dano: str = ''
    evidencia: str = ''
    reproduccion: Reproduccion | None = None
    arreglo_minimo: Arreglo | None = None
    mejora: str = ''
    esfuerzo: Esfuerzo | None = None
    motivo_estado: str = ''  # por qué quedó descartado o en sospecha
    cve: list[str] = Field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    duplicados: list[str] = Field(default_factory=list)  # otros orígenes del mismo síntoma

    def huella(self) -> str:
        base = '|'.join(
            [sorted(self.cwe)[0] if self.cwe else self.titulo.lower(), self.ubicacion.clave()]
        )
        return hashlib.sha256(base.encode()).hexdigest()[:12]

    def con_id(self) -> Hallazgo:
        if not self.id:
            self.id = f'BAL-{self.huella()}'
        return self


class CoberturaControl(BaseModel):
    control: str
    resultado: Resultado
    evidencia: str = ''
    razon: str = ''  # obligatoria si no_verificado o no_aplica
    hallazgos: list[str] = Field(default_factory=list)
