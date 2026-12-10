"""Alcance y verificación de propiedad. Ninguna prueba activa sale sin pasar por aquí.

Regla de diseño (PLAN §4): local siempre; remoto solo declarado Y verificado; sin
verificar no se hace nada, ni pasivo.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import secrets
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml
from pydantic import BaseModel, Field

WELL_KNOWN = '/.well-known/baluarte-verificacion.txt'
DNS_PREFIX = '_baluarte.'
TOKEN_PREFIX = 'baluarte-verificacion='
VIGENCIA = timedelta(days=30)
SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}


class Ritmo(BaseModel):
    rps: float = 5
    concurrencia: int = 2


class Objetivo(BaseModel):
    url: str
    entorno: str = 'local'  # local | staging | produccion
    escritura: str = 'prohibida'  # permitida | prohibida
    datos: str = 'desconocidos'  # ficticios | reales | desconocidos
    ritmo: Ritmo = Field(default_factory=Ritmo)

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or '').lower()


class Cuenta(BaseModel):
    proveedor: str
    token_env: str


class BaseDatos(BaseModel):
    nombre: str
    url_env: str
    entorno: str = 'local'


class UsuarioPrueba(BaseModel):
    rol: str
    usuario_env: str
    clave_env: str


class Alcance(BaseModel):
    version: int = 1
    proyecto: str
    repos: list[str] = Field(default_factory=lambda: ['.'])
    objetivos: list[Objetivo] = Field(default_factory=list)
    excluir: list[str] = Field(default_factory=list)
    usuarios_prueba: list[UsuarioPrueba] = Field(default_factory=list)
    bases_de_datos: list[BaseDatos] = Field(default_factory=list)
    cuentas: list[Cuenta] = Field(default_factory=list)


class Verificacion(BaseModel):
    host: str
    token: str
    metodo: str | None = None  # well-known | dns-txt
    verificado: datetime | None = None

    def vigente(self, ahora: datetime | None = None) -> bool:
        ahora = ahora or datetime.now(UTC)
        return self.verificado is not None and ahora - self.verificado < VIGENCIA


class Decision(BaseModel):
    permitido: bool
    razon: str
    objetivo: Objetivo | None = None


# ---------------------------------------------------------------- locales

_LOCAL_SUFFIXES = ('.localhost', '.test', '.local', '.internal')


def es_host_local(host: str) -> bool:
    host = host.lower().strip('[]')
    if host in {'localhost', '0.0.0.0', 'host.docker.internal'} or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def _resuelve_a_privada(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False


# ---------------------------------------------------------------- carga


def cargar(path: Path) -> Alcance:
    data = yaml.safe_load(path.read_text(encoding='utf-8')) or {}
    return Alcance.model_validate(data)


def _ruta_verificaciones(raiz: Path) -> Path:
    return raiz / '.baluarte' / 'verificaciones.yml'


def cargar_verificaciones(raiz: Path) -> dict[str, Verificacion]:
    p = _ruta_verificaciones(raiz)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text(encoding='utf-8')) or {}
    return {h: Verificacion.model_validate(v) for h, v in data.items()}


def guardar_verificaciones(raiz: Path, vs: dict[str, Verificacion]) -> None:
    p = _ruta_verificaciones(raiz)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        yaml.safe_dump({h: v.model_dump(mode='json') for h, v in vs.items()}, allow_unicode=True),
        encoding='utf-8',
    )


def nuevo_token() -> str:
    return 'bal_' + secrets.token_urlsafe(24)


# ---------------------------------------------------------------- verificación


def comprobar_propiedad(v: Verificacion, timeout: float = 10) -> str | None:
    """Devuelve el método que funcionó o None. Una sola petición por método."""
    esperado = TOKEN_PREFIX + v.token
    try:
        r = httpx.get(f'https://{v.host}{WELL_KNOWN}', timeout=timeout, follow_redirects=False)
        if r.status_code == 200 and esperado in r.text:
            return 'well-known'
    except httpx.HTTPError:
        pass
    try:
        import dns.resolver

        for rr in dns.resolver.resolve(DNS_PREFIX + v.host, 'TXT', lifetime=timeout):
            if esperado in b''.join(rr.strings).decode():
                return 'dns-txt'
    except Exception:  # noqa: BLE001 - NXDOMAIN, timeout, etc. = no verificado
        pass
    return None


# ---------------------------------------------------------------- autorización


def autorizar(
    url: str,
    metodo: str,
    alcance: Alcance | None,
    verificaciones: dict[str, Verificacion] | None = None,
    resolver_dns: bool = True,
) -> Decision:
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    metodo = metodo.upper()
    if not host:
        return Decision(permitido=False, razon='URL sin host')

    if alcance:
        ruta = parts.path or '/'
        for patron in alcance.excluir:
            if fnmatch.fnmatch(ruta, patron):
                return Decision(permitido=False, razon=f'ruta excluida por alcance.yml ({patron})')

    if es_host_local(host):
        obj = _buscar(alcance, host) if alcance else None
        return Decision(permitido=True, razon='objetivo local', objetivo=obj)

    obj = _buscar(alcance, host) if alcance else None
    if obj is None:
        return Decision(
            permitido=False,
            razon=f'{host} no está en alcance.yml: baluarte solo prueba objetivos propios',
        )
    v = (verificaciones or {}).get(host)
    if v is None or not v.vigente():
        return Decision(
            permitido=False,
            objetivo=obj,
            razon=f'{host} no tiene verificación de propiedad vigente '
            f'(baluarte alcance verificar {obj.url})',
        )
    if resolver_dns and _resuelve_a_privada(host):
        return Decision(
            permitido=False,
            objetivo=obj,
            razon=f'{host} es remoto pero resuelve a IP privada: rechazado',
        )
    if metodo not in SAFE_METHODS and (obj.escritura != 'permitida' or obj.entorno == 'produccion'):
        return Decision(
            permitido=False,
            objetivo=obj,
            razon=f'{metodo} contra {obj.entorno} con escritura {obj.escritura}',
        )
    return Decision(permitido=True, razon=f'{obj.entorno} verificado ({v.metodo})', objetivo=obj)


def _buscar(alcance: Alcance | None, host: str) -> Objetivo | None:
    if not alcance:
        return None
    return next((o for o in alcance.objetivos if o.host == host), None)
