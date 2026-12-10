"""Contrato común de los adaptadores de escáneres."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from baluarte.inventario import Inventario
from baluarte.models import Hallazgo, Severidad, Ubicacion
from baluarte.redact import redact

_REPO = Path(__file__).resolve().parents[3]
_PAQUETE = Path(__file__).resolve().parents[1] / '_datos'  # catálogo empaquetado en el wheel
if os.environ.get('BALUARTE_HOME'):
    PKG_ROOT = Path(os.environ['BALUARTE_HOME'])
elif (_REPO / 'catalogo').exists():
    PKG_ROOT = _REPO
else:
    PKG_ROOT = _PAQUETE
# Binarios y reglas de terceros: en el repo si es un clon; si no, en el directorio de datos.
HERR_DIR = (
    PKG_ROOT / '.herramientas'
    if PKG_ROOT == _REPO
    else Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local' / 'share')) / 'baluarte'
)
BIN_LOCAL = HERR_DIR / 'bin'


@dataclass
class Contexto:
    raiz: Path  # proyecto auditado
    salida: Path  # carpeta de la corrida
    inventario: Inventario
    catalogo_dir: Path = PKG_ROOT / 'catalogo'
    simulacro: bool = False
    objetivo_url: str | None = None  # app corriendo ya autorizada por alcance
    extra: dict = field(default_factory=dict)


@dataclass
class Ejecucion:
    herramienta: str
    estado: str  # ok | error | omitida | simulacro
    detalle: str = ''
    comando: str = ''
    hallazgos: int = 0
    version: str = ''


def resolver_binario(nombre: str) -> str | None:
    local = BIN_LOCAL / nombre
    if local.exists():
        return str(local)
    try:
        r = subprocess.run(
            ['mise', 'which', nombre], cwd=PKG_ROOT, capture_output=True, text=True, timeout=30
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return shutil.which(nombre)


class Herramienta:
    nombre: str = ''
    binario: str = ''
    frente: str = 'codigo'
    timeout: int = 900
    codigos_ok: tuple[int, ...] = (0, 1)  # muchos escáneres salen con 1 cuando encuentran algo

    def aplica(self, ctx: Contexto) -> bool:
        return True

    def comando(self, ctx: Contexto, binario: str) -> list[str]:
        raise NotImplementedError

    def archivo_salida(self, ctx: Contexto) -> Path:
        return ctx.salida / 'crudo' / f'{self.nombre}.out'

    def parsear(self, ctx: Contexto, salida: Path) -> list[Hallazgo]:
        raise NotImplementedError

    def correr(self, ctx: Contexto) -> tuple[Ejecucion, list[Hallazgo]]:
        if not self.aplica(ctx):
            return Ejecucion(self.nombre, 'omitida', 'no aplica al stack'), []
        binario = resolver_binario(self.binario)
        if not binario:
            return Ejecucion(
                self.nombre,
                'error',
                f'{self.binario} no instalado (baluarte herramientas instalar)',
            ), []
        cmd = self.comando(ctx, binario)
        legible = ' '.join(cmd)
        if ctx.simulacro:
            return Ejecucion(self.nombre, 'simulacro', comando=legible), []
        out = self.archivo_salida(ctx)
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            r = subprocess.run(
                cmd,
                cwd=ctx.raiz,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                env=self.entorno(),
            )
        except subprocess.TimeoutExpired:
            return Ejecucion(self.nombre, 'error', f'timeout {self.timeout}s', legible), []
        if self.salida_por_stdout():
            out.write_text(redact(r.stdout), encoding='utf-8')
        if r.returncode not in self.codigos_ok:
            return Ejecucion(
                self.nombre,
                'error',
                redact(r.stderr.strip()[-600:]) or f'exit {r.returncode}',
                legible,
            ), []
        try:
            hs = self.parsear(ctx, out)
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            return Ejecucion(self.nombre, 'error', f'salida ilegible: {e}', legible), []
        return Ejecucion(self.nombre, 'ok', comando=legible, hallazgos=len(hs)), hs

    def salida_por_stdout(self) -> bool:
        return False

    def entorno(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault('SEMGREP_SEND_METRICS', 'off')
        return env


# --------------------------------------------------------------------- SARIF

_CWE = re.compile(r'CWE[-_ ]?(\d+)', re.I)
_NIVEL = {
    'error': Severidad.alta,
    'warning': Severidad.media,
    'note': Severidad.baja,
    'none': Severidad.info,
}


def severidad_de_puntaje(s: float) -> Severidad:
    if s >= 9:
        return Severidad.critica
    if s >= 7:
        return Severidad.alta
    if s >= 4:
        return Severidad.media
    if s > 0:
        return Severidad.baja
    return Severidad.info


def cwes_de(*textos: object) -> list[str]:
    found: list[str] = []
    for t in textos:
        for m in _CWE.finditer(json.dumps(t) if not isinstance(t, str) else t):
            c = f'CWE-{int(m.group(1))}'
            if c not in found:
                found.append(c)
    return found


def rel(ctx: Contexto, path: str) -> str:
    path = path.removeprefix('file://')
    try:
        return str(Path(path).resolve().relative_to(ctx.raiz.resolve()))
    except ValueError:
        return path


def parsear_sarif(ctx: Contexto, path: Path, herramienta: str) -> list[Hallazgo]:
    if not path.exists() or not path.read_text(encoding='utf-8').strip():
        return []
    data = json.loads(path.read_text(encoding='utf-8'))
    out: list[Hallazgo] = []
    for run in data.get('runs', []):
        reglas = {r.get('id'): r for r in run.get('tool', {}).get('driver', {}).get('rules', [])}
        for res in run.get('results', []):
            rid = res.get('ruleId', '?')
            regla = reglas.get(rid, {})
            props = {**regla.get('properties', {}), **res.get('properties', {})}
            loc = (res.get('locations') or [{}])[0].get('physicalLocation', {})
            archivo = loc.get('artifactLocation', {}).get('uri')
            linea = loc.get('region', {}).get('startLine')
            sev = _NIVEL.get(
                res.get('level') or regla.get('defaultConfiguration', {}).get('level', 'warning'),
                Severidad.media,
            )
            if 'security-severity' in props:
                with contextlib.suppress(TypeError, ValueError):
                    sev = severidad_de_puntaje(float(props['security-severity']))
            msg = res.get('message', {}).get('text', '') or regla.get('shortDescription', {}).get(
                'text', rid
            )
            out.append(
                Hallazgo(
                    titulo=redact(msg.split('\n')[0][:160]),
                    origen=f'{herramienta}:{rid}',
                    cwe=cwes_de(props.get('tags', []), regla.get('properties', {}), rid),
                    ubicacion=Ubicacion(
                        archivo=rel(ctx, archivo) if archivo else None, linea=linea
                    ),
                    severidad=sev,
                    evidencia=redact(msg),
                ).con_id()
            )
    return out
