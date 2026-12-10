"""Ejecuta la reproducción de un hallazgo bajo las mismas reglas del guardián.

No decide si el hallazgo es real: devuelve la salida (enmascarada) y lo esperado; el
verificador juzga. Así el juicio queda en quien no lo encontró.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from baluarte import alcance as alc
from baluarte import corrida, guardian
from baluarte.models import Hallazgo
from baluarte.postgres import _psql
from baluarte.redact import redact


@dataclass
class Resultado:
    ejecutado: bool
    codigo: int | None
    salida: str
    esperado: str
    bloqueo: str = ''


def ejecutar(h: Hallazgo, raiz: Path, url_env: str | None = None, timeout: int = 120) -> Resultado:
    rep = h.reproduccion
    if rep is None:
        return Resultado(
            False, None, '', '', 'el hallazgo no tiene reproducción: queda en sospecha'
        )
    if rep.tipo == 'sql':
        a = _alcance(raiz)
        env_name = url_env or (a.bases_de_datos[0].url_env if a and a.bases_de_datos else None)
        if not env_name or not os.environ.get(env_name):
            return Resultado(False, None, '', rep.esperado, 'sin URL de base de datos (--url-env)')
        try:
            filas = _psql(os.environ[env_name], rep.contenido)
        except RuntimeError as e:
            return Resultado(True, 1, redact(str(e)), rep.esperado)
        return Resultado(True, 0, redact('\n'.join(filas[:50])), rep.esperado)

    motivo = guardian.evaluar_bash(rep.contenido, raiz)
    if motivo:
        return Resultado(False, None, '', rep.esperado, motivo)
    d = corrida.activa(raiz)
    for url in guardian._URL.findall(rep.contenido):
        corrida.bitacora(d, guardian.metodo_de(rep.contenido), url, 'reproducir', h.id)
    try:
        r = subprocess.run(
            ['bash', '-c', rep.contenido], cwd=raiz, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return Resultado(True, None, f'timeout {timeout}s', rep.esperado)
    out = (r.stdout + ('\n[stderr]\n' + r.stderr if r.stderr.strip() else ''))[-6000:]
    return Resultado(True, r.returncode, redact(out), rep.esperado)


def _alcance(raiz: Path) -> alc.Alcance | None:
    p = raiz / 'alcance.yml'
    return alc.cargar(p) if p.exists() else None
