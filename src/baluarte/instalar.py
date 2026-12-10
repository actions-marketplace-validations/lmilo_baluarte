"""Instalación verificada de escáneres: mise (aqua verifica checksum/firma) + lock propio."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Iterator

import httpx
import yaml

from baluarte.herramientas.base import BIN_LOCAL, HERR_DIR, PKG_ROOT

LOCK = PKG_ROOT / 'herramientas.lock.yml'
REGLAS = HERR_DIR / 'reglas'


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def instalar_todo() -> Iterator[str]:
    r = subprocess.run(['mise', 'install'], cwd=PKG_ROOT, capture_output=True, text=True)
    yield 'mise install: ok' if r.returncode == 0 else f'mise install: ERROR {r.stderr[-400:]}'
    lock = yaml.safe_load(LOCK.read_text(encoding='utf-8')) or {}
    BIN_LOCAL.mkdir(parents=True, exist_ok=True)
    for nombre, e in lock.items():
        if e.get('tipo') == 'git':
            yield from _git(nombre, e)
            continue
        destino = BIN_LOCAL / nombre
        if destino.exists() and _sha256(destino.read_bytes()) == e['sha256']:
            yield f'{nombre} {e["version"]}: ya instalado (sha256 ok)'
            continue
        data = httpx.get(e['url'], follow_redirects=True, timeout=300).content
        if _sha256(data) != e['sha256']:
            yield f'{nombre}: SHA256 NO COINCIDE, no se instala'
            continue
        destino.write_bytes(data)
        destino.chmod(0o755)
        yield f'{nombre} {e["version"]}: instalado (sha256 ok)'


def _git(nombre: str, e: dict) -> Iterator[str]:
    """Reglas de terceros con licencia permisiva, fijadas a un commit exacto."""
    destino = REGLAS / nombre
    if not destino.exists():
        destino.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ['git', 'clone', '--quiet', '--filter=blob:none', e['url'], str(destino)], check=True
        )
    subprocess.run(
        ['git', '-C', str(destino), 'fetch', '--quiet', 'origin', e['commit']], check=False
    )
    subprocess.run(
        ['git', '-C', str(destino), 'checkout', '--quiet', '--detach', e['commit']], check=True
    )
    head = subprocess.run(
        ['git', '-C', str(destino), 'rev-parse', 'HEAD'], capture_output=True, text=True
    ).stdout.strip()
    yield f'{nombre}: {"ok" if head == e["commit"] else "COMMIT DISTINTO"} @ {head[:12]} ({e.get("licencia")})'
