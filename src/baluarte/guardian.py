"""Hook PreToolUse del plugin: el candado que no depende de la buena voluntad del agente.

Solo actúa si hay una corrida activa (`.baluarte/corrida-activa` en el proyecto o un
ancestro del cwd); fuera de una auditoría no interfiere con nada.

Protocolo Claude Code: lee el evento JSON por stdin; exit 2 = bloquear (stderr va al
agente como motivo); exit 0 = dejar pasar.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

from baluarte import alcance as alc

MARCA = Path('.baluarte') / 'corrida-activa'

# Fuentes de datos públicas que la CLI y el agente pueden LEER durante una corrida.
FUENTES_LECTURA = {
    'osv.dev',
    'api.osv.dev',
    'api.first.org',
    'www.cisa.gov',
    'cisa.gov',
    'github.com',
    'api.github.com',
    'raw.githubusercontent.com',
    'objects.githubusercontent.com',
    'pypi.org',
    'registry.npmjs.org',
    'nvd.nist.gov',
    'services.nvd.nist.gov',
    'genai.owasp.org',
    'owasp.org',
    'cwe.mitre.org',
    'atlas.mitre.org',
}

# Herramientas que no se usan nunca: fuerza bruta, explotación o licencia incompatible.
PROHIBIDAS = {
    'hydra',
    'medusa',
    'sqlmap',
    'nikto',
    'masscan',
    'patator',
    'john',
    'hashcat',
    'slowloris',
    'hping3',
    'wpscan',
}

_URL = re.compile(r'https?://[^\s\'"<>|;)]+', re.I)
_DESTRUCTIVO = [
    (
        re.compile(r'(^|[;&|`(]\s*|\bsudo\s+|\bxargs\s+)rm\b'),
        'rm está prohibido: mueve al scratchpad con mv',
    ),
    (
        re.compile(
            r'\b(drop\s+(table|database|schema|role|policy)|truncate\s+|delete\s+from)\b', re.I
        ),
        'SQL destructivo: baluarte solo lee bases de datos',
    ),
    (
        re.compile(r'\bgit\s+(push|reset\s+--hard|clean\s+-[a-z]*f)', re.I),
        'git push/reset/clean no se hacen durante una auditoría',
    ),
    (re.compile(r'(^|[;&|]\s*)(printenv|env)\s*($|[;&|])'), 'volcar el entorno imprime secretos'),
    (
        re.compile(
            r'\b(cat|less|more|head|tail|bat|strings|xxd|grep|rg|sed|awk)\b[^|;&]*'
            r'(^|[\s/])\.env(\.(?!example\b|sample\b|template\b)[\w.-]+)?(\s|$)'
        ),
        'no se leen archivos .env: usa conteos o --redact',
    ),
]
_WRITE_FLAGS = {
    '-d',
    '--data',
    '--data-raw',
    '--data-binary',
    '--data-urlencode',
    '-F',
    '--form',
    '--json',
    '-T',
    '--upload-file',
}
_NET_HINTS = re.compile(
    r'\b(curl|wget|http|https|xh|nuclei|zap|testssl|httpx|requests|fetch|'
    r'urllib|aiohttp|nc|ncat|ffuf|gobuster|feroxbuster|nmap)\b',
    re.I,
)


def raiz_corrida(cwd: Path) -> Path | None:
    for d in [cwd, *cwd.parents]:
        if (d / MARCA).exists():
            return d
    return None


def metodo_de(cmd: str) -> str:
    try:
        toks = shlex.split(cmd)
    except ValueError:
        toks = cmd.split()
    for i, t in enumerate(toks):
        if t in ('-X', '--request') and i + 1 < len(toks):
            return toks[i + 1].upper()
        if t.startswith('-X') and len(t) > 2:
            return t[2:].upper()
        if t.startswith('--method='):
            return t.split('=', 1)[1].upper()
        if t in _WRITE_FLAGS or t.startswith('--data'):
            return 'POST'
    m = re.search(
        r'\b(?:method\s*[=:]\s*["\']?|requests\.|httpx\.)(post|put|patch|delete)\b', cmd, re.I
    )
    return m.group(1).upper() if m else 'GET'


def evaluar_bash(cmd: str, raiz: Path) -> str | None:
    """Devuelve el motivo de bloqueo o None."""
    primera = Path(cmd.strip().split(' ', 1)[0]).name if cmd.strip() else ''
    if primera in PROHIBIDAS or any(re.search(rf'\b{p}\b', cmd) for p in PROHIBIDAS):
        return 'herramienta prohibida en baluarte (fuerza bruta, explotación o licencia)'
    for pat, motivo in _DESTRUCTIVO:
        if pat.search(cmd):
            return motivo
    urls = _URL.findall(cmd)
    if not urls or not _NET_HINTS.search(cmd):
        return None
    metodo = metodo_de(cmd)
    return evaluar_urls(urls, metodo, raiz)


def evaluar_urls(urls: list[str], metodo: str, raiz: Path) -> str | None:
    alcance_path = raiz / 'alcance.yml'
    a = alc.cargar(alcance_path) if alcance_path.exists() else None
    vs = alc.cargar_verificaciones(raiz)
    for url in urls:
        host = (alc.urlsplit(url).hostname or '').lower()
        if metodo in alc.SAFE_METHODS and host in FUENTES_LECTURA:
            continue
        d = alc.autorizar(url, metodo, a, vs)
        if not d.permitido:
            return f'fuera de alcance: {d.razon}'
    return None


def main() -> int:
    try:
        evento = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    cwd = Path(evento.get('cwd') or '.').resolve()
    raiz = raiz_corrida(cwd)
    if raiz is None:
        return 0
    tool = evento.get('tool_name', '')
    entrada = evento.get('tool_input') or {}
    motivo = None
    if tool == 'Bash':
        motivo = evaluar_bash(entrada.get('command', ''), raiz)
    elif tool == 'WebFetch' and entrada.get('url'):
        motivo = evaluar_urls([entrada['url']], 'GET', raiz)
    elif tool in ('Read', 'Grep') and re.search(
        r'(^|/)\.env(\.[\w.-]+)?$', str(entrada.get('file_path') or entrada.get('path') or '')
    ):
        motivo = 'no se leen archivos .env'
    if motivo:
        print(f'[baluarte guardián] BLOQUEADO: {motivo}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
