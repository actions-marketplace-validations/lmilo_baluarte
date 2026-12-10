"""Enmascarado de secretos. Corre ANTES de escribir cualquier cosa a disco o al agente."""

from __future__ import annotations

import re

_KEEP = 4

# Valores con forma de secreto conocida. Orden: lo más específico primero.
_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----'),
    re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{40,}\b'),
    re.compile(r'\bsk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9_\-]{20,}\b'),
    re.compile(r'\b(?:rk|pk|sk)_(?:live|test)_[A-Za-z0-9]{16,}\b'),
    re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}\b'),
    re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'),
    re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b'),  # JWT
]

# Credenciales embebidas en URLs: postgres://user:CLAVE@host
_URL_CRED = re.compile(r'(?P<pre>[a-z][a-z0-9+.\-]*://[^:/\s@]+:)(?P<val>[^@\s/]+)(?P<post>@)')

# clave=valor / "clave": "valor" / Header: valor, cuando el nombre delata un secreto.
_KV = re.compile(
    r'(?P<pre>(?i:\b[\w.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|'
    r'access[_-]?key|private[_-]?key|client[_-]?secret|authorization|cookie|session|'
    r'service[_-]?role|dsn|database_url)[\w.\-]*)["\']?\s*[:=]\s*["\']?'
    r'(?:(?i:bearer|basic|token)\s+)?)'
    r'(?P<val>[^\s"\',;}{]{6,})'
)


def mask(value: str) -> str:
    """Deja ver los primeros caracteres para que el humano reconozca cuál es, nada más."""
    if len(value) <= _KEEP * 2:
        return '****'
    return f'{value[:_KEEP]}****[{len(value)}]'


def redact(text: str | None) -> str:
    if not text:
        return text or ''
    out = text
    for pat in _PATTERNS:
        out = pat.sub(lambda m: mask(m.group(0)), out)
    out = _URL_CRED.sub(lambda m: m.group('pre') + mask(m.group('val')) + m.group('post'), out)
    out = _KV.sub(lambda m: m.group('pre') + _mask_unless_ref(m.group('val')), out)
    return out


def _mask_unless_ref(val: str) -> str:
    # Referencias a variables o placeholders no son secretos: se dejan legibles.
    if val.startswith(('$', '${', 'process.env', 'env(', 'os.environ', '<', '{{')):
        return val
    if '****[' in val:
        return val
    return mask(val)


def looks_secret(text: str) -> bool:
    return redact(text) != text
