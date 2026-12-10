"""Fuentes vivas: KEV, EPSS, ASVS y versiones de estándares. Fija la fecha de corte."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import httpx
import yaml

from baluarte.models import Hallazgo

CACHE = Path(os.environ.get('BALUARTE_CACHE', Path.home() / '.cache' / 'baluarte'))
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://api.first.org/data/v1/epss'
ASVS_URL = (
    'https://github.com/OWASP/ASVS/raw/v5.0.0_release/5.0/docs_en/'
    'OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json'
)
UA = {'User-Agent': 'baluarte (+https://github.com/lmilo/baluarte)'}
MAX_DIAS = 7


def _estado_path() -> Path:
    return CACHE / 'fuentes.json'


def estado() -> dict:
    p = _estado_path()
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else {}


def fecha_corte() -> str | None:
    e = estado()
    fechas = [v['fecha'] for v in e.values() if isinstance(v, dict) and 'fecha' in v]
    return min(fechas) if fechas else None


def desactualizadas() -> bool:
    fc = fecha_corte()
    if not fc:
        return True
    return (datetime.now(UTC) - datetime.fromisoformat(fc)).days > MAX_DIAS


def actualizar(estandares_yml: Path | None = None) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    e = estado()
    ahora = datetime.now(UTC).isoformat(timespec='seconds')
    with httpx.Client(timeout=60, headers=UA, follow_redirects=True) as c:
        r = c.get(KEV_URL)
        r.raise_for_status()
        (CACHE / 'kev.json').write_bytes(r.content)
        kev = r.json()
        e['kev'] = {
            'fecha': ahora,
            'version': kev.get('catalogVersion'),
            'total': len(kev.get('vulnerabilities', [])),
        }
        r = c.get(ASVS_URL)
        if r.status_code == 200:
            (CACHE / 'asvs-5.0.0.flat.json').write_bytes(r.content)
            e['asvs'] = {'fecha': ahora, 'version': '5.0.0'}
        if estandares_yml and estandares_yml.exists():
            e['estandares'] = {'fecha': ahora, 'cambios': revisar_estandares(c, estandares_yml)}
    e['epss'] = {'fecha': ahora, 'modo': 'consulta por CVE al enriquecer'}
    _estado_path().write_text(json.dumps(e, indent=2), encoding='utf-8')
    return e


def revisar_estandares(c: httpx.Client, estandares_yml: Path) -> list[str]:
    """Compara el último release de cada repo oficial con la versión del catálogo.

    No cambia nada: solo avisa. El cambio de mapeo lo propone el agente y lo aprueba un humano.
    """
    data = yaml.safe_load(estandares_yml.read_text(encoding='utf-8')) or {}
    avisos = []
    for nombre, info in (data.get('estandares') or data).items():
        if not isinstance(info, dict) or not info.get('repo'):
            continue
        try:
            r = c.get(f'https://api.github.com/repos/{info["repo"]}/releases/latest')
            if r.status_code != 200:
                continue
            tag = r.json().get('tag_name', '')
        except httpx.HTTPError:
            continue
        if info.get('tag') and tag and tag != info['tag']:
            avisos.append(f'{nombre}: catálogo en {info["tag"]}, último release {tag}')
    return avisos


def _kev_ids() -> set[str]:
    p = CACHE / 'kev.json'
    if not p.exists():
        return set()
    return {
        v['cveID'] for v in json.loads(p.read_text(encoding='utf-8')).get('vulnerabilities', [])
    }


def enriquecer(hallazgos: list[Hallazgo], online: bool = True) -> None:
    kev = _kev_ids()
    cves = sorted({c for h in hallazgos for c in h.cve if c.startswith('CVE-')})
    epss: dict[str, float] = {}
    if online and cves:
        try:
            with httpx.Client(timeout=30, headers=UA) as c:
                for i in range(0, len(cves), 100):
                    r = c.get(EPSS_URL, params={'cve': ','.join(cves[i : i + 100])})
                    if r.status_code == 200:
                        for row in r.json().get('data', []):
                            epss[row['cve']] = float(row['epss'])
        except httpx.HTTPError:
            pass
    for h in hallazgos:
        h.kev = any(c in kev for c in h.cve)
        vals = [epss[c] for c in h.cve if c in epss]
        if vals:
            h.epss = max(vals)
