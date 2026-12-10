"""Carpeta de corrida, almacén de hallazgos, bitácora y presupuesto."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from pydantic import TypeAdapter

from baluarte.models import CoberturaControl, Estado, Hallazgo
from baluarte.redact import redact

MODOS = {'rapido': 300_000, 'normal': 1_000_000, 'profundo': 3_000_000}
_LISTA_H = TypeAdapter(list[Hallazgo])
_LISTA_C = TypeAdapter(list[CoberturaControl])


def base(raiz: Path) -> Path:
    return raiz / '.baluarte'


def excluir_de_git(raiz: Path) -> None:
    """Los resultados nunca se commitean: se usa .git/info/exclude (no toca archivos versionados)."""
    excl = raiz / '.git' / 'info' / 'exclude'
    if not excl.parent.exists():
        return
    actual = excl.read_text(encoding='utf-8') if excl.exists() else ''
    lineas = [x for x in ('.baluarte/', 'alcance.yml') if x not in actual.split()]
    if lineas:
        with excl.open('a', encoding='utf-8') as f:
            f.write('\n# baluarte: resultados y alcance privados\n' + '\n'.join(lineas) + '\n')


def iniciar(raiz: Path, modo: str = 'normal', extra: dict | None = None) -> Path:
    if modo not in MODOS:
        raise ValueError(f'modo inválido: {modo}')
    excluir_de_git(raiz)
    rid = datetime.now().strftime('%Y-%m-%d-%H%M')
    d = base(raiz) / 'corridas' / rid
    n = 2
    while d.exists():
        d = base(raiz) / 'corridas' / f'{rid}-{n}'
        n += 1
    (d / 'agentes').mkdir(parents=True)
    (d / 'crudo').mkdir()
    meta = {
        'id': d.name,
        'inicio': datetime.now().isoformat(timespec='seconds'),
        'modo': modo,
        'tope_tokens': MODOS[modo],
        **(extra or {}),
    }
    (d / 'corrida.json').write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding='utf-8'
    )
    (base(raiz) / 'corrida-activa').write_text(d.name, encoding='utf-8')
    return d


def activa(raiz: Path) -> Path | None:
    marca = base(raiz) / 'corrida-activa'
    if marca.exists():
        d = base(raiz) / 'corridas' / marca.read_text(encoding='utf-8').strip()
        if d.exists():
            return d
    return None


def ultima(raiz: Path) -> Path | None:
    a = activa(raiz)
    if a:
        return a
    cs = sorted((base(raiz) / 'corridas').glob('*')) if (base(raiz) / 'corridas').exists() else []
    return cs[-1] if cs else None


def cerrar(raiz: Path) -> None:
    marca = base(raiz) / 'corrida-activa'
    if marca.exists():
        marca.unlink()


def meta(d: Path) -> dict:
    return json.loads((d / 'corrida.json').read_text(encoding='utf-8'))


def actualizar_meta(d: Path, **campos) -> None:
    m = meta(d)
    m.update(campos)
    (d / 'corrida.json').write_text(json.dumps(m, indent=2, ensure_ascii=False), encoding='utf-8')


# ------------------------------------------------------------------ hallazgos


def cargar_hallazgos(d: Path) -> list[Hallazgo]:
    p = d / 'hallazgos.json'
    return _LISTA_H.validate_json(p.read_text(encoding='utf-8')) if p.exists() else []


def guardar_hallazgos(d: Path, hs: list[Hallazgo]) -> None:
    (d / 'hallazgos.json').write_text(_LISTA_H.dump_json(hs, indent=2).decode(), encoding='utf-8')


def instantanea_escaneres(d: Path, nuevos: list[Hallazgo], herramientas: set[str]) -> None:
    """Guarda lo que dijeron los escáneres antes de cualquier triage.

    El benchmark mide con esto la línea base «solo escáneres»: después del triage, los
    resultados de escáner quedan absorbidos por los de los agentes y ya no se pueden aislar.
    """
    p = d / 'hallazgos-escaneres.json'
    previos = _LISTA_H.validate_json(p.read_text(encoding='utf-8')) if p.exists() else []
    quedan = [h for h in previos if h.origen.split(':')[0] not in herramientas]
    p.write_text(_LISTA_H.dump_json(fusionar(quedan, nuevos), indent=2).decode(), encoding='utf-8')


def cargar_instantanea(d: Path) -> list[Hallazgo] | None:
    p = d / 'hallazgos-escaneres.json'
    return _LISTA_H.validate_json(p.read_text(encoding='utf-8')) if p.exists() else None


def _sanear(h: Hallazgo) -> Hallazgo:
    h.evidencia = redact(h.evidencia)
    h.dano = redact(h.dano)
    h.titulo = redact(h.titulo)
    if h.reproduccion:
        h.reproduccion.contenido = redact(h.reproduccion.contenido)
    if h.arreglo_minimo:
        h.arreglo_minimo.parche = redact(h.arreglo_minimo.parche)
    return h.con_id()


def fusionar(existentes: list[Hallazgo], nuevos: list[Hallazgo]) -> list[Hallazgo]:
    """Deduplica por huella: el mismo síntoma desde dos orígenes es un hallazgo con dos evidencias."""
    por_id = {h.id: h for h in existentes}
    for n in map(_sanear, nuevos):
        prev = por_id.get(n.id)
        if prev is None:
            por_id[n.id] = n
            continue
        if n.origen.startswith('verificador'):
            # El verificador tiene la última palabra sobre puntaje, arreglo y reproducción.
            for campo in (
                'reproduccion',
                'arreglo_minimo',
                'cvss',
                'esfuerzo',
                'dano',
                'mejora',
                'estado',
                'motivo_estado',
            ):
                valor = getattr(n, campo)
                if valor not in (None, '') and not (
                    campo == 'estado' and valor == Estado.sin_triage
                ):
                    setattr(prev, campo, valor)
            continue
        if n.origen != prev.origen and n.origen not in prev.duplicados:
            prev.duplicados.append(n.origen)
        # Lo que aporta un agente (reproducción, daño, arreglo) completa al escáner.
        for campo in ('reproduccion', 'arreglo_minimo', 'cvss', 'esfuerzo'):
            if getattr(prev, campo) is None and getattr(n, campo) is not None:
                setattr(prev, campo, getattr(n, campo))
        for campo in ('dano', 'mejora'):
            if not getattr(prev, campo) and getattr(n, campo):
                setattr(prev, campo, getattr(n, campo))
        prev.controles = sorted(set(prev.controles) | set(n.controles))
        if prev.estado == Estado.sin_triage and n.estado != Estado.sin_triage:
            prev.estado = n.estado
    return list(por_id.values())


def _menciona(texto: str, recurso: str) -> bool:
    """¿El recurso del agente («npm:tar y npm:minimatch») nombra el del escáner («npm:tar»)?"""
    nombre = recurso.split(':', 1)[-1]
    return bool(re.search(rf'(?<![\w@/.-]){re.escape(nombre)}(?![\w/.-])', texto))


def _mismo_lugar(agente: Hallazgo, escaner: Hallazgo) -> bool:
    ua, ub = agente.ubicacion, escaner.ubicacion
    if ua.endpoint and ub.endpoint:
        return ua.endpoint.strip() == ub.endpoint.strip()
    if ua.archivo != ub.archivo:
        return False
    if ua.linea and ub.linea:
        # Misma línea, o casi la misma si comparten CWE (los agentes citan la línea del sumidero).
        return ua.linea == ub.linea or (
            abs(ua.linea - ub.linea) <= 3 and bool(set(agente.cwe) & set(escaner.cwe))
        )
    if ua.linea or ub.linea or not (ua.recurso and ub.recurso):
        return False
    return ua.recurso == ub.recurso or _menciona(ua.recurso, ub.recurso)


def absorber(hs: list[Hallazgo], triados: list[Hallazgo]) -> list[Hallazgo]:
    """Un hallazgo de agente absorbe los de escáner sin triage del mismo lugar.

    La huella incluye CWE y recurso, que el escáner suele no traer: sin esto, el mismo síntoma
    queda dos veces (una triada y otra sin triage) y el reporte lo cuenta doble.
    """
    ids = {t.id for t in triados}
    por_id = {h.id: h for h in hs}
    fuera: set[str] = set()
    for t in triados:
        if t.estado == Estado.sin_triage or t.id not in por_id:
            continue
        destino = por_id[t.id]
        for h in hs:
            if h.id in ids or h.id in fuera or h.estado != Estado.sin_triage:
                continue
            if _mismo_lugar(destino, h):
                if h.origen not in destino.duplicados and h.origen != destino.origen:
                    destino.duplicados.append(h.origen)
                destino.controles = sorted(set(destino.controles) | set(h.controles))
                destino.cve = sorted(set(destino.cve) | set(h.cve))
                fuera.add(h.id)
    return [h for h in hs if h.id not in fuera]


def importar_archivo(d: Path, archivo: Path) -> int:
    nuevos = _LISTA_H.validate_json(archivo.read_text(encoding='utf-8'))
    for n in nuevos:
        # Un agente propone; solo el verificador confirma.
        if n.estado == Estado.confirmado and not n.origen.startswith('verificador'):
            n.estado = Estado.sospecha
    hs = absorber(fusionar(cargar_hallazgos(d), nuevos), nuevos)
    guardar_hallazgos(d, hs)
    return len(nuevos)


def cambiar_estado(d: Path, hid: str, estado: Estado, motivo: str) -> Hallazgo:
    hs = cargar_hallazgos(d)
    for h in hs:
        if h.id == hid:
            h.estado = estado
            h.motivo_estado = redact(motivo)
            guardar_hallazgos(d, hs)
            return h
    raise KeyError(hid)


def cargar_cobertura_agente(d: Path) -> dict[str, CoberturaControl]:
    p = d / 'cobertura-agente.json'
    if not p.exists():
        return {}
    return {c.control: c for c in _LISTA_C.validate_json(p.read_text(encoding='utf-8'))}


def importar_cobertura(d: Path, archivo: Path) -> int:
    nuevos = _LISTA_C.validate_json(archivo.read_text(encoding='utf-8'))
    actual = cargar_cobertura_agente(d)
    for c in nuevos:
        c.evidencia = redact(c.evidencia)
        actual[c.control] = c
    (d / 'cobertura-agente.json').write_text(
        _LISTA_C.dump_json(list(actual.values()), indent=2).decode(), encoding='utf-8'
    )
    return len(nuevos)


# ------------------------------------------------------------------ bitácora y costo


def bitacora(d: Path | None, metodo: str, url: str, estado: int | str, nota: str = '') -> None:
    if d is None:
        return
    with (d / 'bitacora.jsonl').open('a', encoding='utf-8') as f:
        f.write(
            json.dumps(
                {
                    't': datetime.now().isoformat(timespec='seconds'),
                    'metodo': metodo,
                    'url': redact(url),
                    'estado': estado,
                    'nota': redact(nota),
                },
                ensure_ascii=False,
            )
            + '\n'
        )


def registrar_costo(d: Path, tokens: int, agente: str) -> dict:
    p = d / 'costo.json'
    c = json.loads(p.read_text(encoding='utf-8')) if p.exists() else {'por_agente': {}, 'total': 0}
    c['por_agente'][agente] = c['por_agente'].get(agente, 0) + tokens
    c['total'] += tokens
    p.write_text(json.dumps(c, indent=2), encoding='utf-8')
    return c


def estado_costo(d: Path) -> dict:
    p = d / 'costo.json'
    c = json.loads(p.read_text(encoding='utf-8')) if p.exists() else {'por_agente': {}, 'total': 0}
    m = meta(d)
    tope = m.get('tope_tokens', MODOS['normal']) + m.get('ampliacion_tokens', 0)
    return {**c, 'tope': tope, 'excedido': c['total'] >= tope}
